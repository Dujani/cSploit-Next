/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.net.http.proxy

import android.content.Context
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.http.ClientAllowlist
import org.csploit.android.net.http.RequestParser
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.net.InetAddress
import java.util.ArrayList
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionHandler
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.regex.Pattern
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

open class HTTPSRedirector : Runnable {

    // Fase 2: ya no hay csploit.p12 compartido ni contraseña fija; el
    // certificado es por dispositivo (AndroidKeyStore, ver DeviceTls).

    private var mContext: Context? = null
    private var mAddress: InetAddress? = null
    private var mPort: Int = System.HTTPS_REDIR_PORT
    @Volatile
    private var mRunning: Boolean = false
    @Volatile
    private var mSocket: SSLServerSocket? = null
    @Volatile
    private var mPool: ThreadPoolExecutor? = null

    // Carries the accepted socket so the pool's rejection handler (and
    // stop(), for still-queued tasks) can close it instead of leaking it.
    private inner class ClientTask(private val mClient: SSLSocket) : Runnable {

        fun closeClient() {
            try {
                mClient.close()
            } catch (e: IOException) {

            }
        }

        override fun run() {
            handleClient(mClient)
        }
    }

    @Throws(IOException::class)
    constructor(context: Context?, address: InetAddress?, port: Int) {
        mContext = context
        mAddress = address
        mPort = port
        mSocket = getSSLSocket()
    }

    @Throws(IOException::class)
    private fun getSSLSocket(): SSLServerSocket {
        // Certificado por dispositivo + captura de SNI (DeviceTls).
        return DeviceTls.createServerSocket(mContext, mPort, BACKLOG, mAddress)
    }

    open fun stop() {
        Logger.debug("Stopping HTTPS redirector ...")

        mRunning = false

        try {
            if (mSocket != null)
                mSocket!!.close()
        } catch (e: IOException) {
        }

        mSocket = null

        val pool: ThreadPoolExecutor? = mPool
        mPool = null

        if (pool != null) {
            // Queued clients will never run: close their sockets. Running
            // tasks are bounded by the client socket timeout.
            val pending: List<Runnable> = pool.shutdownNow()
            for (task in pending) {
                if (task is ClientTask)
                    task.closeClient()
            }
        }
    }

    private fun handleClient(client: SSLSocket) {
        try {
            val clientAddress: String = client.inetAddress.hostAddress!!

            Logger.debug("Incoming connection from " + clientAddress)

            // Fase 2: handshake explícito para capturar el SNI que el
            // cliente pidió y contrastarlo luego con la cabecera Host.
            DeviceTls.clearLastSni()
            client.startHandshake()
            val sniHostname: String? = DeviceTls.lastSni()

            val reader: InputStream = client.getInputStream()

            // Apache's default header limit is 8KB.
            val buffer = ByteArray(8192)
            var read = 0
            var serverName: String? = null

            // Read the header and rebuild it
            read = reader.read(buffer, 0, 8192)
            if (read > 0) {
                val byteArrayInputStream = ByteArrayInputStream(buffer, 0, read)
                val bReader = BufferedReader(InputStreamReader(byteArrayInputStream))
                val builder = StringBuilder()
                var line: String? = bReader.readLine()
                val headers = ArrayList<String>()
                var headersProcessed = false

                while (line != null) {
                    var currentLine: String = line
                    if (!headersProcessed) {
                        headers.add(currentLine)

                        // \r\n\r\n received ?
                        if (currentLine.trim().isEmpty())
                            headersProcessed = true

                        else if (currentLine.indexOf(':') != -1) {
                            val split = Pattern.compile(":").split(currentLine, 2)
                            val header: String? = split[0].trim()
                            val value = split[1].trim()

                            // Extract the real request target.
                            if (header == "Host")
                                serverName = value

                            if (header != null)
                                currentLine = header + ": " + value
                        }
                    }

                    // build the patched request
                    builder.append(currentLine + "\n")
                    line = bReader.readLine()
                }

                // Fase 2: validar el hostname destino. Host puede traer
                // puerto; se compara sin puerto contra el SNI (si lo hubo).
                // Un Host inválido o que no coincide con el SNI se rechaza:
                // redirigir a otro sitio del pedido sería suplantación extra.
                var hostOnly: String? = serverName
                if (hostOnly != null) {
                    val colon = hostOnly.indexOf(':')
                    if (colon != -1)
                        hostOnly = hostOnly.substring(0, colon)
                    hostOnly = hostOnly.trim().lowercase(java.util.Locale.US)
                }
                if (serverName != null && !DeviceTls.isValidHostname(hostOnly)) {
                    Logger.warning("HTTPS redirector: invalid Host from " + clientAddress)
                    serverName = null
                } else if (serverName != null && sniHostname != null &&
                    sniHostname != hostOnly
                ) {
                    Logger.warning(
                        "HTTPS redirector: Host/SNI mismatch from " + clientAddress
                    )
                    serverName = null
                } else if (serverName == null && sniHostname != null) {
                    // Sin Host (HTTP/1.0): el SNI es el destino pedido.
                    serverName = sniHostname
                }

                if (serverName != null) {
                    val writer = BufferedOutputStream(client.getOutputStream())

                    val request = builder.toString()
                    val url = RequestParser.getUrlFromRequest(serverName, request)
                    val response = "HTTP/1.1 302 Found\n" +
                            "Location: " + url + "\n" +
                            "Connection: close\n\n"

                    CookieCleaner.getInstance().addCleaned(clientAddress, serverName)
                    HTTPSMonitor.getInstance().addURL(clientAddress, url!!)

                    Logger.warning("Redirecting " + clientAddress + " to " + url)

                    writer.write(response.toByteArray())
                    writer.flush()

                    writer.close()
                }
            }

            reader.close()
        } catch (e: Exception) {
            System.errorLogging(e)
        } finally {
            try {
                client.close()
            } catch (e: IOException) {
            }
        }
    }

    override fun run() {
        try {
            Logger.debug("HTTPS redirector started on " + mAddress + ":" + mPort)

            if (mSocket == null)
                mSocket = getSSLSocket()

            if (mPool == null || mPool!!.isShutdown)
                mPool = newClientPool()

            val pool: ThreadPoolExecutor = mPool!!

            mRunning = true

            while (mRunning && mSocket != null) {
                var client: SSLSocket? = null
                try {
                    client = mSocket!!.accept() as SSLSocket
                    // Fase 2: solo objetivo/IP propia/loopback, antes del
                    // handshake TLS y de leer nada.
                    if (!ClientAllowlist.check("HTTPS redirector", client.inetAddress)) {
                        client.close()
                        client = null
                        continue
                    }
                    client.soTimeout = CLIENT_TIMEOUT_MS

                    pool.execute(ClientTask(client))
                    // The pool/task owns the socket now (the rejection handler
                    // closes it if the task is refused).
                    client = null
                } catch (e: Exception) {
                    if (client != null) {
                        try {
                            client.close()
                        } catch (ignored: IOException) {
                        }
                    }

                    if (!mRunning || mSocket == null || mSocket!!.isClosed)
                        break
                }
            }

            Logger.debug("HTTPS redirector stopped.")
        } catch (e: Exception) {
            System.errorLogging(e)
        }
    }

    companion object {
        private const val BACKLOG = 50
        private const val CLIENT_TIMEOUT_MS = 30000

        private fun newClientPool(): ThreadPoolExecutor {
            val pool = ThreadPoolExecutor(
                4, 16, 60L, TimeUnit.SECONDS,
                ArrayBlockingQueue<Runnable>(64),
                object : RejectedExecutionHandler {
                    override fun rejectedExecution(
                        task: Runnable,
                        executor: ThreadPoolExecutor
                    ) {
                        if (task is HTTPSRedirector.ClientTask)
                            task.closeClient()
                    }
                })
            pool.allowCoreThreadTimeOut(true)
            return pool
        }
    }
}
