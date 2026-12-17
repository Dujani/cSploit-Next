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
package org.csploit.android.net.http.server

import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.http.ClientAllowlist
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionHandler
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

open class Server : Runnable {
    private var mAddress: InetAddress? = null
    private var mPort: Int = System.HTTP_SERVER_PORT
    @Volatile
    private var mRunning: Boolean = false
    @Volatile
    private var mSocket: ServerSocket? = null
    @Volatile
    private var mPool: ThreadPoolExecutor? = null
    private var mResourcePath: String? = null
    private var mResourceContentType: String? = null
    private var mResourceData: ByteArray? = null

    // Carries the accepted socket so the pool's rejection handler (and
    // stop(), for still-queued tasks) can close it instead of leaking it.
    private inner class ClientTask(private val mClient: Socket) : Runnable {

        fun closeClient() {
            try {
                mClient.close()
            } catch (e: IOException) {

            }
        }

        override fun run() {
            try {
                ServerThread(mClient, mResourceData, mResourceContentType).run()
            } catch (e: Exception) {
                closeClient()
            }
        }
    }

    @Throws(IOException::class)
    constructor(
        address: InetAddress?,
        port: Int,
        resourcePath: String?,
        resourceContentType: String?
    ) {
        mAddress = address
        mPort = port
        mSocket = ServerSocket(mPort, BACKLOG, mAddress)

        if (resourcePath != null && resourceContentType != null)
            setResource(resourcePath, resourceContentType)
    }

    @Throws(IOException::class)
    constructor(
        address: String?,
        port: Int,
        resourcePath: String?,
        resourceContentType: String?
    ) : this(InetAddress.getByName(address), port, resourcePath, resourceContentType)

    @Throws(IOException::class)
    constructor(address: String?, port: Int) : this(address, port, null, null)

    @Throws(IOException::class)
    constructor(address: InetAddress?, port: Int) : this(address, port, null, null)

    @Throws(IOException::class)
    open fun setResource(path: String, contentType: String?) {
        // preload resource data; check the size before opening/reading it
        val file = File(path)

        if (!file.isFile)
            throw IOException("Resource file does not exist: " + path)

        val size: Long = file.length()

        if (size > MAX_FILE_SIZE)
            throw IOException("Max allowed file size is " + MAX_FILE_SIZE + " bytes.")

        val data = ByteArray(size.toInt())
        var `is`: FileInputStream? = null

        try {
            `is` = FileInputStream(file)

            var offset = 0
            var read = 0

            while (offset < size) {
                read = `is`.read(data, offset, (size - offset).toInt())
                if (read < 0)
                    break
                if (read == 0)
                    break
                offset += read
            }

            if (offset < size)
                throw IOException("Could not completely read file " + file.name + " .")

            // The file grew between length() and the read: refuse the extra data
            // instead of silently serving a truncated resource.
            if (`is`.read() != -1)
                throw IOException("Resource file changed size while reading: " + path)
        } finally {
            if (`is` != null) {
                try {
                    `is`.close()
                } catch (e: IOException) {

                }
            }
        }

        // Only publish the new resource once it was read completely.
        mResourcePath = path
        mResourceContentType = contentType
        mResourceData = data
    }

    open fun getResourceURL(): String {
        return "http://" + mAddress!!.hostAddress + ":" + mPort + "/"
    }

    open fun stop() {
        Logger.debug("Stopping server ...")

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

    override fun run() {

        try {
            if (mSocket == null)
                mSocket = ServerSocket(mPort, BACKLOG, mAddress)

            if (mPool == null || mPool!!.isShutdown)
                mPool = newClientPool()

            val pool: ThreadPoolExecutor = mPool!!

            Logger.debug("Server started on " + mAddress + ":" + mPort)

            mRunning = true

            while (mRunning && mSocket != null) {
                var client: Socket? = null
                try {
                    client = mSocket!!.accept()
                    // Fase 2: solo objetivo/IP propia/loopback.
                    if (!ClientAllowlist.check("HTTP server", client.inetAddress)) {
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

                    System.errorLogging(e)
                }
            }

            Logger.debug("Server stopped.")
        } catch (e: IOException) {
            System.errorLogging(e)
        }
    }

    companion object {
        private const val BACKLOG = 50
        private const val MAX_FILE_SIZE = 10 * 1024 * 1024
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
                        if (task is Server.ClientTask)
                            task.closeClient()
                    }
                })
            pool.allowCoreThreadTimeOut(true)
            return pool
        }
    }
}
