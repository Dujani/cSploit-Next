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

import android.util.Log
import org.csploit.android.core.Profiler
import org.csploit.android.core.System
import org.csploit.android.net.http.ClientAllowlist
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.ArrayList
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.RejectedExecutionHandler
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

open class Proxy : Runnable {
    private var mAddress: InetAddress? = null
    private var mPort: Int = System.HTTP_PROXY_PORT
    @Volatile
    private var mRunning: Boolean = false
    @Volatile
    private var mSocket: ServerSocket? = null
    @Volatile
    private var mPool: ThreadPoolExecutor? = null
    private var mRequestListener: OnRequestListener? = null
    private var mFilters: ArrayList<ProxyFilter>? = null
    private var mHostRedirect: String? = null
    private var mPortRedirect: Int = 80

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
                ProxyThread(
                    mClient, mRequestListener, mFilters,
                    mHostRedirect, mPortRedirect
                ).run()
            } catch (e: Exception) {
                // ProxyThread could not even be set up: do not leak the socket.
                // (On the normal path it owns the socket, possibly handing the
                // response stream off to a StreamThread.)
                closeClient()
            }
        }
    }

    interface ProxyFilter {
        fun onDataReceived(headers: String?, data: String?): String?
    }

    interface OnRequestListener {
        fun onRequest(
            https: Boolean,
            address: String?,
            hostname: String?,
            headers: ArrayList<String>?
        )
    }

    @Throws(IOException::class)
    constructor(address: InetAddress?, port: Int) {
        mAddress = address
        mPort = port
        mSocket = ServerSocket(mPort, BACKLOG, mAddress)
        mFilters = ArrayList<ProxyFilter>()
    }

    @Throws(IOException::class)
    constructor(address: String?, port: Int) : this(InetAddress.getByName(address), port)

    open fun setOnRequestListener(listener: OnRequestListener?) {
        mRequestListener = listener
    }

    open fun setRedirection(host: String?, port: Int) {
        mHostRedirect = host
        mPortRedirect = port
    }

    open fun setFilter(filter: ProxyFilter?) {
        mFilters!!.clear()

        if (filter != null)
            mFilters!!.add(filter)
    }

    open fun addFilter(filter: ProxyFilter) {
        mFilters!!.add(filter)
    }

    open fun stop() {
        Log.d(TAG, "Stopping proxy ...")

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

            Log.d(TAG, "Proxy started on " + mAddress + ":" + mPort)

            mRunning = true

            while (mRunning && mSocket != null) {
                var client: Socket? = null
                try {
                    Profiler.instance().profile("client spawn")

                    client = mSocket!!.accept()
                    // Fase 2: solo objetivo/IP propia/loopback; el resto se
                    // cierra sin leer nada (nada de proxy abierto en la LAN).
                    if (!ClientAllowlist.check("HTTP proxy", client.inetAddress)) {
                        client.close()
                        client = null
                        continue
                    }
                    client.soTimeout = CLIENT_TIMEOUT_MS

                    pool.execute(ClientTask(client))
                    // The pool/task owns the socket now (the rejection handler
                    // closes it if the task is refused).
                    client = null

                    Profiler.instance().profile("client spawn")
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

            Log.d(TAG, "Proxy stopped.")
        } catch (e: IOException) {
            System.errorLogging(e)
        }
    }

    companion object {
        private const val TAG = "HTTP.PROXY"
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
                        if (task is Proxy.ClientTask)
                            task.closeClient()
                    }
                })
            pool.allowCoreThreadTimeOut(true)
            return pool
        }
    }
}
