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
import java.io.BufferedOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.Socket
import java.util.Arrays

open class ServerThread @Throws(IOException::class) constructor(
    socket: Socket,
    data: ByteArray?,
    contentType: String?
) : Thread("ServerThread") {

    private var mSocket: Socket? = null
    private var mWriter: BufferedOutputStream? = null
    private var mReader: InputStream? = null
    private var mData: ByteArray? = null
    private var mContentType: String? = null

    init {
        mSocket = socket
        // Bound how long a client can hold this thread without sending
        // its request.
        mSocket!!.soTimeout = 30000
        mWriter = BufferedOutputStream(mSocket!!.getOutputStream())
        mReader = mSocket!!.getInputStream()
        mData = if (data == null) ByteArray(0) else Arrays.copyOf(data, data.size)
        mContentType = contentType
    }

    override fun run() {

        try {
            // Apache's default header limit is 8KB.
            val request = ByteArray(MAX_REQUEST_SIZE)

            // Read the request
            if (mReader!!.read(request, 0, MAX_REQUEST_SIZE) > 0) {
                val header = "HTTP/1.1 200 OK\r\n" +
                        "Content-Type: " + mContentType + "\r\n" +
                        "Content-Length: " + mData!!.size + "\r\n\r\n"

                mWriter!!.write(header.toByteArray())
                mWriter!!.write(mData)
            } else
                Logger.warning("Empty HTTP request.")
        } catch (e: IOException) {
            System.errorLogging(e)
        } finally {
            try {
                if (mWriter != null) {
                    mWriter!!.flush()
                    mWriter!!.close()
                }
                if (mReader != null)
                    mReader!!.close()
                if (mSocket != null)
                    mSocket!!.close()
            } catch (e: IOException) {
                System.errorLogging(e)
            }
        }
    }

    companion object {
        private const val MAX_REQUEST_SIZE = 8192
    }
}
