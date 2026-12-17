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

import org.csploit.android.core.Logger
import org.csploit.android.core.Profiler
import org.csploit.android.core.System
import org.csploit.android.net.ByteBuffer
import org.csploit.android.net.http.RequestParser
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.io.UnsupportedEncodingException
import java.util.regex.Pattern

open class StreamThread(
    client: String?,
    reader: InputStream?,
    writer: OutputStream?,
    filter: Proxy.ProxyFilter?
) : Runnable {

    private var mClient: String? = null
    private var mReader: InputStream? = null
    private var mWriter: OutputStream? = null
    private var mBuffer: ByteBuffer? = null
    private var mFilter: Proxy.ProxyFilter? = null

    init {
        mClient = client
        mReader = reader
        mWriter = writer
        mBuffer = ByteBuffer()
        mFilter = filter

        Thread(this).start()
    }

    override fun run() {

        var read = -1
        var size = 0
        var max = 0
        val chunk = ByteArray(CHUNK_SIZE)

        try {
            max = Integer.parseInt(
                System.getSettings().getString("PREF_HTTP_MAX_BUFFER_SIZE", "10485760")
            )
        } catch (e: NumberFormatException) {
            max = 10485760
        }

        try {
            var location: String? = null
            var contentType: String? = null
            var wasContentTypeChecked = false
            var isHandledContentType = false

            Profiler.instance().profile("chunk read")

            read = mReader!!.read(chunk, 0, CHUNK_SIZE)
            while (read > 0 && size < max) {
                Profiler.instance().emit()

                mBuffer!!.append(chunk, read)
                size += read

                location = if (location == null)
                    RequestParser.getHeaderValue(RequestParser.LOCATION_HEADER, mBuffer)
                else location
                contentType = if (contentType == null)
                    RequestParser.getHeaderValue(RequestParser.CONTENT_TYPE_HEADER, mBuffer)
                else contentType

                if (contentType != null && !wasContentTypeChecked) {
                    wasContentTypeChecked = true
                    isHandledContentType = false

                    for (handled in FILTERED_CONTENT_TYPES) {
                        if (contentType.contains(handled)) {
                            isHandledContentType = true
                            break
                        }
                    }

                    // not handled content type, start fast streaming
                    if (!isHandledContentType) {
                        Profiler.instance().profile("Fast streaming")

                        Logger.debug(
                            "Content type " + contentType +
                                    " not handled, start fast streaming ..."
                        )

                        mWriter!!.write(mBuffer!!.getData())
                        mWriter!!.flush()

                        read = mReader!!.read(chunk, 0, CHUNK_SIZE)
                        while (read > 0) {
                            mWriter!!.write(chunk, 0, read)
                            mWriter!!.flush()
                            read = mReader!!.read(chunk, 0, CHUNK_SIZE)
                        }

                        mWriter!!.close()
                        mReader!!.close()

                        Profiler.instance().emit()

                        return
                    }
                }
                read = mReader!!.read(chunk, 0, CHUNK_SIZE)
            }

            // if we are here, this means we have a document to be filtered
            // ( handled content type )
            if (!mBuffer!!.isEmpty()) {
                Profiler.instance().profile("content filtering")

                var data = mBuffer!!.toString()
                var split = Pattern.compile(HEAD_SEPARATOR).split(data, 2)
                var headers = split[0]

                // handle relocations for https support
                if (location != null && location.startsWith("https://") &&
                    System.getSettings().getBoolean("PREF_HTTPS_REDIRECT", true)
                ) {
                    Logger.warning("Patching 302 HTTPS redirect : " + location)

                    // update variables for further filtering
                    mBuffer!!.replace(
                        "Location: https://".toByteArray(),
                        "Location: http://".toByteArray()
                    )

                    data = mBuffer!!.toString()
                    split = Pattern.compile(HEAD_SEPARATOR).split(data, 2)
                    headers = split[0]

                    HTTPSMonitor.getInstance().addURL(
                        mClient!!,
                        location.replace("https://", "http://").replace("&amp;", "&")
                    )
                }

                var body = if (split.size > 1) split[1] else ""

                val patchedBuilder = StringBuilder()

                body = mFilter!!.onDataReceived(headers, body)!!

                // remove explicit content length, just in case the body changed after filtering
                for (header in Pattern.compile("\n").split(headers)) {
                    if (!header.lowercase().contains("content-length")) {
                        patchedBuilder.append(header).append("\n")
                    }
                }

                headers = patchedBuilder.toString()

                // try to get the charset encoding from the HTTP headers.
                var charset = RequestParser.getCharsetFromHeaders(contentType)

                // if we haven't found the charset encoding on the HTTP headers, try it out on the body.
                if (charset == null) {
                    charset = RequestParser.getCharsetFromBody(body)
                }

                if (charset != null) {
                    try {
                        mBuffer!!.setData(
                            java.lang.String(headers + HEAD_SEPARATOR + body).getBytes(charset)
                        )
                    } catch (e: UnsupportedEncodingException) {
                        Logger.error("UnsupportedEncoding: " + e.localizedMessage)
                        mBuffer!!.setData((headers + HEAD_SEPARATOR + body).toByteArray())
                    }
                } else {
                    // if we haven't found the charset encoding, just handle it on ByteBuffer()
                    mBuffer!!.setData((headers + HEAD_SEPARATOR + body).toByteArray())
                }

                mWriter!!.write(mBuffer!!.getData())
                mWriter!!.flush()

                Profiler.instance().emit()
            }
        } catch (ome: OutOfMemoryError) {
            Logger.error(ome.toString())
        } catch (e: Exception) {
            System.errorLogging(e)
        } finally {
            try {
                mWriter!!.flush()
                mWriter!!.close()
                mReader!!.close()
            } catch (e: IOException) {
            }
        }
    }

    companion object {
        private val FILTERED_CONTENT_TYPES = arrayOf(
            "/html",
            "/css",
            "/javascript",
            "/json",
            "/x-javascript",
            "/x-json"
        )

        private const val HEAD_SEPARATOR = "\r\n\r\n"
        private const val CHUNK_SIZE = 64 * 1024
    }
}
