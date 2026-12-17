package org.csploit.android.plugins.mitm.hijacker

import android.graphics.Bitmap
import org.csploit.android.core.System
import org.csploit.android.net.http.RequestParser
import java.io.BufferedReader
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStreamReader
import java.net.HttpCookie
import java.nio.charset.Charset
import java.util.HashMap
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

open class Session {

    @JvmField
    var mPicture: Bitmap? = null

    @JvmField
    var mUserName: String? = null

    @JvmField
    var mInited: Boolean = false

    @JvmField
    var mHTTPS: Boolean = false

    @JvmField
    var mAddress: String? = ""

    @JvmField
    var mDomain: String? = ""

    @JvmField
    var mUserAgent: String? = ""

    @JvmField
    var mCookies: HashMap<String, HttpCookie>? = null

    constructor() {
        mCookies = HashMap<String, HttpCookie>()
    }

    open fun getFileName(): String {
        val name = mDomain + "-" + (if (mUserName != null) mUserName else mAddress)
        return name.replace(Regex("[ .\\\\/:*?\"<>|\\\\/:*?\"<>|]"), "-")
    }

    @Throws(IOException::class)
    open fun save(sessionName: String?): String {
        // Sanitized basename, canonical path directly inside the storage dir.
        val file = System.resolveSessionFile(sessionName, ".dhs")
        val builder = StringBuilder()
        var buffer: String? = null

        builder.append(System.SESSION_MAGIC + "\n")

        builder.append(if (mUserName == null) "null" else mUserName).append("\n")
        builder.append(mHTTPS).append("\n")
        builder.append(mAddress).append("\n")
        builder.append(mDomain).append("\n")
        builder.append(mUserAgent).append("\n")
        builder.append(if (mCookies == null) 0 else mCookies!!.size).append("\n")

        if (mCookies != null) {
            for (cookie in mCookies!!.values) {
                builder
                    .append(cookie.name).append("=").append(cookie.value)
                    .append("; domain=").append(cookie.domain)
                    .append("; path=/")
                    .append(if (mHTTPS) ";secure" else "")
                    .append("\n")
            }
        }

        buffer = builder.toString()

        GZIPOutputStream(FileOutputStream(file)).use { gzip ->
            gzip.write(buffer!!.toByteArray(Charset.defaultCharset()))
        }
        org.csploit.android.core.PrivateFiles.setOwnerOnly(file)

        return file.path
    }

    companion object {
        private const val MAX_SESSION_FILE_SIZE: Long = 10L * 1024 * 1024
        private const val MAX_COOKIES: Int = 4096
        private const val MAX_LINE_LENGTH: Int = 8192

        @Throws(IOException::class)
        private fun decodeLine(reader: BufferedReader): String? {
            val line = reader.readLine() ?: return null

            if (line.length > MAX_LINE_LENGTH)
                throw IOException(
                    "Hijacker session file line exceeds the maximum length of "
                        + MAX_LINE_LENGTH + " characters."
                )

            return if (line == "null") null else line
        }

        @Throws(IOException::class)
        private fun decodeBoolean(reader: BufferedReader): Boolean {
            val line = decodeLine(reader)

            return line != null && line.toBoolean()
        }

        @Throws(IOException::class)
        private fun decodeInteger(reader: BufferedReader): Int {
            val line = decodeLine(reader)
                ?: throw IOException("Truncated hijacker session file: missing integer value.")

            try {
                return Integer.parseInt(line.trim())
            } catch (e: NumberFormatException) {
                throw IOException("Invalid hijacker session file: not a number: '" + line + "'.")
            }
        }

        @JvmStatic
        @Throws(Exception::class)
        fun load(filename: String?): Session {
            val session: Session
            val file = System.resolveExistingSessionFile(filename, ".dhs")

            if (!file.isFile || file.length() == 0L)
                throw Exception(filename + " does not exists or is empty.")

            if (file.length() > MAX_SESSION_FILE_SIZE)
                throw Exception(
                    filename + " exceeds the maximum session file size of "
                        + MAX_SESSION_FILE_SIZE + " bytes."
                )

            var reader: BufferedReader? = null

            // begin decoding procedure
            try {
                reader = System.newSessionReader(
                    InputStreamReader(
                        GZIPInputStream(FileInputStream(file))
                    )
                )

                val line = reader.readLine()
                if (line == null || line != System.SESSION_MAGIC)
                    throw Exception("Not a cSploit hijacker session file.")

                session = Session()

                session.mUserName = decodeLine(reader)
                session.mHTTPS = decodeBoolean(reader)
                session.mAddress = decodeLine(reader)
                session.mDomain = decodeLine(reader)
                session.mUserAgent = decodeLine(reader)

                val ncookies = decodeInteger(reader)

                if (ncookies < 0 || ncookies > MAX_COOKIES)
                    throw Exception(
                        "Invalid hijacker session file: cookie count " + ncookies
                            + " is outside the allowed range 0.." + MAX_COOKIES + "."
                    )

                for (i in 0 until ncookies) {
                    val cookieLine = reader.readLine()
                        ?: throw Exception(
                            "Truncated hijacker session file: missing cookie "
                                + i + " of " + ncookies + "."
                        )

                    if (cookieLine.length > MAX_LINE_LENGTH)
                        throw Exception(
                            "Invalid hijacker session file: cookie line exceeds "
                                + MAX_LINE_LENGTH + " characters."
                        )

                    val cookies = RequestParser.parseRawCookie(cookieLine)
                    if (cookies != null) {
                        for (cookie in cookies) {
                            session.mCookies!!.put(cookie.name, cookie)

                            if (session.mCookies!!.size > MAX_COOKIES)
                                throw Exception(
                                    "Invalid hijacker session file: more than "
                                        + MAX_COOKIES + " cookies."
                                )
                        }
                    }
                }
            } finally {
                if (reader != null) {
                    try {
                        reader.close()
                    } catch (e: IOException) {
                        // nothing useful to do while already finishing the load
                    }
                }
            }

            return session
        }
    }
}
