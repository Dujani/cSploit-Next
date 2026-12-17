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
package org.csploit.android.net

import org.csploit.android.core.System
import org.mozilla.universalchardet.UniversalDetector
import java.io.UnsupportedEncodingException
import java.util.Arrays

open class ByteBuffer {
    private var mBuffer: ByteArray? = null
    private var mCharsetDetector: UniversalDetector? = null

    constructor() {
        mCharsetDetector = UniversalDetector(null)
    }

    constructor(buffer: ByteArray) {
        mCharsetDetector = UniversalDetector(null)
        setData(buffer)
    }

    open fun replace(search: ByteArray, replace: ByteArray) {
        var idx = indexOf(search)
        val slen = search.size
        val rlen = replace.size
        var left: ByteArray
        var right: ByteArray

        var buffer: ByteBuffer

        while (idx != -1) {
            left = Arrays.copyOfRange(mBuffer!!, 0, idx)
            right = Arrays.copyOfRange(mBuffer!!, idx + slen, mBuffer!!.size)
            buffer = ByteBuffer(left)

            buffer.append(replace, rlen)
            buffer.append(right, right.size)

            mBuffer = buffer.mBuffer

            idx = indexOf(search)
        }
    }

    open fun append(buffer: ByteArray, length: Int) {
        val chunk = Arrays.copyOfRange(buffer, 0, length)
        var reallcd: ByteArray
        var i: Int
        var j: Int

        mCharsetDetector!!.handleData(buffer, 0, length)

        if (mBuffer == null)
            mBuffer = chunk

        else {
            reallcd = ByteArray(mBuffer!!.size + length)

            i = 0
            while (i < mBuffer!!.size) {
                reallcd[i] = mBuffer!![i]
                i++
            }

            j = 0
            while (j < length) {
                reallcd[i] = chunk[j]
                i++
                j++
            }

            mBuffer = reallcd
        }
    }

    open fun indexOf(pattern: ByteArray, start: Int): Int {
        var i: Int
        var j: Int
        val plen = pattern.size
        val stop = mBuffer!!.size - plen

        i = start
        loop@ while (i < stop) {
            if (pattern[0] == mBuffer!![i]) {
                j = 1
                while (j < plen) {
                    if (pattern[j] != mBuffer!![i + j]) {
                        i++
                        continue@loop
                    }
                    j++
                }

                return i
            }
            i++
        }

        return -1
    }

    open fun indexOf(pattern: ByteArray): Int {
        return indexOf(pattern, 0)
    }

    override fun toString(): String {
        mCharsetDetector!!.dataEnd()

        try {
            if (isEmpty())
                return ""

            else {
                val charset = mCharsetDetector!!.detectedCharset

                return java.lang.String(mBuffer!!, charset ?: "UTF-8") as String
            }
        } catch (e: UnsupportedEncodingException) {
            System.errorLogging(e)
        }

        return java.lang.String(mBuffer!!) as String
    }

    open fun getData(): ByteArray {
        return Arrays.copyOf(mBuffer!!, mBuffer!!.size)
    }

    open fun setData(buffer: ByteArray) {
        mBuffer = Arrays.copyOf(buffer, buffer.size)
        mCharsetDetector!!.handleData(buffer, 0, buffer.size)
    }

    open fun getLength(): Int {
        return if (mBuffer == null) 0 else mBuffer!!.size
    }

    open fun isEmpty(): Boolean {
        return getLength() == 0
    }
}
