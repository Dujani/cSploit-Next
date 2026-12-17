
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

import java.net.InetAddress
import java.net.UnknownHostException
import java.nio.ByteOrder
import java.util.Arrays

open class IP4Address : Comparable<IP4Address> {
    private var mByteArray: ByteArray? = null
    private var mString: String? = ""
    private val mInteger: Int
    private var mAddress: InetAddress? = null

    @Throws(UnknownHostException::class)
    constructor(address: Int) {
        mByteArray = ByteArray(4)
        mInteger = address

        if (ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN) {
            mByteArray!![0] = (address and 0xFF).toByte()
            mByteArray!![1] = (0xFF and (address shr 8)).toByte()
            mByteArray!![2] = (0xFF and (address shr 16)).toByte()
            mByteArray!![3] = (0xFF and (address shr 24)).toByte()
        } else {
            mByteArray!![0] = (0xFF and (address shr 24)).toByte()
            mByteArray!![1] = (0xFF and (address shr 16)).toByte()
            mByteArray!![2] = (0xFF and (address shr 8)).toByte()
            mByteArray!![3] = (address and 0xFF).toByte()
        }

        mAddress = InetAddress.getByAddress(mByteArray)
        mString = mAddress!!.hostAddress
    }

    @Throws(UnknownHostException::class)
    constructor(address: String?) {
        mString = address
        mAddress = InetAddress.getByName(address)
        mByteArray = mAddress!!.address
        mInteger = ((mByteArray!![0].toInt() and 0xFF) shl 24) +
                ((mByteArray!![1].toInt() and 0xFF) shl 16) +
                ((mByteArray!![2].toInt() and 0xFF) shl 8) +
                (mByteArray!![3].toInt() and 0xFF)
    }

    @Throws(UnknownHostException::class)
    constructor(address: ByteArray) {
        mByteArray = Arrays.copyOf(address, address.size)
        mAddress = InetAddress.getByAddress(mByteArray)
        mString = mAddress!!.hostAddress
        mInteger = ((mByteArray!![0].toInt() and 0xFF) shl 24) +
                ((mByteArray!![1].toInt() and 0xFF) shl 16) +
                ((mByteArray!![2].toInt() and 0xFF) shl 8) +
                (mByteArray!![3].toInt() and 0xFF)
    }

    constructor(address: InetAddress) {
        mAddress = address
        mByteArray = address.address
        mString = mAddress!!.hostAddress
        mInteger = ((mByteArray!![0].toInt() and 0xFF) shl 24) +
                ((mByteArray!![1].toInt() and 0xFF) shl 16) +
                ((mByteArray!![2].toInt() and 0xFF) shl 8) +
                (mByteArray!![3].toInt() and 0xFF)
    }

    open fun toByteArray(): ByteArray {
        return Arrays.copyOf(mByteArray!!, mByteArray!!.size)
    }

    override fun toString(): String {
        return mString!!
    }

    open fun toInteger(): Int {
        return mInteger
    }

    open fun toInetAddress(): InetAddress? {
        return mAddress
    }

    open fun equals(address: IP4Address): Boolean {
        return mInteger == address.toInteger()
    }

    open fun equals(address: InetAddress?): Boolean {
        return mAddress == address
    }

    override fun compareTo(other: IP4Address): Int {
        return mInteger - other.mInteger
    }

    open fun getPrefixLength(): Int {
        var bits: Int
        var i: Int
        var n = mInteger

        // WTF is this?
        i = 0
        bits = (n and 1)
        while (i < 32) {
            i++
            n = n ushr 1
            bits += n and 1
        }

        return bits
    }

    companion object {
        @JvmStatic
        fun ntohl(n: Int): Int {
            return ((n shr 24) and 0xFF) + ((n shr 16) and 0xFF) + ((n shr 8) and 0xFF) + (n and 0xFF)
        }

        @JvmStatic
        @Throws(UnknownHostException::class)
        fun next(address: IP4Address): IP4Address? {
            val addr = address.toByteArray()

            var i = addr.size - 1
            while (i >= 0 && addr[i] == 0xff.toByte()) {
                addr[i] = 0
                i--
            }

            return if (i >= 0) {
                addr[i]++
                IP4Address(addr)
            } else
                null
        }
    }
}
