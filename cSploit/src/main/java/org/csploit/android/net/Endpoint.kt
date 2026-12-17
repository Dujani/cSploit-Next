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
import org.csploit.android.helpers.NetworkHelper
import java.io.BufferedReader
import java.math.BigInteger
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.Arrays
import java.util.regex.Pattern

open class Endpoint : Comparable<Endpoint> {
    private var mAddress: InetAddress? = null
    private var mHardware: ByteArray? = null

    constructor(address: String?) : this(address, null)

    constructor(address: InetAddress?, hardware: ByteArray?) {
        mAddress = address
        mHardware = if (hardware != null) Arrays.copyOf(hardware, hardware.size) else null
    }

    constructor(address: String?, hardware: String?) {
        try {
            mAddress = InetAddress.getByName(address)
            mHardware = if (hardware != null) parseMacAddress(hardware) else null
        } catch (e: UnknownHostException) {
            System.errorLogging(e)
            mAddress = null
        }
    }

    @Throws(Exception::class)
    constructor(reader: BufferedReader) {
        mAddress = InetAddress.getByName(reader.readLine())
        mHardware = parseMacAddress(reader.readLine())
    }

    open fun serialize(builder: StringBuilder) {
        builder.append(mAddress!!.hostAddress).append("\n")
        builder.append(getHardwareAsString()).append("\n")
    }

    open fun equals(endpoint: Endpoint?): Boolean {
        if (endpoint == null)
            return false

        else if (mHardware != null && endpoint.mHardware != null) {
            if (mHardware!!.size != endpoint.mHardware!!.size)
                return false

            for (i in mHardware!!.indices) {
                if (mHardware!![i] != endpoint.mHardware!![i])
                    return false
            }

            return true
        } else
            return mAddress == endpoint.getAddress()
    }

    override fun compareTo(other: Endpoint): Int {
        if (mHardware != null && other.mHardware != null) {
            if (NetworkHelper.compareByteArray(mHardware!!, other.mHardware!!) == 0) {
                return 0
            }
        }

        return NetworkHelper.compareInetAddresses(mAddress!!, other.mAddress!!)
    }

    open fun getAddress(): InetAddress? {
        return mAddress
    }

    open fun setAddress(address: InetAddress?) {
        this.mAddress = address
    }

    open fun getHardware(): ByteArray? {
        return if (mHardware != null) Arrays.copyOf(mHardware!!, mHardware!!.size) else null
    }

    open fun getHardwareAsString(): String {
        if (mHardware == null)
            return ""

        return try {
            String.format(
                "%02X:%02X:%02X:%02X:%02X:%02X",
                mHardware!![0], mHardware!![1], mHardware!![2],
                mHardware!![3], mHardware!![4], mHardware!![5]
            )
        } catch (e: IndexOutOfBoundsException) {
            ""
        }
    }

    open fun setHardware(hardware: ByteArray) {
        this.mHardware = Arrays.copyOf(hardware, hardware.size)
    }

    override fun toString(): String {
        return mAddress!!.hostAddress!!
    }

    companion object {
        @JvmStatic
        fun parseMacAddress(macAddress: String?): ByteArray? {
            if (macAddress != null && macAddress != "null" && macAddress.isNotEmpty()) {

                val bytes = Pattern.compile(":").split(macAddress)
                val parsed = ByteArray(bytes.size)

                for (x in bytes.indices) {
                    val temp = BigInteger(bytes[x], 16)
                    val raw = temp.toByteArray()
                    parsed[x] = raw[raw.size - 1]
                }

                return parsed
            }

            return null
        }
    }
}
