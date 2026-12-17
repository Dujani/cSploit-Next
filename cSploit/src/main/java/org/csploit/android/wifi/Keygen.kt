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
package org.csploit.android.wifi

import android.net.wifi.ScanResult
import java.io.UnsupportedEncodingException
import java.util.ArrayList

abstract class Keygen(ssid: String, mac: String, levelInput: Int, enc: String) : Comparable<Keygen> {

    private var scanResult: ScanResult? = null
    private val ssidName: String = ssid
    private val macAddress: String = mac
    private val level: Int = levelInput
    private val encryption: String = enc
    private var stopRequested: Boolean = false
    private var errorMessage: String? = null
    private val pwList: MutableList<String> = ArrayList()

    fun getResults(): MutableList<String> {
        return pwList
    }

    @Synchronized
    fun isStopRequested(): Boolean {
        return stopRequested
    }

    @Synchronized
    fun setStopRequested(stopRequested: Boolean) {
        this.stopRequested = stopRequested
    }

    protected fun addPassword(key: String) {
        if (!pwList.contains(key))
            pwList.add(key)
    }

    fun getMacAddress(): String {
        return macAddress.replace(":", "")
    }

    fun getDisplayMacAddress(): String {
        return macAddress
    }

    fun getSsidName(): String {
        return ssidName
    }

    abstract fun getKeys(): MutableList<String>?

    fun getErrorMessage(): String? {
        return errorMessage
    }

    fun setErrorMessage(error: String?) {
        this.errorMessage = error
    }

    open fun isSupported(): Boolean {
        return true
    }

    fun getLevel(): Int {
        return level
    }

    fun getEncryption(): String {
        return encryption
    }

    fun getScanResult(): ScanResult? {
        return scanResult
    }

    fun setScanResult(scanResult: ScanResult?) {
        this.scanResult = scanResult
    }

    override fun compareTo(another: Keygen): Int {
        if (isSupported() && another.isSupported()) {
            if (another.level == this.level)
                return ssidName.compareTo(another.ssidName)
            else
                return another.level - level
        } else if (isSupported())
            return -1
        else
            return 1
    }

    fun describeContents(): Int {
        return 0
    }

    fun isLocked(): Boolean {
        return !OPEN.equals(getScanResultSecurity(this))
    }

    companion object {
        // Constants used for different security types
        const val PSK: String = "PSK"
        const val WEP: String = "WEP"
        const val EAP: String = "EAP"
        const val OPEN: String = "Open"

        private val HEX_CHAR_TABLE: ByteArray = byteArrayOf(
            '0'.code.toByte(), '1'.code.toByte(), '2'.code.toByte(),
            '3'.code.toByte(), '4'.code.toByte(), '5'.code.toByte(), '6'.code.toByte(), '7'.code.toByte(),
            '8'.code.toByte(), '9'.code.toByte(), 'a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte(),
            'd'.code.toByte(), 'e'.code.toByte(), 'f'.code.toByte()
        )

        /**
         * @return The security of a given [ScanResult].
         */
        @JvmStatic
        fun getScanResultSecurity(scanResult: Keygen): String {
            val cap: String = scanResult.encryption
            val securityModes: Array<String> = arrayOf(WEP, PSK, EAP)
            for (i in securityModes.size - 1 downTo 0) {
                if (cap.contains(securityModes[i])) {
                    return securityModes[i]
                }
            }

            return OPEN
        }

        @JvmStatic
        fun dectoString(mac: Int): String {
            var value: Int = mac
            var ret: String = ""
            while (value > 0) {
                when (value % 10) {
                    0 -> ret = "Zero" + ret
                    1 -> ret = "One" + ret
                    2 -> ret = "Two" + ret
                    3 -> ret = "Three" + ret
                    4 -> ret = "Four" + ret
                    5 -> ret = "Five" + ret
                    6 -> ret = "Six" + ret
                    7 -> ret = "Seven" + ret
                    8 -> ret = "Eight" + ret
                    9 -> ret = "Nine" + ret
                }
                value /= 10
            }
            return ret
        }

        @JvmStatic
        @Throws(UnsupportedEncodingException::class)
        fun getHexString(raw: ByteArray): String {
            val hex: ByteArray = ByteArray(2 * raw.size)
            var index: Int = 0

            for (b in raw) {
                val v: Int = b.toInt() and 0xFF
                hex[index++] = HEX_CHAR_TABLE[v ushr 4]
                hex[index++] = HEX_CHAR_TABLE[v and 0xF]
            }
            return String(hex, charset("ASCII"))
        }

        @JvmStatic
        @Throws(UnsupportedEncodingException::class)
        fun getHexString(raw: ShortArray): String {
            val hex: ByteArray = ByteArray(2 * raw.size)
            var index: Int = 0

            for (b in raw) {
                val v: Int = b.toInt() and 0xFF
                hex[index++] = HEX_CHAR_TABLE[v ushr 4]
                hex[index++] = HEX_CHAR_TABLE[v and 0xF]
            }
            return String(hex, charset("ASCII"))
        }

        @JvmStatic
        fun getHexString(raw: Short): String {
            val hex: ByteArray = ByteArray(2)
            val v: Int = raw.toInt() and 0xFF
            hex[0] = HEX_CHAR_TABLE[v ushr 4]
            hex[1] = HEX_CHAR_TABLE[v and 0xF]
            try {
                return String(hex, charset("ASCII"))
            } catch (e: UnsupportedEncodingException) {
            }
            return ""
        }
    }
}
