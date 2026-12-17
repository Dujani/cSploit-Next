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
package org.csploit.android.wifi.algorithms

import org.csploit.android.wifi.Keygen
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException

/**
 * The link for this algorithm is:
 * http://sviehb.wordpress.com/2011/12/04/prg-eav4202n-default-wpa-key-algorithm/
 *
 * @author Rui Araújo
 */
class PBSKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    @Transient
    private var md: MessageDigest? = null

    override fun getKeys(): MutableList<String>? {
        try {
            md = MessageDigest.getInstance("SHA-256")
        } catch (e1: NoSuchAlgorithmException) {
            setErrorMessage("This phone cannot process a SHA256 hash.")
            return null
        }
        val mac: String = getMacAddress()
        if (mac.length != 12) {
            setErrorMessage("The MAC address is invalid.")
            return null
        }

        val macHex: ByteArray = ByteArray(6)
        for (i in 0 until 12 step 2)
            macHex[i / 2] = ((Character.digit(mac[i], 16) shl 4) +
                Character.digit(mac[i + 1], 16)).toByte()

        md!!.reset()
        md!!.update(saltSHA256)
        md!!.update(macHex)
        val hash: ByteArray = md!!.digest()
        val key: StringBuilder = StringBuilder()
        for (i in 0 until 13) {
            key.append(
                lookup[(if (hash[i] >= 0) hash[i].toInt() else 256 + hash[i]) % lookup.length]
            )
        }
        addPassword(key.toString())
        return getResults()
    }

    companion object {
        private val saltSHA256: ByteArray = byteArrayOf(
            0x54, 0x45, 0x4F, 0x74, 0x65, 0x6C, 0xB6.toByte(),
            0xD9.toByte(), 0x86.toByte(), 0x96.toByte(), 0x8D.toByte(),
            0x34, 0x45, 0xD2.toByte(), 0x3B, 0x15,
            0xCA.toByte(), 0xAF.toByte(), 0x12, 0x84.toByte(), 0x02,
            0xAC.toByte(), 0x56, 0x00, 0x05, 0xCE.toByte(), 0x20, 0x75,
            0x94.toByte(), 0x3F, 0xDC.toByte(), 0xE8.toByte()
        )

        private const val lookup: String =
            "0123456789ABCDEFGHIKJLMNOPQRSTUVWXYZabcdefghikjlmnopqrstuvwxyz"
    }
}
