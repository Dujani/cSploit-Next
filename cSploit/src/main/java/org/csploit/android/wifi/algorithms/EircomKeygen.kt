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
import java.io.UnsupportedEncodingException
import java.nio.charset.Charset
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException

/*
 * Eircom algorithm published here:
 * http://www.bacik.org/eircomwep/howto.html
 */
class EircomKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    private var md: MessageDigest? = null

    override fun getKeys(): MutableList<String>? {
        var mac: String = getMacAddress().substring(6)
        try {
            md = MessageDigest.getInstance("SHA1")
        } catch (e1: NoSuchAlgorithmException) {
            setErrorMessage("This phone cannot process a SHA1 hash.")
            return null
        }
        val routerMAC: ByteArray = ByteArray(4)
        routerMAC[0] = 1
        for (i in 0 until 6 step 2)
            routerMAC[i / 2 + 1] = ((Character.digit(mac[i], 16) shl 4) +
                Character.digit(mac[i + 1], 16)).toByte()
        val macDec: Int = ((0xFF and routerMAC[0].toInt()) shl 24) or
            ((0xFF and routerMAC[1].toInt()) shl 16) or
            ((0xFF and routerMAC[2].toInt()) shl 8) or (0xFF and routerMAC[3].toInt())
        mac = Keygen.dectoString(macDec) + "Although your world wonders me, "
        md!!.reset()
        md!!.update(mac.toByteArray(Charset.defaultCharset()))
        val hash: ByteArray = md!!.digest()
        try {
            addPassword(Keygen.getHexString(hash).substring(0, 26))
        } catch (e: UnsupportedEncodingException) {
            e.printStackTrace()
        }
        return getResults()
    }
}
