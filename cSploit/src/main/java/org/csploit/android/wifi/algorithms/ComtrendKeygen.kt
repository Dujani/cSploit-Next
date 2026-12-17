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
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.util.Locale

class ComtrendKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    private val ssidIdentifier: String = ssid.substring(ssid.length - 4)
    private var md: MessageDigest? = null

    override fun getKeys(): MutableList<String>? {
        try {
            md = MessageDigest.getInstance("MD5")
        } catch (e1: NoSuchAlgorithmException) {
            setErrorMessage("This phone cannot process a MD5 hash.")
            return null
        }
        val mac: String = getMacAddress()
        if (mac.length != 12) {
            setErrorMessage("The MAC address is invalid.")
            return null
        }
        try {
            val macMod: String = mac.substring(0, 8) + ssidIdentifier
            md!!.reset()
            md!!.update(magic.toByteArray(charset("ASCII")))
            md!!.update(macMod.uppercase(Locale.getDefault()).toByteArray(charset("ASCII")))
            md!!.update(mac.uppercase(Locale.getDefault()).toByteArray(charset("ASCII")))
            val hash: ByteArray = md!!.digest()
            addPassword(Keygen.getHexString(hash).substring(0, 20))
            return getResults()
        } catch (e: UnsupportedEncodingException) {
        }
        return null
    }

    companion object {
        private const val magic: String = "bcgbghgg"
    }
}
