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
 * This is the algorithm to generate the WPA passphrase
 * for the Hitachi (TECOM) AH-4021 and Hitachi (TECOM) AH-4222.
 * The key is the 26 first characters from the SSID SHA1 hash.
 *  Link : http://rafale.org/~mattoufoutu/ebooks/Rafale-Mag/Rafale12/Rafale12.08.HTML
 */
class TecomKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    private var md: MessageDigest? = null

    override fun getKeys(): MutableList<String>? {
        try {
            md = MessageDigest.getInstance("SHA1")
        } catch (e1: NoSuchAlgorithmException) {
            setErrorMessage("This phone cannot process a SHA1 hash.")
            return null
        }
        md!!.reset()
        md!!.update(getSsidName().toByteArray(Charset.defaultCharset()))
        val hash: ByteArray = md!!.digest()
        try {
            addPassword(Keygen.getHexString(hash).substring(0, 26))
        } catch (e: UnsupportedEncodingException) {
            e.printStackTrace()
        }
        return getResults()
    }
}
