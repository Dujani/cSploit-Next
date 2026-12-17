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

/**
 * <b>This only calculates the keys for some WLAN_xx</b>
 * <br>
 * <p/>
 * Many WLAN_XX don't use this algorithm.
 * Code by Kampanita
 */
class Wlan2Keygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    private val ssidIdentifier: String = ssid.substring(ssid.length - 2)

    override fun getKeys(): MutableList<String>? {
        val key: CharArray = CharArray(26)
        if (getMacAddress().length != 12) {
            setErrorMessage("The MAC address is invalid.")
            return null
        }
        key[0] = getMacAddress()[10]
        key[1] = getMacAddress()[11]
        key[2] = getMacAddress()[0]
        key[3] = getMacAddress()[1]
        key[4] = getMacAddress()[8]
        key[5] = getMacAddress()[9]
        key[6] = getMacAddress()[2]
        key[7] = getMacAddress()[3]
        key[8] = getMacAddress()[4]
        key[9] = getMacAddress()[5]
        key[10] = getMacAddress()[6]
        key[11] = getMacAddress()[7]
        key[12] = getMacAddress()[10]
        key[13] = getMacAddress()[11]
        key[14] = getMacAddress()[8]
        key[15] = getMacAddress()[9]
        key[16] = getMacAddress()[2]
        key[17] = getMacAddress()[3]
        key[18] = getMacAddress()[4]
        key[19] = getMacAddress()[5]
        key[20] = getMacAddress()[6]
        key[21] = getMacAddress()[7]
        key[22] = getMacAddress()[0]
        key[23] = getMacAddress()[1]
        key[24] = getMacAddress()[4]
        key[25] = getMacAddress()[5]

        val max: Int = 9
        val begin: String = ssidIdentifier.substring(0, 1)
        val primer_n: Int = Integer.parseInt(begin, 16)
        if (primer_n > max) {
            val cadena: String = String(key, 0, 2)
            var value: Int = Integer.parseInt(cadena, 16)
            value = value - 1
            var cadena2: String = Integer.toHexString(value)
            if (cadena2.length < 2)
                cadena2 = "0" + cadena2
            key[0] = cadena2[0]
            key[1] = cadena2[1]
        }

        addPassword(String(key, 0, 26))
        return getResults()
    }
}
