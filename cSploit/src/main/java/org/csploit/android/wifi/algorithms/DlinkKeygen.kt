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
 * Link:http://fodi.me/codigo-fonte-wpa-dlink-php-c/
 *
 * @author Rui Araújo
 */
class DlinkKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    override fun getKeys(): MutableList<String>? {
        if (getMacAddress().equals("")) {
            setErrorMessage("This key cannot be generated without MAC address.")
            return null
        }
        val key: CharArray = CharArray(20)
        val mac: String = getMacAddress()
        key[0] = mac[11]
        key[1] = mac[0]

        key[2] = mac[10]
        key[3] = mac[1]

        key[4] = mac[9]
        key[5] = mac[2]

        key[6] = mac[8]
        key[7] = mac[3]

        key[8] = mac[7]
        key[9] = mac[4]

        key[10] = mac[6]
        key[11] = mac[5]

        key[12] = mac[1]
        key[13] = mac[6]

        key[14] = mac[8]
        key[15] = mac[9]

        key[16] = mac[11]
        key[17] = mac[2]

        key[18] = mac[4]
        key[19] = mac[10]
        val newkey: CharArray = CharArray(20)
        var t: Char
        var index: Int = 0
        for (i in 0 until 20) {
            t = key[i]
            if ((t >= '0') && (t <= '9'))
                index = t - '0'
            else {
                t = Character.toUpperCase(t)
                if ((t >= 'A') && (t <= 'F'))
                    index = t - 'A' + 10
                else {
                    setErrorMessage("Error in the calculation of the D-Link key.")
                    return null
                }
            }
            newkey[i] = hash[index]
        }
        addPassword(String(newkey, 0, 20))
        return getResults()
    }

    companion object {
        private val hash: CharArray = charArrayOf(
            'X', 'r', 'q', 'a', 'H', 'N',
            'p', 'd', 'S', 'Y', 'w',
            '8', '6', '2', '1', '5'
        )
    }
}
