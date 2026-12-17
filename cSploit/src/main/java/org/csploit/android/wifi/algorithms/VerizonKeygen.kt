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
import java.util.Locale

class VerizonKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    override fun getKeys(): MutableList<String>? {
        if (getSsidName().length != 5) {
            setErrorMessage("Invalid ESSID! It must have 6 characters.")
            return null
        }
        val inverse: CharArray = CharArray(5)
        inverse[0] = getSsidName()[4]
        inverse[1] = getSsidName()[3]
        inverse[2] = getSsidName()[2]
        inverse[3] = getSsidName()[1]
        inverse[4] = getSsidName()[0]

        var result: Int = 0
        try {
            result = Integer.valueOf(String(inverse), 36)
        } catch (e: NumberFormatException) {
            setErrorMessage("Error processing this SSID.")
            return null
        }

        var ssidKey: String = Integer.toHexString(result).uppercase(Locale.getDefault())
        while (ssidKey.length < 6)
            ssidKey = "0" + ssidKey
        if (!getMacAddress().equals("")) {
            addPassword(
                getMacAddress().substring(3, 5) + getMacAddress().substring(6, 8) +
                    ssidKey
            )
        } else {
            addPassword("1801" + ssidKey)
            addPassword("1F90" + ssidKey)
        }
        return getResults()
    }
}
