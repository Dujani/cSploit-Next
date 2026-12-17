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

class Wlan6Keygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    private val ssidIdentifier: String = ssid.substring(ssid.length - 6)

    override fun getKeys(): MutableList<String>? {
        if (getMacAddress().equals("")) {
            setErrorMessage("This key cannot be generated without MAC address.")
            return null
        }
        val macStr: String = getMacAddress()
        val ssidSubPart: CharArray = charArrayOf('1', '2', '3', '4', '5', '6') /*These values are not revelant.*/
        val bssidLastByte: CharArray = charArrayOf('6', '6')
        ssidSubPart[0] = ssidIdentifier[0]
        ssidSubPart[1] = ssidIdentifier[1]
        ssidSubPart[2] = ssidIdentifier[2]
        ssidSubPart[3] = ssidIdentifier[3]
        ssidSubPart[4] = ssidIdentifier[4]
        ssidSubPart[5] = ssidIdentifier[5]
        bssidLastByte[0] = macStr[15]
        bssidLastByte[1] = macStr[16]
        for (k in 0 until 6)
            if (ssidSubPart[k] >= 'A')
                ssidSubPart[k] = ssidSubPart[k] - 55

        if (bssidLastByte[0] >= 'A')
            bssidLastByte[0] = bssidLastByte[0] - 55
        if (bssidLastByte[1] >= 'A')
            bssidLastByte[1] = bssidLastByte[1] - 55

        for (i in 0 until 10) {
            /*Do not change the order of this instructions*/
            val aux: Int = i + (ssidSubPart[3].code and 0xf) + (bssidLastByte[0].code and 0xf) +
                (bssidLastByte[1].code and 0xf)
            val aux1: Int = (ssidSubPart[1].code and 0xf) + (ssidSubPart[2].code and 0xf) +
                (ssidSubPart[4].code and 0xf) + (ssidSubPart[5].code and 0xf)
            val second: Int = aux xor (ssidSubPart[5].code and 0xf)
            val sixth: Int = aux xor (ssidSubPart[4].code and 0xf)
            val tenth: Int = aux xor (ssidSubPart[3].code and 0xf)
            val third: Int = aux1 xor (ssidSubPart[2].code and 0xf)
            val seventh: Int = aux1 xor (bssidLastByte[0].code and 0xf)
            val eleventh: Int = aux1 xor (bssidLastByte[1].code and 0xf)
            val fourth: Int = (bssidLastByte[0].code and 0xf) xor (ssidSubPart[5].code and 0xf)
            val eighth: Int = (bssidLastByte[1].code and 0xf) xor (ssidSubPart[4].code and 0xf)
            val twelfth: Int = aux xor aux1
            val fifth: Int = second xor eighth
            val ninth: Int = seventh xor eleventh
            val thirteenth: Int = third xor tenth
            val first: Int = twelfth xor sixth
            val key: String = Integer.toHexString(first and 0xf) + Integer.toHexString(second and 0xf) +
                Integer.toHexString(third and 0xf) + Integer.toHexString(fourth and 0xf) +
                Integer.toHexString(fifth and 0xf) + Integer.toHexString(sixth and 0xf) +
                Integer.toHexString(seventh and 0xf) + Integer.toHexString(eighth and 0xf) +
                Integer.toHexString(ninth and 0xf) + Integer.toHexString(tenth and 0xf) +
                Integer.toHexString(eleventh and 0xf) + Integer.toHexString(twelfth and 0xf) +
                Integer.toHexString(thirteenth and 0xf)

            addPassword(key.uppercase(Locale.getDefault()))
        }
        if (((ssidSubPart[0] != macStr[10]) || (ssidSubPart[1] != macStr[12]) ||
                (ssidSubPart[2] != macStr[13])) &&
            !getSsidName().startsWith("WiFi")
        ) {
            setErrorMessage("The calculated SSID does not match the provided one.")
        }
        return getResults()
    }
}
