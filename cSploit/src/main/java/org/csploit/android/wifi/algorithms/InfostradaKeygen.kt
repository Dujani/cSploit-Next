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

/*
 * This is not actual an algorithm
 * as the key is calculated from the MAC
 * address adding a '2' as the first character
 */
class InfostradaKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    override fun getKeys(): MutableList<String>? {
        if (getMacAddress().length != 12) {
            setErrorMessage("The MAC address is invalid.")
            return null
        }
        addPassword("2" + getMacAddress().uppercase(Locale.getDefault()))
        return getResults()
    }
}
