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
import org.csploit.android.wifi.algorithms.helpers.JenkinsHash

/*
 * The algorithm for the FASTWEB Telsey
 * SSID of the form:
 * FASTWEB-1-002196XXXXXX
 * FASTWEB-1-00036FXXXXXX
 * where X is a hexadecimal digit.
 * Algorithm:
 * Get the mac as an array of bytes and scramble them 
 * as the mentioned on the link.
 * Use the hashword from Bob Jenkins to compute recursively 
 * a hash from the array calculated above.
 * Save the resulting hash as a hexadecimal string.
 * Produce a second vector with the rules specified below
 * Use the hashword from Bob Jenkins to compute recursively 
 * a hash from the array calculated above.
 * Save the resulting hash as a hexadecimal string.
 * The key will be the final 5 characters of the first string
 * and first 5 from the second string.
 * Credit:
 *  http://www.pcpedia.it/Hacking/algoritmi-di-generazione-wpa-alice-e-fastweb-e-lavidita-del-sapere.html
 *  http://wifiresearchers.wordpress.com/2010/09/09/telsey-fastweb-full-disclosure/
 */
class TelseyKeygen(ssid: String, mac: String, level: Int, enc: String) :
    Keygen(ssid, mac, level, enc) {

    //Scramble Function
    internal fun scrambler(mac: String): LongArray {
        val vector: LongArray = LongArray(64)
        val macValue: ByteArray = ByteArray(6)
        for (i in 0 until 12 step 2)
            macValue[i / 2] = ((Character.digit(mac[i], 16) shl 4) +
                Character.digit(mac[i + 1], 16)).toByte()

        vector[0] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[1] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[2] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[3] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[4] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[5] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[5].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[6] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[7] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[8] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[9] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[10] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[11] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[12] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[13] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[14] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[15] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[16] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[17] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[18] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[5].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[19] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[20] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[21] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[22] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[23] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[24] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[25] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[26] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[27] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[28] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[29] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[30] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[31] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[32] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[33] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[34] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[35] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[5].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[36] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[37] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[38] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[39] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[40] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[41] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[5].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[42] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[43] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[44] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[45] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[46] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[47] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[48] = 0xFFFFFFFFL and ((((0xFF and macValue[1].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[49] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[50] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[51] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[52] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[53] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[5].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[54] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[55] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[0].toInt()) shl 8) or (0xFF and macValue[4].toInt())).toLong())
        vector[56] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[5].toInt())).toLong())
        vector[57] = 0xFFFFFFFFL and ((((0xFF and macValue[4].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[58] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[4].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())
        vector[59] = 0xFFFFFFFFL and ((((0xFF and macValue[2].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[5].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[60] = 0xFFFFFFFFL and ((((0xFF and macValue[3].toInt()) shl 24) or ((0xFF and macValue[1].toInt()) shl 16) or ((0xFF and macValue[2].toInt()) shl 8) or (0xFF and macValue[3].toInt())).toLong())
        vector[61] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[0].toInt()) shl 16) or ((0xFF and macValue[1].toInt()) shl 8) or (0xFF and macValue[2].toInt())).toLong())
        vector[62] = 0xFFFFFFFFL and ((((0xFF and macValue[5].toInt()) shl 24) or ((0xFF and macValue[3].toInt()) shl 16) or ((0xFF and macValue[4].toInt()) shl 8) or (0xFF and macValue[1].toInt())).toLong())
        vector[63] = 0xFFFFFFFFL and ((((0xFF and macValue[0].toInt()) shl 24) or ((0xFF and macValue[2].toInt()) shl 16) or ((0xFF and macValue[3].toInt()) shl 8) or (0xFF and macValue[0].toInt())).toLong())

        return vector
    }

    override fun getKeys(): MutableList<String>? {
        val hash: JenkinsHash = JenkinsHash()
        if (getMacAddress().equals("")) {
            setErrorMessage("This key cannot be generated without MAC address.")
            return null
        }
        val key: LongArray = scrambler(getMacAddress())
        var seed: Long = 0

        for (x in 0 until 64) {
            seed = hash.hashword(key, x, seed)
        }

        var S1: String = java.lang.Long.toHexString(seed)
        while (S1.length < 8)
            S1 = "0" + S1

        for (x in 0 until 64) {
            if (x < 8)
                key[x] = (key[x] shl 3) and -1L
            else if (x < 16)
                key[x] = key[x] ushr 5
            else if (x < 32)
                key[x] = key[x] ushr 2
            else
                key[x] = (key[x] shl 7) and -1L
        }

        seed = 0
        for (x in 0 until 64) {
            seed = hash.hashword(key, x, seed)
        }
        var S2: String = java.lang.Long.toHexString(seed)
        while (S2.length < 8)
            S2 = "0" + S2
        addPassword(S1.substring(S1.length - 5) + S2.substring(0, 5))
        return getResults()
    }
}
