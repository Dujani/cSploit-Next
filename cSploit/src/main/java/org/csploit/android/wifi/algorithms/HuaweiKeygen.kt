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

/*
*
* Algorithm:
* Can be consulted here:
* http://websec.ca/blog/view/mac2wepkey_huawei
* It has nice graphics that explain it all.
* */
class HuaweiKeygen(ssidInput: String, mac: String, level: Int, enc: String) :
    Keygen(ssidInput, mac, level, enc) {

    private val ssidIdentifier: String = ssidInput.substring(ssidInput.length - 4)

    // Java adaptation of mac2wepkey.py from
    // http://websec.ca/blog/view/mac2wepkey_huawei
    internal val a0: IntArray = intArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    internal val a1: IntArray = intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
    internal val a2: IntArray = intArrayOf(0, 13, 10, 7, 5, 8, 15, 2, 10, 7, 0, 13, 15, 2, 5, 8)
    internal val a3: IntArray = intArrayOf(0, 1, 3, 2, 7, 6, 4, 5, 15, 14, 12, 13, 8, 9, 11, 10)
    internal val a4: IntArray = intArrayOf(0, 5, 11, 14, 7, 2, 12, 9, 15, 10, 4, 1, 8, 13, 3, 6)
    internal val a5: IntArray = intArrayOf(0, 4, 8, 12, 0, 4, 8, 12, 0, 4, 8, 12, 0, 4, 8, 12)
    internal val a6: IntArray = intArrayOf(0, 1, 3, 2, 6, 7, 5, 4, 12, 13, 15, 14, 10, 11, 9, 8)
    internal val a7: IntArray = intArrayOf(0, 8, 0, 8, 1, 9, 1, 9, 2, 10, 2, 10, 3, 11, 3, 11)
    internal val a8: IntArray = intArrayOf(0, 5, 11, 14, 6, 3, 13, 8, 12, 9, 7, 2, 10, 15, 1, 4)
    internal val a9: IntArray = intArrayOf(0, 9, 2, 11, 5, 12, 7, 14, 10, 3, 8, 1, 15, 6, 13, 4)
    internal val a10: IntArray = intArrayOf(0, 14, 13, 3, 11, 5, 6, 8, 6, 8, 11, 5, 13, 3, 0, 14)
    internal val a11: IntArray = intArrayOf(0, 12, 8, 4, 1, 13, 9, 5, 2, 14, 10, 6, 3, 15, 11, 7)
    internal val a12: IntArray = intArrayOf(0, 4, 9, 13, 2, 6, 11, 15, 4, 0, 13, 9, 6, 2, 15, 11)
    internal val a13: IntArray = intArrayOf(0, 8, 1, 9, 3, 11, 2, 10, 6, 14, 7, 15, 5, 13, 4, 12)
    internal val a14: IntArray = intArrayOf(0, 1, 3, 2, 7, 6, 4, 5, 14, 15, 13, 12, 9, 8, 10, 11)
    internal val a15: IntArray = intArrayOf(0, 1, 3, 2, 6, 7, 5, 4, 13, 12, 14, 15, 11, 10, 8, 9)
    internal val n1: IntArray = intArrayOf(0, 14, 10, 4, 8, 6, 2, 12, 0, 14, 10, 4, 8, 6, 2, 12)
    internal val n2: IntArray = intArrayOf(0, 8, 0, 8, 3, 11, 3, 11, 6, 14, 6, 14, 5, 13, 5, 13)
    internal val n3: IntArray = intArrayOf(0, 0, 3, 3, 2, 2, 1, 1, 4, 4, 7, 7, 6, 6, 5, 5)
    internal val n4: IntArray = intArrayOf(0, 11, 12, 7, 15, 4, 3, 8, 14, 5, 2, 9, 1, 10, 13, 6)
    internal val n5: IntArray = intArrayOf(0, 5, 1, 4, 6, 3, 7, 2, 12, 9, 13, 8, 10, 15, 11, 14)
    internal val n6: IntArray = intArrayOf(0, 14, 4, 10, 11, 5, 15, 1, 6, 8, 2, 12, 13, 3, 9, 7)
    internal val n7: IntArray = intArrayOf(0, 9, 0, 9, 5, 12, 5, 12, 10, 3, 10, 3, 15, 6, 15, 6)
    internal val n8: IntArray = intArrayOf(0, 5, 11, 14, 2, 7, 9, 12, 12, 9, 7, 2, 14, 11, 5, 0)
    internal val n9: IntArray = intArrayOf(0, 0, 0, 0, 4, 4, 4, 4, 0, 0, 0, 0, 4, 4, 4, 4)
    internal val n10: IntArray = intArrayOf(0, 8, 1, 9, 3, 11, 2, 10, 5, 13, 4, 12, 6, 14, 7, 15)
    internal val n11: IntArray = intArrayOf(0, 14, 13, 3, 9, 7, 4, 10, 6, 8, 11, 5, 15, 1, 2, 12)
    internal val n12: IntArray = intArrayOf(0, 13, 10, 7, 4, 9, 14, 3, 10, 7, 0, 13, 14, 3, 4, 9)
    internal val n13: IntArray = intArrayOf(0, 1, 3, 2, 6, 7, 5, 4, 15, 14, 12, 13, 9, 8, 10, 11)
    internal val n14: IntArray = intArrayOf(0, 1, 3, 2, 4, 5, 7, 6, 12, 13, 15, 14, 8, 9, 11, 10)
    internal val n15: IntArray = intArrayOf(0, 6, 12, 10, 9, 15, 5, 3, 2, 4, 14, 8, 11, 13, 7, 1)
    internal val n16: IntArray = intArrayOf(0, 11, 6, 13, 13, 6, 11, 0, 11, 0, 13, 6, 6, 13, 0, 11)
    internal val n17: IntArray = intArrayOf(0, 12, 8, 4, 1, 13, 9, 5, 3, 15, 11, 7, 2, 14, 10, 6)
    internal val n18: IntArray = intArrayOf(0, 12, 9, 5, 2, 14, 11, 7, 5, 9, 12, 0, 7, 11, 14, 2)
    internal val n19: IntArray = intArrayOf(0, 6, 13, 11, 10, 12, 7, 1, 5, 3, 8, 14, 15, 9, 2, 4)
    internal val n20: IntArray = intArrayOf(0, 9, 3, 10, 7, 14, 4, 13, 14, 7, 13, 4, 9, 0, 10, 3)
    internal val n21: IntArray = intArrayOf(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
    internal val n22: IntArray = intArrayOf(0, 1, 2, 3, 5, 4, 7, 6, 11, 10, 9, 8, 14, 15, 12, 13)
    internal val n23: IntArray = intArrayOf(0, 7, 15, 8, 14, 9, 1, 6, 12, 11, 3, 4, 2, 5, 13, 10)
    internal val n24: IntArray = intArrayOf(0, 5, 10, 15, 4, 1, 14, 11, 8, 13, 2, 7, 12, 9, 6, 3)
    internal val n25: IntArray = intArrayOf(0, 11, 6, 13, 13, 6, 11, 0, 10, 1, 12, 7, 7, 12, 1, 10)
    internal val n26: IntArray = intArrayOf(0, 13, 10, 7, 4, 9, 14, 3, 8, 5, 2, 15, 12, 1, 6, 11)
    internal val n27: IntArray = intArrayOf(0, 4, 9, 13, 2, 6, 11, 15, 5, 1, 12, 8, 7, 3, 14, 10)
    internal val n28: IntArray = intArrayOf(0, 14, 12, 2, 8, 6, 4, 10, 0, 14, 12, 2, 8, 6, 4, 10)
    internal val n29: IntArray = intArrayOf(0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3)
    internal val n30: IntArray = intArrayOf(0, 15, 14, 1, 12, 3, 2, 13, 8, 7, 6, 9, 4, 11, 10, 5)
    internal val n31: IntArray = intArrayOf(0, 10, 4, 14, 9, 3, 13, 7, 2, 8, 6, 12, 11, 1, 15, 5)
    internal val n32: IntArray = intArrayOf(0, 10, 5, 15, 11, 1, 14, 4, 6, 12, 3, 9, 13, 7, 8, 2)
    internal val n33: IntArray = intArrayOf(0, 4, 9, 13, 3, 7, 10, 14, 7, 3, 14, 10, 4, 0, 13, 9)
    internal val key: IntArray = intArrayOf(30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 61, 62, 63, 64, 65, 66)
    internal val ssid: CharArray = charArrayOf('0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f')

    override fun getKeys(): MutableList<String>? {
        if (getMacAddress().length != 12) {
            setErrorMessage("The MAC address is invalid.")
            return null
        }
        val mac: IntArray = IntArray(12)
        for (i in 0 until 12) {
            mac[i] = Integer.parseInt(getMacAddress().substring(i, i + 1), 16)
        }
        val s1: Int = (n1[mac[0]]) xor (a4[mac[1]]) xor (a6[mac[2]]) xor (a1[mac[3]]) xor (a11[mac[4]]) xor (n20[mac[5]]) xor (a10[mac[6]]) xor (a4[mac[7]]) xor (a8[mac[8]]) xor (a2[mac[9]]) xor (a5[mac[10]]) xor (a9[mac[11]]) xor 5
        val s2: Int = (n2[mac[0]]) xor (n8[mac[1]]) xor (n15[mac[2]]) xor (n17[mac[3]]) xor (a12[mac[4]]) xor (n21[mac[5]]) xor (n24[mac[6]]) xor (a9[mac[7]]) xor (n27[mac[8]]) xor (n29[mac[9]]) xor (a11[mac[10]]) xor (n32[mac[11]]) xor 10
        val s3: Int = (n3[mac[0]]) xor (n9[mac[1]]) xor (a5[mac[2]]) xor (a9[mac[3]]) xor (n19[mac[4]]) xor (n22[mac[5]]) xor (a12[mac[6]]) xor (n25[mac[7]]) xor (a11[mac[8]]) xor (a13[mac[9]]) xor (n30[mac[10]]) xor (n33[mac[11]]) xor 11
        val s4: Int = (n4[mac[0]]) xor (n10[mac[1]]) xor (n16[mac[2]]) xor (n18[mac[3]]) xor (a13[mac[4]]) xor (n23[mac[5]]) xor (a1[mac[6]]) xor (n26[mac[7]]) xor (n28[mac[8]]) xor (a3[mac[9]]) xor (a6[mac[10]]) xor (a0[mac[11]]) xor 10
        val ssidFinal: String = ssid[s1].toString() + ssid[s2].toString() +
            ssid[s3].toString() + ssid[s4].toString()
        val ya: Int = (a2[mac[0]]) xor (n11[mac[1]]) xor (a7[mac[2]]) xor (a8[mac[3]]) xor (a14[mac[4]]) xor (a5[mac[5]]) xor (a5[mac[6]]) xor (a2[mac[7]]) xor (a0[mac[8]]) xor (a1[mac[9]]) xor (a15[mac[10]]) xor (a0[mac[11]]) xor 13
        val yb: Int = (n5[mac[0]]) xor (n12[mac[1]]) xor (a5[mac[2]]) xor (a7[mac[3]]) xor (a2[mac[4]]) xor (a14[mac[5]]) xor (a1[mac[6]]) xor (a5[mac[7]]) xor (a0[mac[8]]) xor (a0[mac[9]]) xor (n31[mac[10]]) xor (a15[mac[11]]) xor 4
        val yc: Int = (a3[mac[0]]) xor (a5[mac[1]]) xor (a2[mac[2]]) xor (a10[mac[3]]) xor (a7[mac[4]]) xor (a8[mac[5]]) xor (a14[mac[6]]) xor (a5[mac[7]]) xor (a5[mac[8]]) xor (a2[mac[9]]) xor (a0[mac[10]]) xor (a1[mac[11]]) xor 7
        val yd: Int = (n6[mac[0]]) xor (n13[mac[1]]) xor (a8[mac[2]]) xor (a2[mac[3]]) xor (a5[mac[4]]) xor (a7[mac[5]]) xor (a2[mac[6]]) xor (a14[mac[7]]) xor (a1[mac[8]]) xor (a5[mac[9]]) xor (a0[mac[10]]) xor (a0[mac[11]]) xor 14
        val ye: Int = (n7[mac[0]]) xor (n14[mac[1]]) xor (a3[mac[2]]) xor (a5[mac[3]]) xor (a2[mac[4]]) xor (a10[mac[5]]) xor (a7[mac[6]]) xor (a8[mac[7]]) xor (a14[mac[8]]) xor (a5[mac[9]]) xor (a5[mac[10]]) xor (a2[mac[11]]) xor 7
        addPassword(
            Integer.toString(key[ya]) + Integer.toString(key[yb]) +
                Integer.toString(key[yc]) + Integer.toString(key[yd]) +
                Integer.toString(key[ye])
        )
        if (!ssidIdentifier.equals(ssidFinal, ignoreCase = true) &&
            getSsidName().startsWith("INFINITUM")
        ) {
            setErrorMessage("The calculated SSID does not match the provided one.")
        }
        return getResults()
    }
}
