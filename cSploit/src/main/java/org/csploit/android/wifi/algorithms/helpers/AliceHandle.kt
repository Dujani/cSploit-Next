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
package org.csploit.android.wifi.algorithms.helpers

import org.xml.sax.Attributes
import org.xml.sax.SAXException
import org.xml.sax.helpers.DefaultHandler
import java.util.ArrayList
import java.util.HashMap

class AliceHandle : DefaultHandler() {

    private val supportedAlices: MutableMap<String, ArrayList<AliceMagicInfo>> =
        HashMap<String, ArrayList<AliceMagicInfo>>()

    override fun startElement(
        uri: String?,
        localName: String?,
        qName: String?,
        attributes: Attributes?
    ) {
        val magic: IntArray = IntArray(2)
        val serial: String?
        val mac: String?
        if (attributes!!.length == 0)
            return
        var supported: ArrayList<AliceMagicInfo>? = supportedAlices[qName!!]
        if (supported == null) {
            supported = ArrayList<AliceMagicInfo>(5)
            supportedAlices[qName!!] = supported
        }
        serial = attributes.getValue("sn")
        mac = attributes.getValue("mac")
        magic[0] = Integer.parseInt(attributes.getValue("q"))
        magic[1] = Integer.parseInt(attributes.getValue("k"))
        supported.add(AliceMagicInfo(qName, magic, serial, mac))
    }

    @Throws(SAXException::class)
    override fun endElement(namespaceURI: String?, localName: String?, qName: String?) {
    }

    @Throws(SAXException::class)
    override fun characters(ch: CharArray?, start: Int, length: Int) {
    }

    fun getSupportedAlices(): Map<String, ArrayList<AliceMagicInfo>> {
        return supportedAlices
    }
}
