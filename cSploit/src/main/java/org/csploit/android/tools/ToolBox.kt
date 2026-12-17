/*
 * This file is part of the cSploit.
 *
 * Copyleft of Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.tools

/**
 * a container of tools.* instances
 */
class ToolBox {
    @JvmField
    val raw: Raw = Raw()

    @JvmField
    val ruby: Ruby = Ruby()

    @JvmField
    val nmap: NMap = NMap()

    @JvmField
    val hydra: Hydra = Hydra()

    @JvmField
    val arpSpoof: ArpSpoof = ArpSpoof()

    @JvmField
    val ettercap: Ettercap = Ettercap()

    @JvmField
    val fusemounts: Fusemounts = Fusemounts()

    @JvmField
    val ipTables: IPTables = IPTables()

    @JvmField
    val tcpDump: TcpDump = TcpDump()

    @JvmField
    val msf: Msf = Msf()

    @JvmField
    val networkRadar: NetworkRadar = NetworkRadar()

    @JvmField
    val msfrpcd: MsfRpcd = MsfRpcd()

    @JvmField
    val ip: Ip = Ip()

    fun reload() {
        raw.setEnabled()
        nmap.setEnabled()
        hydra.setEnabled()
        arpSpoof.setEnabled()
        ettercap.setEnabled()
        fusemounts.setEnabled()
        ipTables.setEnabled()
        tcpDump.setEnabled()
        networkRadar.setEnabled()
        ip.setEnabled()

        ruby.init()
        msf.init()
        msfrpcd.init()
    }
}
