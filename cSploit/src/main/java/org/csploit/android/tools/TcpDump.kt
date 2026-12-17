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

import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.events.Event
import org.csploit.android.events.Packet
import java.net.InetAddress

open class TcpDump : Tool() {

    init {
        mHandler = "tcpdump"
        mCmdPrefix = null
    }

    abstract class TcpDumpReceiver : Child.EventReceiver() {

        override fun onEvent(e: Event?) {
            if (e is Packet) {
                onPacket(e.src, e.dst, e.len)
            } else {
                Logger.warning("Unknown event: " + e)
            }
        }

        abstract fun onPacket(src: InetAddress?, dst: InetAddress?, len: Int)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun sniff(filter: String?, pcap: String?, receiver: TcpDumpReceiver?): Child {

        val sb = StringBuilder("-nvs 0 ")

        if (pcap != null) {
            // TODO: find a way to receive tcpdump output when saving to a file
            // NOTE: tcpdump -w - | tee file.pcap | tcpdump -r -
            sb.append("-Uw '")
            sb.append(pcap)
            sb.append("' ")
        } else {
            sb.append("-l ")
        }

        if (filter != null) {
            sb.append(filter)
        }

        return super.async(sb.toString(), receiver)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun sniff(receiver: TcpDumpReceiver?) {
        sniff(null, null, receiver)
    }
}
