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
import org.csploit.android.core.System
import org.csploit.android.events.Event
import org.csploit.android.events.Host
import org.csploit.android.events.HostLost
import java.net.InetAddress

open class NetworkRadar : Tool() {

    init {
        mHandler = "network-radar"
        mCmdPrefix = null
    }

    abstract class HostReceiver : Child.EventReceiver() {

        abstract fun onHostFound(macAddress: ByteArray?, ipAddress: InetAddress?, name: String?)
        abstract fun onHostLost(ipAddress: InetAddress?)

        override fun onEvent(e: Event?) {
            if (e is Host) {
                onHostFound(e.ethAddress, e.ipAddress, e.name)
            } else if (e is HostLost) {
                onHostLost(e.ipAddress)
            } else {
                Logger.error("Unknown event: " + e)
            }
        }
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun start(receiver: HostReceiver?): Child {
        val ifName: String?

        if (System.getNetwork() == null) {
            throw ChildManager.ChildNotStartedException()
        }

        ifName = System.getNetwork()!!.getInterface()!!.getDisplayName()

        return async(ifName, receiver)
    }
}
