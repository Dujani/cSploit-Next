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
import org.csploit.android.events.Message
import org.csploit.android.net.Target
import org.csploit.android.net.Target.Type

open class ArpSpoof : Tool() {

    init {
        mHandler = "arpspoof"
    }

    abstract class ArpSpoofReceiver : Child.EventReceiver() {

        override fun onEvent(e: Event?) {
            if (e is Message) {
                if (e.severity == Message.Severity.ERROR)
                    onError(e.message)
                else
                    Logger.warning("unexpected message from arpspoof: " + e)
            } else {
                Logger.warning("unknown event " + e)
            }
        }

        abstract fun onError(line: String?)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun spoof(target: Target, receiver: ArpSpoofReceiver?): Child {
        var commandLine = ""

        try {
            val gw = System.getNetwork()!!.getGatewayAddress()!!.getHostAddress()
            val iface = System.getNetwork()!!.getInterface()!!.getDisplayName()

            commandLine = if (target.getType() == Type.NETWORK)
                "-i " + iface + " " + gw
            else
                "-i " + iface + " -t " + target.getCommandLineRepresentation() + " " + gw
        } catch (e: Exception) {
            System.errorLogging(e)
        }

        return super.async(commandLine, receiver)
    }
}
