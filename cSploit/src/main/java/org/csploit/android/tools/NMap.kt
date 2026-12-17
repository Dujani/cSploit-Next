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

import android.text.TextUtils
import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.events.Event
import org.csploit.android.events.Hop
import org.csploit.android.events.Os
import org.csploit.android.events.Port
import org.csploit.android.net.Network
import org.csploit.android.net.Target
import java.util.LinkedList

open class NMap : Tool() {

    abstract class TraceReceiver : Child.EventReceiver() {
        override fun onEnd(exitCode: Int) {
            if (exitCode != 0)
                Logger.error("nmap exited with code " + exitCode)
        }

        override fun onDeath(signal: Int) {
            Logger.error("nmap killed by signal " + signal)
        }

        override fun onEvent(e: Event?) {
            if (e is Hop) {
                onHop(e.hop, e.usec, e.node!!.getHostAddress(), e.name)
            } else {
                Logger.error("unknown event: " + e)
            }
        }

        abstract fun onHop(hop: Int, usec: Long, address: String?, name: String?)
    }

    abstract class SynScanReceiver : Child.EventReceiver() {

        override fun onEnd(exitCode: Int) {
            if (exitCode != 0)
                Logger.error("nmap exited with code " + exitCode)
        }

        override fun onDeath(signal: Int) {
            Logger.error("nmap killed by signal " + signal)
        }

        override fun onEvent(e: Event?) {
            if (e is Port) {
                onPortFound(e.port, e.protocol)
            } else {
                Logger.error("unkown event: " + e)
            }
        }

        abstract fun onPortFound(port: Int, protocol: String?)
    }

    abstract class InspectionReceiver : Child.EventReceiver() {

        override fun onEnd(exitCode: Int) {
            if (exitCode != 0)
                Logger.error("nmap exited with code " + exitCode)
        }

        override fun onDeath(signal: Int) {
            Logger.error("nmap killed by signal " + signal)
        }

        override fun onEvent(e: Event?) {
            if (e is Port) {
                if (e.service == null) {
                    onOpenPortFound(e.port, e.protocol)
                } else {
                    onServiceFound(e.port, e.protocol, e.service, e.version)
                }
            } else if (e is Os) {
                onOsFound(e.os)
                onDeviceFound(e.type)
            } else {
                Logger.error("unknown event: " + e)
            }
        }

        abstract fun onOpenPortFound(port: Int, protocol: String?)
        abstract fun onServiceFound(port: Int, protocol: String?, service: String?, version: String?)
        abstract fun onOsFound(os: String?)
        abstract fun onDeviceFound(device: String?)
    }

    init {
        mHandler = "nmap"
        mCmdPrefix = null
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun trace(target: Target, resolve: Boolean, receiver: TraceReceiver?): Child {

        val cmd = String.format(
            "-sn --traceroute --privileged --send-ip --system-dns -%c %s",
            if (resolve) 'R' else 'n', target.getCommandLineRepresentation()
        )

        return super.async(cmd, receiver)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun synScan(target: Target, receiver: SynScanReceiver?, custom: String?): Child {
        var command = "-sS -P0 --privileged --send-ip --system-dns -vvv "

        if (custom != null)
            command += "-p " + custom + " "

        command += target.getCommandLineRepresentation()

        Logger.debug("synScan - " + command)

        return super.async(command, receiver)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun synScan(target: Target, receiver: SynScanReceiver?): Child {
        return synScan(target, receiver, null)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun customScan(target: Target, receiver: SynScanReceiver?, custom: String?): Child {
        var command = "-vvv "

        if (custom != null)
            command += custom + " "

        command += target.getCommandLineRepresentation()

        Logger.debug("customScan - " + command)

        return super.async(command, receiver)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun inpsect(target: Target, receiver: InspectionReceiver?, focusedScan: Boolean): Child {
        var cmd: String
        val tcp: LinkedList<Int>
        val udp: LinkedList<Int>
        var protocol: Network.Protocol?
        var pNumber: Int

        if (focusedScan) {
            tcp = LinkedList()
            udp = LinkedList()
            for (p in target.getOpenPorts()) {
                protocol = p.getProtocol()
                pNumber = p.getNumber()

                if (protocol == Network.Protocol.TCP) {
                    if (!tcp.contains(pNumber))
                        tcp.add(pNumber)
                } else if (protocol == Network.Protocol.UDP) {
                    if (!udp.contains(pNumber))
                        udp.add(pNumber)
                }
            }
            cmd = "-T4 -sV -O --privileged --send-ip --system-dns -Pn -oX - "
            if (tcp.size + udp.size > 0) {
                cmd += "-p "
                if (tcp.size > 0)
                    cmd += "T:" + TextUtils.join(",", tcp)
                if (udp.size > 0)
                    cmd += "U:" + TextUtils.join(",", udp)
                cmd += " "
            }
            cmd += target.getCommandLineRepresentation()
        } else
            cmd = "-T4 -F -O -sV --privileged --send-ip --system-dns -oX - " + target.getCommandLineRepresentation()

        Logger.debug("Inspect - " + cmd)

        return super.async(cmd, receiver)
    }
}
