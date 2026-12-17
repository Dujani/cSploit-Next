package org.csploit.android.events

import java.net.InetAddress

/**
 * an host has been lost
 */
class HostLost(@JvmField val ipAddress: InetAddress?) : Event {

    override fun toString(): String {
        return String.format("HostLost: { ipAddress='%s' }", ipAddress!!.hostAddress)
    }
}
