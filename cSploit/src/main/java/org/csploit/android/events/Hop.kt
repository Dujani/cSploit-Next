package org.csploit.android.events

import java.net.InetAddress

/**
 * an hop has been found
 */
class Hop(
    @JvmField val hop: Int,
    @JvmField val usec: Long,
    @JvmField val node: InetAddress?,
    @JvmField val name: String?
) : Event {

    override fun toString(): String {
        return String.format(
            "HopEvent: { hop=%d, usec=%d, node=%s, name='%s' }",
            hop, usec, node!!.hostAddress, name
        )
    }
}
