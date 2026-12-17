package org.csploit.android.events

import java.net.InetAddress

/**
 * sniffed a packet
 */
class Packet(
    @JvmField val src: InetAddress?,
    @JvmField val dst: InetAddress?,
    @JvmField val len: Int
) : Event {

    override fun toString(): String {
        return String.format(
            "Packet: { src='%s', dst='%s', len=%d }",
            src!!.hostAddress, dst!!.hostAddress, len
        )
    }
}
