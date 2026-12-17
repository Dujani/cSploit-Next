package org.csploit.android.events

/**
 * an open port has been found
 */
class Port(
    @JvmField val protocol: String?,
    @JvmField val port: Int,
    @JvmField val service: String?,
    @JvmField val version: String?
) : Event {

    constructor(protocol: String?, port: Int) : this(protocol, port, null, null)

    override fun toString(): String {
        return String.format(
            "Port: { protocol='%s', port=%d, service='%s', version='%s' }",
            protocol, port, service, version
        )
    }
}
