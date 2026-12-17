package org.csploit.android.events

/**
 * a new fuse mountpoint has been found
 */
class FuseBind(
    @JvmField val source: String?,
    @JvmField val mountpoint: String?
) : Event {

    override fun toString(): String {
        return String.format("FuseBind: { source='%s', mountpoint='%s' }", this.source, this.mountpoint)
    }
}
