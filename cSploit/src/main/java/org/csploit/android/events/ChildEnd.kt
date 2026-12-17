package org.csploit.android.events

/**
 * a child is ended
 */
class ChildEnd(@JvmField val exit_status: Int) : Event {

    override fun toString(): String {
        return String.format("ChildEnd: { exit_status=%d }", exit_status)
    }
}
