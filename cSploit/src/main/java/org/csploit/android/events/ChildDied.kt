package org.csploit.android.events

/**
 * a child has died
 */
class ChildDied(@JvmField val signal: Int) : Event {

    override fun toString(): String {
        return String.format("ChildDied: { signal=%d }", signal)
    }
}
