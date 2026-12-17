package org.csploit.android.events

/**
 * got a newline from a child.
 */
class Newline(@JvmField val line: String?) : Event {

    override fun toString(): String {
        return String.format("NewlineEvent: { line='%s' }", line)
    }
}
