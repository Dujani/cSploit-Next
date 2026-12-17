package org.csploit.android.events

/**
 * os info found
 */
class Os(
    @JvmField val accuracy: Short,
    @JvmField val os: String?,
    @JvmField val type: String?
) : Event {

    override fun toString(): String {
        return String.format("Os: { accuracy=%d, os='%s', type='%s' }", accuracy, os, type)
    }
}
