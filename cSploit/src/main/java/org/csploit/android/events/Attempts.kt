package org.csploit.android.events

/**
 * hydra attempts status
 */
class Attempts(
    @JvmField val sent: Long,
    @JvmField val left: Long,
    @JvmField val elapsed: Long,
    @JvmField val eta: Long
) : Event
