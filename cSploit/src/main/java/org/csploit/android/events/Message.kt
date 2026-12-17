package org.csploit.android.events

/**
 * a child generated a message
 */
class Message @Throws(IllegalArgumentException::class) constructor(
    severityInput: String?,
    @JvmField val message: String?
) : Event {

    enum class Severity {
        VERBOSE,
        INFO,
        WARNING,
        ERROR,
        FATAL
    }

    // we use String to avoid caching tens of jmethodID ( one for every enum value )
    @JvmField
    val severity: Severity = Severity.valueOf(severityInput!!)

    override fun toString(): String {
        return String.format("Message: { Severity='%s', message='%s' }", severity.name, message)
    }
}
