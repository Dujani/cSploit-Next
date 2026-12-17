package org.csploit.android.events

/**
 * a line has been printed on child stderr
 */
class StderrNewline(@JvmField val line: String?) : Event {

    override fun toString(): String {
        return "StderrNewline: { line='" + this.line + "'  }"
    }
}
