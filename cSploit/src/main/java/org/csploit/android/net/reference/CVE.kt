package org.csploit.android.net.reference

/**
 * CVE vulnerability reference
 */
open class CVE : Vulnerability {
    private val id: String?
    private var summary: String?
    private var description: String?
    private var severity: Short = 0

    constructor(id: String?, summary: String?, description: String?) {
        this.id = id
        this.summary = summary
        this.description = description
    }

    constructor(id: String?, summary: String?) : this(id, summary, null)

    constructor(id: String?) : this(id, null, null)

    open fun getId(): String? {
        return id
    }

    open fun setSummary(summary: String?) {
        this.summary = summary
    }

    open fun setDescription(description: String?) {
        this.description = description
    }

    open fun setSeverity(severity: Short) {
        this.severity = severity
    }

    override fun getName(): String {
        return "CVE-" + id
    }

    override fun getSummary(): String? {
        return summary
    }

    override fun getDescription(): String? {
        return description
    }

    override fun getUrl(): String {
        return URLBASE + id
    }

    override fun getSeverity(): Short {
        return severity
    }

    override fun toString(): String {
        return "CVE-" + id + " reference"
    }

    override fun equals(other: Any?): Boolean {
        if (other == null) {
            return false
        }

        return other.javaClass == this.javaClass && id == (other as CVE).id
    }

    companion object {
        private const val URLBASE = "https://www.cvedetails.com/cve/"

        @JvmStatic
        fun owns(url: String): Boolean {
            return url.startsWith(URLBASE)
        }
    }
}
