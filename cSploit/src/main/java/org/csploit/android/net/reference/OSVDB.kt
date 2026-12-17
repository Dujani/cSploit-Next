package org.csploit.android.net.reference

/**
 * OSVDB vulnerability reference
 */
open class OSVDB : Vulnerability {
    private val id: Int
    private var summary: String? = null
    private var description: String?
    private var severity: Short = 0

    constructor(id: Int, description: String?) {
        this.id = id
        this.description = description
    }

    constructor(id: Int) : this(id, null)

    override fun getName(): String {
        return "OSVDB-" + id
    }

    override fun getSummary(): String? {
        return description
    }

    override fun getDescription(): String? {
        return null
    }

    override fun getUrl(): String {
        return URLBASE + id
    }

    override fun getSeverity(): Short {
        return 0
    }

    override fun toString(): String {
        return "OSVDB-" + id + " reference"
    }

    override fun equals(other: Any?): Boolean {
        if (other == null) {
            return false
        }

        return other.javaClass == this.javaClass && id == (other as OSVDB).id
    }

    companion object {
        private const val URLBASE = "https://osvdb.org/show/osvdb/"

        @JvmStatic
        fun owns(url: String): Boolean {
            return url.startsWith(URLBASE)
        }
    }
}
