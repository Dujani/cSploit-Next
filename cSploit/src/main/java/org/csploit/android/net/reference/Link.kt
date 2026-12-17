package org.csploit.android.net.reference

/**
 * a simple link reference
 */
open class Link(name: String?, link: String?) : Url, Reference {
    private var name: String? = name
    private val url: String? = link

    open fun setName(name: String?) {
        this.name = name
    }

    override fun getUrl(): String? {
        return url
    }

    override fun getName(): String? {
        return name
    }

    override fun getSummary(): String? {
        return url
    }

    override fun toString(): String {
        return "Link: " + url
    }

    override fun equals(other: Any?): Boolean {
        if (other == null) {
            return false
        }

        return other.javaClass == this.javaClass && url == (other as Link).url
    }
}
