package org.csploit.android.net.metasploit

import java.util.regex.Matcher
import java.util.regex.Pattern

/**
 * an Author of a MSF module
 */
open class Author(private val name: String?, private val email: String?) {

    open fun getName(): String? {
        return name
    }

    open fun getEmail(): String? {
        return email
    }

    companion object {
        private val EMAIL: Pattern = Pattern.compile("\\s*< *([^>]+) *>")

        @JvmStatic
        fun fromString(nameAndEmail: String): Author {
            val matcher: Matcher = EMAIL.matcher(nameAndEmail)
            val name: String?
            val email: String?

            if (!matcher.find()) {
                name = nameAndEmail.trim()
                email = null
            } else {
                name = nameAndEmail.substring(0, matcher.regionStart())
                email = matcher.group(1)!!.replace(" [at] ", "@")
            }

            return Author(name, email)
        }
    }
}
