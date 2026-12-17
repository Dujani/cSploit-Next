package org.csploit.android.events

import java.net.InetAddress

/**
 * an account has been found
 */
class Account(
    @JvmField val address: InetAddress?,
    @JvmField val protocol: String?,
    @JvmField val username: String?,
    @JvmField val password: String?
) : Event {

    override fun toString(): String {
        return String.format(
            "Account: { address='%s', protocol='%s', username='%s', password=<redacted>",
            address!!.hostAddress, protocol, username, password
        )
    }
}
