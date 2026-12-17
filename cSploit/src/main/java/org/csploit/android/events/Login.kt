package org.csploit.android.events

import java.net.InetAddress

/**
 * a login has been found
 */
class Login(
    @JvmField val port: Int,
    @JvmField val address: InetAddress?,
    @JvmField val login: String?,
    @JvmField val password: String?
) : Event
