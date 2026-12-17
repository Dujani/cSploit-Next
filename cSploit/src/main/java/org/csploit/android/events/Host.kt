package org.csploit.android.events

import java.net.InetAddress
import java.util.Arrays

/**
 * an host has been found
 */
class Host(
    ethAddressInput: ByteArray?,
    @JvmField val ipAddress: InetAddress?,
    @JvmField val name: String?
) : Event {

    @JvmField
    val ethAddress: ByteArray = Arrays.copyOf(ethAddressInput, ethAddressInput!!.size)

    override fun toString(): String {
        return String.format(
            "Host: { ethAddress=[%02X:%02X:%02X:%02X:%02X:%02X], ipAddress='%s', name='%s' }",
            ethAddress[0], ethAddress[1], ethAddress[2], ethAddress[3], ethAddress[4], ethAddress[5],
            ipAddress!!.hostAddress, name
        )
    }
}
