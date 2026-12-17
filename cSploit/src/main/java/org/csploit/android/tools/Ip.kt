package org.csploit.android.tools

import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import java.util.regex.Pattern

open class Ip : Raw() {

    abstract class GatewayReceiver : RawReceiver() {
        override fun onNewLine(line: String?) {
            val matcher = defaultRoutePattern.matcher(line)
            if (matcher.find()) {
                onGatewayFound(matcher.group(1))
            }
        }

        abstract fun onGatewayFound(gateway: String?)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun getGatewayForIface(iface: String?, receiver: GatewayReceiver?): Child {
        return super.async("ip route show table " + iface, receiver)
    }

    companion object {
        private val defaultRoutePattern: Pattern =
            Pattern.compile("^default\\s+via\\s+([^ \\t]+)\\s", Pattern.CASE_INSENSITIVE)
    }
}
