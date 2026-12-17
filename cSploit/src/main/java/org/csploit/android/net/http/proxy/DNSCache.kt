/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.net.http.proxy

import org.csploit.android.core.Logger
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.util.ArrayList
import java.util.HashMap
import javax.net.SocketFactory

open class DNSCache private constructor() {

    private val mCache: HashMap<String, InetAddress> = HashMap()
    private val mRootDomainCache: ArrayList<String> = ArrayList()

    /**
     * checks if a domain ends with an already intercepted root domain.
     *
     * @param hostname hostname to check
     * @return String the root domain or null
     */
    open fun getRootDomain(hostname: String): String? {
        synchronized(mRootDomainCache) {
            for (rootDomain in mRootDomainCache) {
                if (hostname.endsWith(rootDomain)) {
                    return rootDomain
                }
            }
        }

        return null
    }

    /**
     * Adds a root domain extracted from the domain of a request,
     * to the list of intercepted root domains.
     *
     * @param rootdomain Root domain to add to the list
     */
    open fun addRootDomain(rootdomain: String) {
        synchronized(mRootDomainCache) {
            mRootDomainCache.add(rootdomain)
        }
    }

    @Throws(IOException::class)
    private fun getAddress(server: String): InetAddress {
        var address: InetAddress? = mCache[server]

        if (address == null) {
            address = InetAddress.getByName(server)
            mCache[server] = address

            Logger.debug(server + " resolved to " + address.hostAddress)
        } else
            Logger.debug("Returning a cached DSN result for " + server + " : " + address.hostAddress)

        return address
    }

    @Throws(IOException::class)
    open fun connect(server: String, port: Int): Socket {
        return Socket(getAddress(server), port)
    }

    @Throws(IOException::class)
    open fun connect(factory: SocketFactory, server: String, port: Int): Socket {
        return factory.createSocket(getAddress(server), port)
    }

    companion object {
        private var mInstance: DNSCache = DNSCache()

        @JvmStatic
        fun getInstance(): DNSCache {
            return mInstance
        }
    }
}
