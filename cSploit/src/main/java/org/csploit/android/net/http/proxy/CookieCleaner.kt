/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the Free Software
 * License, or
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

import org.csploit.android.net.http.RequestParser
import java.util.ArrayList
import java.util.HashMap
import java.util.regex.Pattern

open class CookieCleaner {
    private var mMap: HashMap<String, ArrayList<String>>? = null

    constructor() {
        mMap = HashMap<String, ArrayList<String>>()
    }

    open fun isClean(client: String, hostname: String?, request: String): Boolean {
        if (request.startsWith("POST "))
            return true

        else if (!request.contains("Cookie:"))
            return true

        else {
            val domain = RequestParser.getBaseDomain(hostname)
            val domains: ArrayList<String>? = mMap!![client]

            return (domains != null && domains.contains(domain))
        }
    }

    open fun getExpiredResponse(request: String, hostname: String?): String {
        val responseBuilder = StringBuilder()
        val domain = RequestParser.getBaseDomain(hostname)

        responseBuilder.append("HTTP/1.1 302 Found\n")

        for (line in Pattern.compile("\n").split(request)) {
            if (line.indexOf(':') != -1) {
                var split: Array<String> = Pattern.compile(":").split(line, 2)
                val header = split[0].trim()
                val value = split[1].trim()

                if (header == "Cookie") {
                    val cookies: Array<String> = Pattern.compile(";").split(value)
                    for (cookieItem in cookies) {
                        var cookie = cookieItem
                        split = Pattern.compile("=").split(cookie)

                        if (split.size == 2) {
                            cookie = split[0].trim()

                            responseBuilder.append("Set-Cookie: ").append(cookie)
                                .append("=EXPIRED;Path=/;Domain=").append(domain)
                                .append(";Expires=Mon, 01-Jan-1990 00:00:00 GMT\n")
                                .append("Set-Cookie: ").append(cookie)
                                .append("=EXPIRED;Path=/;Domain=").append(hostname)
                                .append(";Expires=Mon, 01-Jan-1990 00:00:00 GMT\n")
                        }
                    }
                }
            }
        }

        responseBuilder.append("Location: ")
            .append(RequestParser.getUrlFromRequest(hostname, request))
            .append("\n")
            .append("Connection: close\n\n")

        return responseBuilder.toString()
    }

    open fun addCleaned(client: String, hostname: String?) {
        val domain = RequestParser.getBaseDomain(hostname)

        if (!mMap!!.containsKey(client))
            mMap!![client] = ArrayList<String>()

        mMap!![client]!!.add(domain)
    }

    companion object {
        private var mInstance: CookieCleaner? = null

        @JvmStatic
        fun getInstance(): CookieCleaner {
            if (mInstance == null)
                mInstance = CookieCleaner()

            return mInstance!!
        }
    }
}
