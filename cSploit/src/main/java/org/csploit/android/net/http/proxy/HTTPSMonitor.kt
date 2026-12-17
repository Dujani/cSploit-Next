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

import java.util.ArrayList
import java.util.HashMap

open class HTTPSMonitor {
    private var mMap: HashMap<String, ArrayList<String>>? = null

    constructor() {
        mMap = HashMap<String, ArrayList<String>>()
    }

    open fun addURL(client: String, url: String) {
        if (!mMap!!.containsKey(client))
            mMap!![client] = ArrayList<String>()

        mMap!![client]!!.add(url)
    }

    open fun hasURL(client: String, url: String): Boolean {
        val urls: ArrayList<String>? = mMap!![client]
        return if (urls != null)
            urls.contains(url)
        else
            false
    }

    companion object {
        private var mInstance: HTTPSMonitor? = null

        @JvmStatic
        fun getInstance(): HTTPSMonitor {
            if (mInstance == null)
                mInstance = HTTPSMonitor()

            return mInstance!!
        }
    }
}
