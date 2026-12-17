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
package org.csploit.android.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter

abstract class ManagedReceiver : BroadcastReceiver() {
    private var mRegistered = false
    private var mContext: Context? = null

    override fun onReceive(context: Context?, intent: Intent?) {
    }

    open fun unregister() {
        if (mRegistered && mContext != null) {
            try {
                mContext!!.unregisterReceiver(this)
            } catch (ignored: Throwable) {
            }
            mRegistered = false
            mContext = null
        }
    }

    open fun register(context: Context?) {
        if (mRegistered)
            unregister()

        try {
            InternalBroadcasts.register(context, this, getFilter())
        } catch (ignored: Throwable) {
            return
        }
        mRegistered = true
        mContext = context
    }

    abstract fun getFilter(): IntentFilter?

    @Throws(Throwable::class)
    protected fun finalize() {
        unregister()
    }
}
