/*
 * This file is part of the cSploit.
 *
 * Copyleft of Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.tools

import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.events.Event
import org.csploit.android.events.FuseBind

open class Fusemounts : Tool() {

    init {
        mHandler = "fusemounts"
        mCmdPrefix = null
    }

    abstract class fuseReceiver : Child.EventReceiver() {

        override fun onEvent(e: Event?) {
            if (e is FuseBind) {
                onNewMountpoint(e.source, e.mountpoint)
            } else {
                Logger.error("unknown event: " + e)
            }
        }

        abstract fun onNewMountpoint(source: String?, mountpoint: String?)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun getSources(receiver: fuseReceiver?): Child {
        return super.async(receiver)
    }
}
