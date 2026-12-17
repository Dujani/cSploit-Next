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

abstract class Tool {
    @JvmField
    protected var mEnabled: Boolean = true

    @JvmField
    protected var mHandler: String? = null

    @JvmField
    protected var mCmdPrefix: String? = null

    @JvmField
    protected var mEnv: Array<String>? = null

    @Throws(
        InterruptedException::class,
        ChildManager.ChildDiedException::class,
        ChildManager.ChildNotStartedException::class
    )
    open fun run(args: String?, receiver: Child.EventReceiver?): Int {
        return ChildManager.wait(async(args, receiver))
    }

    @Throws(
        InterruptedException::class,
        ChildManager.ChildDiedException::class,
        ChildManager.ChildNotStartedException::class
    )
    open fun run(receiver: Child.EventReceiver?): Int {
        return run(null, receiver)
    }

    @Throws(
        InterruptedException::class,
        ChildManager.ChildDiedException::class,
        ChildManager.ChildNotStartedException::class
    )
    open fun run(args: String?): Int {
        return run(args, null)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun async(args: String?, receiver: Child.EventReceiver?): Child {
        var effectiveArgs = args
        if (!mEnabled) {
            Logger.warning(mHandler + (if (mCmdPrefix != null) ":" + mCmdPrefix else "") + ": disabled")
            throw ChildManager.ChildNotStartedException()
        }

        if (mCmdPrefix != null) {
            effectiveArgs = if (effectiveArgs != null) {
                mCmdPrefix + " " + effectiveArgs
            } else {
                mCmdPrefix
            }
        }

        return ChildManager.async(mHandler, effectiveArgs, mEnv, receiver)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun async(args: String?): Child {
        return async(args, null)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun async(receiver: Child.EventReceiver?): Child {
        return async(null, receiver)
    }

    open fun isEnabled(): Boolean {
        return mEnabled
    }

    open fun setEnabled() {
        mEnabled = ChildManager.handlers?.contains(mHandler!!) == true
    }
}
