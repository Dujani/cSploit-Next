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
import org.csploit.android.events.Attempts
import org.csploit.android.events.Event
import org.csploit.android.events.Login
import org.csploit.android.events.Message
import org.csploit.android.net.Target

open class Hydra : Tool() {

    init {
        mHandler = "hydra"
        mCmdPrefix = null
    }

    abstract class AttemptReceiver : Child.EventReceiver() {
        abstract fun onAttemptStatus(progress: Long, total: Long)

        abstract fun onWarning(message: String?)

        abstract fun onError(message: String?)

        abstract fun onAccountFound(login: String?, password: String?)

        override fun onEvent(e: Event?) {
            if (e is Attempts) {
                onAttemptStatus(e.sent, e.sent + e.left)
            } else if (e is Message) {
                if (e.severity == Message.Severity.ERROR) {
                    onError(e.message)
                } else if (e.severity == Message.Severity.WARNING) {
                    onWarning(e.message)
                } else {
                    Logger.error("Unknown event: " + e)
                }
            } else if (e is Login) {
                onAccountFound(e.login, e.password)
            } else {
                Logger.error("Unknown event: " + e)
            }
        }
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun crack(
        target: Target,
        port: Int,
        service: String,
        charset: String?,
        minlength: Int,
        maxlength: Int,
        username: String?,
        userWordlist: String?,
        passWordlist: String?,
        receiver: AttemptReceiver?
    ): Child {
        var command = "-F "

        command += if (userWordlist != null)
            "-L " + userWordlist
        else
            "-l " + username

        command += if (passWordlist != null)
            " -P " + passWordlist
        else
            " -x \"" + minlength + ":" + maxlength + ":" + charset + "\" "

        command += " -s " + port + " -V -t 10 " + target.getCommandLineRepresentation() + " " + service

        if (service.equals("http-head", ignoreCase = true))
            command += " /"

        return super.async(command, receiver)
    }
}
