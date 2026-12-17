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
import org.csploit.android.events.Newline

/**
 * the "Raw" tool, it simply read stdout line by line.
 *
 * <p>Fase 2: el daemon ya no ofrece sh; el handler {@code raw} solo
 * acepta una allowlist de programas (iptables, ip, du, test, mount,
 * rm, which, touch, chmod, sysctl y, desde el PATH validado del
 * cliente, gem, bundle, ruby), sin metacaracteres de shell. Todo
 * comando que pase por aquí debe ser un único programa de esa lista
 * con sus argumentos; nada de {@code &&}, {@code |} ni redirecciones.</p>
 */
open class Raw : Tool() {

    abstract class RawReceiver : Child.EventReceiver() {

        override fun onEvent(e: Event?) {
            if (e is Newline)
                onNewLine(e.line)
            else
                Logger.warning("unknown event: " + e)
        }

        abstract fun onNewLine(line: String?)
    }

    init {
        mHandler = "raw"
        mCmdPrefix = null
    }

    @Throws(
        InterruptedException::class,
        ChildManager.ChildDiedException::class,
        ChildManager.ChildNotStartedException::class
    )
    open fun run(cmd: String?, receiver: RawReceiver?): Int {
        return super.run(cmd, receiver)
    }

    @Throws(
        InterruptedException::class,
        ChildManager.ChildDiedException::class,
        ChildManager.ChildNotStartedException::class
    )
    override fun run(cmd: String?): Int {
        return run(cmd, null)
    }

    @Throws(ChildManager.ChildNotStartedException::class)
    open fun async(cmd: String?, receiver: RawReceiver?): Child {
        return super.async(cmd, receiver)
    }
}
