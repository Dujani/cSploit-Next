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

// a little class to profile network latency ^_^
open class Profiler {

    @Volatile
    private var mEnabled = false

    @Volatile
    private var mTick: Long = 0

    @Volatile
    private var mProfiling: String? = null

    init {
        mEnabled = System.getSettings().getBoolean("PREF_ENABLE_PROFILER", false)
    }

    private fun format(delta: Long): String {
        return if (delta < 1000)
            delta.toString() + " ms"
        else if (delta < 60000)
            (delta / 1000.0).toString() + " s"
        else
            (delta / 60000.0).toString() + " m"
    }

    open fun emit() {
        if (mEnabled && mTick > 0 && mProfiling != null) {
            val delta = java.lang.System.currentTimeMillis() - mTick

            Logger.debug("[" + mProfiling + "] " + format(delta))

            mProfiling = null
            mTick = 0
        }
    }

    open fun profile(label: String?) {
        emit()
        if (mEnabled) {
            mTick = java.lang.System.currentTimeMillis()
            mProfiling = label
        }
    }

    companion object {
        @Volatile
        private var mInstance: Profiler? = null

        @JvmStatic
        fun instance(): Profiler {
            if (mInstance == null)
                mInstance = Profiler()

            return mInstance!!
        }
    }
}
