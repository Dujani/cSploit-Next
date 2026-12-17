package org.csploit.android.services

import android.content.Context
import android.content.Intent

import org.csploit.android.core.Child
import org.csploit.android.core.InternalBroadcasts

import java.io.Serializable

/**
 * Implementation of common stuff for native Services
 */
abstract class NativeService : Service {
    @JvmField
    protected var nativeProcess: Child? = null

    @JvmField
    protected var context: Context? = null

    protected abstract fun getStopSignal(): Int

    override fun stop(): Boolean {
        val process = nativeProcess
        if (process == null || !process.running)
            return false

        process.kill(getStopSignal())
        try {
            process.join()
        } catch (e: InterruptedException) {
            return false
        }
        return true
    }

    override fun isRunning(): Boolean {
        val process = nativeProcess
        return process != null && process.running
    }

    /**
     * send an intent to context
     * @param action to associate to the intent
     * @param extraKey key of te extra value ( no extra if this parameter is null )
     * @param extraValue value of the extra
     */
    protected open fun sendIntent(
        action: String,
        extraKey: String?,
        extraValue: Serializable?
    ) {
        assert(context != null)

        val intent = Intent(action)
        if (extraKey != null) {
            intent.putExtra(extraKey, extraValue)
        }

        InternalBroadcasts.send(context, intent)
    }

    /**
     * send an intent to context
     * @param action to associate to the intent
     */
    protected open fun sendIntent(action: String) {
        sendIntent(action, null, null)
    }
}
