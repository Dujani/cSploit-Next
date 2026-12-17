package org.csploit.android.services.receivers

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.widget.Toast

import org.csploit.android.R
import org.csploit.android.core.ManagedReceiver
import org.csploit.android.services.NetworkRadar

/**
 * receive notifications from NetworkRadar
 */
open class NetworkRadarReceiver : ManagedReceiver() {

    private val filter: IntentFilter

    init {
        filter = IntentFilter()

        filter.addAction(NetworkRadar.NRDR_STARTED)
        filter.addAction(NetworkRadar.NRDR_START_FAILED)
        filter.addAction(NetworkRadar.NRDR_STOPPED)
    }

    override fun getFilter(): IntentFilter {
        return filter
    }

    override fun onReceive(context: Context?, intent: Intent?) {
        if (context is Activity) {
            context.runOnUiThread { notifyIntent(context, intent!!) }
        } else {
            notifyIntent(context!!, intent!!)
        }
    }

    private fun notifyIntent(context: Context, intent: Intent) {
        val action = intent.action

        when (action) {
            NetworkRadar.NRDR_STARTED ->
                Toast.makeText(
                    context, R.string.net_discovery_started,
                    Toast.LENGTH_SHORT
                ).show()
            NetworkRadar.NRDR_STOPPED ->
                Toast.makeText(
                    context, R.string.net_discovery_stopped,
                    Toast.LENGTH_SHORT
                ).show()
            NetworkRadar.NRDR_START_FAILED ->
                Toast.makeText(
                    context, R.string.net_discovery_start_failed,
                    Toast.LENGTH_LONG
                ).show()
        }
    }
}
