package org.csploit.android.services.receivers

import android.app.Activity
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.view.View
import com.google.android.material.snackbar.Snackbar
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.appcompat.app.AppCompatActivity

import org.csploit.android.R
import org.csploit.android.core.Notifications
import org.csploit.android.core.ManagedReceiver
import org.csploit.android.core.System
import org.csploit.android.services.MsfRpcdService

/**
 * Receive and manage intents from the MsfRpcd service
 */
open class MsfRpcdServiceReceiver : ManagedReceiver() {

    private val filter: IntentFilter

    init {
        filter = IntentFilter()

        filter.addAction(MsfRpcdService.STATUS_ACTION)
    }

    override fun getFilter(): IntentFilter {
        return filter
    }

    override fun onReceive(context: Context?, intent: Intent?) {
        if (MsfRpcdService.STATUS_ACTION != intent!!.action) {
            return
        }

        val status = intent.getSerializableExtra(
            MsfRpcdService.STATUS
        ) as MsfRpcdService.Status

        if (context is Activity) {
            context.runOnUiThread { showToastForStatus(context, status) }
        } else {
            showToastForStatus(context!!, status)
        }

        val myPrefs: SharedPreferences = System.getSettings()
        if (myPrefs.getBoolean("MSF_NOTIFICATIONS", true)) {
            updateNotificationForStatus(context!!, status)
        }
    }

    private fun showToastForStatus(
        context: Context,
        status: MsfRpcdService.Status
    ) {
        Snackbar
            .make(
                (context as AppCompatActivity)
                    .findViewById<View>(android.R.id.content),
                status.getText(),
                if (status.isError()) Snackbar.LENGTH_LONG
                else Snackbar.LENGTH_SHORT
            )
            .show()
    }

    private fun updateNotificationForStatus(
        context: Context,
        status: MsfRpcdService.Status
    ) {
        val mBuilder =
            NotificationCompat.Builder(
                context, context.getString(R.string.csploitChannelId)
            )
                .setSmallIcon(R.drawable.ic_hex_exploit_msf)
                .setContentTitle(context.getString(R.string.msf_status))
                .setProgress(0, 0, status.inProgress())
                .setContentText(context.getString(status.getText()))
                .setColor(
                    ContextCompat.getColor(context, status.getColor())
                )
                .setChannelId(context.getString(R.string.csploitChannelId))

        val mNotificationManager =
            context.getSystemService(Context.NOTIFICATION_SERVICE)
                as NotificationManager
        Notifications.post(
            context, mNotificationManager, MSF_NOTIFICATION,
            mBuilder.build()
        )
    }

    companion object {
        internal const val MSF_NOTIFICATION: Int = 1337
    }
}
