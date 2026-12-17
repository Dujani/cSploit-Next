package org.csploit.android.core

import android.app.IntentService
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.app.NotificationCompat
import java.util.ArrayList
import java.util.Locale
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import org.csploit.android.BuildConfig
import org.csploit.android.MainActivity
import org.csploit.android.R
import org.csploit.android.net.Network
import org.csploit.android.net.Target
import org.csploit.android.net.datasource.Search
import org.csploit.android.net.metasploit.MsfExploit
import org.csploit.android.tools.NMap

/**
 * Service for attack multiple targets in background
 */
open class MultiAttackService : IntentService("MultiAttackService") {

    private var mNotificationManager: NotificationManager? = null
    private var mBuilder: NotificationCompat.Builder? = null
    private var mReceiver: BroadcastReceiver? = null
    private var mContentIntent: Intent? = null
    private var mRunning = false
    private var totalTargets: Int = 0
    private var completedTargets: Int = 0

    private inner class SingleWorker(
        private val tasks: Int,
        private val target: Target
    ) : Runnable {

        private var process: Child? = null
        private var future: Future<*>? = null

        override fun run() {
            try {
                if ((tasks and TRACE) != 0)
                    trace()
                if ((tasks and SCAN) != 0)
                    scan()
                if ((tasks and INSPECT) != 0)
                    inspect()
                if ((tasks and EXPLOIT) != 0)
                    exploit()
                if ((tasks and CRACK) != 0)
                    crack()
                Logger.debug(target.toString() + " done")

                synchronized(this@MultiAttackService) {
                    completedTargets++
                    mBuilder!!.setContentInfo(
                        String.format(
                            Locale.getDefault(), "%d/%d",
                            completedTargets, totalTargets
                        )
                    )
                        .setChannelId(baseContext.getString(R.string.csploitChannelId))
                    Notifications.post(
                        this@MultiAttackService, mNotificationManager,
                        NOTIFICATION_ID, mBuilder!!.build()
                    )
                }

            } catch (e: InterruptedException) {
                if (future != null && !future!!.isDone)
                    future!!.cancel(false)
                if (process != null && process!!.running)
                    process!!.kill()
                Logger.info(e.message)
            }
        }

        private fun trace() {
            // not implemented yet
        }

        @Throws(InterruptedException::class)
        private fun scan() {
            try {
                process = System.getTools().nmap.synScan(
                    target, object : NMap.SynScanReceiver() {
                        override fun onPortFound(port: Int, protocol: String?) {
                            target.addOpenPort(port, Network.Protocol.fromString(protocol))
                        }
                    }, null
                )
                process!!.join()
            } catch (e: ChildManager.ChildNotStartedException) {
                Logger.error("cannot start nmap process")
            }
        }

        @Throws(InterruptedException::class)
        private fun inspect() {
            try {
                process = System.getTools().nmap.inpsect(
                    target, object : NMap.InspectionReceiver() {
                        override fun onOpenPortFound(port: Int, protocol: String?) {
                            target.addOpenPort(port, Network.Protocol.fromString(protocol))
                        }

                        override fun onServiceFound(
                            port: Int, protocol: String?,
                            service: String?, version: String?
                        ) {
                            val p: Target.Port

                            if (service != null && service.isNotEmpty())
                                if (version != null && version.isNotEmpty())
                                    p = Target.Port(
                                        port,
                                        Network.Protocol.fromString(protocol), service, version
                                    )
                                else
                                    p = Target.Port(
                                        port,
                                        Network.Protocol.fromString(protocol), service
                                    )
                            else
                                p = Target.Port(port, Network.Protocol.fromString(protocol))
                            target.addOpenPort(p)
                        }

                        override fun onOsFound(os: String?) {
                            target.setDeviceOS(os)
                        }

                        override fun onDeviceFound(device: String?) {
                            target.setDeviceType(device)
                        }
                    }, target.hasOpenPorts()
                )

                process!!.join()
            } catch (e: ChildManager.ChildNotStartedException) {
                Logger.error("cannot start nmap process")
            }
        }

        @Throws(InterruptedException::class)
        private fun exploit() {

            future = Search.searchExploitForServices(
                target, object : Search.Receiver<Target.Exploit> {
                    override fun onItemFound(exploit: Target.Exploit) {
                        target.addExploit(exploit)
                    }

                    override fun onFoundItemChanged(exploit: Target.Exploit) {

                    }

                    override fun onEnd() {

                    }
                }
            )

            try {
                future!!.get()
            } catch (e: ExecutionException) {
                System.errorLogging(e)
            }

            if (System.getMsfRpc() != null) {
                for (e in target.getExploits()) {
                    if (e is MsfExploit) {
                        e.tryLaunch()
                    }
                }
            }
        }

        private fun crack() {
            // not implemented yet
        }
    }

    private fun setupNotification() {
        // get notification manager
        mNotificationManager =
            getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager?
        // get notification builder
        mBuilder = NotificationCompat.Builder(
            this,
            baseContext.getString(R.string.csploitChannelId)
        )
        // create a broadcast receiver to get actions
        // performed on the notification by the user
        mReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val action = intent!!.action
                Logger.debug("received action: " + action)
                if (action == null)
                    return
                // user cancelled our notification
                if (action == NOTIFICATION_CANCELLED) {
                    mRunning = false
                    this@MultiAttackService.stopSelf()
                }
            }
        }
        mContentIntent = null
        // register our receiver
        InternalBroadcasts.register(this, mReceiver, IntentFilter(NOTIFICATION_CANCELLED))
        // set common notification actions
        val cancelIntent = Intent(NOTIFICATION_CANCELLED)
        cancelIntent.setPackage(packageName)
        mBuilder!!.setDeleteIntent(
            PendingIntent.getBroadcast(
                this, CANCEL_CODE, cancelIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        )
        mBuilder!!.setContentIntent(
            PendingIntent.getActivity(
                this, 0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        )
    }

    /**
     * if mContentIntent is null delete our notification,
     * else assign it to the notification onClick
     */
    private fun finishNotification() {
        if (mContentIntent == null) {
            Logger.debug("deleting notifications")
            mNotificationManager!!.cancel(NOTIFICATION_ID)
        } else {
            Logger.debug("assign '" + mContentIntent.toString() + "'to notification")
            if (mContentIntent!!.component == null)
                mContentIntent!!.setPackage(packageName)
            mBuilder!!.setContentIntent(
                PendingIntent.getActivity(
                    this, CLICK_CODE, mContentIntent!!,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
            )
                .setProgress(0, 0, false)
                .setAutoCancel(true)
                .setDeleteIntent(
                    PendingIntent.getActivity(
                        this, 0,
                        Intent(this, MainActivity::class.java),
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                    )
                )
                .setChannelId(baseContext.getString(R.string.csploitChannelId))
            Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder!!.build())
        }
        if (mReceiver != null)
            unregisterReceiver(mReceiver!!)
        mReceiver = null
        mBuilder = null
        mNotificationManager = null
    }

    override fun onHandleIntent(intent: Intent?) {
        val actions: IntArray?
        val targetsIndex: IntArray?
        val executorService: ExecutorService

        //initialize data
        var tasks = 0

        actions = intent!!.getIntArrayExtra(MULTI_ACTIONS)
        targetsIndex = intent.getIntArrayExtra(MULTI_TARGETS)

        if (actions == null || targetsIndex == null
            || actions.size == 0 || targetsIndex.size == 0
        )
            return

        //fetch targets
        // TODO: rewrite this service since target index may change
        val list = System.getTargets()
        val validTargets = ArrayList<Target>()
        for (i in targetsIndex.indices) {
            val index = targetsIndex[i]
            if (index >= 0 && index < list.size
                && list[index] != null
                && !validTargets.contains(list[index])
            )
                validTargets.add(list[index])
        }
        if (validTargets.isEmpty())
            return
        val targets = validTargets.toTypedArray()

        mRunning = true

        //fetch tasks
        for (stringId in actions) {
            when (stringId) {
                R.string.trace -> tasks = tasks or TRACE
                R.string.port_scanner -> tasks = tasks or SCAN
                R.string.inspector -> tasks = tasks or INSPECT
                R.string.exploit_finder -> tasks = tasks or EXPLOIT
                R.string.login_cracker -> tasks = tasks or CRACK
            }
        }

        Logger.debug("targets: " + targets.size)
        Logger.debug("tasks: " + tasks)

        setupNotification()

        mBuilder!!.setContentTitle(getString(R.string.multiple_attack))
            .setSmallIcon(R.drawable.ic_launcher)
            .setProgress(100, 0, true)

        // create and start threads
        totalTargets = targets.size
        val fTasks = tasks
        executorService = Executors.newFixedThreadPool(targets.size)

        for (t in targets) {
            executorService.submit(SingleWorker(fTasks, t))
        }

        executorService.shutdown()

        while (mRunning) {
            try {
                executorService.awaitTermination(1, TimeUnit.SECONDS)
            } catch (e: InterruptedException) {
                break
            }
        }

        executorService.shutdownNow()

        stopSelf()

        mRunning = false
    }

    override fun onDestroy() {
        finishNotification()
        super.onDestroy()
    }

    companion object {
        const val MULTI_ACTIONS = "MultiAttackService.data.actions"
        const val MULTI_TARGETS = "MultiAttackService.data.targets"

        private const val NOTIFICATION_ID = 2
        private const val CANCEL_CODE = 1
        private const val CLICK_CODE = 2

        @JvmField
        val NOTIFICATION_CANCELLED: String =
            BuildConfig.APPLICATION_ID + ".core.MultiAttackService.CANCELLED"

        private const val TRACE = 1
        private const val SCAN = 2
        private const val INSPECT = 4
        private const val EXPLOIT = 8
        private const val CRACK = 16
    }
}
