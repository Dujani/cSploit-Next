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
package org.csploit.android.plugins.mitm

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.FileObserver
import android.text.Html
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.AdapterView.OnItemSelectedListener
import android.widget.ArrayAdapter
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import android.widget.ToggleButton
import androidx.appcompat.app.AppCompatActivity
import org.apache.commons.compress.utils.IOUtils
import org.csploit.android.ActionActivity
import org.csploit.android.R
import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.gui.BrandHeader
import org.csploit.android.gui.dialogs.ConfirmDialog
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.net.Target
import org.csploit.android.plugins.mitm.SpoofSession.OnSessionReadyListener
import org.csploit.android.tools.TcpDump
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.util.ArrayList
import java.util.Collections

open class Sniffer : AppCompatActivity(), AdapterView.OnItemClickListener {

    private var mSniffToggleButton: ToggleButton? = null
    private var mSortSpinner: Spinner? = null
    private var mSortType: Int = 0
    private var mSniffProgress: ProgressBar? = null
    private var mListView: ListView? = null
    private var mAdapter: StatListAdapter? = null
    private var mRunning: Boolean = false
    private var mSampleTime: Int = 1000 // sample every second
    private var mSpoofSession: SpoofSession? = null
    private var mDumpToFile: Boolean = false
    private var mPcapFileName: String? = null
    private var mTcpdumpProcess: Child? = null
    private var mFileActivity: FileObserver? = null

    open inner class AddressStats(address: String?) : Comparable<AddressStats> {

        @JvmField
        var mAddress: String? = ""

        @JvmField
        var mBytes: Long = 0

        @JvmField
        var mBandwidth: Long = 0

        @JvmField
        var mSampledTime: Long = 0

        @JvmField
        var mSampledBytes: Long = 0

        init {
            mAddress = address
            mBytes = 0
            mBandwidth = 0
            mSampledTime = 0
            mSampledBytes = 0
        }

        override fun compareTo(stats: AddressStats): Int {
            val cmp: IntArray
            val va: Double
            val vb: Double

            when (getSortType()) {
                1 -> {
                    cmp = intArrayOf(1, -1, 0)
                    va = mBandwidth.toDouble()
                    vb = stats.mBandwidth.toDouble()
                }

                2 -> {
                    cmp = intArrayOf(-1, 1, 0)
                    va = mBytes.toDouble()
                    vb = stats.mBytes.toDouble()
                }

                3 -> {
                    cmp = intArrayOf(1, -1, 0)
                    va = mBytes.toDouble()
                    vb = stats.mBytes.toDouble()
                }

                4 -> {
                    cmp = intArrayOf(-1, 1, 0)
                    va = mSampledTime.toDouble()
                    vb = stats.mSampledTime.toDouble()
                }

                5 -> {
                    cmp = intArrayOf(1, -1, 0)
                    va = mSampledTime.toDouble()
                    vb = stats.mSampledTime.toDouble()
                }

                else -> {
                    cmp = intArrayOf(-1, 1, 0)
                    va = mBandwidth.toDouble()
                    vb = stats.mBandwidth.toDouble()
                }
            }

            if (va > vb)
                return cmp[0]
            else if (va < vb)
                return cmp[1]
            else
                return cmp[2]
        }
    }

    open inner class StatListAdapter(layoutId: Int) :
        ArrayAdapter<AddressStats>(this@Sniffer, layoutId) {

        private var mLayoutId: Int = 0
        private val mStats: ArrayList<AddressStats> = ArrayList()

        open inner class StatsHolder {
            @JvmField
            var address: TextView? = null

            @JvmField
            var description: TextView? = null
        }

        init {
            mLayoutId = layoutId
        }

        open fun getStats(address: String?): AddressStats? {
            synchronized(mStats) {
                for (stats in mStats) {
                    if (stats.mAddress!!.equals(address))
                        return stats
                }
            }

            return null
        }

        @Synchronized
        open fun addStats(stats: AddressStats) {
            var found = false

            synchronized(mStats) {
                for (sstats in mStats) {
                    if (sstats.mAddress!!.equals(stats.mAddress)) {
                        sstats.mBytes = stats.mBytes
                        sstats.mBandwidth = stats.mBandwidth
                        sstats.mSampledTime = stats.mSampledTime
                        sstats.mSampledBytes = stats.mSampledBytes

                        found = true
                        break
                    }
                }

                if (!found)
                    mStats.add(stats)

                Collections.sort(mStats)
            }
        }

        @Synchronized
        internal fun getByPosition(position: Int): AddressStats {
            synchronized(mStats) {
                return mStats.get(position)
            }
        }

        override fun getCount(): Int {
            synchronized(mStats) {
                return mStats.size
            }
        }

        private fun formatSize(size: Long): String {
            if (size < 1024)
                return size.toString() + " B"
            else if (size < (1024 * 1024))
                return (size / 1024).toString() + " KB"
            else if (size < (1024 * 1024 * 1024))
                return (size / (1024 * 1024)).toString() + " MB"
            else
                return (size / (1024 * 1024 * 1024)).toString() + " GB"
        }

        private fun formatSpeed(speed: Long): String {
            if (speed < 1024)
                return speed.toString() + " B/s"
            else if (speed < (1024 * 1024))
                return (speed / 1024).toString() + " KB/s"
            else if (speed < (1024 * 1024 * 1024))
                return (speed / (1024 * 1024)).toString() + " MB/s"
            else
                return (speed / (1024 * 1024 * 1024)).toString() + " GB/s"
        }

        override fun getView(
            position: Int,
            convertView: View?,
            parent: ViewGroup
        ): View {
            var row = convertView
            var holder: StatsHolder? = null

            if (row == null) {
                val inflater = this@Sniffer.getSystemService(
                    Context.LAYOUT_INFLATER_SERVICE
                ) as LayoutInflater
                row = inflater.inflate(mLayoutId, parent, false)

                holder = StatsHolder()

                holder.address = row!!.findViewById<TextView>(R.id.statAddress)
                holder.description =
                    row.findViewById<TextView>(R.id.statDescription)

                row.setTag(holder)
            } else {
                holder = row.getTag() as StatsHolder
            }

            val stats = getByPosition(position)
            val target: Target? = System.getTargetByAddress(stats.mAddress)

            if (target != null && target.hasAlias())
                holder!!.address!!.setText(
                    Html.fromHtml(
                        "<b>" + target.getAlias() + "</b> <small>( "
                            + target.getDisplayAddress() + " )</small>"
                    )
                )
            else
                holder!!.address!!.setText(stats.mAddress)

            holder.description!!.setText(
                Html.fromHtml(
                    "<b>BANDWIDTH</b>: " + formatSpeed(stats.mBandwidth)
                        + " | <b>TOTAL</b> " + formatSize(stats.mBytes)
                )
            )

            return row!!
        }
    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)

        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)

        setTitle(System.getCurrentTarget().toString() + " > MITM > Sniffer")
        setContentView(R.layout.plugin_mitm_sniffer)
        BrandHeader.installActionBar(this, getTitle())

        mSniffToggleButton = findViewById<ToggleButton>(R.id.sniffToggleButton)
        mSniffProgress = findViewById<ProgressBar>(R.id.sniffActivity)
        mSortSpinner = findViewById<Spinner>(R.id.sortSpinner)
        mListView = findViewById<ListView>(R.id.listView)
        mAdapter = StatListAdapter(R.layout.plugin_mitm_sniffer_list_item)
        mSampleTime = (java.lang.Double.parseDouble(
            System.getSettings().getString("PREF_SNIFFER_SAMPLE_TIME", "1.0")
        ) * 1000).toInt()
        mSpoofSession = SpoofSession(false, false, null, null)

        mSortSpinner!!.setAdapter(
            ArrayAdapter<String>(
                this, android.R.layout.simple_spinner_item, SORT
            )
        )
        mSortSpinner!!.setOnItemSelectedListener(object : OnItemSelectedListener {
            override fun onItemSelected(
                adapter: AdapterView<*>?,
                view: View?,
                position: Int,
                id: Long
            ) {
                mSortType = position
            }

            override fun onNothingSelected(arg0: AdapterView<*>?) {
            }
        })

        mListView!!.setAdapter(mAdapter)

        mListView!!.setOnItemClickListener(this)

        mSniffToggleButton!!.setOnClickListener(object : View.OnClickListener {
            override fun onClick(v: View) {
                if (mRunning) {
                    setStoppedState()
                } else {
                    setStartedState()
                }
            }
        })

        ConfirmDialog(
            getString(R.string.file_output),
            getString(R.string.question_save_to_pcap),
            this,
            object : ConfirmDialog.ConfirmDialogListener {
                override fun onConfirm() {
                    mDumpToFile = true
                    mPcapFileName = File(
                        this@Sniffer.getCacheDir(),
                        "csploit-sniff-" + java.lang.System.currentTimeMillis() + ".pcap"
                    ).getAbsolutePath()
                }

                override fun onCancel() {
                    mDumpToFile = false
                    mPcapFileName = null
                }
            }
        ).show()
    }

    override fun onItemClick(
        parent: AdapterView<*>?,
        view: View?,
        position: Int,
        id: Long
    ) {
        val address = mAdapter!!.getByPosition(position).mAddress
        val t: Target? = System.getTargetByAddress(address)

        if (t == null)
            return

        ConfirmDialog(
            getString(R.string.mitm_ss_select_target_title),
            String.format(
                getString(R.string.mitm_ss_select_target_prompt), address
            ),
            this@Sniffer, object : ConfirmDialog.ConfirmDialogListener {
                override fun onConfirm() {
                    System.setCurrentTarget(t)

                    setStoppedState()

                    Toast.makeText(
                        this@Sniffer,
                        getString(R.string.selected_) + System.getCurrentTarget()!!,
                        Toast.LENGTH_SHORT
                    ).show()

                    startActivity(
                        Intent(
                            this@Sniffer,
                            ActionActivity::class.java
                        )
                    )

                    overridePendingTransition(
                        R.anim.slide_in_left,
                        R.anim.slide_out_left
                    )
                }

                override fun onCancel() {
                }
            }
        ).show()
    }

    @Synchronized
    open fun getSortType(): Int {
        return mSortType
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.getItemId()) {
            android.R.id.home -> {
                onBackPressed()

                return true
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }

    /**
     * Fase 2: el pcap (tráfico completo del objetivo) se queda en el
     * directorio privado sensible (600), no en el almacenamiento
     * compartido. Sacarlo es exportación explícita del usuario
     * (System.exportSensitiveFile / PrivateFiles.buildShareIntent).
     */
    private fun movePcapFileFromCacheToStorage() {
        val inputFile = File(mPcapFileName)
        var `in`: InputStream? = null
        var out: OutputStream? = null

        try {
            val dest = File(
                System.getSensitiveDir(),
                File(mPcapFileName).getName()
            )
            `in` = FileInputStream(inputFile)
            out = FileOutputStream(dest)
            IOUtils.copy(`in`, out)
            IOUtils.closeQuietly(out)
            out = null
            org.csploit.android.core.PrivateFiles.setOwnerOnly(dest)
            Logger.info("pcap saved to private storage: " + dest.getName())
        } catch (e: IOException) {
            System.errorLogging(e)
        } finally {
            IOUtils.closeQuietly(`in`)
            IOUtils.closeQuietly(out)
            inputFile.delete()
        }
    }

    private fun setStoppedState() {
        if (mTcpdumpProcess != null) {
            mTcpdumpProcess!!.kill()
            mTcpdumpProcess = null
        }

        if (mDumpToFile) {
            if (mFileActivity != null) {
                mFileActivity!!.stopWatching()
                mFileActivity = null
                movePcapFileFromCacheToStorage()
            }
        }

        this@Sniffer.runOnUiThread(object : Runnable {
            override fun run() {
                mSpoofSession!!.stop()

                mSniffProgress!!.setVisibility(View.INVISIBLE)

                mRunning = false
                mSniffToggleButton!!.setChecked(false)
            }
        })
    }

    private fun addNewTarget(stats: AddressStats) {
        this@Sniffer.runOnUiThread(object : Runnable {
            override fun run() {
                mAdapter!!.addStats(stats)
                mAdapter!!.notifyDataSetChanged()
            }
        })
    }

    private fun updateStats(stats: AddressStats, len: Long) {
        this@Sniffer.runOnUiThread(object : Runnable {
            override fun run() {
                val deltat: Long
                stats.mBytes += len

                deltat = (java.lang.System.currentTimeMillis() - stats.mSampledTime)

                if (deltat >= mSampleTime) {
                    stats.mBandwidth = (stats.mBytes - stats.mSampledBytes) / deltat
                    stats.mSampledTime = java.lang.System.currentTimeMillis()
                    stats.mSampledBytes = stats.mBytes
                }
                mAdapter!!.notifyDataSetChanged()
            }
        })
    }

    private fun showMessage(text: String?) {
        this@Sniffer.runOnUiThread(object : Runnable {
            override fun run() {
                Toast.makeText(this@Sniffer, text, Toast.LENGTH_LONG).show()
            }
        })
    }

    private fun setSpoofErrorState(error: String?) {
        this@Sniffer.runOnUiThread(object : Runnable {
            override fun run() {
                ErrorDialog("Error", error, this@Sniffer).show()
                setStoppedState()
            }
        })
    }

    /**
     * Monitor a pcap file for changes, in order to let the user know that the capture is running.
     */
    private fun startMonitoringPcapFile() {
        val str_address = if (System.getCurrentTarget()!!.getType() == Target.Type.NETWORK)
            System.getCurrentTarget()!!.getDisplayAddress()?.split("/")?.get(0)
        else
            System.getCurrentTarget()!!.getDisplayAddress()

        val pcapfile = File(mPcapFileName)
        try {
            pcapfile.createNewFile()
        } catch (io: IOException) {
            Toast.makeText(
                this, "File not created: " + io.getLocalizedMessage(),
                Toast.LENGTH_LONG
            ).show()
            return
        }

        mFileActivity = object : FileObserver(mPcapFileName) {
            override fun onEvent(event: Int, s: String?) {
                when (event) {
                    FileObserver.CLOSE_WRITE -> {
                        showMessage(getString(R.string.saved) + ":\n" + mPcapFileName)
                    }

                    FileObserver.MODIFY -> {
                        val stats = mAdapter!!.getStats(str_address)
                        updateStats(stats!!, pcapfile.length())
                    }

                    FileObserver.OPEN -> {
                        showMessage(
                            getString(R.string.dumping_traffic_to) + mPcapFileName
                        )
                    }

                    else -> {
                    }
                }
            }
        }
        val stats = AddressStats(str_address)
        stats.mBytes = 0
        stats.mSampledTime = java.lang.System.currentTimeMillis()
        addNewTarget(stats)
        // android docs: The monitored file or directory must exist at this time,or else no events will be reported
        mFileActivity!!.startWatching()
    }

    private fun setStartedState() {
        if (mRunning)
            setStoppedState()

        if (mDumpToFile) {
            mSampleTime = 100
            startMonitoringPcapFile()
        } else
            mSampleTime = 1000

        try {
            mSpoofSession!!.start(object : OnSessionReadyListener {
                override fun onError(error: String?, resId: Int) {
                    var error = error
                    error = if (error == null) getString(resId) else error
                    setSpoofErrorState(error)
                }

                override fun onSessionReady() {
                    if (mTcpdumpProcess != null) {
                        mTcpdumpProcess!!.kill()
                    }

                    try {
                        mRunning = true
                        mSniffProgress!!.setVisibility(View.VISIBLE)

                        mTcpdumpProcess = System.getTools().tcpDump.sniff(
                            PCAP_FILTER, mPcapFileName,
                            object : TcpDump.TcpDumpReceiver() {

                                override fun onPacket(
                                    src: InetAddress?,
                                    dst: InetAddress?,
                                    len: Int
                                ) {
                                    val now = java.lang.System.currentTimeMillis()
                                    var stats: AddressStats? = null
                                    var stringAddress: String? = null

                                    if (System.getNetwork()!!.isInternal(src)) {
                                        stringAddress = src!!.getHostAddress()
                                        stats = mAdapter!!.getStats(stringAddress)
                                    } else if (System.getNetwork()!!.isInternal(dst)) {
                                        stringAddress = dst!!.getHostAddress()
                                        stats = mAdapter!!.getStats(stringAddress)
                                    }

                                    if (stats == null) {
                                        if (stringAddress == null)
                                            return
                                        stats = AddressStats(stringAddress)
                                        stats.mBytes = len.toLong()
                                        stats.mSampledTime = now
                                    } else {
                                        updateStats(stats, len.toLong())
                                    }

                                    val fstats = stats
                                    addNewTarget(fstats)
                                }
                            }
                        )
                    } catch (e: ChildManager.ChildNotStartedException) {
                        this@Sniffer.runOnUiThread(object : Runnable {
                            override fun run() {
                                Toast.makeText(
                                    this@Sniffer,
                                    getString(R.string.child_not_started),
                                    Toast.LENGTH_LONG
                                ).show()
                                setStoppedState()
                            }
                        })
                    }
                }
            })
        } catch (e: ChildManager.ChildNotStartedException) {
            setStoppedState()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        setStoppedState()
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    companion object {
        private val SORT: Array<String> = arrayOf(
            "Bandwidth ↓",
            "Bandwidth ↑",
            "Total ↓",
            "Total ↑",
            "Activity ↓",
            "Activity ↑"
        )

        private const val PCAP_FILTER: String =
            "not '(src host localhost or dst host localhost or arp)'"
    }
}
