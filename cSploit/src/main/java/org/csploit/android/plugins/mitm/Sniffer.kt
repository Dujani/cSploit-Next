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

import android.content.Intent
import android.os.Bundle
import android.os.FileObserver
import android.view.MenuItem
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.ui.compose.CSploitTheme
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

/**
 * Sniffer de tráfico (tcpdump + spoofing), migrado a Compose
 * puro con [CSploitTheme]: Start/Stop con indicador, selector
 * de ordenación y tarjetas por dirección con ancho de banda
 * y total reales.
 */
open class Sniffer : AppCompatActivity() {

    private var progressVisible by mutableStateOf(false)
    private var toggleChecked by mutableStateOf(false)
    private var sortExpanded by mutableStateOf(false)
    private var mSortType: Int = 0
    private var sortTick by mutableIntStateOf(0)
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

    /**
     * Estadísticas por dirección, ordenadas según el criterio
     * elegido; la lista Compose se redibuja con cada paquete.
     */
    open inner class StatListAdapter {
        val stats = mutableStateListOf<AddressStats>()
        var tick by mutableIntStateOf(0)

        open fun getStats(address: String?): AddressStats? {
            synchronized(stats) {
                for (entry in stats) {
                    if (entry.mAddress!!.equals(address))
                        return entry
                }
            }
            return null
        }

        @Synchronized
        open fun addStats(newStats: AddressStats) {
            var found = false
            synchronized(stats) {
                for (entry in stats) {
                    if (entry.mAddress!!.equals(newStats.mAddress)) {
                        entry.mBytes = newStats.mBytes
                        entry.mBandwidth = newStats.mBandwidth
                        entry.mSampledTime = newStats.mSampledTime
                        entry.mSampledBytes = newStats.mSampledBytes
                        found = true
                        break
                    }
                }
                if (!found)
                    stats.add(newStats)
                val sorted = ArrayList(stats)
                Collections.sort(sorted)
                stats.clear()
                stats.addAll(sorted)
            }
            tick++
        }

        @Synchronized
        internal fun getByPosition(position: Int): AddressStats {
            synchronized(stats) {
                return stats[position]
            }
        }

        fun notifyDataSetChanged() {
            tick++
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

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)

        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)

        setTitle(System.getCurrentTarget().toString() + " > MITM > Sniffer")
        mAdapter = StatListAdapter()
        mSampleTime = (java.lang.Double.parseDouble(
            System.getSettings().getString("PREF_SNIFFER_SAMPLE_TIME", "1.0")
        ) * 1000).toInt()
        mSpoofSession = SpoofSession(false, false, null, null)

        setContent {
            CSploitTheme(dark = isDark) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(16.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Button(onClick = {
                                toggleChecked = !toggleChecked
                                if (mRunning) {
                                    setStoppedState()
                                } else {
                                    setStartedState()
                                }
                            }) {
                                Text(
                                    stringResource(
                                        if (toggleChecked)
                                            R.string.stop
                                        else
                                            R.string.start
                                    ).uppercase()
                                )
                            }
                            Text(
                                stringResource(R.string.sort),
                                modifier = Modifier.padding(
                                    start = 24.dp, end = 8.dp
                                )
                            )
                            Box {
                                @Suppress("UNUSED_EXPRESSION")
                                sortTick
                                OutlinedButton(
                                    onClick = { sortExpanded = true }
                                ) {
                                    Text(SORT[mSortType])
                                }
                                DropdownMenu(
                                    expanded = sortExpanded,
                                    onDismissRequest = {
                                        sortExpanded = false
                                    }
                                ) {
                                    for (i in SORT.indices) {
                                        DropdownMenuItem(
                                            text = { Text(SORT[i]) },
                                            onClick = {
                                                mSortType = i
                                                sortTick++
                                                sortExpanded = false
                                            }
                                        )
                                    }
                                }
                            }
                            Spacer(modifier = Modifier.weight(1f))
                            if (progressVisible)
                                CircularProgressIndicator()
                        }
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 8.dp)
                        )
                        val adapter = mAdapter!!
                        @Suppress("UNUSED_EXPRESSION")
                        adapter.tick
                        LazyColumn(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .padding(horizontal = 8.dp)
                        ) {
                            items(adapter.stats) { stats ->
                                val target: Target? =
                                    System.getTargetByAddress(
                                        stats.mAddress
                                    )
                                val addressText: AnnotatedString =
                                    if (target != null &&
                                        target.hasAlias()
                                    )
                                        buildAnnotatedString {
                                            withStyle(
                                                SpanStyle(
                                                    fontWeight =
                                                        FontWeight.Bold
                                                )
                                            ) {
                                                append(target.getAlias())
                                            }
                                            withStyle(
                                                SpanStyle(
                                                    fontSize = 13.sp
                                                )
                                            ) {
                                                append(
                                                    " ( " +
                                                        target
                                                            .getDisplayAddress() +
                                                        " )"
                                                )
                                            }
                                        }
                                    else
                                        AnnotatedString(
                                            stats.mAddress ?: ""
                                        )
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(bottom = 8.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(
                                            MaterialTheme.colorScheme
                                                .surfaceVariant
                                        )
                                        .clickable {
                                            onStatsClick(stats)
                                        }
                                        .padding(14.dp)
                                ) {
                                    Text(
                                        addressText,
                                        fontSize = 18.sp,
                                        color = MaterialTheme.colorScheme
                                            .onSurface
                                    )
                                    Text(
                                        buildAnnotatedString {
                                            withStyle(
                                                SpanStyle(
                                                    fontWeight =
                                                        FontWeight.Bold
                                                )
                                            ) { append("BANDWIDTH") }
                                            append(
                                                ": " +
                                                    formatSpeed(
                                                        stats.mBandwidth
                                                    ) + " | "
                                            )
                                            withStyle(
                                                SpanStyle(
                                                    fontWeight =
                                                        FontWeight.Bold
                                                )
                                            ) { append("TOTAL") }
                                            append(
                                                " " +
                                                    formatSize(stats.mBytes)
                                            )
                                        },
                                        fontSize = 14.sp,
                                        color = MaterialTheme.colorScheme
                                            .onSurfaceVariant,
                                        modifier = Modifier
                                            .padding(top = 4.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        BrandHeader.installActionBar(this, getTitle())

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

    private fun onStatsClick(stats: AddressStats) {
        val address = stats.mAddress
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

                progressVisible = false

                mRunning = false
                toggleChecked = false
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
                        progressVisible = true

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
