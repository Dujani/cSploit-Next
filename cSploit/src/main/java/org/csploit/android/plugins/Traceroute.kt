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
package org.csploit.android.plugins

import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle
import android.view.Gravity
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import org.csploit.android.R
import org.csploit.android.core.AppLog
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.LiveLog
import org.csploit.android.gui.TraceLatencyView
import org.csploit.android.gui.TraceRouteMapView
import org.csploit.android.net.PingTraceroute
import org.csploit.android.net.Target
import org.csploit.android.tools.NMap
import java.net.InetAddress
import java.util.ArrayList
import java.util.Locale

/**
 * Trazar ruta funcional en los dos modos:
 *
 * <ul>
 *   <li>Root/daemon con nmap: traceroute de nmap, como siempre.</li>
 *   <li>Sin root (o solo Shizuku): ICMP echo con TTL creciente
 *   vía el ping del sistema ({@link PingTraceroute}), que no
 *   necesita privilegios. Los saltos que filtran ICMP salen
 *   como «sin respuesta» con el motivo, no como pantalla vacía.
 *   El traceroute UDP/TCP con sockets crudos sí requiere root:
 *   se dice en pantalla, no se finge.</li>
 * </ul>
 *
 * Saltos en columnas Salto | Dirección | Tiempo, progreso por
 * salto y registro en vivo de cada respuesta.
 */
open class Traceroute : Plugin(
    R.string.trace, R.string.trace_desc,
    arrayOf(
        Target.Type.ENDPOINT,
        Target.Type.REMOTE
    ),
    R.layout.plugin_traceroute,
    R.drawable.ic_hex_traceroute
) {

    /** Fila Salto | Dirección | Tiempo. */
    internal class HopRow(
        @JvmField val hop: Int,
        @JvmField var address: String?,
        @JvmField var detail: String?,
        @JvmField val time: String?,
        @JvmField val rttMs: Float
    )

    private var mTraceImageButton: ImageButton? = null
    private var mToggleLabel: TextView? = null
    private var mTraceProgress: ProgressBar? = null
    private var mStatus: TextView? = null
    private var mPercent: TextView? = null
    private var mEmpty: TextView? = null
    private var mLog: LiveLog? = null

    @Volatile
    private var mRunning: Boolean = false

    @Volatile
    private var mUserCancelled: Boolean = false

    private val mHops: ArrayList<HopRow> = ArrayList()
    private var mRows: LinearLayout? = null
    private var mMap: TraceRouteMapView? = null
    private var mLatency: TraceLatencyView? = null
    private var mLatencyAverage: TextView? = null
    private var mExpanded: Boolean = false
    private var mStartedAt: Long = 0L
    private var mTraceReceiver: Receiver? = null

    @Volatile
    private var mPingTrace: PingTraceroute? = null

    private var resolveNames: Boolean = false
    private var mHasRun: Boolean = false

    init {
        mTraceReceiver = Receiver()
    }

    private fun daemonNmapAvailable(): Boolean {
        try {
            return PrivilegeProvider.isRootActive()
                && System.getTools() != null
                && System.getTools().nmap.isEnabled()
        } catch (e: Exception) {
            return false
        }
    }

    private fun modeLabel(): String {
        if (daemonNmapAvailable())
            return "nmap con root/daemon"
        if (PrivilegeProvider.isShizukuActive())
            return "ICMP con TTL vía ping del sistema, sin root " +
                "(Shizuku no da sockets crudos y no hacen " +
                "falta para esta traza)"
        return "ICMP con TTL vía ping del sistema, sin root"
    }

    private fun setStatState(text: String?) {
        val state = findViewById<TextView>(
            R.id.traceStatState
        )
        if (state != null)
            state.setText(text)
    }

    private fun setStatus(text: String?) {
        runOnUiThread(object : Runnable {
            override fun run() {
                if (mStatus != null)
                    mStatus!!.setText(text)
                refreshEmpty()
            }
        })
    }

    private fun refreshEmpty() {
        if (mEmpty == null)
            return
        if (!mHops.isEmpty()) {
            mEmpty!!.setVisibility(View.GONE)
            return
        }
        mEmpty!!.setVisibility(View.VISIBLE)
        mEmpty!!.setText(
            if (mRunning)
                "Trazando… aún no ha respondido ningún salto."
            else
                "Sin saltos todavía. Pulsa INICIAR TRAZA; cada " +
                    "salto aparecerá en vivo con su tiempo."
        )
    }

    private fun showIdleStatus() {
        refreshDesignStats()
        val target: Target? = System.getCurrentTarget()
        val host = if (target == null) "?"
            else target.getCommandLineRepresentation()
        setStatus(
            "Objetivo: " + host + "\nModo: " + modeLabel()
                + "\nMáximo " + PingTraceroute.MAX_HOPS
                + " saltos. Sin root, un salto que filtre ICMP "
                + "saldrá «sin respuesta»; el traceroute UDP/TCP "
                + "con sockets crudos requiere root/daemon."
        )
    }

    private fun setStartedUi() {
        mRunning = true
        mUserCancelled = false
        runOnUiThread(object : Runnable {
            override fun run() {
                mHops.clear()
                mExpanded = false
                mStartedAt = android.os.SystemClock.elapsedRealtime()
                rebuildRows()
                refreshDesignStats()
                if (mTraceProgress != null) {
                    mTraceProgress!!.setVisibility(View.VISIBLE)
                    mTraceProgress!!.setProgress(0)
                }
                if (mPercent != null)
                    mPercent!!.setText("0/" + PingTraceroute.MAX_HOPS)
                if (mTraceImageButton != null)
                    mTraceImageButton!!.setImageDrawable(
                        ContextCompat.getDrawable(
                            this@Traceroute,
                            R.drawable.ic_hex_stop
                        )
                    )
                if (mToggleLabel != null)
                    mToggleLabel!!.setText("DETENER")
                setStatState("● Trazando")
                refreshEmpty()
            }
        })
    }

    private fun setStoppedState(finalStatus: String?) {
        mRunning = false
        runOnUiThread(object : Runnable {
            override fun run() {
                if (mTraceProgress != null)
                    mTraceProgress!!.setVisibility(View.INVISIBLE)
                if (mTraceImageButton != null)
                    mTraceImageButton!!.setImageDrawable(
                        ContextCompat.getDrawable(
                            this@Traceroute,
                            R.drawable.ic_hex_play
                        )
                    )
                if (mToggleLabel != null)
                    mToggleLabel!!.setText("INICIAR TRAZA")
                setStatState(if (mHops.isEmpty()) "● Listo" else "● Resuelto")
                refreshDesignStats()
                if (finalStatus != null && mStatus != null)
                    mStatus!!.setText(finalStatus)
                refreshEmpty()
            }
        })
    }

    private fun parseRttMs(time: String?): Float {
        if (time == null)
            return -1f
        try {
            val value = time.trim().split(" ")[0].replace(',', '.')
            val parsed = java.lang.Float.parseFloat(value)
            return if (time.contains(" s") && !time.contains(" ms"))
                parsed * 1000f else parsed
        } catch (ignored: Exception) {
            return -1f
        }
    }

    private fun makeRow(hop: Int, address: String?, time: String?): HopRow {
        var shown = if (address == null) "* * *" else address
        var detail = "Host intermedio"
        if (shown.startsWith("*")) {
            val open = shown.indexOf('(')
            val close = shown.lastIndexOf(')')
            detail = if (open >= 0 && close > open)
                shown.substring(open + 1, close) else "sin respuesta"
            shown = "* * *"
        } else if (shown.contains(" [") && shown.endsWith("]")) {
            val open = shown.lastIndexOf(" [")
            detail = shown.substring(0, open)
            shown = shown.substring(open + 2, shown.length - 1)
        } else {
            val target: Target? = System.getCurrentTarget()
            if (target != null && shown ==
                target.getCommandLineRepresentation()
            )
                detail = "Destino"
            else {
                try {
                    if (System.getNetwork() != null
                        && System.getNetwork()!!.haveGateway()
                        && shown == System.getNetwork()!!
                            .getGatewayAddress()?.getHostAddress()
                    )
                        detail = "Router principal"
                } catch (ignored: Exception) {
                }
            }
        }
        return HopRow(hop, shown, detail, time, parseRttMs(time))
    }

    private fun addHop(hop: Int, address: String?, time: String?) {
        runOnUiThread(object : Runnable {
            override fun run() {
                val row = makeRow(hop, address, time)
                mHops.add(row)
                rebuildRows()
                refreshDesignStats()
                if (mTraceProgress != null)
                    mTraceProgress!!.setProgress(hop)
                if (mPercent != null)
                    mPercent!!.setText(
                        hop.toString() + "/"
                            + PingTraceroute.MAX_HOPS
                    )
                refreshEmpty()
                if (resolveNames && row.address != null
                    && row.address!!.matches(Regex("[0-9.]+"))
                ) {
                    val ip = row.address
                    Thread(object : Runnable {
                        override fun run() {
                            try {
                                val name: String? = InetAddress.getByName(ip)
                                    .getCanonicalHostName()
                                if (name != null && name != ip) {
                                    runOnUiThread(object : Runnable {
                                        override fun run() {
                                            row.detail = name
                                            rebuildRows()
                                        }
                                    })
                                }
                            } catch (ignored: Exception) {
                                // Sin nombre inverso: queda la IP.
                            }
                        }
                    }, "trace-resolve").start()
                }
            }
        })
    }

    /** Filas diseño: 4 visibles y «N saltos más» expandible. */
    private fun rebuildRows() {
        if (mRows == null)
            return
        mRows!!.removeAllViews()
        val visible = if (mExpanded || mRunning) mHops.size
            else Math.min(4, mHops.size)
        val inflater = LayoutInflater.from(this)
        for (i in 0 until visible) {
            val item = mHops.get(i)
            val row = inflater.inflate(R.layout.item_hop_row, mRows, false)
            row.findViewById<TextView>(R.id.hopNumber)
                .setText(item.hop.toString())
            row.findViewById<TextView>(R.id.hopAddress)
                .setText(item.address)
            row.findViewById<TextView>(R.id.hopDetail)
                .setText(item.detail)
            row.findViewById<TextView>(R.id.hopTime)
                .setText(item.time)
            mRows!!.addView(row)
        }
        if (!mExpanded && !mRunning && mHops.size > 4) {
            val more = TextView(this)
            val hidden = mHops.size - 4
            more.setText(
                "5–" + mHops.size + "   •••   "
                    + hidden + " salto(s) más   ⌄"
            )
            more.setTextColor(0xFFB9D8C0.toInt())
            more.setTextSize(14f)
            more.setGravity(Gravity.CENTER_VERTICAL)
            more.setPadding(12, 14, 12, 14)
            more.setClickable(true)
            more.setFocusable(true)
            more.setOnClickListener {
                mExpanded = true
                rebuildRows()
            }
            mRows!!.addView(more)
        }
    }

    private fun refreshDesignStats() {
        val hops = findViewById<TextView>(R.id.traceStatHops)
        if (hops != null)
            hops.setText(mHops.size.toString())
        val ttl = findViewById<TextView>(R.id.traceStatTtl)
        if (ttl != null)
            ttl.setText(
                if (mHops.isEmpty())
                    PingTraceroute.MAX_HOPS.toString()
                else
                    mHops.get(mHops.size - 1).hop.toString()
            )
        val protocol = findViewById<TextView>(
            R.id.traceStatProtocol
        )
        if (protocol != null)
            protocol.setText(if (daemonNmapAvailable()) "nmap" else "ICMP")
        val total = findViewById<TextView>(R.id.traceStatTime)
        if (total != null) {
            if (mStartedAt == 0L || mHops.isEmpty()) {
                total.setText("—")
            } else {
                val elapsed = android.os.SystemClock.elapsedRealtime() -
                    mStartedAt
                total.setText(
                    if (elapsed < 1000L) elapsed.toString() + " ms"
                    else String.format(
                        Locale.ROOT, "%.1f s",
                        elapsed / 1000f
                    )
                )
            }
        }
        if (mMap != null)
            mMap!!.setHopCount(mHops.size)
        val values = ArrayList<Float>()
        var sum = 0f
        var counted = 0
        for (row in mHops) {
            values.add(row.rttMs)
            if (row.rttMs >= 0) {
                sum += row.rttMs
                counted++
            }
        }
        if (mLatency != null)
            mLatency!!.setValues(values)
        if (mLatencyAverage != null)
            mLatencyAverage!!.setText(
                if (counted == 0) "Ø —"
                else String.format(
                    Locale.ROOT, "Ø %.1f ms",
                    sum / counted
                )
            )
        updateTargetHeader()
    }

    private fun updateTargetHeader() {
        val target: Target? = System.getCurrentTarget()
        val host = if (target == null) "Sin destino"
            else target.getCommandLineRepresentation()
        var local: String? = "Local"
        try {
            if (System.getNetwork() != null
                && System.getNetwork()!!.getLocalAddress() != null
            )
                local = System.getNetwork()!!.getLocalAddress()
                    ?.getHostAddress()
        } catch (ignored: Exception) {
        }
        val subtitle = findViewById<TextView>(
            R.id.traceHeaderSubtitle
        )
        if (subtitle != null)
            subtitle.setText(local + " → " + host)
        val name = findViewById<TextView>(R.id.traceTargetName)
        if (name != null)
            name.setText(
                if (target == null) "Sin destino"
                else target.toString()
            )
        val address = findViewById<TextView>(
            R.id.traceTargetAddress
        )
        if (address != null)
            address.setText(host)
        val detail = findViewById<TextView>(
            R.id.traceTargetDetail
        )
        if (detail != null)
            detail.setText(
                "Destino · " + host + " · "
                    + (if (daemonNmapAvailable()) "nmap" else "ICMP")
            )
    }

    private fun exportResults() {
        if (mHops.isEmpty()) {
            val msg = "Nada que exportar todavía: ejecuta primero " +
                "la traza."
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            if (mLog != null)
                mLog!!.log(msg)
            return
        }
        val target: Target? = System.getCurrentTarget()
        val sb = StringBuilder()
        sb.append("cSploit · Trazar ruta\nObjetivo: ")
            .append(
                if (target == null) "?"
                else target.getCommandLineRepresentation()
            )
            .append("\nModo: ").append(modeLabel())
            .append("\n\nSALTO\tIP / HOST\tTIEMPO\n")
        for (row in mHops)
            sb.append(row.hop).append('\t').append(row.address)
                .append(" (").append(row.detail).append(")\t")
                .append(row.time).append('\n')
        val share = Intent(Intent.ACTION_SEND)
        share.setType("text/plain")
        share.putExtra(Intent.EXTRA_SUBJECT, "Trazar ruta cSploit")
        share.putExtra(Intent.EXTRA_TEXT, sb.toString())
        try {
            startActivity(
                Intent.createChooser(
                    share,
                    "Exportar resultados"
                )
            )
            if (mLog != null)
                mLog!!.log(
                    "Resultados exportados (" + mHops.size
                        + " saltos)."
                )
        } catch (e: ActivityNotFoundException) {
            AppLog.error("Sin aplicación para exportar", e)
            Toast.makeText(
                this, "Sin aplicación para compartir el " +
                    "informe.", Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun showTraceMenu() {
        val items = arrayOf(
            "Resolver nombres: " + (if (resolveNames) "activado"
                else "desactivado"),
            "Exportar resultados",
            if (mRunning) "Detener traza" else "Iniciar traza"
        )
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("Trazar ruta")
            .setItems(items) { dialog, which ->
                if (which == 0) {
                    resolveNames = !resolveNames
                    if (mLog != null)
                        mLog!!.log(
                            "Resolver nombres: "
                                + (if (resolveNames) "activado"
                                    else "desactivado") + "."
                        )
                } else if (which == 1) {
                    exportResults()
                } else if (mRunning) {
                    stopTrace()
                } else {
                    startTrace()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun startTrace() {
        if (mRunning)
            return
        val target: Target? = System.getCurrentTarget()
        if (target == null) {
            val msg = "No hay objetivo seleccionado: vuelve a " +
                "Dispositivos y elige uno antes de trazar."
            setStatus(msg)
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            return
        }
        mHasRun = true
        setStartedUi()
        if (mLog != null) {
            mLog!!.clear()
            mLog!!.log(
                "Trazar ruta a "
                    + target.getCommandLineRepresentation()
                    + " · modo " + modeLabel()
            )
        }
        AppLog.log(
            "TRAZA", "Trazar ruta iniciado contra "
                + target.getCommandLineRepresentation()
                + " · modo " + modeLabel()
        )

        if (daemonNmapAvailable()) {
            try {
                mProcess = System.getTools().nmap.trace(
                    target,
                    resolveNames, mTraceReceiver
                )
                setStatus(
                    "Trazando ruta a "
                        + target.getCommandLineRepresentation()
                        + " con nmap (root/daemon)…"
                )
                return
            } catch (e: ChildManager.ChildNotStartedException) {
                val msg = "El daemon no pudo iniciar nmap; se " +
                    "continúa con ICMP/TTL sin root."
                AppLog.error("Trazar ruta: " + msg, e)
                if (mLog != null)
                    mLog!!.log(msg)
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            }
        }
        startPingTrace(target)
    }

    private fun startPingTrace(target: Target) {
        val host = target.getCommandLineRepresentation()
        val trace = PingTraceroute()
        mPingTrace = trace
        setStatus(
            "Trazando ruta a " + host + " sin root (ICMP "
                + "con TTL 1…" + PingTraceroute.MAX_HOPS
                + ")… Pulsa detener para cancelar."
        )
        Thread(object : Runnable {
            override fun run() {
                val result = trace.trace(
                    host, 1,
                    object : PingTraceroute.Listener {
                        override fun onHop(hop: PingTraceroute.Hop?) {
                            val hop = hop!!
                            val address = if (hop.address != null)
                                hop.address
                            else
                                "* * * (" +
                                    (if (hop.note == null)
                                        "sin respuesta"
                                    else
                                        hop.note) + ")"
                            val time = if (hop.rttMs >= 0)
                                String.format(
                                    Locale.ROOT,
                                    "%.1f ms", hop.rttMs
                                )
                            else
                                "—"
                            addHop(hop.ttl, address, time)
                            if (mLog != null)
                                mLog!!.log(
                                    "Salto " + hop.ttl
                                        + ": " + address
                                        + " · " + time
                                        + (if (hop.reached)
                                        " · destino alcanzado"
                                    else
                                        "")
                                )
                            setStatus(
                                "Trazando ruta a " + host
                                    + ": salto " + hop.ttl + "/"
                                    + PingTraceroute.MAX_HOPS
                                    + (if (hop.reached)
                                    " · destino alcanzado."
                                else
                                    "…")
                            )
                        }
                    }
                )
                mPingTrace = null
                val summary: String
                if (result.error != null) {
                    summary = "No se pudo trazar la ruta a " + host +
                        ": " + result.error + "."
                    AppLog.error("Trazar ruta: " + summary)
                } else if (result.cancelled || mUserCancelled) {
                    summary = "Traza cancelada en el salto " +
                        result.hops + " hacia " + host + "."
                    AppLog.log("TRAZA", summary)
                } else if (result.reached) {
                    summary = "Ruta completa a " + host + ": " +
                        result.hops + " salto(s), destino " +
                        "alcanzado."
                    AppLog.result(summary)
                } else {
                    summary = "Traza terminada sin alcanzar " + host +
                        " en " + result.hops + " saltos. Los " +
                        "saltos «sin respuesta» filtran ICMP " +
                        "(habitual sin root); no significa " +
                        "que el destino esté caído."
                    AppLog.result(summary)
                }
                if (mLog != null)
                    mLog!!.log(summary)
                setStoppedState(summary)
            }
        }, "ping-traceroute").start()
    }

    private fun stopTrace() {
        mUserCancelled = true
        val trace = mPingTrace
        if (trace != null)
            trace.cancel()
        if (mProcess != null) {
            mProcess!!.kill()
            mProcess = null
        }
        if (mLog != null)
            mLog!!.log("Detención pedida por el usuario…")
        if (trace == null)
            setStoppedState(
                "Traza detenida. Los saltos ya " +
                    "recibidos quedan en la lista."
            )
        else
            setStatus("Deteniendo la traza…")
    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs =
            getSharedPreferences("THEME", 0)
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        super.onCreate(savedInstanceState)

        mTraceImageButton =
            findViewById<ImageButton>(R.id.traceToggleButton)
        mToggleLabel = findViewById<TextView>(R.id.traceToggleLabel)
        mTraceProgress =
            findViewById<ProgressBar>(R.id.traceActivity)
        mStatus = findViewById<TextView>(R.id.traceStatus)
        mPercent = findViewById<TextView>(R.id.tracePercent)
        mEmpty = findViewById<TextView>(R.id.traceEmpty)
        mRows = findViewById<LinearLayout>(R.id.traceRows)
        mMap = findViewById<TraceRouteMapView>(R.id.traceMap)
        mLatency = findViewById<TraceLatencyView>(R.id.traceLatency)
        mLatencyAverage = findViewById<TextView>(
            R.id.traceLatencyAverage
        )
        mLog = LiveLog(this)
        BottomNav.setup(
            this, findViewById<View>(R.id.traceRoot),
            BottomNav.TOOLS, null
        )
        findViewById<View>(R.id.traceBack).setOnClickListener { onBackPressed() }
        findViewById<View>(R.id.traceMenu).setOnClickListener { showTraceMenu() }
        findViewById<View>(R.id.traceExport).setOnClickListener {
            exportResults()
        }

        refreshDesignStats()
        val toggleContainer = findViewById<View>(
            R.id.traceToggleContainer
        )
        if (toggleContainer != null)
            toggleContainer.setOnClickListener(
                object : View.OnClickListener {
                    override fun onClick(v: View) {
                        if (mRunning)
                            stopTrace()
                        else
                            startTrace()
                    }
                }
            )

        mTraceImageButton!!.setOnClickListener(object : View.OnClickListener {
            override fun onClick(v: View) {
                if (mRunning)
                    stopTrace()
                else
                    startTrace()
            }
        })

        rebuildRows()
        showIdleStatus()
        refreshEmpty()
        if (mLog != null)
            mLog!!.log("Listo. Modo: " + modeLabel() + ".")
    }

    protected override fun onResume() {
        super.onResume()
        if (!mRunning && !mHasRun)
            showIdleStatus()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        val inflater: MenuInflater = getMenuInflater()
        inflater.inflate(R.menu.traceroute, menu)
        return super.onCreateOptionsMenu(menu)
    }

    override fun onPrepareOptionsMenu(menu: Menu): Boolean {
        val item = menu.findItem(R.id.resolve_names)
        if (item != null)
            item.setChecked(resolveNames)
        return super.onPrepareOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.getItemId()) {
            R.id.resolve_names -> {
                resolveNames = !item.isChecked()
                item.setChecked(resolveNames)
                if (mLog != null)
                    mLog!!.log(
                        "Resolver nombres: "
                            + (if (resolveNames) "activado"
                                else "desactivado") + "."
                    )
                return true
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }

    protected override fun onDestroy() {
        val trace = mPingTrace
        if (trace != null)
            trace.cancel()
        if (mProcess != null) {
            mProcess!!.kill()
            mProcess = null
        }
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (mRunning)
            stopTrace()
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    /** Receptor del traceroute nmap del daemon (modo root). */
    private inner class Receiver : NMap.TraceReceiver() {

        override fun onStart(commandLine: String?) {
            super.onStart(commandLine)
            if (mLog != null)
                mLog!!.log(
                    "nmap en marcha (root/daemon): los " +
                        "saltos aparecerán en vivo."
                )
        }

        override fun onEnd(exitCode: Int) {
            super.onEnd(exitCode)
            runOnUiThread(object : Runnable {
                override fun run() {
                    mProcess = null
                    if (mUserCancelled) {
                        setStoppedState(
                            "Traza nmap detenida. Los " +
                                "saltos ya recibidos quedan en " +
                                "la lista."
                        )
                        return
                    }
                    if (exitCode == 0) {
                        val summary = "Ruta trazada con nmap: " +
                            mHops.size + " salto(s)."
                        AppLog.result(summary)
                        if (mLog != null)
                            mLog!!.log(summary)
                        setStoppedState(summary)
                    } else {
                        val msg = "nmap terminó con código " +
                            exitCode + "; se reintenta sin " +
                            "root con ICMP/TTL."
                        AppLog.error("Trazar ruta: " + msg)
                        if (mLog != null)
                            mLog!!.log(msg)
                        val target: Target? = System.getCurrentTarget()
                        if (target != null)
                            startPingTrace(target)
                        else
                            setStoppedState(msg)
                    }
                }
            })
        }

        override fun onDeath(signal: Int) {
            super.onDeath(signal)
            runOnUiThread(object : Runnable {
                override fun run() {
                    mProcess = null
                    if (mUserCancelled) {
                        setStoppedState("Traza nmap detenida.")
                        return
                    }
                    val msg = "El proceso nmap murió por la " +
                        "señal " + signal + "; se reintenta " +
                        "sin root con ICMP/TTL."
                    AppLog.error("Trazar ruta: " + msg)
                    if (mLog != null)
                        mLog!!.log(msg)
                    val target: Target? = System.getCurrentTarget()
                    if (target != null)
                        startPingTrace(target)
                    else
                        setStoppedState(msg)
                }
            })
        }

        private fun formatTime(usec: Long): String {
            if (usec <= 0)
                return "—"
            val ms = usec / 1000.0
            if (ms >= 1000)
                return String.format(
                    Locale.ROOT, "%.2f s",
                    ms / 1000.0
                )
            return String.format(Locale.ROOT, "%.1f ms", ms)
        }

        override fun onHop(
            hop: Int, usec: Long,
            address: String?, name: String?
        ) {
            var addr: String? = if (name != null && !name.isEmpty())
                name + " [" + address + "]" else address
            if (usec <= 0)
                addr = addr + getString(R.string.untraced_hops)
            addHop(hop, addr, formatTime(usec))
            if (mLog != null)
                mLog!!.log(
                    "Salto " + hop + ": " + addr + " · " +
                        formatTime(usec)
                )
        }
    }
}
