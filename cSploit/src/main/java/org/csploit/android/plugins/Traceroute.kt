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
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color as ComposeColor
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R
import org.csploit.android.core.AppLog
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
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
    Plugin.NO_LAYOUT,
    R.drawable.ic_hex_traceroute
) {

    override fun hasComposeContent(): Boolean = true

    /** Fila Salto | Dirección | Tiempo. */
    internal class HopRow(
        @JvmField val hop: Int,
        @JvmField var address: String?,
        detail: String?,
        @JvmField val time: String?,
        @JvmField val rttMs: Float
    ) {
        var detail: String? by mutableStateOf(detail)
    }

    private val mTraceImageButton =
        ComposeImageState(R.drawable.ic_hex_traceroute)
    private val mToggleLabel =
        ComposeTextState("INICIAR TRAZA")
    private val mTraceProgress = ComposeProgressState().apply {
        visibility = View.INVISIBLE
        max = PingTraceroute.MAX_HOPS
    }
    private val mStatus = ComposeTextState()
    private val mPercent = ComposeTextState()
    private val mEmpty = ComposeTextState()
    private var mLog: ComposeLiveLog? = null
    private val mHeaderSubtitle =
        ComposeTextState("Local → destino")
    private val mTargetName = ComposeTextState("Destino")
    private val mTargetAddress = ComposeTextState("—")
    private val mTargetDetail =
        ComposeTextState("Destino · ICMP")
    private val mStatState = ComposeTextState("● Listo")
    private val mStatHops = ComposeTextState("0")
    private val mStatTime = ComposeTextState("—")
    private val mStatProtocol = ComposeTextState("ICMP")
    private val mStatTtl = ComposeTextState("30")

    private var mRunning: Boolean by mutableStateOf(false)

    @Volatile
    private var mUserCancelled: Boolean = false

    private val mHops = mutableStateListOf<HopRow>()
    private val mMap = ComposeTraceMapState()
    private val mLatency = ComposeLatencyState()
    private val mLatencyAverage = ComposeTextState("Ø —")
    private var mExpanded: Boolean by mutableStateOf(false)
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
        mStatState.setText(text)
    }

    private fun setStatus(text: String?) {
        runOnUiThread(object : Runnable {
            override fun run() {
                mStatus.setText(text)
                refreshEmpty()
            }
        })
    }

    private fun refreshEmpty() {
        if (!mHops.isEmpty()) {
            mEmpty.visibility = View.GONE
            return
        }
        mEmpty.visibility = View.VISIBLE
        mEmpty.setText(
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
                mTraceProgress.visibility = View.VISIBLE
                mTraceProgress.progress = 0
                mPercent.setText("0/" + PingTraceroute.MAX_HOPS)
                mTraceImageButton.setImageResource(
                    R.drawable.ic_hex_stop
                )
                mToggleLabel.setText("DETENER")
                setStatState("● Trazando")
                refreshEmpty()
            }
        })
    }

    private fun setStoppedState(finalStatus: String?) {
        mRunning = false
        runOnUiThread(object : Runnable {
            override fun run() {
                mTraceProgress.visibility = View.INVISIBLE
                mTraceImageButton.setImageResource(
                    R.drawable.ic_hex_play
                )
                mToggleLabel.setText("INICIAR TRAZA")
                setStatState(if (mHops.isEmpty()) "● Listo" else "● Resuelto")
                refreshDesignStats()
                if (finalStatus != null)
                    mStatus.setText(finalStatus)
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
                mTraceProgress.progress = hop
                mPercent.setText(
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

    /**
     * Las filas las deriva Compose de mHops/mExpanded/
     * mRunning (4 visibles y «N saltos más» expandible);
     * esta llamada conserva el punto de refresco clasico.
     */
    private fun rebuildRows() {
    }

    private fun refreshDesignStats() {
        mStatHops.setText(mHops.size.toString())
        mStatTtl.setText(
            if (mHops.isEmpty())
                PingTraceroute.MAX_HOPS.toString()
            else
                mHops.get(mHops.size - 1).hop.toString()
        )
        mStatProtocol.setText(
            if (daemonNmapAvailable()) "nmap" else "ICMP"
        )
        if (mStartedAt == 0L || mHops.isEmpty()) {
            mStatTime.setText("—")
        } else {
            val elapsed =
                android.os.SystemClock.elapsedRealtime() -
                    mStartedAt
            mStatTime.setText(
                if (elapsed < 1000L) elapsed.toString() + " ms"
                else String.format(
                    Locale.ROOT, "%.1f s",
                    elapsed / 1000f
                )
            )
        }
        mMap.setHopCount(mHops.size)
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
        mLatency.setValues(values)
        mLatencyAverage.setText(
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
        mHeaderSubtitle.setText(local + " → " + host)
        mTargetName.setText(
            if (target == null) "Sin destino"
            else target.toString()
        )
        mTargetAddress.setText(host)
        mTargetDetail.setText(
            "Destino · " + host + " · " +
                (if (daemonNmapAvailable()) "nmap" else "ICMP")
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

        mLog = ComposeLiveLog(this)
        refreshDesignStats()
        rebuildRows()
        showIdleStatus()
        refreshEmpty()
        if (mLog != null)
            mLog!!.log("Listo. Modo: " + modeLabel() + ".")
    }

    private fun onToggleTrace() {
        if (mRunning) stopTrace() else startTrace()
    }

    protected override fun onResume() {
        super.onResume()
        if (!mRunning && !mHasRun)
            showIdleStatus()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Menu por codigo (sin XML), mismo id/titulo clasico.
        menu.add(
            Menu.NONE, R.id.resolve_names, Menu.NONE,
            R.string.menu_resolve_names
        ).setCheckable(true).setChecked(resolveNames)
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


    /** Pantalla Compose pura (diseno 04, sin layout XML). */
    @Composable
    override fun ComposeContent() {
        PluginScreen(this) {
            PluginHeader(
                title = "Trazar ruta",
                subtitle = mHeaderSubtitle.displayText(),
                onBack = { onBackPressed() },
                rightText = "⋮",
                rightDescription = "Opciones de traza",
                onRight = { showTraceMenu() }
            )
            Spacer(Modifier.height(10.dp))
            PluginCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PluginIconBox(R.drawable.ic_hex_globe)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        StateText(
                            mTargetName, fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1
                        )
                        StateText(
                            mTargetAddress,
                            color = ComposeColor(0xFFD7E8DA),
                            fontSize = 15.sp, maxLines = 1
                        )
                        StateText(
                            mTargetDetail,
                            color = PluginColors.Muted,
                            fontSize = 13.sp, maxLines = 1
                        )
                        Spacer(Modifier.height(7.dp))
                        StateChip(mStatState)
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(PluginColors.CardMid)
                    .border(
                        1.dp, PluginColors.Border,
                        RoundedCornerShape(16.dp)
                    )
            ) {
                TraceMapCanvas(
                    mMap,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(190.dp)
                )
            }
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth()) {
                TraceStat(
                    "Saltos", mStatHops, Modifier.weight(1f)
                )
                TraceStat(
                    "Tiempo total", mStatTime,
                    Modifier.weight(1f)
                )
                TraceStat(
                    "Protocolo", mStatProtocol,
                    Modifier.weight(1f)
                )
                TraceStat(
                    "TTL", mStatTtl, Modifier.weight(1f)
                )
            }
            Spacer(Modifier.height(12.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(
                        androidx.compose.ui.graphics.Brush
                            .horizontalGradient(
                                listOf(
                                    PluginColors.PhosphorBright,
                                    PluginColors.PhosphorEnd
                                )
                            )
                    )
                    .clickable { onToggleTrace() },
                contentAlignment = Alignment.Center
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Image(
                        painter = painterResource(
                            mTraceImageButton.imageRes
                                ?: R.drawable.ic_hex_traceroute
                        ),
                        contentDescription = null,
                        modifier = Modifier
                            .size(40.dp)
                            .padding(6.dp),
                        colorFilter = ColorFilter.tint(
                            PluginColors.OnPhosphor
                        )
                    )
                    StateText(
                        mToggleLabel,
                        color = PluginColors.OnPhosphor,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
            Spacer(Modifier.height(9.dp))
            OutlineButton(
                text = "Exportar",
                onClick = { exportResults() },
                modifier = Modifier.fillMaxWidth(),
                height = 50.dp
            )
            Spacer(Modifier.height(8.dp))
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(Modifier.weight(1f)) {
                    PluginProgress(mTraceProgress)
                }
                Spacer(Modifier.width(8.dp))
                StateText(
                    mPercent,
                    color = PluginColors.Phosphor,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(Modifier.height(12.dp))
            PluginCard {
                Row(Modifier.fillMaxWidth()) {
                    Text(
                        "SALTO",
                        color = PluginColors.Phosphor,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.width(58.dp)
                    )
                    Text(
                        "IP / HOST",
                        color = PluginColors.Phosphor,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        "TIEMPO",
                        color = PluginColors.Phosphor,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        textAlign = TextAlign.End,
                        modifier = Modifier.width(86.dp)
                    )
                }
                if (mHops.isEmpty()) {
                    Spacer(Modifier.height(14.dp))
                    StateText(
                        mEmpty,
                        color = PluginColors.Muted,
                        fontSize = 13.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                val visible = if (mExpanded || mRunning)
                    mHops.size else minOf(4, mHops.size)
                for (i in 0 until visible) {
                    val item = mHops[i]
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .padding(vertical = 5.dp),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(38.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(PluginColors.IconBg)
                                .border(
                                    1.dp, PluginColors.Phosphor,
                                    RoundedCornerShape(12.dp)
                                ),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                item.hop.toString(),
                                color = ComposeColor(0xFFD9FFE2),
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                item.address ?: "",
                                color = ComposeColor.White,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1
                            )
                            Text(
                                item.detail ?: "",
                                color = PluginColors.Muted,
                                fontSize = 13.sp,
                                maxLines = 1
                            )
                        }
                        Text(
                            item.time ?: "",
                            color = ComposeColor.White,
                            fontSize = 14.sp,
                            fontFamily = FontFamily.Monospace,
                            textAlign = TextAlign.End,
                            modifier = Modifier.width(86.dp)
                        )
                    }
                }
                if (!mExpanded && !mRunning && mHops.size > 4) {
                    val hidden = mHops.size - 4
                    Text(
                        "5–" + mHops.size + "   •••   " +
                            hidden + " salto(s) más   ⌄",
                        color = PluginColors.Muted,
                        fontSize = 14.sp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                mExpanded = true
                                rebuildRows()
                            }
                            .padding(
                                horizontal = 12.dp,
                                vertical = 14.dp
                            )
                    )
                }
                Spacer(Modifier.height(12.dp))
                LatencyCanvas(
                    mLatency,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(78.dp)
                )
                Spacer(Modifier.height(5.dp))
                Row(Modifier.fillMaxWidth()) {
                    Text(
                        "Latencia por salto (ms)",
                        color = PluginColors.Muted,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f)
                    )
                    StateText(
                        mLatencyAverage,
                        color = PluginColors.Muted,
                        fontSize = 12.sp
                    )
                }
                Spacer(Modifier.height(9.dp))
                StateText(
                    mStatus,
                    color = ComposeColor(0xFFD7E8DA),
                    fontSize = 13.sp
                )
            }
            Spacer(Modifier.height(10.dp))
            LiveLogPanel(mLog)
        }
    }

    @Composable
    private fun TraceStat(
        label: String,
        value: ComposeTextState,
        modifier: Modifier = Modifier
    ) {
        Column(modifier) {
            Text(
                label, color = PluginColors.Muted,
                fontSize = 13.sp
            )
            StateText(
                value, fontSize = 18.sp,
                fontWeight = FontWeight.Bold, maxLines = 1
            )
        }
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
