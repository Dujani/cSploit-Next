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
import android.content.SharedPreferences
import android.net.Uri
import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color as ComposeColor
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.AppLog
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.dialogs.ConfirmDialog
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.gui.dialogs.InputDialog
import org.csploit.android.net.DeviceState
import org.csploit.android.net.KnownServices
import org.csploit.android.net.Network
import org.csploit.android.net.ServiceProbe
import org.csploit.android.net.Target
import org.csploit.android.net.TcpConnectScanner
import org.csploit.android.tools.NMap
import java.net.UnknownHostException
import java.util.ArrayList
import java.util.Collections
import java.util.Comparator
import java.util.HashMap
import java.util.HashSet
import java.util.Locale

/**
 * Escáner de puertos que funciona en los tres modos:
 *
 * <ul>
 *   <li>Root/daemon activo y handler nmap disponible: nmap SYN
 *   del core, como siempre (con parámetros personalizados si el
 *   usuario los activó).</li>
 *   <li>Normal o solo Shizuku: escaneo TCP connect propio
 *   ({@link TcpConnectScanner}) sobre los puertos comunes o los
 *   elegidos, con progreso real y cancelación. Shizuku (shell)
 *   no da red cruda ni su lista blanca permite lanzar nmap, así
 *   que no se finge un SYN: se dice en pantalla y se escanea en
 *   connect, que no necesita privilegios.</li>
 *   <li>Si el daemon falla al arrancar nmap («cannot start
 *   commands»), no queda pantalla vacía ni error en inglés: se
 *   registra en español en el registro de actividad y se cae al
 *   TCP connect propio.</li>
 * </ul>
 *
 * La pantalla nunca está vacía: estado con objetivo, modo y
 * puertos a probar desde que se abre, progreso determinado y
 * texto de «sin resultados todavía» hasta que haya puertos.
 */
open class PortScanner : Plugin(
    R.string.port_scanner, R.string.port_scanner_desc,
    arrayOf(Target.Type.ENDPOINT, Target.Type.REMOTE),
    Plugin.NO_LAYOUT, R.drawable.ic_hex_port_scanner
) {

    override fun hasComposeContent(): Boolean = true

    private val mTextDoc = ComposeTextState(
        "Parámetros personalizados de nmap (solo con " +
            "root/daemon). Sin root se aplica solo la lista " +
            "-p si la escribes. Doc: " +
            "https://nmap.org/book/man.html"
    ).apply { visibility = View.GONE }
    private val mTextParameters = ComposeEditState().apply {
        visibility = View.GONE
        hint = "-sS -P0 --privileged --send-ip --system-dns"
    }
    private val mStatus = ComposeTextState()
    private val mPercent = ComposeTextState()
    private val mToggleLabel =
        ComposeTextState("INICIAR ESCANEO")
    private var mLog: ComposeLiveLog? = null
    private val mEmpty = ComposeTextState()
    private val mScanEnabled =
        ComposeTextState().apply { isEnabled = true }
    private val mPauseButton =
        ComposeImageState(R.drawable.ic_hex_stop).apply {
            visibility = View.INVISIBLE
        }
    private val mTargetName = ComposeTextState()
    private val mTargetIp = ComposeTextState()
    private val mMode = ComposeTextState()
    private val mRange = ComposeTextState()
    private val mTime = ComposeTextState()
    private val mThreads = ComposeTextState()
    private val mSummary = ComposeTextState()
    private val mLastResult = ComposeTextState()
    private var mScanStartedAt: Long = 0
    private val mScanProgress = ComposeProgressState()
    private var mRunning: Boolean by mutableStateOf(false)
    private val mPortList = mutableStateListOf<PortRow>()
    private val mServiceRows =
        mutableStateListOf<ServiceRow>()
    private val mRadar = ComposeRadarState()
    private val mSummaryBars = ComposeSparkState()
    private val mHeaderSubtitle = ComposeTextState()
    private val mOnlineChip =
        ComposeTextState("● Sin confirmar")
    private var mDiscoverMode: Boolean by
        mutableStateOf(false)
    private var mServiceFilter: String by
        mutableStateOf("Todos")
    private var mFiltersVisible: Boolean by
        mutableStateOf(true)
    private val mDiscoverServicesCount =
        ComposeTextState("☰ 0")
    private val mDiscoverDevicesCount =
        ComposeTextState("▦ 0")
    private val mDiscoverPortsCount =
        ComposeTextState("◎ 0")
    private val mDiscoverSpark = ComposeSparkState()
    private var mLastMilestone: Int = 0

    /** Fila Puerto | Servicio | Estado | Detalle (diseño 03). */
    internal class PortRow(
        @JvmField val port: Int,
        @JvmField val protocol: String,
        service: String,
        banner: String?,
        state: String
    ) {
        var service: String by mutableStateOf(service)
        var banner: String? by mutableStateOf(banner)
        var state: String by mutableStateOf(state)
        constructor(
            port: Int, protocol: String, service: String,
            banner: String?
        ) : this(port, protocol, service, banner, "ABIERTO")
    }

    private var mScanReceiver: Receiver? = null
    private var mCustomPorts: String? = null
    private var mMenu: Menu? = null
    private var mPreferences: SharedPreferences? = null
    private val urlFormats: MutableMap<Int, String> = HashMap()
    private var mShowCustomParameters: Boolean = false
    private var mPresetPortsApplied: Boolean = false
    @Volatile
    private var mConnectScanner: TcpConnectScanner? = null
    @Volatile
    private var mUserCancelled: Boolean = false
    private var mHasRun: Boolean = false

    init {
        urlFormats.put(80, "http://%s/")
        urlFormats.put(443, "https://%s/")
        urlFormats.put(21, "ftp://%s")
        urlFormats.put(22, "ssh://%s")
        urlFormats.put(23, "telnet://%s/")
        urlFormats.put(0, "telnet://%s:%d/") // default
    }

    // ----------------------------------------------------------------
    // Modo y textos de estado (siempre en español, nunca vacío)
    // ----------------------------------------------------------------

    /** true si el daemon root puede lanzar nmap ahora mismo. */
    private fun daemonNmapAvailable(): Boolean {
        try {
            return PrivilegeProvider.isRootActive() &&
                System.getTools() != null &&
                System.getTools().nmap.isEnabled()
        } catch (e: Exception) {
            return false
        }
    }

    private fun modeLabel(): String {
        if (daemonNmapAvailable())
            return "nmap SYN con root/daemon"
        if (PrivilegeProvider.isShizukuActive())
            return "TCP connect propio (Shizuku activo, pero sin red " +
                "cruda ni permiso para lanzar nmap: no hace falta " +
                "para este escaneo)"
        return "TCP connect propio, sin root"
    }

    private fun portsToScan(): List<Int> {
        if (mCustomPorts != null) {
            try {
                return TcpConnectScanner.parsePorts(mCustomPorts)
            } catch (e: IllegalArgumentException) {
                // Ya validado al elegirlos; si algo cambió, comunes.
                Logger.warning(
                    "puertos personalizados inválidos: " +
                        e.message
                )
            }
        }
        if (mShowCustomParameters) {
            // Sin daemon solo se aplica la lista -p de los parámetros
            // personalizados; el resto de banderas de nmap se ignora
            // y se avisa en el estado al arrancar.
            val fromParams = portsFromCustomParameters(
                mTextParameters.text.toString()
            )
            if (fromParams != null)
                return fromParams
        }
        return TcpConnectScanner.topPorts()
    }

    private fun setStatus(text: String?) {
        runOnUiThread(object : Runnable {
            override fun run() {
                mStatus.setText(text)
                refreshEmptyText()
            }
        })
    }

    private fun refreshEmptyText() {
        if (!mPortList.isEmpty()) {
            mEmpty.visibility = View.GONE
            return
        }
        mEmpty.visibility = View.VISIBLE
        if (mDiscoverMode) {
            mEmpty.setText(
                if (mRunning)
                    "Descubriendo servicios… aún no se ha confirmado " +
                        "ninguno activo."
                else if (!"Todos".equals(mServiceFilter))
                    "Sin servicios " + mServiceFilter +
                        " activos confirmados en la red local."
                else
                    "Sin servicios activos confirmados todavía. Pulsa " +
                        "DESCUBRIR SERVICIOS; se prueban los puertos de " +
                        "servicio del objetivo y se listan los ya " +
                        "conocidos de la red local."
            )
            return
        }
        mEmpty.setText(
            if (mRunning)
                "Escaneando… aún no se ha confirmado ningún puerto " +
                    "abierto."
            else
                "Sin puertos abiertos confirmados todavía. Pulsa " +
                    "el botón de inicio para escanear; puedes elegir " +
                    "puertos concretos en el menú."
        )
    }

    private fun plannedPortCount(): Int {
        return if (daemonNmapAvailable() && mCustomPorts == null &&
            !mShowCustomParameters
        )
            1000 else portsToScan().size
    }

    private fun rangeLabel(): String {
        if (mPresetPortsApplied)
            return "Servicios (" + portsToScan().size + " puertos)"
        if (mCustomPorts != null)
            return "TCP " + mCustomPorts
        if (daemonNmapAvailable() && !mShowCustomParameters)
            return "TCP 1-1000 (nmap)"
        return "TCP comunes (" + portsToScan().size + ")"
    }

    /** Rellena héroe, Rango/Tiempo/Hilos y resumen (imagen 01/04). */
    private fun refreshHeader() {
        runOnUiThread(object : Runnable {
            override fun run() {
                val target: Target? = System.getCurrentTarget()
                val host: String? = if (target == null) "Sin objetivo"
                    else target.getCommandLineRepresentation()
                val name = if (target == null) "Sin objetivo"
                    else target.toString()
                if (mDiscoverMode) {
                    val network: Network? = System.getNetwork()
                    val ssid: String? = if (network == null) ""
                        else network.getSSID()
                    val cidr: String? = if (network == null) ""
                        else network.getNetworkRepresentation()
                    val connected = network != null &&
                        network.getLocalAddress() != null
                                            mTargetName.setText(
                            if (ssid == null || ssid.isEmpty())
                                "Mi red local" else ssid
                        )
                                            mTargetIp.setText(
                            if (cidr == null || cidr.isEmpty())
                                host else cidr
                        )
                                            mHeaderSubtitle.setText(
                            "Mi red local" +
                                (if (cidr == null || cidr.isEmpty())
                                    "" else " • " + cidr)
                        )
                                            mOnlineChip.setText(
                            if (connected)
                                "Conectado" else "Sin conexión"
                        )
                                            mMode.setText(
                            "Objetivo del descubrimiento: " + name +
                                " (" + host + ") · " + modeLabel() +
                                ". La lista reúne los servicios activos ya " +
                                "conocidos en la red local."
                        )
                } else {
                                            mTargetName.setText(name)
                                            mTargetIp.setText(host)
                                            mHeaderSubtitle.setText(name + " • " + host)
                    if (mOnlineChip != null) {
                        var open = 0
                        for (row in mPortList)
                            if ("ABIERTO".equals(row.state)) open++
                        mOnlineChip.setText(
                            if (mRunning) "● Escaneando"
                            else if (open > 0) "● En línea"
                            else "● Sin confirmar"
                        )
                    }
                                            mMode.setText("Modo: " + modeLabel())
                    run {
                        var open = 0
                        for (row in mPortList)
                            if ("ABIERTO".equals(row.state)) open++
                        mRadar.setBlips(open)
                        mRadar.setRunning(mRunning)
                    }
                }
                mRange.setText(rangeLabel())
                mThreads.setText(
                        CONNECT_PARALLELISM.toString()
                    )
                if (mTime != null && !mRunning) {
                    val count = plannedPortCount()
                    val estimateSec = Math.max(
                        1L,
                        Math.ceil(
                            count.toDouble() /
                                CONNECT_PARALLELISM *
                                CONNECT_TIMEOUT_MS / 1000.0
                        ).toLong() + 1
                    )
        mTime.setText("~" + estimateSec + " s")
                }
                refreshSummary()
                refreshLastResult()
            }
        })
    }

    private fun refreshSummary() {
        if (mDiscoverMode) {
            val all = collectServices()
            val devices: MutableSet<String?> = HashSet()
            val ports: MutableSet<Int> = HashSet()
            for (row in all) {
                devices.add(row.address)
                ports.add(row.port)
            }
                            mDiscoverServicesCount.setText("☰ " + all.size)
                            mDiscoverDevicesCount.setText(
                    "▦ " + devices.size
                )
                            mDiscoverPortsCount.setText("◎ " + ports.size)
                            mSummary.setText(all.size.toString() + " servicios activos")
            run {
                val categories =
                    arrayOf("HTTP", "SSH", "FTP", "SMB", "DNS")
                val values = ArrayList<Float>()
                for (category in categories) {
                    var count = 0
                    for (row in all)
                        if (matchesFilter(row, category)) count++
                    values.add(count.toFloat())
                }
                mDiscoverSpark.setBars(false)
                mDiscoverSpark.setValues(values)
            }
            return
        }
        var open = 0
        var closed = 0
        var filtered = 0
        val bars = ArrayList<Float>()
        for (row in mPortList) {
            if ("ABIERTO".equals(row.state)) {
                open++
                bars.add(3f)
            } else if ("CERRADO".equals(row.state)) {
                closed++
                bars.add(1f)
            } else if ("FILTRADO".equals(row.state)) {
                filtered++
                bars.add(2f)
            }
        }
        mSummary.setText(
            "● " + open + " abiertos    ● " + closed +
                " cerrados\n● " + filtered + " filtrados"
        )
        if (mSummaryBars != null) {
            mSummaryBars.setBars(true)
            mSummaryBars.setValues(bars)
        }
    }

    private fun refreshLastResult() {
        if (mPreferences == null)
            return
        val whenAt = mPreferences!!.getLong(
            "PortScanner.Prefs.LastScanAt", 0
        )
        val detail: String? = mPreferences!!.getString(
            "PortScanner.Prefs.LastScanDetail", null
        )
        if (whenAt <= 0 || detail == null) {
            mLastResult.setText(
                "Sin escaneos completados todavía " +
                    "en esta pantalla."
            )
            return
        }
        val minutes = Math.max(
            0L,
            (java.lang.System.currentTimeMillis() - whenAt) / 60000
        )
        val ago = if (minutes < 1) "ahora mismo"
            else if (minutes < 60) "hace " + minutes + " min"
            else "hace " + (minutes / 60) + " h"
        mLastResult.setText(
            "Escaneo completado " + ago + " · " + detail
        )
    }

    private fun showIdleStatus() {
        refreshHeader()
        setStatus(
            if (mDiscoverMode) "Listo para descubrir servicios"
            else "Listo para escanear"
        )
        runOnUiThread(object : Runnable {
            override fun run() {
                mPercent.setText(
                        "Puertos: 0 / " + plannedPortCount()
                    )
                mScanProgress.progress = 0
            }
        })
    }

    // ----------------------------------------------------------------
    // Arranque / parada
    // ----------------------------------------------------------------

    private fun setStoppedState(finalStatus: String?) {
        mRunning = false
        runOnUiThread(object : Runnable {
            override fun run() {
                mPauseButton.visibility = View.INVISIBLE
                mToggleLabel.setText(
                        if (mPresetPortsApplied)
                            "DESCUBRIR SERVICIOS" else "INICIAR ESCANEO"
                    )
                mRadar.setRunning(false)
                refreshHeader()
                renderRows()
                if (finalStatus != null)
        mStatus.setText(finalStatus)
                refreshEmptyText()
            }
        })
    }

    private fun setStartedUi() {
        mRunning = true
        mUserCancelled = false
        runOnUiThread(object : Runnable {
            override fun run() {
                mScanProgress.progress = 0
                mPauseButton.visibility = View.VISIBLE
                mPercent.setText(
                        "Puertos: 0 / " + plannedPortCount()
                    )
                mToggleLabel.setText(
                        if (mDiscoverMode)
                            "DETENER DESCUBRIMIENTO" else "DETENER ESCANEO"
                    )
                mRadar.setRunning(true)
                if (!mDiscoverMode)
        mOnlineChip.setText("● Escaneando")
                refreshEmptyText()
            }
        })
    }

    private fun startScan() {
        if (mRunning)
            return
        val target: Target? = System.getCurrentTarget()
        if (target == null) {
            val msg = "No hay objetivo seleccionado: vuelve a " +
                "Dispositivos y elige uno antes de escanear."
            AppLog.error("Escaneo de puertos sin objetivo")
            setStatus(msg)
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            return
        }
        mHasRun = true
        mLastMilestone = 0
        if (mLog != null) {
            mLog!!.clear()
            mLog!!.log(
                (if (mPresetPortsApplied) "Descubrir servicios"
                else "Escaneo de puertos") + " contra " +
                    target.getCommandLineRepresentation() +
                    " · modo " + modeLabel()
            )
        }
        mPortList.clear()
        renderRows()
        mScanStartedAt = java.lang.System.currentTimeMillis()
        refreshHeader()
        saveCustomParameters()
        setStartedUi()
        AppLog.log(
            "ESCANEO", "Escaneo de puertos iniciado contra " +
                target.getCommandLineRepresentation() +
                " · modo " + modeLabel()
        )

        if (daemonNmapAvailable()) {
            try {
                if (mShowCustomParameters) {
                    mProcess = System.getTools().nmap.customScan(
                        target,
                        mScanReceiver,
                        mTextParameters.text.toString()
                    )
                } else {
                    mProcess = System.getTools().nmap.synScan(
                        target,
                        mScanReceiver, mCustomPorts
                    )
                }
                setStatus("Escaneando… (nmap SYN, root/daemon)")
                return
            } catch (e: ChildManager.ChildNotStartedException) {
                // Antes esto era «cannot start commands» y pantalla
                // vacía. Ahora: motivo en español en el registro y
                // caída al TCP connect propio, que no necesita daemon.
                val msg = "El daemon no pudo iniciar nmap; se continúa " +
                    "con escaneo TCP connect propio, sin root."
                if (mLog != null)
                    mLog!!.log(msg)
                AppLog.error("Escaneo de puertos: " + msg, e)
                Logger.error(msg + " (" + e.message + ")")
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            }
        }
        startConnectScan(target)
    }

    private fun startConnectScan(target: Target) {
        val ports = portsToScan()
        val host: String? = target.getCommandLineRepresentation()
        val customIgnored = mShowCustomParameters &&
            mTextParameters.text.trim().isNotEmpty() &&
            portsFromCustomParameters(
                mTextParameters.text.toString()
            ) == null
        val scanner = TcpConnectScanner()
        mConnectScanner = scanner
        setStatus("Escaneando… 0%")
        if (customIgnored && mLog != null)
            mLog!!.log(
                "Los parámetros personalizados de nmap no se " +
                    "aplican sin root/daemon; se usan los puertos " +
                    "comunes."
            )
        Thread(object : Runnable {
            override fun run() {
                try {
                    val result = scanner.scan(
                        host,
                        ports, CONNECT_TIMEOUT_MS, CONNECT_PARALLELISM,
                        object : TcpConnectScanner.Listener {
                            override fun onOpen(port: Int) {
                                target.addOpenPort(
                                    port, Network.Protocol.TCP
                                )
                                runOnUiThread(object : Runnable {
                                    override fun run() {
                                        addPortEntry(port, "tcp")
                                    }
                                })
                            }

                            override fun onResult(
                                port: Int,
                                state: TcpConnectScanner.State?
                            ) {
                                runOnUiThread(object : Runnable {
                                    override fun run() {
                                        addPortResult(port, state)
                                    }
                                })
                            }

                            override fun onProgress(
                                done: Int,
                                total: Int,
                                openCount: Int
                            ) {
                                runOnUiThread(object : Runnable {
                                    override fun run() {
                                        if (total > 0)
                                            mScanProgress.progress =
                                                done * 100 / total
                                        if (total > 0)
                                            mPercent.setText(
                                                "Puertos: " + done +
                                                    " / " + total
                                            )
                                        run {
                                            val elapsed = Math.max(
                                                0L,
                                                (java.lang.System
                                                    .currentTimeMillis() -
                                                    mScanStartedAt) / 1000
                                            )
                                            mTime.setText(
                                                elapsed.toString() + " s"
                                            )
                                        }
                                        val milestone = if (total == 0) 0
                                            else (done * 100 / total) / 25 * 25
                                        if (milestone > mLastMilestone &&
                                            milestone < 100
                                        ) {
                                            mLastMilestone = milestone
                                            if (mLog != null)
                                                mLog!!.log(
                                                    "Progreso " + milestone +
                                                        "%: " + done + "/" +
                                                        total +
                                                        " puertos, " +
                                                        openCount +
                                                        " abierto(s)."
                                                )
                                        }
                                        if (mRunning && total > 0)
                                            mStatus.setText(
                                                "Escaneando… " +
                                                    (done * 100 / total) + "%"
                                            )
                                    }
                                })
                            }
                        }
                    )
                    finishConnectScan(target, host, result)
                } catch (e: UnknownHostException) {
                    val msg = "No se pudo resolver el objetivo «" + host +
                        "»: comprueba la dirección y la conexión. " +
                        "No se ha escaneado nada."
                    AppLog.error("Escaneo de puertos: " + msg, e)
                    if (mLog != null)
                        mLog!!.log("Error: " + msg)
                    ActivityLog.record(
                        ActivityLog.Type.SCAN,
                        DeviceState.keyOf(target), 0
                    )
                    setStoppedState(msg)
                } catch (e: Exception) {
                    val msg = "El escaneo TCP connect falló: " +
                        (if (e.message == null)
                            e.javaClass.simpleName else e.message) +
                        ". Los puertos ya confirmados quedan en la " +
                        "lista."
                    AppLog.error("Escaneo de puertos: " + msg, e)
                    setStoppedState(msg)
                } finally {
                    mConnectScanner = null
                }
            }
        }, "tcp-connect-scan").start()
    }

    private fun finishConnectScan(
        target: Target, host: String?,
        result: TcpConnectScanner.Result
    ) {
        var summary: String
        if (result.cancelled || mUserCancelled) {
            summary = "Escaneo cancelado tras probar " + result.probed +
                "/" + result.total + " puertos en " + host + ": " +
                result.openPorts.size + " abierto(s) confirmado(s) " +
                "antes de cancelar."
            AppLog.log("ESCANEO", summary)
        } else {
            DeviceState.markPortScanCompleted(target)
            ActivityLog.record(
                ActivityLog.Type.SCAN,
                DeviceState.keyOf(target), result.openPorts.size
            )
            summary = "Escaneo TCP connect terminado en " + host + ": " +
                result.openPorts.size + " puerto(s) abierto(s) de " +
                result.total + " probados (" + result.closed +
                " cerrado(s), " + result.noResponse +
                " sin respuesta/filtrado(s)" +
                (if (result.errors > 0)
                    ", " + result.errors + " error(es)" else "") +
                "). Sin root no se detectan UDP ni el sistema " +
                "operativo; para eso hace falta nmap con " +
                "root/daemon."
            AppLog.result(summary)
        }
        if (mLog != null)
            mLog!!.log(summary)
        if (!result.cancelled && mPreferences != null) {
            mPreferences!!.edit()
                .putLong(
                    "PortScanner.Prefs.LastScanAt",
                    java.lang.System.currentTimeMillis()
                )
                .putString(
                    "PortScanner.Prefs.LastScanDetail",
                    host + ": " + result.openPorts.size +
                        " abierto(s), " + result.closed +
                        " cerrado(s), " +
                        result.noResponse +
                        " filtrado(s) de " + result.total +
                        " puertos"
                )
                .apply()
        }
        val finalStatus = if (result.cancelled)
            "Escaneo cancelado"
        else
            "Escaneo completado · " +
                result.openPorts.size + " abierto(s)"
        runOnUiThread(object : Runnable {
            override fun run() {
                mPercent.setText(
                        "Puertos: " + result.probed +
                            " / " + result.total
                    )
                if (!result.cancelled)
        mScanProgress.progress = 100
            }
        })
        setStoppedState(finalStatus)
    }

    private fun stopScan() {
        mUserCancelled = true
        val scanner: TcpConnectScanner? = mConnectScanner
        if (scanner != null)
            scanner.cancel()
        if (mProcess != null) {
            mProcess!!.kill()
            mProcess = null
        }
        saveCustomParameters()
        if (mLog != null)
            mLog!!.log("Detención pedida por el usuario…")
        AppLog.log(
            "ESCANEO",
            "Escaneo de puertos detenido por el usuario"
        )
        // El hilo del connect / el receptor de nmap pondrán el
        // resumen final; si no hay ninguno en marcha, estado claro ya.
        if (scanner == null)
            setStoppedState(
                "Escaneo detenido. Los puertos ya " +
                    "confirmados quedan en la lista."
            )
        else
            setStatus("Deteniendo el escaneo…")
    }

    // ----------------------------------------------------------------
    // Lista de resultados
    // ----------------------------------------------------------------

    /**
     * Nombre de servicio para la columna Servicio: banner real
     * primero, nombre conocido del puerto (FTP/HTTP/SSH…) después,
     * base de protocolos del core y, si nada, «Desconocido».
     */
    private fun serviceName(port: Int, banner: String?): String {
        val identified: String? = KnownServices.identifyBanner(banner)
        if (identified != null)
            return identified
        val known: String? = KnownServices.nameForPort(port)
        if (known != null)
            return known
        val resolved: String? = System.getProtocolByPort(port)
        return if (resolved != null && !resolved.trim().isEmpty())
            resolved.trim().uppercase(Locale.ROOT)
        else
            "Desconocido"
    }

    /** Clave de servicio estilo nmap para Inspector/Vulnerabilidades. */
    private fun serviceKey(port: Int, banner: String?): String {
        val identified: String? = KnownServices.identifyBanner(banner)
        if (identified != null)
            return identified.lowercase(Locale.ROOT)
        when (port) {
            139 -> return "netbios-ssn"
            445 -> return "microsoft-ds"
            3389 -> return "ms-wbt-server"
            5432 -> return "postgresql"
            1433 -> return "ms-sql-s"
            5900 -> return "vnc"
            8080, 8000, 8008, 8081, 8888 -> return "http-proxy"
            8443 -> return "https-alt"
            else -> {
                val known: String? = KnownServices.nameForPort(port)
                return if (known == null) ""
                else known.lowercase(Locale.ROOT)
                    .split("/")[0].split(" ")[0]
            }
        }
    }

    private fun addPortEntry(port: Int, protocol: String?) {
        val proto = if (protocol == null) "tcp"
            else protocol.lowercase(Locale.ROOT)
        var existing: PortRow? = null
        for (row in mPortList) {
            if (row.port == port && row.protocol.equals(proto)) {
                existing = row
                break
            }
        }
        if (existing == null) {
            val row = PortRow(
                port, proto,
                serviceName(port, null), null
            )
            mPortList.add(row)
            Collections.sort(
                mPortList,
                object : Comparator<PortRow> {
                    override fun compare(a: PortRow, b: PortRow): Int {
                        return Integer.compare(a.port, b.port)
                    }
                }
            )
            renderRows()
            if (mLog != null)
                mLog!!.log(
                    "Puerto abierto: " + port + "/" + proto +
                        " · Abierto · " + row.service
                )
            // El servicio queda registrado en el objetivo para
            // Fingerprint y Vulnerabilidades, no solo en pantalla.
            val target: Target? = System.getCurrentTarget()
            if (target != null)
                target.addOpenPort(
                    Target.Port(
                        port,
                        Network.Protocol.fromString(proto),
                        serviceKey(port, null), ""
                    )
                )
            probeBannerAsync(row)
        }
        refreshEmptyText()
    }

    /**
     * Resultado de cada puerto probado en la tabla diseño 03:
     * ABIERTO (verde), CERRADO (gris) o FILTRADO (ámbar, sin
     * respuesta). Los abiertos ya los registra addPortEntry con
     * su banner; aquí solo se crea/actualiza la fila y el resumen.
     */
    private fun addPortResult(
        port: Int,
        state: TcpConnectScanner.State?
    ) {
        val label: String = when (state) {
            TcpConnectScanner.State.OPEN -> "ABIERTO"
            TcpConnectScanner.State.CLOSED -> "CERRADO"
            TcpConnectScanner.State.FILTERED -> "FILTRADO"
            else -> "ERROR"
        }
        var existing: PortRow? = null
        for (row in mPortList) {
            if (row.port == port && "tcp".equals(row.protocol)) {
                existing = row
                break
            }
        }
        if (existing == null) {
            mPortList.add(
                PortRow(
                    port, "tcp",
                    serviceName(port, null), null, label
                )
            )
            Collections.sort(
                mPortList,
                object : Comparator<PortRow> {
                    override fun compare(a: PortRow, b: PortRow): Int {
                        return Integer.compare(a.port, b.port)
                    }
                }
            )
        } else {
            existing.state = label
        }
        renderRows()
        refreshSummary()
        refreshEmptyText()
    }

    /** Exportar: comparte la tabla real Puerto/Servicio/Estado/Detalle. */
    private fun exportResults() {
        if (mDiscoverMode) {
            val rows = collectServices()
            if (rows.isEmpty()) {
                Toast.makeText(
                    this, "Nada que exportar todavía: " +
                        "descubre servicios primero.",
                    Toast.LENGTH_LONG
                ).show()
                return
            }
            val sb = StringBuilder(
                "cSploit · Descubrir servicios\n"
            )
            for (row in rows)
                sb.append(row.service).append(" · ")
                    .append(row.address).append(':').append(row.port)
                    .append(" · ").append(row.device)
                    .append(
                        if (row.banner == null) ""
                        else " · " + row.banner
                    )
                    .append("\n")
            val share = Intent(Intent.ACTION_SEND)
            share.setType("text/plain")
            share.putExtra(
                Intent.EXTRA_SUBJECT,
                "Servicios activos cSploit"
            )
            share.putExtra(Intent.EXTRA_TEXT, sb.toString())
            try {
                startActivity(
                    Intent.createChooser(
                        share,
                        "Exportar servicios"
                    )
                )
            } catch (e: ActivityNotFoundException) {
                AppLog.error("Sin aplicación para exportar", e)
            }
            return
        }
        if (mPortList.isEmpty()) {
            val msg = "Nada que exportar todavía: ejecuta primero " +
                "el escaneo."
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            if (mLog != null)
                mLog!!.log(msg)
            return
        }
        val target: Target? = System.getCurrentTarget()
        val sb = StringBuilder()
        sb.append("cSploit · Escáner de puertos\nObjetivo: ")
            .append(
                if (target == null) "?"
                else target.getCommandLineRepresentation()
            )
            .append("\nModo: ").append(modeLabel())
            .append("\n\nPUERTO\tSERVICIO\tESTADO\tDETALLE\n")
        for (row in mPortList) {
            sb.append(row.port).append('/').append(row.protocol)
                .append('\t').append(row.service)
                .append('\t').append(row.state)
                .append('\t')
                .append(if (row.banner == null) "—" else row.banner)
                .append('\n')
        }
        sb.append("\nResumen: ").append(mSummary.text)
        val share = Intent(Intent.ACTION_SEND)
        share.setType("text/plain")
        share.putExtra(
            Intent.EXTRA_SUBJECT,
            "Escaneo de puertos cSploit"
        )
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
                    "Resultados exportados (" + mPortList.size +
                        " filas)."
                )
        } catch (e: ActivityNotFoundException) {
            AppLog.error("Sin aplicación para exportar", e)
            Toast.makeText(
                this, "Sin aplicación para compartir el " +
                    "informe.",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    /**
     * Confirma el servicio con su banner real (sin root) y
     * actualiza la fila en vivo: p. ej. «SSH · OpenSSH_9.6» o
     * «HTTP · HTTP/1.1 200 OK · Server: Apache». Si no responde
     * banner, queda el nombre conocido del puerto.
     */
    private fun probeBannerAsync(row: PortRow) {
        if (!"tcp".equals(row.protocol) || row.banner != null)
            return
        val target: Target? = System.getCurrentTarget()
        if (target == null)
            return
        val host: String? = target.getCommandLineRepresentation()
        Thread(object : Runnable {
            override fun run() {
                val banner: String? = ServiceProbe.probeBanner(
                    host,
                    row.port, 800
                )
                if (banner == null)
                    return
                runOnUiThread(object : Runnable {
                    override fun run() {
                        row.banner = banner
                        row.service = serviceName(row.port, banner)
                        renderRows()
                        if (mLog != null)
                            mLog!!.log(
                                "Banner " + row.port + "/" + row.protocol +
                                    " (" + row.service + "): " + banner
                            )
                    }
                })
                target.addOpenPort(
                    Target.Port(
                        row.port,
                        Network.Protocol.TCP,
                        serviceKey(row.port, banner), banner
                    )
                )
            }
        }, "service-probe-" + row.port).start()
    }

    private fun createPortList() {
        mPortList.clear()
        val target: Target? = System.getCurrentTarget()
        if (target == null)
            return
        for (p in target.getOpenPorts()) {
            val proto = p.getProtocol()!!.toString()
                .lowercase(Locale.ROOT)
            var duplicate = false
            for (row in mPortList) {
                if (row.port == p.getNumber() &&
                    row.protocol.equals(proto)
                ) {
                    duplicate = true
                    break
                }
            }
            if (!duplicate) {
                val version: String? = p.getVersion()
                val banner: String? =
                    if (version != null && !version.isEmpty())
                        version else null
                mPortList.add(
                    PortRow(
                        p.getNumber(), proto,
                        serviceName(p.getNumber(), banner), banner
                    )
                )
            }
        }
        Collections.sort(
            mPortList,
            object : Comparator<PortRow> {
                override fun compare(a: PortRow, b: PortRow): Int {
                    return Integer.compare(a.port, b.port)
                }
            }
        )
    }

    /** Icono de servicio de la fila, según puerto/servicio real. */
    private fun serviceIcon(port: Int, service: String?): Int {
        val name = if (service == null) ""
            else service.uppercase(Locale.ROOT)
        if (name.contains("HTTP") || port == 80 || port == 443 ||
            port == 8080 || port == 8443
        )
            return R.drawable.ic_hex_globe
        if (name.contains("SSH") || port == 22)
            return R.drawable.ic_hex_terminal
        if (name.contains("FTP") || port == 21)
            return R.drawable.ic_hex_download
        if (name.contains("SMB") || name.contains("NETBIOS") ||
            port == 445 || port == 139
        )
            return R.drawable.ic_hex_devices
        if (name.contains("DNS") || port == 53)
            return R.drawable.ic_hex_database
        if (name.contains("MYSQL") || name.contains("SQL") ||
            port == 3306
        )
            return R.drawable.ic_hex_database
        if (name.contains("RDP") || port == 3389)
            return R.drawable.ic_hex_computer
        if (name.contains("SMTP") || name.contains("POP3") ||
            name.contains("IMAP")
        )
            return R.drawable.ic_hex_sessions
        return R.drawable.ic_hex_service
    }

    /** Fila de servicio activo de la red local (imagen 04). */
    internal class ServiceRow(
        @JvmField val target: Target,
        @JvmField val port: Int,
        @JvmField val service: String,
        @JvmField val banner: String?,
        @JvmField val address: String?,
        @JvmField val device: String
    )

    /**
     * Servicios activos reales ya conocidos en la red local:
     * puertos abiertos confirmados de todos los dispositivos
     * detectados (incluido el objetivo del descubrimiento).
     */
    private fun collectServices(): List<ServiceRow> {
        val rows = ArrayList<ServiceRow>()
        val seen: MutableSet<String> = HashSet()
        val targets =
            ArrayList<Target>(System.getTargets())
        val current: Target? = System.getCurrentTarget()
        if (current != null && !targets.contains(current))
            targets.add(current)
        for (target in targets) {
            if (target == null ||
                target.getType() == Target.Type.NETWORK
            )
                continue
            val address: String? =
                target.getCommandLineRepresentation()
            for (port in target.getOpenPorts()) {
                val key = address.toString() + ":" + port.getNumber() + "/" +
                    port.getProtocol()
                if (!seen.add(key))
                    continue
                val banner: String? = if (port.haveVersion())
                    port.getVersion() else null
                rows.add(
                    ServiceRow(
                        target, port.getNumber(),
                        serviceName(port.getNumber(), banner), banner,
                        address, target.toString()
                    )
                )
            }
        }
        Collections.sort(rows, object : Comparator<ServiceRow> {
            override fun compare(a: ServiceRow, b: ServiceRow): Int {
                val byService = a.service.compareTo(b.service)
                return if (byService != 0) byService
                else a.address!!.compareTo(b.address!!)
            }
        })
        return rows as List<ServiceRow>
    }

    private fun matchesFilter(row: ServiceRow, filter: String?): Boolean {
        if (filter == null || "Todos".equals(filter))
            return true
        val name = row.service.uppercase(Locale.ROOT)
        when (filter) {
            "HTTP" -> return name.contains("HTTP") || row.port == 80 ||
                row.port == 443 || row.port == 8080 ||
                row.port == 8443
            "SSH" -> return name.contains("SSH") || row.port == 22 ||
                row.port == 2222
            "FTP" -> return name.contains("FTP") || row.port == 21
            "SMB" -> return name.contains("SMB") ||
                name.contains("NETBIOS") ||
                row.port == 445 || row.port == 139
            "DNS" -> return name.contains("DNS") || row.port == 53
            else -> return true
        }
    }

    /** Pinta la tabla 01 o la lista 04 según el modo. */
    private fun renderRows() {
        if (mDiscoverMode) {
            mServiceRows.clear()
            var shown = 0
            for (row in collectServices()) {
                if (!matchesFilter(row, mServiceFilter))
                    continue
                shown++
                mServiceRows.add(row)
            }
            mEmpty.visibility = if (shown == 0)
                View.VISIBLE else View.GONE
            refreshEmptyText()
            if (shown > 0)
                mEmpty.visibility = View.GONE
            refreshSummary()
            return
        }
        refreshEmptyText()
    }

    private fun onServiceRowClick(row: ServiceRow) {
        if (mRunning) {
            Toast.makeText(
                this@PortScanner,
                "Espera a que termine el descubrimiento " +
                    "para cambiar de objetivo.",
                Toast.LENGTH_SHORT
            ).show()
            return
        }
        System.setCurrentTarget(row.target)
        val msg = "Objetivo seleccionado: " + row.device +
            " (" + row.address + ") · " + row.service +
            ":" + row.port
        if (mLog != null)
            mLog!!.log(msg)
        Toast.makeText(
            this@PortScanner, msg,
            Toast.LENGTH_SHORT
        ).show()
        refreshHeader()
    }

    private fun onPortRowClick(item: PortRow) {
        val msg = item.port.toString() + "/" + item.protocol +
            " · " + item.service + " · " + item.state +
            (if (item.banner == null) ""
            else "\n" + item.banner)
        ErrorDialog(
            "Puerto " + item.port, msg,
            this@PortScanner
        ).show()
    }

    private fun onPortRowLongClick(item: PortRow) {
        val target: Target? = System.getCurrentTarget()
        if (target == null)
            return
        val host: String? =
            target.getCommandLineRepresentation()
        val formatKey = if (urlFormats.containsKey(item.port))
            item.port else 0
        val url = String.format(
            urlFormats.get(formatKey)!!, host, item.port
        )
        ConfirmDialog(
            "Abrir", "¿Abrir " + url + "?",
            this@PortScanner,
            object : ConfirmDialog.ConfirmDialogListener {
                override fun onConfirm() {
                    try {
                        startActivity(
                            Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse(url)
                            )
                        )
                    } catch (e: ActivityNotFoundException) {
                        AppLog.error(
                            "Sin aplicación para " +
                                "abrir " + url, e
                        )
                        ErrorDialog(
                            getString(R.string.error),
                            getString(
                                R.string
                                    .no_activities_for_url
                            ),
                            this@PortScanner
                        ).show()
                    }
                }

                override fun onCancel() {
                }
            }
        ).show()
    }

    // ----------------------------------------------------------------
    // Ciclo de vida y menú
    // ----------------------------------------------------------------

    private fun displayParametersField() {
        mTextDoc.visibility = View.VISIBLE
        mTextParameters.visibility = View.VISIBLE
        mTextParameters.setText(
            mPreferences!!.getString(CUSTOM_PARAMETERS_TEXT, "")
        )
        mShowCustomParameters = true
        saveCustomParameters()
    }

    private fun hideParametersField() {
        mShowCustomParameters = false
        saveCustomParameters()
        mTextDoc.visibility = View.GONE
        mTextParameters.visibility = View.GONE
    }

    private fun saveCustomParameters() {
        if (mPreferences == null)
            return
        val edit = mPreferences!!.edit()
        // Con preset («Descubrir servicios») el campo se oculta solo en
        // esta apertura: no se pisa la preferencia guardada del usuario.
        edit.putBoolean(
            CUSTOM_PARAMETERS, if (mPresetPortsApplied)
                mPreferences!!.getBoolean(CUSTOM_PARAMETERS, false)
            else
                mShowCustomParameters
        )
        edit.putString(
            CUSTOM_PARAMETERS_TEXT,
            mTextParameters.text.toString()
        )
        edit.apply()
    }

    /** Chips de filtro de Descubrir servicios (imagen 04). */
    private fun onFilterChip(label: String) {
        mServiceFilter = label
        if (mLog != null)
            mLog!!.log("Filtro de servicios: " + label)
        renderRows()
    }

    private fun onFiltersButton() {
        mFiltersVisible = !mFiltersVisible
        if (mLog != null)
            mLog!!.log(
                "Filtros de servicios: Todos, HTTP, SSH, " +
                    "FTP, SMB y DNS."
            )
    }

    private fun onToggleScan() {
        if (mRunning) stopScan() else startScan()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs = getSharedPreferences("THEME", 0)
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)

        // «Descubrir servicios» abre directamente con su
        // diseno 04: el preset valido cambia el modo antes
        // de componer; onResume lo reaplica y arranca el
        // descubrimiento real.
        val preset: String? = if (getIntent() == null) null
            else getIntent().getStringExtra(EXTRA_PRESET_PORTS)
        if (preset != null) {
            try {
                TcpConnectScanner.parsePorts(preset)
                mDiscoverMode = true
            } catch (e: IllegalArgumentException) {
                AppLog.error(
                    "Preset de puertos inválido: " + e.message
                )
            }
        }
        super.onCreate(savedInstanceState)

        mPreferences = System.getSettings()
        mLog = ComposeLiveLog(this)
        if (mDiscoverMode)
            mToggleLabel.setText("DESCUBRIR SERVICIOS")

        mShowCustomParameters = !mDiscoverMode &&
            mPreferences!!.getBoolean(CUSTOM_PARAMETERS, false)
        if (mShowCustomParameters)
            displayParametersField()
        else
            hideParametersField()

        createPortList()
        renderRows()

        val target: Target? = System.getCurrentTarget()
        if (target == null) {
            setStatus(
                "No hay objetivo seleccionado: vuelve a " +
                    "Dispositivos y elige uno antes de escanear."
            )
            mScanEnabled.isEnabled = false
            refreshHeader()
            refreshEmptyText()
            return
        }
        mScanReceiver = Receiver(target)
        showIdleStatus()
        renderRows()
        refreshEmptyText()
    }

    /**
     * Valida y aplica la lista preset de puertos. Solo acepta
     * puertos 1-65535 separados por comas y la reconstruye
     * normalizada, para que ningún texto ajeno llegue a nmap.
     */
    private fun applyPresetPorts(preset: String?): Boolean {
        if (preset == null)
            return false
        try {
            val ports = TcpConnectScanner.parsePorts(preset)
            val normalized = StringBuilder()
            for (port in ports) {
                if (normalized.length > 0)
                    normalized.append(',')
                normalized.append(port)
            }
            mCustomPorts = normalized.toString()
        } catch (e: IllegalArgumentException) {
            AppLog.error(
                "Preset de puertos inválido: " + e.message
            )
            return false
        }
        mPresetPortsApplied = true
        mDiscoverMode = true
        mShowCustomParameters = false
        mTextDoc.visibility = View.GONE
        mTextParameters.visibility = View.GONE
        if (mMenu != null &&
            mMenu!!.findItem(R.id.scanner_custom_parameters) != null
        )
            mMenu!!.findItem(R.id.scanner_custom_parameters)
                .setChecked(false)
        return true
    }

    override fun onResume() {
        super.onResume()
        if (!mRunning && getIntent() != null &&
            getIntent().getBooleanExtra(
                EXTRA_AUTO_START_SCAN,
                false
            )
        ) {
            getIntent().removeExtra(EXTRA_AUTO_START_SCAN)
            val preset: String? =
                getIntent().getStringExtra(EXTRA_PRESET_PORTS)
            getIntent().removeExtra(EXTRA_PRESET_PORTS)
            if (preset != null && !applyPresetPorts(preset)) {
                val msg = "La lista de puertos pedida no es válida; " +
                    "no se escanea otra cosa en su lugar. Pulsa " +
                    "inicio para el escaneo normal."
                AppLog.error("Escaneo de puertos: " + msg)
                setStatus(msg)
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
                return
            }
            startScan()
        } else if (!mRunning && !mHasRun) {
            // Solo antes del primer escaneo: después manda el
            // resumen del último, no el texto de reposo.
            showIdleStatus()
        }
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Menu por codigo (sin XML), mismos ids/titulos.
        menu.add(
            Menu.NONE, R.id.scanner_custom_parameters,
            Menu.NONE, R.string.scanner_custom_parameters
        ).setCheckable(true)
        menu.add(
            Menu.NONE, R.id.select_ports, Menu.NONE,
            R.string.scanner_select_ports
        )
        mMenu = menu
        mMenu!!.findItem(R.id.scanner_custom_parameters)
            .setChecked(
                mPreferences!!.getBoolean(
                    CUSTOM_PARAMETERS,
                    false
                )
            )
        return super.onCreateOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.getItemId()) {
            R.id.scanner_custom_parameters -> {
                if (item.isChecked())
                    hideParametersField()
                else
                    displayParametersField()
                item.setChecked(!item.isChecked())
                if (!mRunning)
                    showIdleStatus()
                return true
            }

            R.id.select_ports -> {
                InputDialog(
                    getString(R.string.select_ports),
                    "Puertos separados por comas o rangos, p. ej. " +
                        "80,443,8000-8010. Vacío = puertos comunes.",
                    this, object : InputDialog.InputDialogListener {
                        override fun onInputEntered(input: String) {
                            val trimmed = input.trim()
                            if (trimmed.isEmpty()) {
                                mCustomPorts = null
                                showIdleStatus()
                                return
                            }
                            try {
                                val ports =
                                    TcpConnectScanner.parsePorts(trimmed)
                                val normalized = StringBuilder()
                                for (port in ports) {
                                    if (normalized.length > 0)
                                        normalized.append(',')
                                    normalized.append(port)
                                }
                                mCustomPorts = normalized.toString()
                                hideParametersField()
                                if (mMenu != null)
                                    mMenu!!.findItem(
                                        R.id.scanner_custom_parameters
                                    )
                                        .setChecked(false)
                                showIdleStatus()
                            } catch (e: IllegalArgumentException) {
                                val msg = "Lista de puertos no válida: " +
                                    e.message
                                AppLog.error(
                                    "Escaneo de puertos: " + msg
                                )
                                ErrorDialog(
                                    getString(R.string.error), msg,
                                    this@PortScanner
                                ).show()
                            }
                        }
                    }
                ).show()
                return true
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }

    override fun onDestroy() {
        val scanner: TcpConnectScanner? = mConnectScanner
        if (scanner != null)
            scanner.cancel()
        if (mProcess != null) {
            mProcess!!.kill()
            mProcess = null
        }
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (mRunning)
            stopScan()
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }


    /** Pantalla Compose pura (escaneo/descubrir, sin XML). */
    @OptIn(ExperimentalFoundationApi::class)
    @Composable
    override fun ComposeContent() {
        PluginScreen(this) {
            if (mDiscoverMode) DiscoverContent()
            else ScanContent()
        }
    }

    @OptIn(ExperimentalFoundationApi::class)
    @Composable
    private fun ScanContent() {
        PluginHeader(
            title = "Escaneo de puertos",
            subtitle = mHeaderSubtitle.displayText(),
            onBack = { onBackPressed() },
            rightText = "⋮",
            rightDescription = "Opciones de escaneo",
            onRight = { openOptionsMenu() }
        )
        Spacer(Modifier.height(10.dp))
        PluginCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                PluginIconBox(R.drawable.ic_hex_computer)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    StateText(
                        mTargetName, fontSize = 19.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                    StateText(
                        mTargetIp,
                        color = PluginColors.Phosphor,
                        fontSize = 15.sp, maxLines = 1
                    )
                    Spacer(Modifier.height(7.dp))
                    StateChip(mOnlineChip)
                }
                RadarCanvas(
                    mRadar,
                    modifier = Modifier.size(86.dp)
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        StateText(
            mMode, color = PluginColors.Muted,
            fontSize = 12.sp
        )
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth()) {
            ScanStat("▤  Rango", mRange, Modifier.weight(1f))
            ScanStat("◷  Tiempo", mTime, Modifier.weight(1f))
            ScanStat("◎  Hilos", mThreads, Modifier.weight(1f))
        }
        if (mTextDoc.visibility != View.GONE) {
            Spacer(Modifier.height(10.dp))
            StateText(
                mTextDoc, color = PluginColors.Muted,
                fontSize = 12.sp
            )
        }
        if (mTextParameters.visibility != View.GONE) {
            Spacer(Modifier.height(6.dp))
            PluginTextField(
                state = mTextParameters,
                hint = mTextParameters.hint,
                fontSize = 12.sp,
                modifier = Modifier.fillMaxWidth()
            )
        }
        Spacer(Modifier.height(12.dp))
        Row(
            Modifier
                .fillMaxWidth()
                .height(54.dp)
        ) {
            Box(
                modifier = Modifier
                    .weight(1.4f)
                    .height(54.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(
                        Brush.horizontalGradient(
                            listOf(
                                PluginColors.PhosphorBright,
                                PluginColors.PhosphorEnd
                            )
                        )
                    )
                    .clickable(
                        enabled = mScanEnabled.isEnabled
                    ) { onToggleScan() },
                contentAlignment = Alignment.Center
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Image(
                        painter = painterResource(
                            R.drawable.ic_hex_radar
                        ),
                        contentDescription = null,
                        modifier = Modifier.size(24.dp),
                        colorFilter = ColorFilter.tint(
                            PluginColors.OnPhosphor
                        )
                    )
                    Spacer(Modifier.width(7.dp))
                    StateText(
                        mToggleLabel,
                        color = PluginColors.OnPhosphor,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                }
            }
            Spacer(Modifier.width(10.dp))
            OutlineButton(
                text = "⤓  Exportar",
                onClick = { exportResults() },
                modifier = Modifier.weight(1f),
                height = 54.dp
            )
        }
        Spacer(Modifier.height(12.dp))
        StatusCard()
        Spacer(Modifier.height(12.dp))
        PluginCard(contentPadding = 12.dp) {
            Row(Modifier.fillMaxWidth()) {
                Text(
                    "PUERTO",
                    color = PluginColors.Phosphor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.width(52.dp)
                )
                Text(
                    "SERVICIO",
                    color = PluginColors.Phosphor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1.2f)
                )
                Text(
                    "ESTADO",
                    color = PluginColors.Phosphor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.width(82.dp)
                )
                Text(
                    "DETALLE",
                    color = PluginColors.Phosphor,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
            }
            if (mPortList.isEmpty()) {
                Spacer(Modifier.height(14.dp))
                StateText(
                    mEmpty, color = PluginColors.Muted,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            mPortList.forEach { item ->
                Row(
                    Modifier
                        .fillMaxWidth()
                        .combinedClickable(
                            onClick = { onPortRowClick(item) },
                            onLongClick = {
                                onPortRowLongClick(item)
                            }
                        )
                        .padding(vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        item.port.toString(),
                        color = ComposeColor.White,
                        fontSize = 14.sp,
                        modifier = Modifier.width(52.dp)
                    )
                    Row(
                        Modifier.weight(1.2f),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(PluginColors.ChipBg)
                                .border(
                                    1.dp, PluginColors.Border,
                                    RoundedCornerShape(10.dp)
                                )
                                .padding(6.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Image(
                                painter = painterResource(
                                    serviceIcon(
                                        item.port, item.service
                                    )
                                ),
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                        Spacer(Modifier.width(7.dp))
                        Text(
                            item.service,
                            color = ComposeColor.White,
                            fontSize = 13.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Box(
                        modifier = Modifier
                            .width(82.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(PluginColors.ChipBg)
                            .border(
                                1.dp,
                                when (item.state) {
                                    "ABIERTO" ->
                                        PluginColors.Phosphor
                                    "FILTRADO" ->
                                        PluginColors.Amber
                                    else -> PluginColors.BorderDim
                                },
                                RoundedCornerShape(10.dp)
                            )
                            .padding(vertical = 3.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            item.state,
                            color = when (item.state) {
                                "ABIERTO" ->
                                    PluginColors.Phosphor
                                "FILTRADO" -> PluginColors.Amber
                                else -> PluginColors.Muted
                            },
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        if (item.banner == null) "—"
                        else KnownServices
                            .versionDetail(item.banner) ?: "—",
                        color = ComposeColor(0xFFD7E8DA),
                        fontSize = 12.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .padding(start = 8.dp)
                    )
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        PluginCard(contentPadding = 13.dp) {
            Text(
                "Resumen", color = ComposeColor.White,
                fontSize = 15.sp, fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(6.dp))
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    StateText(
                        mSummary,
                        color = ComposeColor(0xFFD7E8DA),
                        fontSize = 13.sp
                    )
                    Spacer(Modifier.height(5.dp))
                    StateText(
                        mLastResult,
                        color = PluginColors.Muted,
                        fontSize = 12.sp
                    )
                }
                SparkCanvas(
                    mSummaryBars,
                    modifier = Modifier.size(
                        width = 104.dp, height = 52.dp
                    )
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        LiveLogPanel(mLog)
    }

    @Composable
    private fun DiscoverContent() {
        PluginHeader(
            title = "Descubrir servicios",
            subtitle = mHeaderSubtitle.displayText(),
            onBack = { onBackPressed() },
            rightText = "⟳",
            rightDescription = "Actualizar descubrimiento",
            onRight = { onToggleScan() }
        )
        Spacer(Modifier.height(10.dp))
        PluginCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                PluginIconBox(R.drawable.ic_hex_wifi)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    StateText(
                        mTargetName, fontSize = 19.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                    StateText(
                        mTargetIp,
                        color = PluginColors.Phosphor,
                        fontSize = 15.sp, maxLines = 1
                    )
                }
                StateChip(mOnlineChip)
            }
            Spacer(Modifier.height(13.dp))
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(PluginColors.BorderDim)
            )
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth()) {
                DiscoverStat(
                    mDiscoverServicesCount, "Servicios",
                    Modifier.weight(1f)
                )
                DiscoverStat(
                    mDiscoverDevicesCount, "Dispositivos",
                    Modifier.weight(1f)
                )
                DiscoverStat(
                    mDiscoverPortsCount, "Puertos",
                    Modifier.weight(1f)
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        StateText(
            mMode, color = PluginColors.Muted,
            fontSize = 12.sp
        )
        Spacer(Modifier.height(12.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(
                    Brush.horizontalGradient(
                        listOf(
                            PluginColors.PhosphorBright,
                            PluginColors.PhosphorEnd
                        )
                    )
                )
                .clickable(
                    enabled = mScanEnabled.isEnabled
                ) { onToggleScan() },
            contentAlignment = Alignment.Center
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource(
                        R.drawable.ic_hex_radar
                    ),
                    contentDescription = null,
                    modifier = Modifier.size(26.dp),
                    colorFilter = ColorFilter.tint(
                        PluginColors.OnPhosphor
                    )
                )
                Spacer(Modifier.width(7.dp))
                StateText(
                    mToggleLabel,
                    color = PluginColors.OnPhosphor,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        OutlineButton(
            text = "⧩  Filtros",
            onClick = { onFiltersButton() },
            modifier = Modifier.fillMaxWidth(),
            height = 50.dp
        )
        if (mFiltersVisible) {
            Spacer(Modifier.height(10.dp))
            Row(
                Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
            ) {
                listOf(
                    "Todos", "HTTP", "SSH", "FTP", "SMB", "DNS"
                ).forEach { label ->
                    SelectChip(
                        text = label,
                        selected = label == mServiceFilter,
                        onClick = { onFilterChip(label) },
                        modifier = Modifier
                            .padding(end = 8.dp)
                            .width(84.dp),
                        height = 38.dp
                    )
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        PluginCard(contentPadding = 11.dp) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                StateText(
                    mStatus, fontSize = 13.sp,
                    modifier = Modifier.weight(1f)
                )
                StateText(
                    mPercent, color = PluginColors.Muted,
                    fontSize = 12.sp
                )
                PauseButton()
            }
            Spacer(Modifier.height(8.dp))
            PluginProgress(mScanProgress)
            if (mServiceRows.isEmpty()) {
                Spacer(Modifier.height(12.dp))
                StateText(
                    mEmpty, color = PluginColors.Muted,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Spacer(Modifier.height(6.dp))
            mServiceRows.forEach { row ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(PluginColors.CardTop)
                        .border(
                            1.dp, PluginColors.BorderDim,
                            RoundedCornerShape(14.dp)
                        )
                        .clickable { onServiceRowClick(row) }
                        .padding(11.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    PluginIconBox(
                        serviceIcon(row.port, row.service),
                        size = 46.dp, iconPadding = 9.dp
                    )
                    Spacer(Modifier.width(11.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            row.service,
                            color = ComposeColor.White,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            row.address + ":" + row.port +
                                (if (row.banner == null) ""
                                else " · " + KnownServices
                                    .versionDetail(row.banner)),
                            color = ComposeColor(0xFFD7E8DA),
                            fontSize = 13.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            row.device,
                            color = PluginColors.Muted,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .background(PluginColors.ChipBg)
                            .border(
                                1.dp, PluginColors.Phosphor,
                                RoundedCornerShape(10.dp)
                            )
                            .padding(
                                horizontal = 9.dp, vertical = 3.dp
                            )
                    ) {
                        Text(
                            "Activo",
                            color = PluginColors.Phosphor,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        "›", color = PluginColors.Muted,
                        fontSize = 22.sp,
                        modifier = Modifier.padding(start = 4.dp)
                    )
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        PluginCard(contentPadding = 13.dp) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                StateText(
                    mSummary, fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
                SparkCanvas(
                    mDiscoverSpark,
                    modifier = Modifier.size(
                        width = 110.dp, height = 38.dp
                    )
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        LiveLogPanel(mLog)
    }

    @Composable
    private fun StatusCard() {
        PluginCard(contentPadding = 12.dp) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                StateText(
                    mStatus, fontSize = 14.sp,
                    modifier = Modifier.weight(1f)
                )
                StateText(
                    mPercent, color = PluginColors.Muted,
                    fontSize = 13.sp
                )
                PauseButton()
            }
            Spacer(Modifier.height(9.dp))
            PluginProgress(mScanProgress)
        }
    }

    @Composable
    private fun PauseButton() {
        if (mPauseButton.visibility == View.VISIBLE) {
            Image(
                painter = painterResource(
                    mPauseButton.imageRes
                        ?: R.drawable.ic_hex_stop
                ),
                contentDescription = "Detener escaneo",
                modifier = Modifier
                    .size(36.dp)
                    .clickable {
                        if (mRunning) stopScan()
                    }
                    .padding(7.dp)
            )
        } else {
            Spacer(Modifier.size(36.dp))
        }
    }

    @Composable
    private fun ScanStat(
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
                value, fontSize = 16.sp,
                fontWeight = FontWeight.Bold, maxLines = 1
            )
        }
    }

    @Composable
    private fun DiscoverStat(
        value: ComposeTextState,
        label: String,
        modifier: Modifier = Modifier
    ) {
        Column(modifier) {
            StateText(
                value, fontSize = 18.sp,
                fontWeight = FontWeight.Bold, maxLines = 1
            )
            Text(
                label, color = PluginColors.Muted,
                fontSize = 12.sp
            )
        }
    }

    /** Receptor del nmap SYN del daemon (modo root). */
    private inner class Receiver(
        private val target: Target
    ) : NMap.SynScanReceiver() {

        override fun onStart(commandLine: String?) {
            super.onStart(commandLine)
            if (mLog != null)
                mLog!!.log(
                    "nmap SYN en marcha (root/daemon): los puertos " +
                        "abiertos aparecerán en vivo."
                )
            setStatus("Escaneando… (nmap SYN, root/daemon)")
        }

        override fun onEnd(exitCode: Int) {
            super.onEnd(exitCode)
            runOnUiThread(object : Runnable {
                override fun run() {
                    mProcess = null
                    if (mUserCancelled) {
                        setStoppedState(
                            "Escaneo nmap detenido. Los puertos " +
                                "ya confirmados quedan en la lista."
                        )
                        return
                    }
                    if (exitCode == 0) {
                        DeviceState.markPortScanCompleted(target)
                        ActivityLog.record(
                            ActivityLog.Type.SCAN,
                            DeviceState.keyOf(target),
                            target.getOpenPorts().size
                        )
                        val summary = "Escaneo nmap SYN terminado en " +
                            target.getCommandLineRepresentation() + ": " +
                            target.getOpenPorts().size +
                            " puerto(s) abierto(s) en la lista."
                        AppLog.result(summary)
                        if (mLog != null)
                            mLog!!.log(summary)
                                                    mPercent.setText(
                                "Puertos: " +
                                    plannedPortCount() + " / " +
                                    plannedPortCount()
                            )
                                                    mScanProgress.progress = 100
                        if (mPreferences != null)
                            mPreferences!!.edit()
                                .putLong(
                                    "PortScanner.Prefs.LastScanAt",
                                    java.lang.System.currentTimeMillis()
                                )
                                .putString(
                                    "PortScanner.Prefs.LastScanDetail",
                                    target.getCommandLineRepresentation()
                                        .toString() +
                                        ": " +
                                        target.getOpenPorts().size +
                                        " abierto(s) (nmap SYN)"
                                )
                                .apply()
                        setStoppedState(
                            "Escaneo completado · " +
                                target.getOpenPorts().size +
                                " abierto(s)"
                        )
                    } else {
                        // nmap del daemon falló: motivo en español y
                        // segunda oportunidad en TCP connect, sin dejar la
                        // pantalla vacía.
                        val msg = "nmap terminó con código " + exitCode +
                            "; se reintenta en modo TCP connect propio, " +
                            "sin root."
                        AppLog.error("Escaneo de puertos: " + msg)
                        Toast.makeText(
                            this@PortScanner, msg,
                            Toast.LENGTH_LONG
                        ).show()
                        setStatus(msg)
                        startConnectScan(target)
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
                        setStoppedState(
                            "Escaneo nmap detenido. Los puertos " +
                                "ya confirmados quedan en la lista."
                        )
                        return
                    }
                    val msg = "El proceso nmap murió por la señal " +
                        signal + "; se reintenta en modo TCP connect " +
                        "propio, sin root."
                    AppLog.error("Escaneo de puertos: " + msg)
                    setStatus(msg)
                    startConnectScan(target)
                }
            })
        }

        override fun onPortFound(port: Int, protocol: String?) {
            target.addOpenPort(
                port, Network.Protocol.fromString(protocol)
            )
            runOnUiThread(object : Runnable {
                override fun run() {
                    addPortEntry(port, protocol)
                }
            })
        }
    }

    companion object {
        /** Tarjeta de Herramientas: arrancar al abrir. */
        @JvmField
        val EXTRA_AUTO_START_SCAN: String =
            "PortScanner.EXTRA_AUTO_START_SCAN"

        /**
         * «Descubrir servicios» de Herramientas: lista cerrada de puertos
         * TCP a escanear (SMB, HTTP, FTP, DNS) en vez de los comunes.
         * Se valida puerto a puerto antes de usarla; nunca se pasa
         * texto libre a nmap por esta vía.
         */
        @JvmField
        val EXTRA_PRESET_PORTS: String =
            "PortScanner.EXTRA_PRESET_PORTS"

        private const val CONNECT_TIMEOUT_MS: Int = 900
        private const val CONNECT_PARALLELISM: Int = 100
        private const val CUSTOM_PARAMETERS: String =
            "PortScanner.Prefs.CustomParameters"
        private const val CUSTOM_PARAMETERS_TEXT: String =
            "PortScanner.Prefs.CustomParameters.Text"

        /** Extrae «-p 80,443» / «-p80,443» validado, o null. */
        internal fun portsFromCustomParameters(
            params: String?
        ): List<Int>? {
            if (params == null)
                return null
            val tokens = params.trim().split(Regex("\\s+"))
            for (i in tokens.indices) {
                var list: String? = null
                if ("-p".equals(tokens.get(i)) && i + 1 < tokens.size)
                    list = tokens.get(i + 1)
                else if (tokens.get(i).startsWith("-p") &&
                    tokens.get(i).length > 2
                )
                    list = tokens.get(i).substring(2)
                if (list != null) {
                    try {
                        return TcpConnectScanner.parsePorts(list)
                    } catch (e: IllegalArgumentException) {
                        return null
                    }
                }
            }
            return null
        }
    }
}
