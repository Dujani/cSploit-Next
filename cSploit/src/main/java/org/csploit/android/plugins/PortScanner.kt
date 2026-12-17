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
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import org.csploit.android.R
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.AppLog
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.LiveLog
import org.csploit.android.gui.NetworkSparkView
import org.csploit.android.gui.RadarView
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
    R.layout.plugin_portscanner, R.drawable.ic_hex_port_scanner
) {

    private var mTextDoc: TextView? = null
    private var mTextParameters: EditText? = null
    private var mStatus: TextView? = null
    private var mPercent: TextView? = null
    private var mToggleLabel: TextView? = null
    private var mLog: LiveLog? = null
    private var mEmpty: TextView? = null
    private var mScanImageButton: View? = null
    private var mPauseButton: View? = null
    private var mTargetName: TextView? = null
    private var mTargetIp: TextView? = null
    private var mMode: TextView? = null
    private var mRange: TextView? = null
    private var mTime: TextView? = null
    private var mThreads: TextView? = null
    private var mSummary: TextView? = null
    private var mLastResult: TextView? = null
    private var mScanStartedAt: Long = 0
    private var mScanProgress: ProgressBar? = null
    @Volatile
    private var mRunning: Boolean = false
    private val mPortList: ArrayList<PortRow> = ArrayList()
    private var mRows: LinearLayout? = null
    private var mRadar: RadarView? = null
    private var mSummaryBars: NetworkSparkView? = null
    private var mHeaderSubtitle: TextView? = null
    private var mOnlineChip: TextView? = null
    private var mDiscoverMode: Boolean = false
    private var mServiceFilter: String = "Todos"
    private var mDiscoverServicesCount: TextView? = null
    private var mDiscoverDevicesCount: TextView? = null
    private var mDiscoverPortsCount: TextView? = null
    private var mDiscoverSpark: NetworkSparkView? = null
    private var mLastMilestone: Int = 0

    /** Fila Puerto | Servicio | Estado | Detalle (diseño 03). */
    internal class PortRow(
        @JvmField val port: Int,
        @JvmField val protocol: String,
        @JvmField var service: String,
        @JvmField var banner: String?,
        @JvmField var state: String
    ) {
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
        if (mShowCustomParameters && mTextParameters != null) {
            // Sin daemon solo se aplica la lista -p de los parámetros
            // personalizados; el resto de banderas de nmap se ignora
            // y se avisa en el estado al arrancar.
            val fromParams = portsFromCustomParameters(
                mTextParameters!!.getText().toString()
            )
            if (fromParams != null)
                return fromParams
        }
        return TcpConnectScanner.topPorts()
    }

    private fun setStatus(text: String?) {
        runOnUiThread(object : Runnable {
            override fun run() {
                if (mStatus != null)
                    mStatus!!.setText(text)
                refreshEmptyText()
            }
        })
    }

    private fun refreshEmptyText() {
        if (mEmpty == null)
            return
        if (!mPortList.isEmpty()) {
            mEmpty!!.setVisibility(View.GONE)
            return
        }
        mEmpty!!.setVisibility(View.VISIBLE)
        if (mDiscoverMode) {
            mEmpty!!.setText(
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
        mEmpty!!.setText(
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
                    if (mTargetName != null)
                        mTargetName!!.setText(
                            if (ssid == null || ssid.isEmpty())
                                "Mi red local" else ssid
                        )
                    if (mTargetIp != null)
                        mTargetIp!!.setText(
                            if (cidr == null || cidr.isEmpty())
                                host else cidr
                        )
                    if (mHeaderSubtitle != null)
                        mHeaderSubtitle!!.setText(
                            "Mi red local" +
                                (if (cidr == null || cidr.isEmpty())
                                    "" else " • " + cidr)
                        )
                    if (mOnlineChip != null)
                        mOnlineChip!!.setText(
                            if (connected)
                                "Conectado" else "Sin conexión"
                        )
                    if (mMode != null)
                        mMode!!.setText(
                            "Objetivo del descubrimiento: " + name +
                                " (" + host + ") · " + modeLabel() +
                                ". La lista reúne los servicios activos ya " +
                                "conocidos en la red local."
                        )
                } else {
                    if (mTargetName != null)
                        mTargetName!!.setText(name)
                    if (mTargetIp != null)
                        mTargetIp!!.setText(host)
                    if (mHeaderSubtitle != null)
                        mHeaderSubtitle!!.setText(name + " • " + host)
                    if (mOnlineChip != null) {
                        var open = 0
                        for (row in mPortList)
                            if ("ABIERTO".equals(row.state)) open++
                        mOnlineChip!!.setText(
                            if (mRunning) "● Escaneando"
                            else if (open > 0) "● En línea"
                            else "● Sin confirmar"
                        )
                    }
                    if (mMode != null)
                        mMode!!.setText("Modo: " + modeLabel())
                    if (mRadar != null) {
                        var open = 0
                        for (row in mPortList)
                            if ("ABIERTO".equals(row.state)) open++
                        mRadar!!.setBlips(open)
                        mRadar!!.setRunning(mRunning)
                    }
                }
                if (mRange != null)
                    mRange!!.setText(rangeLabel())
                if (mThreads != null)
                    mThreads!!.setText(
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
                    mTime!!.setText("~" + estimateSec + " s")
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
            if (mDiscoverServicesCount != null)
                mDiscoverServicesCount!!.setText("☰ " + all.size)
            if (mDiscoverDevicesCount != null)
                mDiscoverDevicesCount!!.setText(
                    "▦ " + devices.size
                )
            if (mDiscoverPortsCount != null)
                mDiscoverPortsCount!!.setText("◎ " + ports.size)
            if (mSummary != null)
                mSummary!!.setText(all.size.toString() + " servicios activos")
            if (mDiscoverSpark != null) {
                val categories =
                    arrayOf("HTTP", "SSH", "FTP", "SMB", "DNS")
                val values = ArrayList<Float>()
                for (category in categories) {
                    var count = 0
                    for (row in all)
                        if (matchesFilter(row, category)) count++
                    values.add(count.toFloat())
                }
                mDiscoverSpark!!.setBars(false)
                mDiscoverSpark!!.setValues(values)
            }
            return
        }
        if (mSummary == null)
            return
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
        mSummary!!.setText(
            "● " + open + " abiertos    ● " + closed +
                " cerrados\n● " + filtered + " filtrados"
        )
        if (mSummaryBars != null) {
            mSummaryBars!!.setBars(true)
            mSummaryBars!!.setValues(bars)
        }
    }

    private fun refreshLastResult() {
        if (mLastResult == null || mPreferences == null)
            return
        val whenAt = mPreferences!!.getLong(
            "PortScanner.Prefs.LastScanAt", 0
        )
        val detail: String? = mPreferences!!.getString(
            "PortScanner.Prefs.LastScanDetail", null
        )
        if (whenAt <= 0 || detail == null) {
            mLastResult!!.setText(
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
        mLastResult!!.setText(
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
                if (mPercent != null)
                    mPercent!!.setText(
                        "Puertos: 0 / " + plannedPortCount()
                    )
                if (mScanProgress != null)
                    mScanProgress!!.setProgress(0)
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
                if (mPauseButton != null)
                    mPauseButton!!.setVisibility(View.INVISIBLE)
                if (mToggleLabel != null)
                    mToggleLabel!!.setText(
                        if (mPresetPortsApplied)
                            "DESCUBRIR SERVICIOS" else "INICIAR ESCANEO"
                    )
                if (mRadar != null)
                    mRadar!!.setRunning(false)
                refreshHeader()
                renderRows()
                if (finalStatus != null && mStatus != null)
                    mStatus!!.setText(finalStatus)
                refreshEmptyText()
            }
        })
    }

    private fun setStartedUi() {
        mRunning = true
        mUserCancelled = false
        runOnUiThread(object : Runnable {
            override fun run() {
                if (mScanProgress != null)
                    mScanProgress!!.setProgress(0)
                if (mPauseButton != null)
                    mPauseButton!!.setVisibility(View.VISIBLE)
                if (mPercent != null)
                    mPercent!!.setText(
                        "Puertos: 0 / " + plannedPortCount()
                    )
                if (mToggleLabel != null)
                    mToggleLabel!!.setText(
                        if (mDiscoverMode)
                            "DETENER DESCUBRIMIENTO" else "DETENER ESCANEO"
                    )
                if (mRadar != null)
                    mRadar!!.setRunning(true)
                if (mOnlineChip != null && !mDiscoverMode)
                    mOnlineChip!!.setText("● Escaneando")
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
                        mTextParameters!!.getText().toString()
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
            mTextParameters != null &&
            !mTextParameters!!.getText().toString().trim().isEmpty() &&
            portsFromCustomParameters(
                mTextParameters!!.getText().toString()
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
                                        if (mScanProgress != null &&
                                            total > 0
                                        )
                                            mScanProgress!!.setProgress(
                                                done * 100 / total
                                            )
                                        if (mPercent != null && total > 0)
                                            mPercent!!.setText(
                                                "Puertos: " + done +
                                                    " / " + total
                                            )
                                        if (mTime != null) {
                                            val elapsed = Math.max(
                                                0L,
                                                (java.lang.System
                                                    .currentTimeMillis() -
                                                    mScanStartedAt) / 1000
                                            )
                                            mTime!!.setText(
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
                                        if (mStatus != null && mRunning &&
                                            total > 0
                                        )
                                            mStatus!!.setText(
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
                if (mPercent != null)
                    mPercent!!.setText(
                        "Puertos: " + result.probed +
                            " / " + result.total
                    )
                if (mScanProgress != null && !result.cancelled)
                    mScanProgress!!.setProgress(100)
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
        if (mSummary != null)
            sb.append("\nResumen: ").append(mSummary!!.getText())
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
        if (mRows == null)
            return
        mRows!!.removeAllViews()
        val inflater = LayoutInflater.from(this)
        if (mDiscoverMode) {
            var shown = 0
            for (row in collectServices()) {
                if (!matchesFilter(row, mServiceFilter))
                    continue
                shown++
                val view = inflater.inflate(
                    R.layout.item_service_row,
                    mRows, false
                )
                view.findViewById<ImageView>(R.id.serviceIcon)
                    .setImageResource(
                        serviceIcon(row.port, row.service)
                    )
                view.findViewById<TextView>(R.id.serviceName)
                    .setText(row.service)
                view.findViewById<TextView>(R.id.serviceAddress)
                    .setText(
                        row.address + ":" + row.port +
                            (if (row.banner == null) ""
                            else " · " + KnownServices
                                .versionDetail(row.banner))
                    )
                view.findViewById<TextView>(R.id.serviceDevice)
                    .setText(row.device)
                view.setOnClickListener(object : View.OnClickListener {
                    override fun onClick(v: View) {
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
                })
                mRows!!.addView(view)
            }
            if (mEmpty != null)
                mEmpty!!.setVisibility(
                    if (shown == 0)
                        View.VISIBLE else View.GONE
                )
            refreshEmptyText()
            if (shown > 0 && mEmpty != null)
                mEmpty!!.setVisibility(View.GONE)
            refreshSummary()
            return
        }
        for (item in mPortList) {
            val row = inflater.inflate(
                R.layout.item_port_row,
                mRows, false
            )
            val number =
                row.findViewById<TextView>(R.id.portNumber)
            val state =
                row.findViewById<TextView>(R.id.portState)
            val service =
                row.findViewById<TextView>(R.id.portService)
            val detail =
                row.findViewById<TextView>(R.id.portDetail)
            row.findViewById<ImageView>(R.id.portIcon)
                .setImageResource(
                    serviceIcon(item.port, item.service)
                )
            number.setText(item.port.toString())
            service.setText(item.service)
            state.setText(item.state)
            if ("ABIERTO".equals(item.state)) {
                state.setBackgroundResource(R.drawable.bg_chip_open_ui)
                state.setTextColor(
                    ContextCompat.getColor(
                        this, R.color.md_primary_dark
                    )
                )
            } else if ("FILTRADO".equals(item.state)) {
                state.setBackgroundResource(
                    R.drawable.bg_chip_filtered_ui
                )
                state.setTextColor(
                    ContextCompat.getColor(
                        this, R.color.md_warning
                    )
                )
            } else {
                state.setBackgroundResource(
                    R.drawable.bg_chip_closed_ui
                )
                state.setTextColor(
                    ContextCompat.getColor(
                        this, R.color.gray_text
                    )
                )
            }
            // Detalle imagen 01: versión real del banner; el banner
            // completo queda en el registro y en la exportación.
            detail.setText(
                if (item.banner == null) "—"
                else KnownServices.versionDetail(item.banner)
            )
            row.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    val msg = item.port.toString() + "/" + item.protocol +
                        " · " + item.service + " · " + item.state +
                        (if (item.banner == null) ""
                        else "\n" + item.banner)
                    ErrorDialog(
                        "Puerto " + item.port, msg,
                        this@PortScanner
                    ).show()
                }
            })
            row.setOnLongClickListener(object : View.OnLongClickListener {
                override fun onLongClick(v: View): Boolean {
                    val target: Target? = System.getCurrentTarget()
                    if (target == null)
                        return true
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
                    return true
                }
            })
            mRows!!.addView(row)
        }
        refreshEmptyText()
    }

    // ----------------------------------------------------------------
    // Ciclo de vida y menú
    // ----------------------------------------------------------------

    private fun displayParametersField() {
        mTextDoc!!.setVisibility(View.VISIBLE)
        mTextParameters!!.setVisibility(View.VISIBLE)
        mTextParameters!!.setText(
            mPreferences!!.getString(CUSTOM_PARAMETERS_TEXT, "")
        )
        mShowCustomParameters = true
        saveCustomParameters()
    }

    private fun hideParametersField() {
        mShowCustomParameters = false
        saveCustomParameters()
        mTextDoc!!.setVisibility(View.GONE)
        mTextParameters!!.setVisibility(View.GONE)
    }

    private fun saveCustomParameters() {
        if (mPreferences == null || mTextParameters == null)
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
            mTextParameters!!.getText().toString()
        )
        edit.apply()
    }

    /** Chips de filtro de Descubrir servicios (imagen 04). */
    private fun setupDiscoverChips() {
        val ids = intArrayOf(
            R.id.chipAll, R.id.chipHttp, R.id.chipSsh,
            R.id.chipFtp, R.id.chipSmb, R.id.chipDns
        )
        val labels =
            arrayOf("Todos", "HTTP", "SSH", "FTP", "SMB", "DNS")
        for (i in ids.indices) {
            val chip: TextView? = findViewById(ids[i])
            val label = labels[i]
            if (chip == null)
                continue
            val selected = label.equals(mServiceFilter)
            chip.setBackgroundResource(
                if (selected)
                    R.drawable.bg_chip_filter_selected_ui
                else
                    R.drawable.bg_chip_filter_ui
            )
            chip.setTextColor(
                if (selected) 0xFF031507.toInt() else 0xFFFFFFFF.toInt()
            )
            chip.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    mServiceFilter = label
                    if (mLog != null)
                        mLog!!.log("Filtro de servicios: " + label)
                    setupDiscoverChips()
                    renderRows()
                }
            })
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs = getSharedPreferences("THEME", 0)
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        super.onCreate(savedInstanceState)

        // «Descubrir servicios» abre directamente con su diseño 04:
        // el preset válido cambia el layout antes de enlazar vistas;
        // onResume lo reaplica y arranca el descubrimiento real.
        val preset: String? = if (getIntent() == null) null
            else getIntent().getStringExtra(EXTRA_PRESET_PORTS)
        if (preset != null) {
            try {
                TcpConnectScanner.parsePorts(preset)
                mDiscoverMode = true
                setContentView(R.layout.plugin_discover_services)
            } catch (e: IllegalArgumentException) {
                AppLog.error(
                    "Preset de puertos inválido: " + e.message
                )
            }
        }

        mPreferences = System.getSettings()
        mTextDoc = findViewById(R.id.scanDoc)
        mTextParameters = findViewById(R.id.scanParameters)
        mStatus = findViewById(R.id.scanStatus)
        mPercent = findViewById(R.id.scanPercent)
        mToggleLabel = findViewById(R.id.scanToggleLabel)
        mLog = LiveLog(this)
        mEmpty = findViewById(R.id.scanEmpty)
        mScanImageButton = findViewById(R.id.scanToggleButton)
        mPauseButton = findViewById(R.id.scanPauseButton)
        mTargetName = findViewById(R.id.scanTargetName)
        mTargetIp = findViewById(R.id.scanTargetIp)
        mMode = findViewById(R.id.scanMode)
        mRange = findViewById(R.id.scanRange)
        mTime = findViewById(R.id.scanTime)
        mThreads = findViewById(R.id.scanThreads)
        mSummary = findViewById(R.id.scanSummary)
        mLastResult = findViewById(R.id.scanLastResult)
        mScanProgress = findViewById(R.id.scanActivity)
        mRows = findViewById(R.id.scanRows)
        mRadar = findViewById(R.id.scanRadar)
        mSummaryBars =
            findViewById(R.id.scanSummaryBars)
        mHeaderSubtitle =
            findViewById(R.id.scanHeaderSubtitle)
        mOnlineChip = findViewById(R.id.scanOnlineChip)
        mDiscoverServicesCount = findViewById(
            R.id.discoverServicesCount
        )
        mDiscoverDevicesCount = findViewById(
            R.id.discoverDevicesCount
        )
        mDiscoverPortsCount = findViewById(
            R.id.discoverPortsCount
        )
        mDiscoverSpark =
            findViewById(R.id.discoverSpark)
        val root: View? = findViewById(
            if (mDiscoverMode)
                R.id.discoverRoot else R.id.scanRoot
        )
        if (root != null)
            BottomNav.setup(this, root, BottomNav.TOOLS, null)
        val back: View? = findViewById(R.id.scanBack)
        if (back != null)
            back.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    onBackPressed()
                }
            })
        val menu: View? = findViewById(R.id.scanMenu)
        if (menu != null)
            menu.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    openOptionsMenu()
                }
            })
        val refresh: View? = findViewById(R.id.scanRefresh)
        if (refresh != null)
            refresh.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    if (mRunning)
                        stopScan()
                    else
                        startScan()
                }
            })
        val filters: View? = findViewById(R.id.discoverFiltersButton)
        if (filters != null)
            filters.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    val chips: View? =
                        findViewById(R.id.discoverChipsScroll)
                    if (chips != null)
                        chips.setVisibility(
                            if (chips.getVisibility() ==
                                View.VISIBLE
                            )
                                View.GONE else View.VISIBLE
                        )
                    if (mLog != null)
                        mLog!!.log(
                            "Filtros de servicios: Todos, HTTP, SSH, " +
                                "FTP, SMB y DNS."
                        )
                }
            })
        if (mDiscoverMode)
            setupDiscoverChips()
        val exportButton: View? = findViewById(R.id.scanExportButton)
        if (exportButton != null)
            exportButton.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    exportResults()
                }
            })
        if (mPauseButton != null)
            mPauseButton!!.setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    if (mRunning)
                        stopScan()
                }
            })

        mShowCustomParameters = !mDiscoverMode &&
            mPreferences!!.getBoolean(CUSTOM_PARAMETERS, false)
        if (mShowCustomParameters)
            displayParametersField()
        else
            hideParametersField()

        mScanImageButton!!.setOnClickListener(object : View.OnClickListener {
            override fun onClick(v: View) {
                if (mRunning)
                    stopScan()
                else
                    startScan()
            }
        })

        createPortList()
        renderRows()

        val target: Target? = System.getCurrentTarget()
        if (target == null) {
            setStatus(
                "No hay objetivo seleccionado: vuelve a " +
                    "Dispositivos y elige uno antes de escanear."
            )
            mScanImageButton!!.setEnabled(false)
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
        if (mTextDoc != null)
            mTextDoc!!.setVisibility(View.GONE)
        if (mTextParameters != null)
            mTextParameters!!.setVisibility(View.GONE)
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
        val inflater: MenuInflater = getMenuInflater()
        inflater.inflate(R.menu.port_scanner, menu)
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
                        if (mPercent != null)
                            mPercent!!.setText(
                                "Puertos: " +
                                    plannedPortCount() + " / " +
                                    plannedPortCount()
                            )
                        if (mScanProgress != null)
                            mScanProgress!!.setProgress(100)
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
