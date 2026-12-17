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
import androidx.compose.runtime.mutableStateListOf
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
import org.csploit.android.core.AppLog
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.net.DeviceState
import org.csploit.android.net.KnownServices
import org.csploit.android.net.Network
import org.csploit.android.net.PingTraceroute
import org.csploit.android.net.ServiceProbe
import org.csploit.android.net.Target
import org.csploit.android.net.Target.Port
import org.csploit.android.net.TcpConnectScanner
import org.csploit.android.tools.NMap.InspectionReceiver
import java.net.UnknownHostException
import java.util.ArrayList
import java.util.Collections
import java.util.Comparator
import java.util.Locale

/**
 * Fingerprint (Inspector) funcional en los dos modos:
 *
 * <ul>
 *   <li>Root/daemon con nmap: inspección nmap -sV/-O de siempre.</li>
 *   <li>Sin root (o solo Shizuku): escaneo TCP connect de los
 *   puertos comunes (o solo los ya abiertos en modo enfocado),
 *   banner real de cada servicio y estimación de SO por el TTL
 *   de respuesta ICMP, etiquetada como estimación. La
 *   detección exacta de SO por pila TCP/IP (-O) sí requiere
 *   root: se dice en pantalla, no se finge.</li>
 * </ul>
 *
 * Servicios en columnas Puerto | Estado | Servicio con banner,
 * progreso en vivo y registro de cada hallazgo.
 */
open class Inspector : Plugin(
    R.string.inspector, R.string.inspector_desc,
    arrayOf(
        Target.Type.ENDPOINT,
        Target.Type.REMOTE
    ),
    Plugin.NO_LAYOUT,
    R.drawable.ic_hex_inspector
) {

    override fun hasComposeContent(): Boolean = true

    private val mStartEnabled =
        ComposeTextState().apply { isEnabled = true }
    private val mToggleIcon =
        ComposeImageState(R.drawable.ic_hex_radar).apply {
            setColorFilter(0xFF031507.toInt())
        }
    private val mDeviceName = ComposeTextState()
    private val mHeaderSubtitle = ComposeTextState()
    private val mTargetIp = ComposeTextState()
    private val mOnlineChip =
        ComposeTextState("● Sin confirmar")
    private val mConfidenceRing = ComposeRingState()
    private val mConfidence = ComposeTextState("—")
    private val mConfidenceLabel =
        ComposeTextState("Confianza —")
    private val mOsSub = ComposeTextState()
    private val mVendor = ComposeTextState("No detectado")
    private val mArch = ComposeTextState("No detectado")
    private val mArchSub = ComposeTextState()
    private val mMac = ComposeTextState("No detectado")
    private val mMacSub = ComposeTextState()
    private val mHostname = ComposeTextState("No detectado")
    private val mHostnameSub = ComposeTextState()
    private val mTtl = ComposeTextState("No detectado")
    private val mTtlSub = ComposeTextState()
    private val mServiceChips = mutableStateListOf<String>()
    private val mSeeAll = ComposeTextState("Ver todos")
    private val mSpark = ComposeSparkState()
    private val mPing = ComposeTextState("—")
    private val mPortsCount = ComposeTextState("0")
    private val mTtlValue = ComposeTextState("—")
    private var mShowAllServices: Boolean = false

    @Volatile
    private var mReplyTtl: Int = -1

    @Volatile
    private var mPingMs: Double = -1.0

    private val mToggleLabel =
        ComposeTextState("REINICIAR FINGERPRINT")
    private val mActivity = ComposeProgressState()
    private val mStatus = ComposeTextState()
    private val mPercent = ComposeTextState()
    private var mLog: ComposeLiveLog? = null
    private val mDeviceType = ComposeTextState()
    private val mDeviceOS = ComposeTextState("No detectado")
    private val mDeviceServices = ComposeTextState()

    @Volatile
    private var mRunning: Boolean = false

    @Volatile
    private var mUserCancelled: Boolean = false

    private var mFocusedScan: Boolean = false
    private var mHasRun: Boolean = false
    private var mReceiver: Receiver? = null

    @Volatile
    private var mConnectScanner: TcpConnectScanner? = null

    private var empty: String? = null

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
            return "nmap -sV/-O con root/daemon"
        if (PrivilegeProvider.isShizukuActive())
            return "TCP connect + banner + TTL, sin root " +
                "(Shizuku no da sockets crudos; el -O exacto " +
                "de nmap requiere root/daemon)"
        return "TCP connect + banner + TTL, sin root " +
            "(el -O exacto de nmap requiere root/daemon)"
    }

    private fun setStatus(text: String?) {
        runOnUiThread(object : Runnable {
            override fun run() {
                mStatus.setText(text)
            }
        })
    }

    private fun showIdleStatus() {
        val target: Target? = System.getCurrentTarget()
        val host = if (target == null) "?"
            else target.getCommandLineRepresentation()
        setStatus(
            "Modo: " + modeLabel() +
                (if (mFocusedScan)
                    " Enfocado: solo puertos ya abiertos."
                else
                    " Se probarán los puertos comunes.") +
                " Pulsa REINICIAR FINGERPRINT."
        )
        refreshFingerprint()
    }

    private fun setStartedUi() {
        mRunning = true
        mUserCancelled = false
        runOnUiThread(object : Runnable {
            override fun run() {
                mActivity.visibility = View.VISIBLE
                                        mActivity.progress = 0
                                        mPercent.setText("0%")
                mToggleIcon.setImageResource(
                    R.drawable.ic_hex_stop
                )
                mToggleIcon.setColorFilter(0xFF031507.toInt())
                mToggleLabel.setText("DETENER FINGERPRINT")
                mOnlineChip.setText("● Analizando")
            }
        })
    }

    private fun setStoppedState(finalStatus: String?) {
        mRunning = false
        runOnUiThread(object : Runnable {
            override fun run() {
                                        mActivity.progress = 100
                mToggleIcon.setImageResource(
                    R.drawable.ic_hex_radar
                )
                mToggleIcon.setColorFilter(0xFF031507.toInt())
                mToggleLabel.setText("REINICIAR FINGERPRINT")
                if (finalStatus != null)
        mStatus.setText(finalStatus)
                refreshFingerprint()
            }
        })
    }

    private fun serviceLabel(port: Port): String {
        val banner: String? = if (port.haveVersion())
            port.getVersion() else null
        var service: String? = KnownServices.identifyBanner(banner)
        if (service == null)
            service = KnownServices.nameForPort(port.getNumber())
        if (service == null && port.haveService())
            service = port.getService()!!.uppercase(Locale.ROOT)
        if (service == null)
            service = "Desconocido"
        return if (banner == null) service
            else service + " • " +
                KnownServices.versionDetail(banner)
    }

    private fun sortedPorts(target: Target): MutableList<Port> {
        val ports: MutableList<Port> = ArrayList(target.getOpenPorts())
        Collections.sort(ports, object : Comparator<Port> {
            override fun compare(a: Port, b: Port): Int {
                return Integer.compare(
                    a.getNumber(),
                    b.getNumber()
                )
            }
        })
        return ports
    }

    /**
     * Servicios detectados como chips de la imagen 02
     * (SSH • OpenSSH 8.9), con banner real cuando respondió.
     */
    private fun writeServices() {
        val target: Target? = System.getCurrentTarget()
        mServiceChips.clear()
        if (target == null) {
            mDeviceServices.setText(
                "Sin objetivo seleccionado."
            )
            mDeviceServices.visibility = View.VISIBLE
            return
        }
        val ports = sortedPorts(target)
        if (ports.isEmpty()) {
            mDeviceServices.setText(
                if (mRunning)
                    "Analizando… aún sin servicios confirmados."
                else
                    "Sin servicios confirmados todavía. Pulsa " +
                        "REINICIAR FINGERPRINT o ejecuta antes el " +
                        "escaneo de puertos."
            )
            mDeviceServices.visibility = View.VISIBLE
            mSeeAll.setText("")
            return
        }
        mDeviceServices.visibility = View.GONE
        val limit = if (mShowAllServices)
            ports.size else Math.min(4, ports.size)
        mSeeAll.setText(
            if (ports.size > 4)
                (if (mShowAllServices) "Ver menos"
                else "Ver todos") else ""
        )
        for (i in 0 until limit)
            mServiceChips.add(
                "⬡ " + serviceLabel(ports.get(i))
            )
    }

    private fun architectureOf(target: Target): String? {
        val haystack = StringBuilder()
        if (target.getDeviceOS() != null)
            haystack.append(target.getDeviceOS()).append(' ')
        if (target.getDeviceType() != null)
            haystack.append(target.getDeviceType()).append(' ')
        for (port in target.getOpenPorts())
            if (port.haveVersion())
                haystack.append(port.getVersion()).append(' ')
        val text = haystack.toString().lowercase(Locale.ROOT)
        val tokens = arrayOf(
            "x86_64", "amd64", "aarch64",
            "arm64", "armv7", "armhf", "i686", "i386",
            "mips64", "mips", "riscv64"
        )
        for (token in tokens)
            if (text.contains(token))
                return token
        return null
    }

    /**
     * Rellena héroe y filas de la imagen 02 solo con evidencias
     * reales: SO/tipo del objetivo, MAC y fabricante OUI,
     * hostname/alias, TTL y ping medidos y servicios con
     * banner. La confianza es la suma de evidencias presentes
     * (SO 25, tipo 15, MAC 15, fabricante 10, hostname 10,
     * servicios hasta 15, TTL 10), nunca un número inventado.
     */
    private fun refreshFingerprint() {
        if (!ThreadHelper
                .isOnMainThread()
        ) {
            runOnUiThread(object : Runnable {
                override fun run() {
                    refreshFingerprint()
                }
            })
            return
        }
        val target: Target? = System.getCurrentTarget()
        writeServices()
        if (target == null)
            return
        val host = target.getCommandLineRepresentation()
        mHeaderSubtitle.setText(
                target.toString() +
                    " • " + host
            )
        mTargetIp.setText(host)
        val ports = sortedPorts(target)
        if (!mRunning)
            mOnlineChip.setText(
                if (!ports.isEmpty() ||
                    mReplyTtl > 0
                ) "● En línea"
                else "● Sin confirmar"
            )

        var confidence = 0
        val os: String? = target.getDeviceOS()
        if (os != null && !os.trim().isEmpty()) {
            confidence += if (os.contains("Estimación")) 12 else 25
            mDeviceOS.setText(os)
            mOsSub.setText(
                    if (os.contains("Estimación"))
                        "Estimación por TTL" else "Detectado"
                )
        } else {
            mDeviceOS.setText("No detectado")
            mOsSub.setText("Sin evidencia todavía")
        }
        val type: String? = target.getDeviceType()
        if (type != null && !type.trim().isEmpty())
            confidence += 15
        mDeviceType.setText(
                if (type == null ||
                    type.trim().isEmpty()
                )
                    "Tipo no detectado" else type
            )

        val mac: ByteArray? = if (target.getEndpoint() == null) null
            else target.getEndpoint()!!.getHardware()
        val macText: String? = if (target.getEndpoint() == null) ""
            else target.getEndpoint()!!.getHardwareAsString()
        val vendor: String? = System.getMacVendor(mac)
        if (macText != null && !macText.isEmpty())
            confidence += 15
        if (vendor != null && !vendor.isEmpty())
            confidence += 10
        mVendor.setText(
                if (vendor == null || vendor.isEmpty())
                    "No detectado" else vendor
            )
        mMac.setText(
                if (macText == null || macText.isEmpty())
                    "No detectada" else macText
            )
        mMacSub.setText(if (vendor == null) "" else vendor)

        val arch = architectureOf(target)
        mArch.setText(
                if (arch == null)
                    "No detectada" else arch
            )
        mArchSub.setText(
                if (arch == null)
                    "Sin evidencia en banners/SO"
                else
                    "En SO/banner real"
            )

        val hostname: String? = if (target.hasAlias()) target.getAlias()
            else target.getHostname()
        if (hostname != null && !hostname.trim().isEmpty() &&
            hostname != host
        )
            confidence += 10
        mHostname.setText(
                if (hostname == null ||
                    hostname.trim().isEmpty()
                )
                    "No resuelto" else hostname
            )
        mHostnameSub.setText(
                if (hostname == null ||
                    hostname.trim().isEmpty()
                )
                    "Sin resolver" else "Resuelto"
            )

        if (mReplyTtl > 0)
            confidence += 10
        val ttlGuess: String? = PingTraceroute.osGuessFromTtl(mReplyTtl)
        mTtl.setText(
                if (mReplyTtl > 0)
        mReplyTtl.toString() + " / " + (if (ttlGuess == null)
                        "SO desconocido" else ttlGuess)
                else
                    "No medido"
            )
        mTtlSub.setText(
                if (mReplyTtl > 0)
                    "Estimación, no certeza"
                else
                    "Pulsa REINICIAR FINGERPRINT"
            )
        mTtlValue.setText(
                if (mReplyTtl > 0)
        mReplyTtl.toString() else "—"
            )
        mPing.setText(
                if (mPingMs >= 0)
                    String.format(
                        Locale.ROOT, "%.1f ms",
                        mPingMs
                    ) else "—"
            )
        mPortsCount.setText(ports.size.toString())

        var servicePoints = 0
        val spark = ArrayList<Float>()
        for (port in ports) {
            val banner = port.haveVersion()
            servicePoints += if (banner) 5 else 2
            spark.add(if (banner) 2f else 1f)
        }
        confidence += Math.min(15, servicePoints)
        confidence = Math.min(100, confidence)
        mConfidence.setText(confidence.toString() + "%")
        mConfidenceRing.setPercent(confidence)
        mConfidenceLabel.setText(
                "Confianza " + confidence + "%"
            )
        run {
            mSpark.setBars(false)
            mSpark.setValues(spark)
        }
    }

    private fun updateView() {
        refreshFingerprint()
    }

    private fun startInspect() {
        if (mRunning)
            return
        val target: Target? = System.getCurrentTarget()
        if (target == null) {
            val msg = "No hay objetivo seleccionado: vuelve a " +
                "Dispositivos y elige uno antes de analizar."
            setStatus(msg)
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            return
        }
        mHasRun = true
        setStartedUi()
        updateView()
        if (mLog != null) {
            mLog!!.clear()
            mLog!!.log(
                "Fingerprint de " +
                    target.getCommandLineRepresentation() +
                    " · modo " + modeLabel()
            )
        }
        AppLog.log(
            "FINGERPRINT", "Inspector iniciado contra " +
                target.getCommandLineRepresentation() +
                " · modo " + modeLabel()
        )

        if (daemonNmapAvailable()) {
            try {
                mProcess = System.getTools().nmap.inpsect(
                    target,
                    mReceiver, mFocusedScan
                )
                setStatus(
                    "Analizando " +
                        target.getCommandLineRepresentation() +
                        " con nmap (root/daemon)…"
                )
                return
            } catch (e: ChildManager.ChildNotStartedException) {
                val msg = "El daemon no pudo iniciar nmap; se " +
                    "continúa sin root con TCP connect + " +
                    "banner + TTL."
                AppLog.error("Inspector: " + msg, e)
                if (mLog != null)
                    mLog!!.log(msg)
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            }
        }
        startConnectInspect(target)
    }

    private fun portsToInspect(target: Target): List<Int> {
        if (mFocusedScan && target.hasOpenPorts()) {
            val ports: MutableList<Int> = ArrayList()
            for (port in target.getOpenPorts()) {
                if (port.getProtocol() == Network.Protocol.TCP &&
                    !ports.contains(port.getNumber())
                )
                    ports.add(port.getNumber())
            }
            if (!ports.isEmpty())
                return ports
        }
        return mutableListOf<Int>().apply {
            for (p in TcpConnectScanner.topPorts()) add(p)
        }
    }

    private fun startConnectInspect(target: Target) {
        val host: String? = target.getCommandLineRepresentation()
        val ports = portsToInspect(target)
        val scanner = TcpConnectScanner()
        mConnectScanner = scanner
        setStatus(
            "Analizando " + host + " sin root: " +
                ports.size + " puertos TCP, banner de cada " +
                "servicio y TTL ICMP…"
        )
        Thread(object : Runnable {
            override fun run() {
                // TTL en paralelo al escaneo: pista de SO.
                val replyTtl = intArrayOf(-1)
                val ttlThread = Thread(object : Runnable {
                    override fun run() {
                        val reply: PingTraceroute.Hop? =
                            PingTraceroute()
                                .pingReply(host!!, 2)
                        if (reply != null) {
                            replyTtl[0] = reply.ttl
                            mReplyTtl = reply.ttl
                            mPingMs = reply.rttMs
                        }
                        refreshFingerprint()
                    }
                }, "fingerprint-ttl")
                ttlThread.start()
                try {
                    val result = scanner.scan(
                        // scan() declara java.util.List, distinto
                        // de kotlin List/ArrayList para el compilador;
                        // en ejecución ports es un ArrayList.
                        host, ports,
                        900, 64,
                        object : TcpConnectScanner.Listener {
                            override fun onOpen(port: Int) {
                                target.addOpenPort(
                                    port,
                                    Network.Protocol.TCP
                                )
                                if (mLog != null)
                                    mLog!!.log(
                                        "Puerto abierto: " +
                                            port + "/tcp · " +
                                            "Abierto · " +
                                            KnownServices
                                                .displayName(
                                                    port,
                                                    null
                                                )
                                    )
                                updateView()
                                probeBanner(target, host, port)
                            }

                            override fun onProgress(
                                done: Int,
                                total: Int,
                                openCount: Int
                            ) {
                                runOnUiThread(object : Runnable {
                                    override fun run() {
                                        val pct = if (total == 0)
                                            0 else done * 100 /
                                            total
                                        mActivity.progress = pct
                                        mPercent.setText(
                                                pct.toString() + "%"
                                            )
                                        if (mRunning)
                                            mStatus.setText(
                                                "Analizando " +
                                                    host + ": " +
                                                    done + "/" +
                                                    total +
                                                    " puertos, " +
                                                    openCount +
                                                    " abierto(s)…"
                                            )
                                    }
                                })
                            }
                        }
                    )
                    try {
                        ttlThread.join(3000L)
                    } catch (e: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                    finishConnectInspect(
                        target, host, result,
                        replyTtl[0]
                    )
                } catch (e: UnknownHostException) {
                    val msg = "No se pudo resolver el objetivo «" +
                        host + "»: comprueba la dirección y " +
                        "la conexión. No se ha analizado nada."
                    AppLog.error("Inspector: " + msg, e)
                    if (mLog != null)
                        mLog!!.log("Error: " + msg)
                    setStoppedState(msg)
                } catch (e: Exception) {
                    val msg = "El análisis sin root falló: " +
                        (if (e.message == null)
                            e.javaClass.simpleName
                        else
                            e.message) +
                        ". Lo ya confirmado queda en pantalla."
                    AppLog.error("Inspector: " + msg, e)
                    if (mLog != null)
                        mLog!!.log("Error: " + msg)
                    setStoppedState(msg)
                } finally {
                    mConnectScanner = null
                }
            }
        }, "fingerprint-connect").start()
    }

    private fun probeBanner(target: Target, host: String?, port: Int) {
        Thread(object : Runnable {
            override fun run() {
                val banner: String? = ServiceProbe.probeBanner(
                    host, port,
                    800
                )
                if (banner == null)
                    return
                var service: String? = KnownServices
                    .identifyBanner(banner)
                if (service == null)
                    service = KnownServices.nameForPort(port)
                target.addOpenPort(
                    Port(
                        port,
                        Network.Protocol.TCP,
                        if (service == null) ""
                        else service.lowercase(Locale.ROOT)
                            .split("/")[0],
                        banner
                    )
                )
                if (mLog != null)
                    mLog!!.log(
                        "Banner " + port + "/tcp (" +
                            KnownServices.displayName(port, banner) +
                            "): " + banner
                    )
                updateView()
            }
        }, "fingerprint-probe-" + port).start()
    }

    private fun finishConnectInspect(
        target: Target,
        host: String?,
        result: TcpConnectScanner.Result,
        replyTtl: Int
    ) {
        // Espera breve a los banners en curso para que el
        // resumen y la tabla salgan completos.
        try {
            Thread.sleep(900L)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        updateView()
        val osGuess: String? = PingTraceroute.osGuessFromTtl(
            replyTtl
        )
        if (osGuess != null && target.getDeviceOS() == null) {
            val text = "Estimación por TTL ICMP (" +
                replyTtl + "): " + osGuess +
                ". Sin root no hay -O exacto."
            target.setDeviceOS(text)
            refreshFingerprint()
            if (mLog != null)
                mLog!!.log(text)
        } else if (replyTtl <= 0 && mLog != null) {
            mLog!!.log(
                "Sin respuesta ICMP: no se estima el SO por " +
                    "TTL. El -O exacto requiere root/daemon."
            )
        }
        val deviceGuess = guessDeviceType(target)
        if (deviceGuess != null &&
            target.getDeviceType() == null
        ) {
            target.setDeviceType(deviceGuess)
            val text = deviceGuess
            refreshFingerprint()
            if (mLog != null)
                mLog!!.log("Tipo probable: " + text)
        }
        val summary: String
        if (result.cancelled || mUserCancelled) {
            summary = "Análisis cancelado tras probar " +
                result.probed + "/" + result.total +
                " puertos en " + host + ": " +
                result.openPorts.size +
                " abierto(s) confirmado(s)."
            AppLog.log("FINGERPRINT", summary)
        } else {
            DeviceState.markPortScanCompleted(target)
            summary = "Fingerprint sin root terminado en " + host +
                ": " + result.openPorts.size +
                " servicio(s) abierto(s) de " + result.total +
                " puertos probados, con banner real cuando " +
                "el servicio respondió. SO exacto (-O) y UDP " +
                "requieren nmap con root/daemon."
            AppLog.result(summary)
            runOnUiThread(object : Runnable {
                override fun run() {
                                        mPercent.setText("100%")
                }
            })
        }
        if (mLog != null)
            mLog!!.log(summary)
        refreshFingerprint()
        setStoppedState(summary)
    }

    /** Pista de tipo por servicios, etiquetada como probable. */
    private fun guessDeviceType(target: Target): String? {
        var smb = false
        var rdp = false
        var ssh = false
        var http = false
        var printer = false
        var adb = false
        for (port in target.getOpenPorts()) {
            when (port.getNumber()) {
                139, 445 -> smb = true
                3389 -> rdp = true
                22, 2222 -> ssh = true
                80, 443, 8080, 8443 -> http = true
                515, 631, 9100 -> printer = true
                5555 -> adb = true
                else -> {
                }
            }
        }
        if (printer)
            return "Probable impresora / servidor de impresión " +
                "(puertos de impresión abiertos)"
        if (adb)
            return "Probable Android con ADB por red (5555)"
        if (smb && rdp)
            return "Probable Windows (SMB + RDP abiertos)"
        if (smb)
            return "Probable Windows o NAS/Samba (SMB abierto)"
        if (ssh && http)
            return "Probable servidor Linux/Unix o router " +
                "(SSH + web abiertos)"
        if (http)
            return "Probable equipo con panel web (router, NAS, " +
                "cámara o servidor HTTP)"
        return null
    }

    private fun stopInspect() {
        mUserCancelled = true
        val scanner = mConnectScanner
        if (scanner != null)
            scanner.cancel()
        if (mProcess != null) {
            mProcess!!.kill()
            mProcess = null
        }
        if (mLog != null)
            mLog!!.log("Detención pedida por el usuario…")
        if (scanner == null)
            setStoppedState(
                "Análisis detenido. Lo ya confirmado " +
                    "queda en pantalla."
            )
        else
            setStatus("Deteniendo el análisis…")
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
        val target: Target? = System.getCurrentTarget()
        empty = getText(R.string.unknown).toString()
        if (target == null) {
            mDeviceName.setText(empty)
            setStatus(
                "No hay objetivo seleccionado: vuelve a " +
                    "Dispositivos y elige uno antes de analizar."
            )
            mStartEnabled.isEnabled = false
            writeServices()
            return
        }
        mFocusedScan = target.hasOpenPorts()
        mDeviceName.setText(target.toString())
        refreshFingerprint()
        showIdleStatus()
        if (mLog != null)
            mLog!!.log("Listo. Modo: " + modeLabel() + ".")
        mReceiver = Receiver(target)
    }

    private fun onToggleInspect() {
        if (mRunning) stopInspect() else startInspect()
    }

    private fun onSeeAllClick() {
        mShowAllServices = !mShowAllServices
        writeServices()
    }

    protected override fun onResume() {
        super.onResume()
        if (!mRunning && !mHasRun &&
            System.getCurrentTarget() != null
        )
            showIdleStatus()
    }

    protected override fun onDestroy() {
        val scanner = mConnectScanner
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
            stopInspect()
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Menu por codigo (sin XML), mismo id/titulo clasico.
        menu.add(
            Menu.NONE, R.id.focused_scan, Menu.NONE,
            R.string.menu_focusedscan
        ).setCheckable(true).setChecked(false)
            .setEnabled(false)
        return super.onCreateOptionsMenu(menu)
    }

    override fun onPrepareOptionsMenu(menu: Menu): Boolean {
        val item = menu.findItem(R.id.focused_scan)
        if (item != null) {
            item.setChecked(mFocusedScan)
            val target: Target? = System.getCurrentTarget()
            item.setEnabled(
                target != null &&
                    target.hasOpenPorts()
            )
        }
        return super.onPrepareOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.getItemId()) {
            R.id.focused_scan -> {
                mFocusedScan = !item.isChecked()
                item.setChecked(mFocusedScan)
                if (!mRunning)
                    showIdleStatus()
                return true
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }


    /** Pantalla Compose pura (diseno 02/04, sin layout XML). */
    @Composable
    override fun ComposeContent() {
        PluginScreen(this) {
            PluginHeader(
                title = "Fingerprint",
                subtitle = mHeaderSubtitle.displayText(),
                onBack = { onBackPressed() },
                rightText = "⋮",
                rightDescription = "Opciones",
                onRight = { openOptionsMenu() }
            )
            Spacer(Modifier.height(10.dp))
            PluginCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PluginIconBox(
                        R.drawable.ic_hex_fingerprint,
                        iconPadding = 10.dp
                    )
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        StateText(
                            mDeviceName, fontSize = 19.sp,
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
                    Box(
                        modifier = Modifier.size(82.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        RingCanvas(
                            mConfidenceRing,
                            modifier = Modifier.size(82.dp)
                        )
                        StateText(
                            mConfidence,
                            color = PluginColors.Phosphor,
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                            textAlign = TextAlign.Center
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(Modifier.weight(1f)) {
                        PluginProgress(mActivity)
                    }
                    Spacer(Modifier.width(8.dp))
                    StateText(
                        mPercent,
                        color = PluginColors.Muted,
                        fontSize = 12.sp
                    )
                }
                Spacer(Modifier.height(5.dp))
                StateText(
                    mConfidenceLabel,
                    color = PluginColors.Muted,
                    fontSize = 12.sp,
                    textAlign = TextAlign.End,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                StateText(
                    mStatus,
                    color = ComposeColor(0xFFD7E8DA),
                    fontSize = 13.sp
                )
            }
            Spacer(Modifier.height(10.dp))
            PluginCard {
                InspectRow(
                    R.drawable.ic_hex_computer,
                    "Sistema operativo", mDeviceOS, mOsSub,
                    first = true
                )
                InspectRow(
                    R.drawable.ic_hex_computer,
                    "Fabricante", mVendor, mDeviceType
                )
                InspectRow(
                    R.drawable.ic_hex_plugin,
                    "Arquitectura", mArch, mArchSub
                )
                InspectRow(
                    R.drawable.ic_hex_network,
                    "MAC", mMac, mMacSub
                )
                InspectRow(
                    R.drawable.ic_hex_globe,
                    "Hostname", mHostname, mHostnameSub
                )
                InspectRow(
                    R.drawable.ic_hex_shield,
                    "TTL / SO", mTtl, mTtlSub
                )
            }
            Spacer(Modifier.height(10.dp))
            PluginCard {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        "Servicios detectados",
                        color = ComposeColor.White,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f)
                    )
                    if (mSeeAll.displayText().isNotEmpty()) {
                        StateText(
                            mSeeAll,
                            color = PluginColors.Phosphor,
                            fontSize = 13.sp,
                            modifier = Modifier
                                .clickable { onSeeAllClick() }
                                .padding(4.dp)
                        )
                    }
                }
                if (mDeviceServices.visibility != View.GONE) {
                    Spacer(Modifier.height(9.dp))
                    StateText(
                        mDeviceServices,
                        color = PluginColors.Muted,
                        fontSize = 13.sp
                    )
                }
                Spacer(Modifier.height(4.dp))
                mServiceChips.chunked(2).forEach { pair ->
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) {
                        pair.forEachIndexed { index, chip ->
                            if (index > 0)
                                Spacer(Modifier.width(8.dp))
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(
                                        RoundedCornerShape(10.dp)
                                    )
                                    .background(
                                        PluginColors.ChipBg
                                    )
                                    .border(
                                        1.dp,
                                        PluginColors.Border,
                                        RoundedCornerShape(10.dp)
                                    )
                                    .padding(
                                        horizontal = 9.dp,
                                        vertical = 5.dp
                                    )
                            ) {
                                Text(
                                    chip,
                                    color = ComposeColor(
                                        0xFFD7E8DA
                                    ),
                                    fontSize = 12.sp,
                                    maxLines = 1,
                                    overflow =
                                        TextOverflow.Ellipsis
                                )
                            }
                        }
                        if (pair.size == 1)
                            Spacer(Modifier.weight(1f))
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            PluginCard {
                Text(
                    "Huella de red",
                    color = ComposeColor.White,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(8.dp))
                SparkCanvas(
                    mSpark,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(62.dp)
                )
                Spacer(Modifier.height(7.dp))
                Row(Modifier.fillMaxWidth()) {
                    InspectStat(
                        "Ping", mPing, Modifier.weight(1f)
                    )
                    InspectStat(
                        "Puertos", mPortsCount,
                        Modifier.weight(1f)
                    )
                    InspectStat(
                        "TTL", mTtlValue, Modifier.weight(1f)
                    )
                }
            }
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
                        enabled = mStartEnabled.isEnabled
                    ) { onToggleInspect() },
                contentAlignment = Alignment.Center
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Image(
                        painter = painterResource(
                            mToggleIcon.imageRes
                                ?: R.drawable.ic_hex_radar
                        ),
                        contentDescription = null,
                        modifier = Modifier.size(26.dp),
                        colorFilter = ColorFilter.tint(
                            PluginColors.OnPhosphor
                        )
                    )
                    Spacer(Modifier.width(8.dp))
                    StateText(
                        mToggleLabel,
                        color = PluginColors.OnPhosphor,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            LiveLogPanel(mLog)
        }
    }

    @Composable
    private fun InspectRow(
        iconRes: Int,
        label: String,
        value: ComposeTextState,
        sub: ComposeTextState,
        first: Boolean = false
    ) {
        if (!first) {
            Spacer(Modifier.height(10.dp))
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(PluginColors.BorderDim)
            )
            Spacer(Modifier.height(10.dp))
        }
        Row(
            Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(PluginColors.ChipBg)
                    .border(
                        1.dp, PluginColors.Border,
                        RoundedCornerShape(10.dp)
                    )
                    .padding(7.dp),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(Modifier.width(10.dp))
            Text(
                label, color = ComposeColor.White,
                fontSize = 14.sp,
                modifier = Modifier.weight(1f)
            )
            Column(
                horizontalAlignment = Alignment.End,
                modifier = Modifier.weight(1f)
            ) {
                StateText(
                    value, fontSize = 14.sp,
                    textAlign = TextAlign.End, maxLines = 2
                )
                StateText(
                    sub, color = PluginColors.Muted,
                    fontSize = 12.sp,
                    textAlign = TextAlign.End, maxLines = 1
                )
            }
        }
    }

    @Composable
    private fun InspectStat(
        label: String,
        value: ComposeTextState,
        modifier: Modifier = Modifier
    ) {
        Column(modifier) {
            Text(
                label, color = PluginColors.Muted,
                fontSize = 12.sp
            )
            StateText(
                value, fontSize = 14.sp,
                fontWeight = FontWeight.Bold, maxLines = 1
            )
        }
    }

    /** Receptor de la inspección nmap del daemon (modo root). */
    private inner class Receiver(
        private val target: Target
    ) : InspectionReceiver() {

        override fun onServiceFound(
            port: Int, protocol: String?,
            service: String?, version: String?
        ) {
            val p = Port(
                port,
                Network.Protocol.fromString(protocol)
            )
            var service = if (service == null) null else service.trim()
            service = if (service != null && service.isEmpty())
                null else service
            var version = if (version != null) version.trim() else null
            version = if (version != null && !version.isEmpty())
                version else null
            p.setService(service)
            p.setVersion(version)
            target.addOpenPort(p)
            if (mLog != null)
                mLog!!.log(
                    "Servicio " + port + "/" + protocol +
                        ": " + (if (service == null)
                        KnownServices.displayName(port, version)
                    else
                        service) +
                        (if (version == null) "" else " · " + version)
                )
            updateView()
        }

        override fun onOpenPortFound(port: Int, protocol: String?) {
            target.addOpenPort(
                port,
                Network.Protocol.fromString(protocol)
            )
            if (mLog != null)
                mLog!!.log(
                    "Puerto abierto: " + port + "/" + protocol +
                        " · Abierto · " +
                        KnownServices.displayName(port, null)
                )
            updateView()
        }

        override fun onOsFound(os: String?) {
            target.setDeviceOS(os)
            if (mLog != null)
                mLog!!.log("Sistema operativo (nmap -O): " + os)
            refreshFingerprint()
        }

        override fun onDeviceFound(device: String?) {
            target.setDeviceType(device)
            if (mLog != null)
                mLog!!.log("Tipo de dispositivo: " + device)
            refreshFingerprint()
        }

        override fun onEnd(code: Int) {
            super.onEnd(code)
            runOnUiThread(object : Runnable {
                override fun run() {
                    mProcess = null
                    if (mUserCancelled) {
                        setStoppedState(
                            "Análisis nmap detenido. " +
                                "Lo ya confirmado queda en " +
                                "pantalla."
                        )
                        return
                    }
                    if (code == 0) {
                        DeviceState.markPortScanCompleted(target)
                        val summary = "Fingerprint nmap " +
                            "terminado: " +
                            target.getOpenPorts().size +
                            " servicio(s) en la tabla."
                        AppLog.result(summary)
                        if (mLog != null)
                            mLog!!.log(summary)
                                        mPercent.setText("100%")
                        updateView()
                        setStoppedState(summary)
                    } else {
                        val msg = "nmap terminó con código " +
                            code + "; se reintenta sin root " +
                            "con TCP connect + banner + TTL."
                        AppLog.error("Inspector: " + msg)
                        if (mLog != null)
                            mLog!!.log(msg)
                        startConnectInspect(target)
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
                        setStoppedState("Análisis nmap detenido.")
                        return
                    }
                    val msg = "El proceso nmap murió por la " +
                        "señal " + signal + "; se reintenta " +
                        "sin root."
                    AppLog.error("Inspector: " + msg)
                    if (mLog != null)
                        mLog!!.log(msg)
                    startConnectInspect(target)
                }
            })
        }
    }
}
