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

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Bundle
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R
import org.csploit.android.core.AppLog
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.net.Target
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.ArrayList

/**
 * Panel Router diseño 04: datos reales del objetivo router
 * (IP, MAC, fabricante, Wi-Fi/señal si Android los da,
 * dispositivos detectados), comprobaciones de seguridad por
 * TCP real y cancelables (administración HTTP/HTTPS y
 * servicios inseguros Telnet/FTP/DNS/SSH/TR-069), resultado
 * con hallazgos y recomendaciones, panel del router,
 * RouterPwn web y exportación del informe. Lo que no se
 * puede medir sin credenciales (firmware, WPS, contraseña
 * por defecto, CPU/RAM) no se inventa ni se puntúa.
 */
open class RouterPwn : Plugin(
    R.string.router_pwn,
    R.string.router_pwn_desc,
    arrayOf(Target.Type.ENDPOINT),
    Plugin.NO_LAYOUT,
    R.drawable.ic_hex_router_pwn
) {

    override fun hasComposeContent(): Boolean = true

    // Su cabecera Compose ya trae volver: no duplicarlo.
    override fun hasOwnComposeBack(): Boolean = true

    /** Una comprobación TCP real sobre el router. */
    private class Check(
        @JvmField val port: Int,
        @JvmField val title: String,
        @JvmField val openDetail: String,
        @JvmField val openBadge: String,
        @JvmField val openColor: Int,
        @JvmField val recommendation: String
    )

    private var mTarget: Target? = null
    private var mLog: ComposeLiveLog? = null

    private val mHeaderSubtitle =
        ComposeTextState("Red local")
    private val mRouterName = ComposeTextState("Router")
    private val mRouterVendor =
        ComposeTextState("Fabricante desconocido")
    private val mRouterAddress = ComposeTextState("—")
    private val mRouterStateChip =
        ComposeTextState("● Comprobando")
    private val mRouterWifi = ComposeTextState("—")
    private val mRouterDevices = ComposeTextState("—")
    private val mRouterSignal = ComposeTextState("—")
    private val mRouterSignalLabel =
        ComposeTextState("sin datos Wi-Fi")
    private val mRouterInfoTable = ComposeTextState()
    private val mRouterCheckLabel =
        ComposeTextState("Comprobaciones")
    private val mRouterScanTitle =
        ComposeTextState("Sin comprobar todavía")
    private val mRouterScanDetail = ComposeTextState(
        "Puertos de administración y servicios inseguros, " +
            "por TCP real."
    )
    private val mRouterScanPercent = ComposeTextState("0%")
    private val mRouterProgress = ComposeProgressState()
    private val mRouterProgressLabel =
        ComposeTextState("0 / 8 comprobaciones")
    private val mRouterScore = ComposeTextState("—")
    private val mRouterResultSummary = ComposeTextState(
        "Ejecuta las comprobaciones para ver hallazgos reales."
    )
    private val mRouterResultCounts = ComposeTextState()
    private val mFindingRows = mutableStateListOf<Check>()
    private var mFindingsSearched by mutableStateOf(false)

    @Volatile
    private var mRunning: Boolean = false

    @Volatile
    private var mCancel: Boolean = false

    private val mCheckDetails: MutableList<ComposeTextState> =
        ArrayList<ComposeTextState>()
    private val mCheckBadges: MutableList<ComposeTextState> =
        ArrayList<ComposeTextState>()
    private val mOpen: BooleanArray = BooleanArray(CHECKS.size)
    private val mDone: BooleanArray = BooleanArray(CHECKS.size)

    override fun isAllowedTarget(target: Target?): Boolean {
        return target!!.isRouter()
    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        mLog = ComposeLiveLog(this)
        mTarget = System.getCurrentTarget()
        buildCheckRows()
        populate()
    }

    private fun onCheckButton() {
        if (mRunning) {
            mCancel = true
            if (mLog != null)
                mLog!!.log("Deteniendo comprobaciones…")
        } else {
            runChecks()
        }
    }

    private fun host(): String {
        return if (mTarget == null || mTarget!!.getAddress() == null)
            "" else mTarget!!.getAddress()!!.getHostAddress() ?: ""
    }

    /** Héroe, tarjetas e Información con datos reales. */
    private fun populate() {
        if (mTarget == null) {
            setText(mRouterName, "Sin objetivo")
            setText(
                mRouterVendor,
                "Elige el router en Dispositivos"
            )
            setText(mRouterStateChip, "○ Sin objetivo")
            return
        }
        val endpoint = mTarget!!.getEndpoint()
        val mac = if (endpoint == null) ""
            else endpoint.getHardwareAsString()
        val vendor: String? = if (endpoint == null) null
            else System.getMacVendor(endpoint.getHardware())
        setText(
            mHeaderSubtitle,
            "Router principal · " + host()
        )
        setText(
            mRouterName, if (mTarget!!.hasAlias())
                mTarget!!.getAlias() else "Router principal"
        )
        setText(
            mRouterVendor, if (vendor == null
                || vendor.trim().isEmpty()
            )
                "Fabricante desconocido" else vendor.trim()
        )
        setText(mRouterAddress, host())
        val chip = mRouterStateChip
        chip.setText(
            if (mTarget!!.isConnected())
                "● En línea" else "○ Sin conexión detectada"
        )
        chip.setTextColor(
            if (mTarget!!.isConnected())
                0xFF39FF6A.toInt() else 0xFFFFB020.toInt()
        )

        // Wi-Fi/señal solo si Android los entrega de verdad.
        var ssid: String? = null
        var rssi = Integer.MIN_VALUE
        try {
            val network = System.getNetwork()
            if (network != null)
                ssid = network.getSSID()
            val wifi = getApplicationContext()
                .getSystemService(Context.WIFI_SERVICE) as WifiManager?
            val info = if (wifi == null) null
                else wifi.getConnectionInfo()
            if (info != null && info.getNetworkId() != -1)
                rssi = info.getRssi()
        } catch (e: Exception) {
            AppLog.error("Leyendo Wi-Fi del panel Router", e)
        }
        setText(
            mRouterWifi, if (ssid == null || ssid.isEmpty())
                "Sin datos Wi-Fi" else ssid
        )
        if (rssi == Integer.MIN_VALUE) {
            setText(mRouterSignal, "—")
            setText(mRouterSignalLabel, "sin datos Wi-Fi")
        } else {
            setText(mRouterSignal, rssi.toString() + " dBm")
            setText(
                mRouterSignalLabel, if (rssi >= -50)
                    "Excelente" else if (rssi >= -65) "Buena"
                else if (rssi >= -75) "Regular" else "Débil"
            )
        }

        var devices = 0
        try {
            for (target in System.getTargets())
                if (target.getType() == Target.Type.ENDPOINT)
                    devices++
        } catch (e: Exception) {
            AppLog.error("Contando dispositivos detectados", e)
        }
        setText(mRouterDevices, devices.toString())

        val os: String? = mTarget!!.getDeviceOS()
        val knownPorts = mTarget!!.getOpenPorts().size
        val exploits = if (mTarget!!.getExploits() == null) 0
            else mTarget!!.getExploits().size
        val table = StringBuilder()
        table.append("Nombre        ").append(
            if (mTarget!!.hasAlias())
                mTarget!!.getAlias() else "Router principal"
        )
        table.append("\nIP / MAC      ").append(host())
        if (mac != null && !mac.isEmpty())
            table.append(" · ").append(mac)
        table.append("\nFabricante    ").append(
            if (vendor == null
                || vendor.trim().isEmpty()
            )
                "Desconocido" else vendor.trim()
        )
        table.append("\nPuerta enlace ")
            .append(if (mTarget!!.isRouter()) "Sí" else "No")
        table.append("\nRed Wi-Fi     ").append(
            if (ssid == null
                || ssid.isEmpty()
            ) "Sin datos" else ssid
        )
        table.append("\nSistema       ").append(
            if (os == null
                || os.trim().isEmpty()
            ) "Desconocido" else os.trim()
        )
        table.append("\nPuertos conoc.").append(' ')
            .append(knownPorts)
            .append(
                if (knownPorts == 0)
                    " (sin escaneo previo)" else ""
            )
        table.append("\nHallazgos CVE ").append(exploits)
            .append(
                if (exploits == 0)
                    " (sin búsqueda previa)" else ""
            )
        table.append("\nFirmware/WPS  No medible sin credenciales")
        setText(mRouterInfoTable, table.toString())
        if (mLog != null)
            mLog!!.log(
                "Panel Router: " + host()
                    + (if (mTarget!!.isRouter())
                    " (puerta de enlace)" else "")
            )
    }

    private fun setText(
        state: ComposeTextState, text: String?
    ) {
        state.setText(text)
    }

    /** Filas de comprobación (Pendiente hasta medir). */
    private fun buildCheckRows() {
        mCheckDetails.clear()
        mCheckBadges.clear()
        for (check in CHECKS) {
            mCheckDetails.add(
                ComposeTextState(
                    check.port.toString() + "/tcp · Pendiente"
                )
            )
            mCheckBadges.add(
                ComposeTextState("PENDIENTE").apply {
                    setTextColor(0xFFB9D8C0.toInt())
                }
            )
        }
    }

    /** Comprobaciones TCP reales, secuenciales y cancelables. */
    private fun runChecks() {
        if (mTarget == null || host().isEmpty()) {
            Toast.makeText(
                this,
                "Elige primero el router en Dispositivos.",
                Toast.LENGTH_LONG
            ).show()
            return
        }
        mRunning = true
        mCancel = false
        for (i in CHECKS.indices) {
            mOpen[i] = false
            mDone[i] = false
            mCheckDetails.get(i).setText(
                CHECKS[i].port.toString() + "/tcp · Pendiente"
            )
            mCheckBadges.get(i).setText("PENDIENTE")
            mCheckBadges.get(i).setTextColor(0xFFB9D8C0.toInt())
        }
        setText(mRouterCheckLabel, "DETENER ESCANEO")
        setText(mRouterScanTitle, "Escaneo en curso…")
        setText(
            mRouterScanDetail,
            "Analizando puertos de " + host()
        )
        AppLog.button("Panel Router: comprobaciones " + host())
        if (mLog != null)
            mLog!!.log("Comprobaciones TCP sobre " + host() + "…")
        val host = host()
        Thread(object : Runnable {
            override fun run() {
                for (i in CHECKS.indices) {
                    if (mCancel)
                        break
                    val index = i
                    val open = tcpOpen(host, CHECKS[i].port)
                    mOpen[i] = open
                    mDone[i] = true
                    if (mLog != null)
                        mLog!!.log(
                            CHECKS[i].port.toString() + "/tcp "
                                + (if (open) "abierto" else "cerrado/filtrado")
                                + " · " + CHECKS[i].title
                        )
                    runOnUiThread(object : Runnable {
                        override fun run() {
                            showCheckResult(index)
                            showProgress()
                        }
                    })
                }
                runOnUiThread(object : Runnable {
                    override fun run() {
                        mRunning = false
                        setText(
                            mRouterCheckLabel,
                            "Comprobaciones"
                        )
                        setText(
                            mRouterScanTitle, if (mCancel)
                                "Escaneo detenido"
                            else
                                "Comprobaciones terminadas"
                        )
                        setText(
                            mRouterScanDetail, if (mCancel)
                                "Resultado parcial con lo medido."
                            else
                                "Resultado con lo medido por TCP."
                        )
                        showProgress()
                        showResult()
                    }
                })
            }
        }, "router-checks").start()
    }

    private fun tcpOpen(host: String?, port: Int): Boolean {
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(host, port), 1200)
            return true
        } catch (e: IOException) {
            return false
        } finally {
            try {
                socket.close()
            } catch (ignored: IOException) {
            }
        }
    }

    private fun showCheckResult(index: Int) {
        val check = CHECKS[index]
        if (mOpen[index]) {
            mCheckDetails.get(index).setText(check.openDetail)
            mCheckBadges.get(index).setText(check.openBadge)
            mCheckBadges.get(index).setTextColor(check.openColor)
        } else {
            mCheckDetails.get(index).setText(
                check.port.toString() + "/tcp cerrado o filtrado"
            )
            mCheckBadges.get(index).setText("SEGURO")
            mCheckBadges.get(index).setTextColor(0xFF39FF6A.toInt())
        }
    }

    private fun doneCount(): Int {
        var done = 0
        for (value in mDone)
            if (value)
                done++
        return done
    }

    private fun showProgress() {
        val done = doneCount()
        val percent = Math.round(100f * done / CHECKS.size)
        mRouterProgress.progress = percent
        setText(mRouterScanPercent, percent.toString() + "%")
        setText(
            mRouterProgressLabel,
            done.toString() + " / " + CHECKS.size + " comprobaciones"
        )
    }

    /**
     * Resultado: índice = % de comprobaciones hechas sin
     * hallazgo (443 abierto no es hallazgo), conteos reales y
     * recomendaciones solo de lo medido abierto.
     */
    private fun showResult() {
        val done = doneCount()
        if (done == 0)
            return
        var findings = 0
        var critical = 0
        var review = 0
        mFindingRows.clear()
        for (i in CHECKS.indices) {
            if (!mDone[i] || !mOpen[i]
                || CHECKS[i].port == 443
            )
                continue
            findings++
            if ("CRÍTICO" == CHECKS[i].openBadge
                || "ALTO" == CHECKS[i].openBadge
            )
                critical++
            else
                review++
            mFindingRows.add(CHECKS[i])
        }
        mFindingsSearched = true
        val score = Math.round(100f * (done - findings) / done)
        setText(mRouterScore, score.toString())
        setText(
            mRouterResultSummary, if (findings == 0)
                "No se detectaron hallazgos en lo comprobado."
            else
                "Se detectaron " + findings + " hallazgos en "
                    + done + " comprobaciones."
        )
        setText(
            mRouterResultCounts,
            "● Seguros " + (done - findings)
                + "   ● Revisar " + review
                + "   ● Críticos/altos " + critical
        )
        val result = "Panel Router " + host() + ": " + score +
            "/100 sin hallazgos (" + findings + " en " + done +
            " comprobaciones)"
        AppLog.result(result)
        if (mLog != null)
            mLog!!.log(result)
    }

    /** Panel real del router: HTTPS si se midió, si no HTTP. */
    private fun openRouterPanel() {
        if (host().isEmpty()) {
            Toast.makeText(
                this,
                "Elige primero el router en Dispositivos.",
                Toast.LENGTH_LONG
            ).show()
            return
        }
        val https = mDone[1] && mOpen[1]
        val url = (if (https) "https://" else "http://") + host() + "/"
        if (mLog != null)
            mLog!!.log("Abriendo panel del router: " + url)
        try {
            startActivity(
                Intent(
                    Intent.ACTION_VIEW,
                    Uri.parse(url)
                )
            )
        } catch (e: ActivityNotFoundException) {
            System.errorLogging(e)
            Toast.makeText(
                this, R.string.no_activities_for_url,
                Toast.LENGTH_LONG
            ).show()
        }
    }

    /** Informe de texto con solo datos medidos/conocidos. */
    private fun exportReport() {
        val report = StringBuilder()
        report.append("Panel Router · ").append(host())
            .append('\n')
        report.append(mRouterInfoTable.text).append("\n\n")
        report.append("Comprobaciones TCP:\n")
        for (i in CHECKS.indices) {
            report.append("- ").append(CHECKS[i].title)
                .append(" (").append(CHECKS[i].port).append("/tcp): ")
                .append(
                    if (!mDone[i]) "sin comprobar"
                    else if (mOpen[i]) CHECKS[i].openDetail
                    else "cerrado o filtrado"
                )
                .append('\n')
        }
        report.append('\n').append(mRouterResultSummary.text)
            .append('\n')
        val send = Intent(Intent.ACTION_SEND)
        send.setType("text/plain")
        send.putExtra(
            Intent.EXTRA_SUBJECT,
            "Panel Router " + host()
        )
        send.putExtra(Intent.EXTRA_TEXT, report.toString())
        try {
            startActivity(
                Intent.createChooser(
                    send,
                    "Exportar informe"
                )
            )
        } catch (e: ActivityNotFoundException) {
            System.errorLogging(e)
            Toast.makeText(
                this, R.string.no_activities_for_url,
                Toast.LENGTH_LONG
            ).show()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        mCancel = true
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    override fun onActionClick(context: Context?) {
        if (context == null)
            return
        try {
            val uri = "https://routerpwn.com/"
            val browser = Intent(
                Intent.ACTION_VIEW,
                Uri.parse(uri)
            )
            // Desde un contexto que no es actividad (p. ej. aplicación)
            // startActivity sin esta flag lanza AndroidRuntimeException
            // y cierra la app; con actividad se abre sobre la tarea actual
            // y al volver se regresa a cSploit.
            if (context !is Activity)
                browser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

            context.startActivity(browser)
        } catch (e: ActivityNotFoundException) {
            System.errorLogging(e)
            // Sin cast ciego: el diálogo exige FragmentActivity; con otro
            // contexto se avisa con Toast en vez de cerrar por ClassCast.
            if (context is FragmentActivity)
                ErrorDialog(
                    context.getString(R.string.error),
                    context.getString(R.string.no_activities_for_url),
                    context
                ).show()
            else
                Toast.makeText(
                    context, R.string.no_activities_for_url,
                    Toast.LENGTH_LONG
                ).show()
        } catch (e: SecurityException) {
            System.errorLogging(e)
            // Sin cast ciego: el diálogo exige FragmentActivity; con otro
            // contexto se avisa con Toast en vez de cerrar por ClassCast.
            if (context is FragmentActivity)
                ErrorDialog(
                    context.getString(R.string.error),
                    context.getString(R.string.no_activities_for_url),
                    context
                ).show()
            else
                Toast.makeText(
                    context, R.string.no_activities_for_url,
                    Toast.LENGTH_LONG
                ).show()
        }
    }


    /** Pantalla Compose pura (diseno 04, sin layout XML). */
    @Composable
    override fun ComposeContent() {
        PluginScreen(this) {
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "←", color = ComposeColor.White,
                    fontSize = 24.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier
                        .size(44.dp)
                        .clickable { onBackPressed() }
                        .padding(top = 6.dp)
                )
                Column(
                    Modifier.weight(1f),
                    horizontalAlignment =
                        Alignment.CenterHorizontally
                ) {
                    Text(
                        "Panel Router",
                        color = ComposeColor.White,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )
                    StateText(
                        mHeaderSubtitle,
                        color = PluginColors.Muted,
                        fontSize = 13.sp, maxLines = 1
                    )
                }
                Image(
                    painter = painterResource(
                        R.drawable.ic_hex_shield
                    ),
                    contentDescription = null,
                    modifier = Modifier
                        .size(34.dp)
                        .padding(4.dp)
                )
            }
            Spacer(Modifier.height(10.dp))
            PluginCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        StateText(
                            mRouterName, fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1
                        )
                        StateText(
                            mRouterVendor,
                            color = PluginColors.Muted,
                            fontSize = 13.sp, maxLines = 1
                        )
                        Spacer(Modifier.height(4.dp))
                        StateText(
                            mRouterAddress,
                            color = PluginColors.Phosphor,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1
                        )
                        Spacer(Modifier.height(8.dp))
                        StateChip(mRouterStateChip)
                    }
                    Spacer(Modifier.width(12.dp))
                    PluginIconBox(
                        R.drawable.ic_hex_router_pwn,
                        size = 96.dp, iconPadding = 16.dp
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth()) {
                RouterStatCard(
                    "Red Wi-Fi", mRouterWifi, null,
                    Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                RouterStatCard(
                    "Dispositivos", mRouterDevices,
                    "detectados", Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                RouterStatCard(
                    "Señal", mRouterSignal,
                    null, Modifier.weight(1f),
                    subState = mRouterSignalLabel
                )
            }
            Spacer(Modifier.height(16.dp))
            Text(
                "Información", color = ComposeColor.White,
                fontSize = 17.sp, fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(9.dp))
            PluginCard {
                StateText(
                    mRouterInfoTable,
                    color = ComposeColor(0xFFD7E8DA),
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(Modifier.height(16.dp))
            Text(
                "Comprobaciones de seguridad",
                color = ComposeColor.White,
                fontSize = 17.sp, fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(9.dp))
            PluginCard(contentPadding = 12.dp) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painter = painterResource(
                            R.drawable.ic_hex_shield
                        ),
                        contentDescription = null,
                        modifier = Modifier
                            .size(40.dp)
                            .padding(5.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        StateText(
                            mRouterScanTitle, fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                        StateText(
                            mRouterScanDetail,
                            color = PluginColors.Muted,
                            fontSize = 12.sp
                        )
                    }
                    StateText(
                        mRouterScanPercent,
                        color = PluginColors.Phosphor,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
            Spacer(Modifier.height(9.dp))
            PluginProgress(mRouterProgress)
            Spacer(Modifier.height(5.dp))
            StateText(
                mRouterProgressLabel,
                color = PluginColors.Muted, fontSize = 12.sp
            )
            Spacer(Modifier.height(9.dp))
            PluginCard(contentPadding = 12.dp) {
                CHECKS.forEachIndexed { index, check ->
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp),
                        verticalAlignment =
                            Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                check.title,
                                color = ComposeColor.White,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold
                            )
                            if (index < mCheckDetails.size) {
                                StateText(
                                    mCheckDetails[index],
                                    color = PluginColors.Muted,
                                    fontSize = 12.sp
                                )
                            }
                        }
                        if (index < mCheckBadges.size) {
                            StateChip(
                                mCheckBadges[index],
                                color = PluginColors.Muted
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(
                "Resultado de seguridad",
                color = ComposeColor.White,
                fontSize = 17.sp, fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(9.dp))
            PluginCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(
                        horizontalAlignment =
                            Alignment.CenterHorizontally
                    ) {
                        StateText(
                            mRouterScore, fontSize = 34.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            "/ 100 sin hallazgos",
                            color = ComposeColor(0xFF7FA98A),
                            fontSize = 11.sp
                        )
                    }
                    Spacer(Modifier.width(16.dp))
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Nivel de seguridad",
                            color = ComposeColor.White,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(Modifier.height(3.dp))
                        StateText(
                            mRouterResultSummary,
                            color = PluginColors.Muted,
                            fontSize = 12.sp
                        )
                        Spacer(Modifier.height(7.dp))
                        StateText(
                            mRouterResultCounts,
                            color = ComposeColor(0xFFD7E8DA),
                            fontSize = 12.sp
                        )
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
            Text(
                "Hallazgos y recomendaciones",
                color = ComposeColor.White,
                fontSize = 15.sp, fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(8.dp))
            if (mFindingRows.isEmpty()) {
                PluginCard(contentPadding = 12.dp) {
                    Text(
                        if (mFindingsSearched)
                            "Sin hallazgos en las " +
                                "comprobaciones hechas. " +
                                "Firmware, WPS y contraseña " +
                                "no se midieron: revísalos " +
                                "en el panel del router."
                        else
                            "Todavía sin resultados: no se " +
                                "afirma ningún hallazgo sin " +
                                "medirlo.",
                        color = PluginColors.Muted,
                        fontSize = 13.sp
                    )
                }
            } else {
                mFindingRows.forEach { check ->
                    PluginCard(
                        modifier = Modifier.padding(bottom = 8.dp),
                        contentPadding = 12.dp
                    ) {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment =
                                Alignment.CenterVertically
                        ) {
                            Text(
                                check.title + " · " +
                                    check.port + "/tcp",
                                color = ComposeColor.White,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f)
                            )
                            Box(
                                modifier = Modifier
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
                                        vertical = 3.dp
                                    )
                            ) {
                                Text(
                                    check.openBadge,
                                    color = ComposeColor(
                                        check.openColor
                                    ),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                        Spacer(Modifier.height(5.dp))
                        Text(
                            check.openDetail + "\n" +
                                check.recommendation,
                            color = PluginColors.Muted,
                            fontSize = 12.sp
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            LiveLogPanel(mLog)
            Spacer(Modifier.height(14.dp))
            PrimaryButton(
                text = mRouterCheckLabel.displayText(),
                onClick = { onCheckButton() },
                modifier = Modifier.fillMaxWidth(),
                height = 54.dp
            )
            Spacer(Modifier.height(9.dp))
            Row(Modifier.fillMaxWidth()) {
                OutlineButton(
                    text = "Configurar",
                    onClick = { openRouterPanel() },
                    modifier = Modifier.weight(1f),
                    height = 50.dp
                )
                Spacer(Modifier.width(9.dp))
                OutlineButton(
                    text = "RouterPwn web",
                    onClick = { onActionClick(this@RouterPwn) },
                    modifier = Modifier.weight(1f),
                    height = 50.dp
                )
            }
            Spacer(Modifier.height(9.dp))
            OutlineButton(
                text = "Exportar informe",
                onClick = { exportReport() },
                modifier = Modifier.fillMaxWidth(),
                height = 50.dp
            )
        }
    }

    @Composable
    private fun RouterStatCard(
        label: String,
        value: ComposeTextState,
        sub: String?,
        modifier: Modifier = Modifier,
        subState: ComposeTextState? = null
    ) {
        PluginCard(modifier = modifier, contentPadding = 11.dp) {
            Text(
                label, color = PluginColors.Muted,
                fontSize = 12.sp
            )
            Spacer(Modifier.height(4.dp))
            StateText(
                value, fontSize = 14.sp,
                fontWeight = FontWeight.Bold, maxLines = 1
            )
            if (subState != null) {
                StateText(
                    subState,
                    color = ComposeColor(0xFF7FA98A),
                    fontSize = 11.sp, maxLines = 1
                )
            } else if (sub != null) {
                Text(
                    sub, color = ComposeColor(0xFF7FA98A),
                    fontSize = 11.sp
                )
            }
        }
    }

    companion object {
        private val CHECKS: Array<Check> = arrayOf(
            Check(
                80, "Administración web HTTP",
                "80/tcp abierto · panel sin cifrar", "REVISAR",
                0xFFFFB020.toInt(),
                "Usa HTTPS para administrar el router y desactiva "
                    + "HTTP si el panel lo permite."
            ),
            Check(
                443, "Administración web HTTPS",
                "443/tcp abierto · panel cifrado", "CIFRADO",
                0xFF39FF6A.toInt(),
                "Panel cifrado disponible: prefiérelo frente a HTTP."
            ),
            Check(
                23, "Telnet",
                "23/tcp abierto · texto plano", "CRÍTICO",
                0xFFFF5252.toInt(),
                "Desactiva Telnet: viaja sin cifrar."
            ),
            Check(
                21, "FTP",
                "21/tcp abierto · texto plano", "ALTO",
                0xFFFF8A3D.toInt(),
                "Desactiva FTP o sustitúyelo por SFTP/FTPS."
            ),
            Check(
                53, "DNS del router",
                "53/tcp abierto · resolvedor en LAN", "REVISAR",
                0xFFFFB020.toInt(),
                "Comprueba que el DNS solo responde en tu LAN."
            ),
            Check(
                22, "SSH",
                "22/tcp abierto · administración remota", "REVISAR",
                0xFFFFB020.toInt(),
                "SSH solo si lo usas, con clave y sin acceso WAN."
            ),
            Check(
                8080, "Administración alternativa",
                "8080/tcp abierto · panel alternativo", "REVISAR",
                0xFFFFB020.toInt(),
                "Revisa qué servicio escucha en 8080 y ciérralo "
                    + "si no lo necesitas."
            ),
            Check(
                7547, "Gestión remota TR-069",
                "7547/tcp abierto · gestión del operador", "ALTO",
                0xFFFF8A3D.toInt(),
                "TR-069 abierto: pregunta a tu operador o "
                    + "desactívalo si el panel lo permite."
            )
        )
    }
}
