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
import android.graphics.Typeface
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import org.csploit.android.R
import org.csploit.android.core.AppLog
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.LiveLog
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
    R.layout.plugin_router_pwn,
    R.drawable.ic_hex_router_pwn
) {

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
    private var mLog: LiveLog? = null

    @Volatile
    private var mRunning: Boolean = false

    @Volatile
    private var mCancel: Boolean = false

    private val mCheckDetails: MutableList<TextView> =
        ArrayList<TextView>()
    private val mCheckBadges: MutableList<TextView> =
        ArrayList<TextView>()
    private val mOpen: BooleanArray = BooleanArray(CHECKS.size)
    private val mDone: BooleanArray = BooleanArray(CHECKS.size)

    override fun isAllowedTarget(target: Target?): Boolean {
        return target!!.isRouter()
    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        BottomNav.setup(
            this, findViewById<View>(R.id.routerRoot),
            BottomNav.TOOLS, null
        )
        mLog = LiveLog(this)
        mTarget = System.getCurrentTarget()
        buildCheckRows()
        populate()
        findViewById<View>(R.id.routerBack)
            .setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    onBackPressed()
                }
            })
        findViewById<View>(R.id.routerCheckButton)
            .setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    if (mRunning) {
                        mCancel = true
                        if (mLog != null)
                            mLog!!.log("Deteniendo comprobaciones…")
                    } else {
                        runChecks()
                    }
                }
            })
        findViewById<View>(R.id.routerPanelButton)
            .setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    openRouterPanel()
                }
            })
        findViewById<View>(R.id.routerWebButton)
            .setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    onActionClick(this@RouterPwn)
                }
            })
        findViewById<View>(R.id.routerExportButton)
            .setOnClickListener(object : View.OnClickListener {
                override fun onClick(v: View) {
                    exportReport()
                }
            })
    }

    private fun host(): String {
        return if (mTarget == null || mTarget!!.getAddress() == null)
            "" else mTarget!!.getAddress()!!.getHostAddress() ?: ""
    }

    /** Héroe, tarjetas e Información con datos reales. */
    private fun populate() {
        if (mTarget == null) {
            setText(R.id.routerName, "Sin objetivo")
            setText(
                R.id.routerVendor,
                "Elige el router en Dispositivos"
            )
            setText(R.id.routerStateChip, "○ Sin objetivo")
            return
        }
        val endpoint = mTarget!!.getEndpoint()
        val mac = if (endpoint == null) ""
            else endpoint.getHardwareAsString()
        val vendor: String? = if (endpoint == null) null
            else System.getMacVendor(endpoint.getHardware())
        setText(
            R.id.routerHeaderSubtitle,
            "Router principal · " + host()
        )
        setText(
            R.id.routerName, if (mTarget!!.hasAlias())
                mTarget!!.getAlias() else "Router principal"
        )
        setText(
            R.id.routerVendor, if (vendor == null
                || vendor.trim().isEmpty()
            )
                "Fabricante desconocido" else vendor.trim()
        )
        setText(R.id.routerAddress, host())
        val chip = findViewById<TextView>(
            R.id.routerStateChip
        )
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
            R.id.routerWifi, if (ssid == null || ssid.isEmpty())
                "Sin datos Wi-Fi" else ssid
        )
        if (rssi == Integer.MIN_VALUE) {
            setText(R.id.routerSignal, "—")
            setText(R.id.routerSignalLabel, "sin datos Wi-Fi")
        } else {
            setText(R.id.routerSignal, rssi.toString() + " dBm")
            setText(
                R.id.routerSignalLabel, if (rssi >= -50)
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
        setText(R.id.routerDevices, devices.toString())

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
        setText(R.id.routerInfoTable, table.toString())
        if (mLog != null)
            mLog!!.log(
                "Panel Router: " + host()
                    + (if (mTarget!!.isRouter())
                    " (puerta de enlace)" else "")
            )
    }

    private fun setText(id: Int, text: String?) {
        val view = findViewById<TextView>(id)
        if (view != null)
            view.setText(text)
    }

    /** Filas de comprobación (Pendiente hasta medir). */
    private fun buildCheckRows() {
        val container = findViewById<LinearLayout>(
            R.id.routerChecks
        )
        container.removeAllViews()
        mCheckDetails.clear()
        mCheckBadges.clear()
        for (check in CHECKS) {
            val row = LinearLayout(this)
            row.setOrientation(LinearLayout.HORIZONTAL)
            row.setGravity(Gravity.CENTER_VERTICAL)
            row.setPadding(0, dp(8), 0, dp(8))

            val texts = LinearLayout(this)
            texts.setOrientation(LinearLayout.VERTICAL)
            texts.setLayoutParams(
                LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
                )
            )
            val title = TextView(this)
            title.setText(check.title)
            title.setTextColor(0xFFFFFFFF.toInt())
            title.setTextSize(14f)
            title.setTypeface(null, Typeface.BOLD)
            val detail = TextView(this)
            detail.setText(check.port.toString() + "/tcp · Pendiente")
            detail.setTextColor(0xFFB9D8C0.toInt())
            detail.setTextSize(12f)
            texts.addView(title)
            texts.addView(detail)

            val badge = TextView(this)
            badge.setText("PENDIENTE")
            badge.setTextColor(0xFFB9D8C0.toInt())
            badge.setTextSize(11f)
            badge.setTypeface(null, Typeface.BOLD)
            badge.setBackgroundResource(R.drawable.bg_design04_chip)
            badge.setPadding(dp(9), dp(3), dp(9), dp(3))

            row.addView(texts)
            row.addView(badge)
            container.addView(row)
            mCheckDetails.add(detail)
            mCheckBadges.add(badge)
        }
    }

    private fun dp(value: Int): Int {
        return Math.round(
            value * getResources()
                .getDisplayMetrics().density
        )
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
        setText(R.id.routerCheckLabel, "DETENER ESCANEO")
        setText(R.id.routerScanTitle, "Escaneo en curso…")
        setText(
            R.id.routerScanDetail,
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
                            R.id.routerCheckLabel,
                            "Comprobaciones"
                        )
                        setText(
                            R.id.routerScanTitle, if (mCancel)
                                "Escaneo detenido"
                            else
                                "Comprobaciones terminadas"
                        )
                        setText(
                            R.id.routerScanDetail, if (mCancel)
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
        val bar = findViewById<ProgressBar>(
            R.id.routerProgress
        )
        bar.setProgress(percent)
        setText(R.id.routerScanPercent, percent.toString() + "%")
        setText(
            R.id.routerProgressLabel,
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
        val container = findViewById<LinearLayout>(
            R.id.routerFindings
        )
        container.removeAllViews()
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
            container.addView(findingCard(CHECKS[i]))
        }
        if (findings == 0) {
            val empty = TextView(this)
            empty.setText(
                "Sin hallazgos en las comprobaciones "
                    + "hechas. Firmware, WPS y contraseña no se "
                    + "midieron: revísalos en el panel del router."
            )
            empty.setTextColor(0xFFB9D8C0.toInt())
            empty.setTextSize(13f)
            empty.setBackgroundResource(R.drawable.bg_design04_card)
            empty.setPadding(dp(12), dp(12), dp(12), dp(12))
            container.addView(empty)
        }
        val score = Math.round(100f * (done - findings) / done)
        setText(R.id.routerScore, score.toString())
        setText(
            R.id.routerResultSummary, if (findings == 0)
                "No se detectaron hallazgos en lo comprobado."
            else
                "Se detectaron " + findings + " hallazgos en "
                    + done + " comprobaciones."
        )
        setText(
            R.id.routerResultCounts,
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

    private fun findingCard(check: Check): View {
        val card = LinearLayout(this)
        card.setOrientation(LinearLayout.VERTICAL)
        card.setBackgroundResource(R.drawable.bg_design04_card)
        card.setPadding(dp(12), dp(10), dp(12), dp(10))
        val params =
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        params.topMargin = dp(8)
        card.setLayoutParams(params)

        val header = LinearLayout(this)
        header.setOrientation(LinearLayout.HORIZONTAL)
        header.setGravity(Gravity.CENTER_VERTICAL)
        val title = TextView(this)
        title.setText(check.title + " · " + check.port + "/tcp")
        title.setTextColor(0xFFFFFFFF.toInt())
        title.setTextSize(14f)
        title.setTypeface(null, Typeface.BOLD)
        title.setLayoutParams(
            LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
            )
        )
        val badge = TextView(this)
        badge.setText(check.openBadge)
        badge.setTextColor(check.openColor)
        badge.setTextSize(11f)
        badge.setTypeface(null, Typeface.BOLD)
        badge.setBackgroundResource(R.drawable.bg_design04_chip)
        badge.setPadding(dp(9), dp(3), dp(9), dp(3))
        header.addView(title)
        header.addView(badge)

        val detail = TextView(this)
        detail.setText(
            check.openDetail + "\n"
                + check.recommendation
        )
        detail.setTextColor(0xFFB9D8C0.toInt())
        detail.setTextSize(12f)
        detail.setPadding(0, dp(5), 0, 0)

        card.addView(header)
        card.addView(detail)
        return card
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
        val info = findViewById<TextView>(
            R.id.routerInfoTable
        )
        if (info != null)
            report.append(info.getText()).append("\n\n")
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
        val summary = findViewById<TextView>(
            R.id.routerResultSummary
        )
        if (summary != null)
            report.append('\n').append(summary.getText())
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
