package org.csploit.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.graphics.Color
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import io.github.muntashirakon.adb.AdbStream
import org.csploit.android.adb.AdbKeyStore
import org.csploit.android.adb.AdbUsbClient
import org.csploit.android.adb.AdbWirelessManager
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivateFiles
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.net.Target
import org.csploit.android.plugins.PortScanner
import org.csploit.android.usb.UsbInspector
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.ConnectException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.regex.Pattern

/**
 * Pantalla de opciones de «Depuración inalámbrica» y «Conexión USB»,
 * clon de las imágenes «Diseño completo nuevo 04» (negro, verde
 * fosforescente): héroe con chip de estado, estadísticas,
 * Emparejamiento, Conexión ADB, Dispositivos autorizados, Acciones,
 * Modo de conexión/Capacidades, Permisos e Identificación USB. Todo es real: emparejamiento/conexión ADB, getprop,
 * shell con salida real y escaneo TCP de puertos comunes contra el
 * aparato conectado (o el escáner existente si el host es el
 * objetivo actual). Los errores se muestran distinguiendo timeout,
 * rechazo, código incorrecto y clave no autorizada.
 */
class AdbToolsActivity : AppCompatActivity() {

    private var mUsbMode: Boolean = false
    private val mExecutor: ExecutorService =
        Executors.newCachedThreadPool()
    private lateinit var mUsbClient: AdbUsbClient
    private var mUsbDevice: UsbDevice? = null
    private var mConnectedHost: String? = null
    private var mTetherGateway: String? = null
    private var mUsbPermissionReceiver: BroadcastReceiver? = null

    private lateinit var mStatus: TextView
    private lateinit var mProgress: View
    private lateinit var mDeviceInfo: TextView
    private lateinit var mShellOutput: TextView
    private lateinit var mScanOutput: TextView
    private lateinit var mAdvancedOutput: TextView
    private var mAdvancedRow: LinearLayout? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs: SharedPreferences =
            getSharedPreferences("THEME", 0)
        setTheme(
            if (themePrefs.getBoolean("isDark", true))
                R.style.DarkTheme else R.style.AppTheme
        )
        setContentView(R.layout.adb_tools)
        if (supportActionBar != null)
            supportActionBar!!.hide()
        BottomNav.setup(
            this, findViewById(R.id.adbRoot),
            BottomNav.TOOLS, null
        )

        val mode: String? = intent.getStringExtra(EXTRA_MODE)
        mUsbMode = MODE_USB == mode
        mUsbClient = AdbUsbClient(this)

        mStatus = findViewById(R.id.adbStatus)
        mProgress = findViewById(R.id.adbProgress)
        mDeviceInfo = findViewById(R.id.adbDeviceInfo)
        mShellOutput = findViewById(R.id.adbShellOutput)
        mScanOutput = findViewById(R.id.adbScanOutput)

        val title: TextView = findViewById(R.id.adbTitle)
        val subtitle: TextView = findViewById(R.id.adbSubtitle)
        val headerIcon: ImageView = findViewById(R.id.adbHeaderIcon)
        title.setText(
            if (mUsbMode) R.string.ui_module_usb
            else R.string.ui_module_wireless_debug
        )
        subtitle.setText(
            if (mUsbMode) R.string.ui_adb_usb_subtitle
            else R.string.ui_adb_wireless_subtitle
        )
        headerIcon.setImageResource(
            if (mUsbMode) R.drawable.ic_hex_usb
            else R.drawable.ic_hex_wireless_debug
        )
        headerIcon.setColorFilter(null)
        val heroTitle: TextView = findViewById(R.id.adbHeroTitle)
        if (mUsbMode)
            heroTitle.text = "Dispositivo USB"
        else
            heroTitle.setText(R.string.ui_module_wireless_debug)
        findViewById<TextView>(R.id.adbStat1Label).text =
            if (mUsbMode) "Tipo" else "Autorizados"
        findViewById<TextView>(R.id.adbStat2Label).text =
            if (mUsbMode) "Interfaces" else "Última conexión"
        findViewById<TextView>(R.id.adbStat3Label).text =
            if (mUsbMode) "Permiso USB" else "ADB seguro"
        findViewById<View>(R.id.adbWirelessCard).visibility =
            if (mUsbMode) View.GONE else View.VISIBLE
        findViewById<View>(R.id.adbUsbCard).visibility =
            if (mUsbMode) View.VISIBLE else View.GONE

        // Si venimos de un objetivo, su IP es el host de partida real.
        val target: Target? = System.getCurrentTarget()
        if (target != null && target.getAddress() != null) {
            val host: EditText = findViewById(R.id.adbHost)
            host.setText(target.getAddress()!!.hostAddress)
        }

        findViewById<View>(R.id.adbBack).setOnClickListener { finish() }
        findViewById<View>(R.id.adbPairButton)
            .setOnClickListener { pairWireless() }
        findViewById<View>(R.id.adbConnectButton)
            .setOnClickListener { connectWireless() }
        findViewById<View>(R.id.adbDisconnectButton)
            .setOnClickListener { disconnectAll() }
        findViewById<View>(R.id.adbMenu).setOnClickListener { showMenu() }
        findViewById<View>(R.id.adbUsbDisconnectButton)
            .setOnClickListener { disconnectAll() }
        findViewById<View>(R.id.adbAuthorizedRefresh)
            .setOnClickListener {
                refreshStatus()
                if (isConnected())
                    loadDeviceInfo()
            }
        findViewById<View>(R.id.adbUsbCapsRefresh)
            .setOnClickListener {
                refreshUsbDevices()
                refreshTether()
            }
        findViewById<View>(R.id.adbAddAction).setOnClickListener {
            val host: EditText = findViewById(R.id.adbHost)
            host.requestFocus()
            host.setSelection(host.text.length)
        }
        findViewById<View>(R.id.adbSyncAction).setOnClickListener {
            refreshStatus()
            if (isConnected())
                loadDeviceInfo()
            else
                toast(R.string.ui_adb_disconnected)
        }
        findViewById<View>(R.id.adbCleanAction)
            .setOnClickListener { forgetPairing() }
        findViewById<View>(R.id.adbUsbRefreshButton)
            .setOnClickListener { refreshUsbDevices() }
        findViewById<View>(R.id.adbUsbPermissionButton)
            .setOnClickListener { requestUsbPermission() }
        findViewById<View>(R.id.adbUsbConnectButton)
            .setOnClickListener { connectUsb() }
        findViewById<View>(R.id.adbTetherScanButton)
            .setOnClickListener {
                if (mTetherGateway != null)
                    scanHost(mTetherGateway!!)
                else
                    toast(R.string.ui_adb_tether_none)
            }
        findViewById<View>(R.id.adbShellRunButton)
            .setOnClickListener { runShell() }
        findViewById<View>(R.id.adbScanButton)
            .setOnClickListener {
                if (mConnectedHost != null)
                    scanHost(mConnectedHost!!)
                else
                    toast(R.string.ui_adb_no_info)
            }
        findViewById<View>(R.id.adbScanExistingButton)
            .setOnClickListener { openExistingScanner() }

        if (mUsbMode) {
            registerUsbPermissionReceiver()
            refreshUsbDevices()
            refreshTether()
        }
        setupAdvanced()
        refreshStatus()
    }

    override fun onDestroy() {
        val receiver = mUsbPermissionReceiver
        if (receiver != null) {
            try {
                unregisterReceiver(receiver)
            } catch (e: Exception) {
                // Ya desregistrado.
            }
        }
        mExecutor.shutdownNow()
        super.onDestroy()
    }

    // ------------------------------------------------------------------
    // Inalámbrico
    // ------------------------------------------------------------------

    private fun hostInput(): String {
        val host: EditText = findViewById(R.id.adbHost)
        return host.text.toString().trim()
    }

    private fun portInput(id: Int): Int {
        val field: EditText = findViewById(id)
        return try {
            val port = Integer.parseInt(field.text.toString().trim())
            if (port in 1..65535) port else -1
        } catch (e: NumberFormatException) {
            -1
        }
    }

    private fun validHost(host: String?): Boolean {
        return host != null && host.isNotEmpty()
                && Pattern.matches("[A-Za-z0-9.\\-:]+", host)
    }

    private fun pairWireless() {
        val host: String = hostInput()
        val pairPort: Int = portInput(R.id.adbPairPort)
        val codeField: EditText = findViewById(R.id.adbPairCode)
        val code: String = codeField.text.toString().trim()
        if (!validHost(host)) {
            toast(R.string.ui_adb_error_invalid_host)
            return
        }
        if (pairPort < 0) {
            toast(R.string.ui_adb_error_invalid_port)
            return
        }
        if (!Pattern.matches("\\d{6}", code)) {
            toast(R.string.ui_adb_error_invalid_code)
            return
        }
        setWorking(true)
        runAsync({
            AdbWirelessManager.getInstance(this@AdbToolsActivity)
                .pairDevice(host, pairPort, code)
            getString(R.string.ui_adb_paired_ok)
        }, 45, true)
    }

    private fun connectWireless() {
        val host: String = hostInput()
        val port: Int = portInput(R.id.adbConnectPort)
        if (!validHost(host)) {
            toast(R.string.ui_adb_error_invalid_host)
            return
        }
        if (port < 0) {
            toast(R.string.ui_adb_error_invalid_port)
            return
        }
        setWorking(true)
        runAsync({
            val manager: AdbWirelessManager =
                AdbWirelessManager.getInstance(
                    this@AdbToolsActivity
                )
            manager.connectDevice(host, port)
            mConnectedHost = host
            ActivityLog.record(ActivityLog.Type.ADB, null, 0)
            getString(R.string.ui_adb_connected_ok)
        }, 30, false)
    }

    // ------------------------------------------------------------------
    // USB
    // ------------------------------------------------------------------

    private fun registerUsbPermissionReceiver() {
        mUsbPermissionReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (ACTION_USB_PERMISSION != intent.action)
                    return
                val granted = intent.getBooleanExtra(
                    UsbManager.EXTRA_PERMISSION_GRANTED, false
                )
                toast(
                    if (granted)
                        R.string.ui_adb_usb_permission_granted
                    else
                        R.string.ui_adb_usb_permission_denied
                )
                refreshUsbDevices()
            }
        }
        ContextCompat.registerReceiver(
            this, mUsbPermissionReceiver,
            IntentFilter(ACTION_USB_PERMISSION),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    private fun refreshUsbDevices() {
        val devices: MutableList<UsbDevice> =
            AdbUsbClient.findAdbDevices(this)
        val text: TextView = findViewById(R.id.adbUsbDevices)
        if (devices.isEmpty()) {
            mUsbDevice = null
            text.setText(R.string.ui_adb_usb_none)
            refreshUsbPanels(null)
            return
        }
        mUsbDevice = devices[0]
        val builder = StringBuilder()
        val manager =
            getSystemService(Context.USB_SERVICE) as UsbManager?
        for (device in devices) {
            if (builder.isNotEmpty())
                builder.append('\n')
            val name: String? = if (Build.VERSION.SDK_INT >= 21)
                device.productName else null
            builder.append(name ?: device.deviceName)
            builder.append(" · ")
                .append(
                    String.format(
                        Locale.US, "%04x:%04x",
                        device.vendorId, device.productId
                    )
                )
            if (manager != null && !manager.hasPermission(device))
                builder.append(" · ")
                    .append(
                        getString(
                            R.string.ui_state_no_permission
                        )
                    )
        }
        text.text = builder.toString()
        refreshUsbPanels(mUsbDevice)
    }

    /**
     * Héroe, estadísticas, capacidades, permisos e identificación
     * USB con datos reales del aparato (o su ausencia declarada).
     */
    private fun refreshUsbPanels(device: UsbDevice?) {
        val heroDetail: TextView = findViewById(R.id.adbHeroDetail)
        val identify: TextView = findViewById(R.id.adbUsbIdentify)
        val caps: LinearLayout = findViewById(R.id.adbUsbCapabilities)
        caps.removeAllViews()
        if (device == null) {
            heroDetail.setText(R.string.ui_adb_usb_none)
            identify.text = ""
            setText(R.id.adbStat1Value, "—")
            setText(R.id.adbStat2Value, "0")
            setText(R.id.adbStat3Value, "—")
            setText(
                R.id.adbUsbPermState,
                "Sin aparato USB conectado"
            )
            setText(R.id.adbUsbPermChip, "—")
            setText(
                R.id.adbUsbAdbState,
                "Sin aparato USB conectado"
            )
            setText(R.id.adbUsbAdbChip, "—")
            caps.addView(
                infoRow(
                    "Sin aparatos USB",
                    "Conecta uno por OTG y pulsa «Buscar de nuevo».",
                    "—", false
                )
            )
            return
        }
        val manager =
            getSystemService(Context.USB_SERVICE) as UsbManager?
        val permission = manager != null
                && manager.hasPermission(device)
        val adb = UsbInspector.hasAdbInterface(device)
        val name: String? = if (Build.VERSION.SDK_INT >= 21)
            device.productName else null
        val maker: String? = if (Build.VERSION.SDK_INT >= 21)
            device.manufacturerName else null
        heroDetail.text = (name ?: device.deviceName) +
                (if (maker != null) " · " + maker else "") +
                " · " + String.format(
            Locale.US, "%04x:%04x",
            device.vendorId, device.productId
        ) +
                (if (Build.VERSION.SDK_INT >= 23)
                    " · USB " + device.version else "")
        setText(
            R.id.adbStat1Value,
            UsbInspector.className(device.deviceClass)
        )
        setText(
            R.id.adbStat2Value,
            device.interfaceCount.toString()
        )
        setText(
            R.id.adbStat3Value,
            if (permission) "Concedido" else "Sin permiso"
        )
        setText(
            R.id.adbUsbPermState, if (permission)
                "Permitido para cSploit"
            else
                "Requiere autorización"
        )
        setText(
            R.id.adbUsbPermChip,
            if (permission) "● Concedido" else "○ Pendiente"
        )
        setText(
            R.id.adbUsbAdbState, if (adb)
                (if (isConnected()) "Conectado y autorizado"
                else "Interfaz ADB presente; falta conectar")
            else
                "Sin interfaz ADB en este aparato"
        )
        setText(
            R.id.adbUsbAdbChip,
            if (adb) "● Disponible" else "○ No expuesto"
        )
        for (capability in UsbInspector.capabilities(device)) {
            caps.addView(
                infoRow(
                    capability.label, capability.evidence,
                    if (capability.available) "Disponible"
                    else "No expuesto",
                    capability.available
                )
            )
        }
        identify.text = UsbInspector.describe(device)
    }

    private fun setText(id: Int, value: String) {
        findViewById<TextView>(id).text = value
    }

    /** Fila tarjeta de la imagen: icono, título, detalle y chip. */
    private fun infoRow(
        title: String, detail: String, chip: String,
        highlighted: Boolean
    ): View {
        val row = LinearLayout(this)
        row.orientation = LinearLayout.HORIZONTAL
        row.gravity = Gravity.CENTER_VERTICAL
        row.setBackgroundResource(
            if (highlighted)
                R.drawable.bg_design04_icon
            else
                R.drawable.bg_design04_card
        )
        val pad = dp(13)
        row.setPadding(pad, pad, pad, pad)
        val rowParams =
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        rowParams.topMargin = dp(8)
        row.layoutParams = rowParams
        val icon = ImageView(this)
        icon.setImageResource(
            if (mUsbMode) R.drawable.ic_hex_usb
            else R.drawable.ic_hex_phone
        )
        icon.setBackgroundResource(R.drawable.bg_design04_icon)
        icon.setPadding(dp(9), dp(9), dp(9), dp(9))
        row.addView(icon, LinearLayout.LayoutParams(dp(48), dp(48)))
        val texts = LinearLayout(this)
        texts.orientation = LinearLayout.VERTICAL
        val textsParams =
            LinearLayout.LayoutParams(
                0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f
            )
        textsParams.marginStart = dp(12)
        texts.layoutParams = textsParams
        val titleView = TextView(this)
        titleView.text = title
        titleView.setTextColor(Color.WHITE)
        titleView.textSize = 15f
        titleView.setTypeface(null, android.graphics.Typeface.BOLD)
        texts.addView(titleView)
        val detailView = TextView(this)
        detailView.text = detail
        detailView.setTextColor(Color.parseColor("#B9D8C0"))
        detailView.textSize = 13f
        texts.addView(detailView)
        row.addView(texts)
        val chipView = TextView(this)
        chipView.text = chip
        chipView.setTextColor(
            Color.parseColor(
                if (highlighted) "#39FF6A" else "#B9D8C0"
            )
        )
        chipView.textSize = 12f
        chipView.setTypeface(null, android.graphics.Typeface.BOLD)
        chipView.setBackgroundResource(R.drawable.bg_design04_chip)
        chipView.setPadding(dp(10), dp(3), dp(10), dp(3))
        row.addView(chipView)
        return row
    }

    private fun dp(value: Int): Int {
        return Math.round(
            value *
                    resources.displayMetrics.density
        )
    }

    private fun requestUsbPermission() {
        refreshUsbDevices()
        val device = mUsbDevice
        if (device == null) {
            toast(R.string.ui_adb_usb_none)
            return
        }
        val manager =
            getSystemService(Context.USB_SERVICE) as UsbManager?
        if (manager == null)
            return
        if (manager.hasPermission(device)) {
            toast(R.string.ui_adb_usb_permission_granted)
            return
        }
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            flags = flags or PendingIntent.FLAG_MUTABLE
        val intent = PendingIntent.getBroadcast(
            this, 0,
            Intent(ACTION_USB_PERMISSION), flags
        )
        manager.requestPermission(device, intent)
    }

    private fun connectUsb() {
        refreshUsbDevices()
        val device: UsbDevice? = mUsbDevice
        if (device == null) {
            toast(R.string.ui_adb_usb_none)
            return
        }
        val manager =
            getSystemService(Context.USB_SERVICE) as UsbManager?
        if (manager == null || !manager.hasPermission(device)) {
            toast(R.string.ui_adb_usb_permission_denied)
            requestUsbPermission()
            return
        }
        setWorking(true)
        runAsync({
            mUsbClient.connect(device)
            ActivityLog.record(ActivityLog.Type.ADB, null, 0)
            val name: String? = if (Build.VERSION.SDK_INT >= 21)
                device.productName else null
            mConnectedHost = null
            getString(
                R.string.ui_adb_connected_to,
                name ?: device.deviceName
            )
        }, 75, false)
    }

    /** Anclaje USB/adaptador: interfaz usb/rndis/eth con IPv4 real. */
    private fun refreshTether() {
        val text: TextView = findViewById(R.id.adbTetherInfo)
        mTetherGateway = null
        try {
            val interfaces =
                NetworkInterface.getNetworkInterfaces()
            while (interfaces.hasMoreElements()) {
                val iface: NetworkInterface = interfaces.nextElement()
                val name = iface.name.lowercase(Locale.US)
                if (!name.contains("usb") && !name.contains("rndis")
                    && !name.contains("eth")
                )
                    continue
                val addresses =
                    iface.inetAddresses
                while (addresses.hasMoreElements()) {
                    val address: InetAddress = addresses.nextElement()
                    if (address !is Inet4Address
                        || address.isLoopbackAddress
                    )
                        continue
                    val ip: String = address.hostAddress!!
                    text.text = getString(
                        R.string.ui_adb_tether_found,
                        iface.name, ip
                    )
                    val lastDot = ip.lastIndexOf('.')
                    if (lastDot > 0)
                        mTetherGateway = ip.substring(0, lastDot) + ".1"
                    return
                }
            }
        } catch (e: Exception) {
            // Sin interfaces legibles: se declara abajo.
        }
        text.setText(R.string.ui_adb_tether_none)
    }

    // ------------------------------------------------------------------
    // Común: estado, información, shell, escaneo
    // ------------------------------------------------------------------

    private fun isConnected(): Boolean {
        return if (mUsbMode) mUsbClient.isConnected()
        else AdbWirelessManager.getInstance(this)
            .isDeviceConnected()
    }

    private fun refreshStatus() {
        if (isConnected()) {
            val where: String? = if (mUsbMode)
                (mUsbDevice?.deviceName ?: "USB")
            else
                mConnectedHost + ":" +
                        AdbWirelessManager.getInstance(this)
                            .connectedPort()
            mStatus.text = getString(
                R.string.ui_adb_connected_to,
                where
            )
        } else {
            mStatus.setText(R.string.ui_adb_disconnected)
        }
        // El escáner existente solo encaja si el host conectado es
        // el objetivo actual (PortScanner trabaja sobre él).
        var existingFits = false
        if (!mUsbMode && mConnectedHost != null) {
            val target: Target? = System.getCurrentTarget()
            existingFits = target != null && target.getAddress() != null
                    && mConnectedHost ==
                    target.getAddress()!!.hostAddress
        }
        findViewById<View>(R.id.adbScanExistingButton).visibility =
            if (existingFits) View.VISIBLE else View.GONE
        refreshPanels()
    }

    /** Chip de estado, estadísticas, autorizados y registro reales. */
    private fun refreshPanels() {
        val connected = isConnected()
        val chip: TextView = findViewById(R.id.adbStateChip)
        chip.text = if (connected) "● En línea"
        else "○ " + getString(R.string.ui_adb_disconnected)
        chip.setTextColor(
            Color.parseColor(
                if (connected) "#39FF6A" else "#B9D8C0"
            )
        )
        if (!mUsbMode) {
            val host: String = mConnectedHost ?: hostInput()
            val port = if (connected)
                AdbWirelessManager.getInstance(this)
                    .connectedPort()
            else
                portInput(R.id.adbConnectPort)
            setText(
                R.id.adbConnDetail, if (host.isEmpty()) ""
                else host + (if (port > 0) " : " + port else "")
            )
            setText(
                R.id.adbConnState, if (connected)
                    "● Conexión segura establecida"
                else
                    "○ Sin conexión · Empareja y conecta"
            )
            val local: String? = localIpv4()
            setText(R.id.adbNetValue, local ?: "—")
            setText(
                R.id.adbPortValue,
                if (port > 0) port.toString() else "—"
            )
            setText(
                R.id.adbHeroDetail, if (connected)
                    host + ":" + port + " · ADB por Wi-Fi"
                else
                    "Permite depurar otro aparato por Wi-Fi sin cables"
            )
            setText(R.id.adbStat1Value, if (connected) "1" else "0")
            setText(R.id.adbStat2Value, lastAdbActivity())
            setText(R.id.adbStat3Value, "TLS")
            val list: LinearLayout = findViewById(R.id.adbAuthorizedList)
            list.removeAllViews()
            if (connected) {
                list.addView(
                    infoRow(
                        mConnectedHost ?: "ADB",
                        "Puerto " + port +
                                " · Conexión segura TLS",
                        "Autorizado", true
                    )
                )
            } else if (host.isNotEmpty()) {
                list.addView(
                    infoRow(
                        host,
                        "Objetivo actual · Sin conectar todavía",
                        "Sin autorizar", false
                    )
                )
            } else {
                list.addView(
                    infoRow(
                        "Sin dispositivos autorizados",
                        "Empareja un aparato con su código para verlo aquí.",
                        "—", false
                    )
                )
            }
        }
        if (mUsbMode)
            refreshUsbPanels(mUsbDevice)
        refreshActivityLog()
    }

    private fun lastAdbActivity(): String {
        var last = 0L
        for (event in ActivityLog.events()) {
            if (event.type == ActivityLog.Type.ADB
                && event.timestamp > last
            )
                last = event.timestamp
        }
        if (last == 0L)
            return "—"
        return SimpleDateFormat(
            "dd/MM HH:mm",
            Locale.getDefault()
        ).format(Date(last))
    }

    private fun refreshActivityLog() {
        val builder = StringBuilder()
        val format =
            SimpleDateFormat(
                "dd/MM HH:mm",
                Locale.getDefault()
            )
        val events: List<ActivityLog.Event> = ActivityLog.events()
        var shown = 0
        var i = events.size - 1
        while (i >= 0 && shown < 6) {
            val event: ActivityLog.Event = events[i]
            if (event.type == ActivityLog.Type.ADB) {
                if (builder.isNotEmpty())
                    builder.append('\n')
                builder.append(
                    format.format(
                        Date(event.timestamp)
                    )
                )
                    .append("  Conexión ADB registrada  ●")
                shown++
            }
            i--
        }
        setText(
            R.id.adbActivityLog, if (shown == 0)
                "Sin actividad ADB registrada todavía."
            else
                builder.toString()
        )
    }

    /** IPv4 local real de la interfaz Wi-Fi/ethernet, si existe. */
    private fun localIpv4(): String? {
        try {
            val interfaces =
                NetworkInterface.getNetworkInterfaces()
            while (interfaces.hasMoreElements()) {
                val iface: NetworkInterface = interfaces.nextElement()
                if (!iface.isUp || iface.isLoopback)
                    continue
                val addresses =
                    iface.inetAddresses
                while (addresses.hasMoreElements()) {
                    val address: InetAddress = addresses.nextElement()
                    if (address is Inet4Address
                        && !address.isLoopbackAddress
                    )
                        return address.hostAddress
                }
            }
        } catch (e: Exception) {
            // Sin interfaces legibles: se muestra «—».
        }
        return null
    }

    private fun showMenu() {
        val actions = arrayOf(
            "Sincronizar estado",
            getString(R.string.ui_adb_disconnect),
            "Desconectar y olvidar emparejamiento"
        )
        AlertDialog.Builder(this)
            .setTitle(
                if (mUsbMode) R.string.ui_module_usb
                else R.string.ui_module_wireless_debug
            )
            .setItems(actions) { _, which ->
                if (which == 0) {
                    if (mUsbMode) {
                        refreshUsbDevices()
                        refreshTether()
                    }
                    refreshStatus()
                } else if (which == 1) {
                    disconnectAll()
                } else {
                    forgetPairing()
                }
            }
            .show()
    }

    private fun forgetPairing() {
        confirmDialog(
            "Olvidar emparejamiento",
            "Se borra la clave ADB de cSploit; habrá que volver a emparejar/autorizar."
        ) {
            runAdvanced({
                disconnectAll()
                AdbKeyStore.get(this)
                    .reset()
                "Desconectado y clave ADB borrada."
            }, false)
        }
    }

    private fun disconnectAll() {
        mExecutor.execute {
            AdbWirelessManager.getInstance(this@AdbToolsActivity)
                .disconnectDevice()
            mUsbClient.disconnect()
            mConnectedHost = null
            runOnUiThread {
                mDeviceInfo.setText(R.string.ui_adb_no_info)
                refreshStatus()
            }
        }
    }

    @Throws(Exception::class)
    private fun shellBlocking(command: String): String {
        return if (mUsbMode) mUsbClient.shell(command)
        else AdbWirelessManager.getInstance(this).shell(command)
    }

    /** getprop real: fabricante, modelo, Android, SDK e id. */
    private fun loadDeviceInfo() {
        mExecutor.execute {
            try {
                val info: String = shellBlocking(
                    "echo Fabricante: $(getprop ro.product.manufacturer); " +
                            "echo Modelo: $(getprop ro.product.model); " +
                            "echo Android: $(getprop ro.build.version.release) " +
                            "(SDK $(getprop ro.build.version.sdk)); id"
                )
                val text = info.trim()
                runOnUiThread {
                    mDeviceInfo.text = if (text.isEmpty())
                        getString(R.string.ui_adb_no_info)
                    else
                        text
                }
            } catch (e: Exception) {
                runOnUiThread {
                    mDeviceInfo.text = errorMessage(e, false)
                }
            }
        }
    }

    private fun runShell() {
        val input: EditText = findViewById(R.id.adbShellInput)
        val command: String = input.text.toString().trim()
        if (command.isEmpty())
            return
        if (!isConnected()) {
            toast(R.string.ui_adb_disconnected)
            return
        }
        setWorking(true)
        mExecutor.execute {
            val output: String = try {
                shellBlocking(command)
            } catch (e: Exception) {
                errorMessage(e, false)
            }
            val text = "$ " + command + "\n" + output
            runOnUiThread {
                setWorking(false)
                mShellOutput.text = text
            }
        }
    }

    /** Escaneo TCP real de puertos comunes contra ese aparato. */
    private fun scanHost(host: String) {
        setWorking(true)
        mScanOutput.setText(R.string.ui_adb_working)
        mExecutor.execute {
            val open: MutableList<Int> =
                Collections.synchronizedList(
                    ArrayList<Int>()
                )
            val threads: MutableList<Thread> = ArrayList()
            for (port in COMMON_PORTS) {
                val thread = Thread {
                    val socket = Socket()
                    try {
                        socket.connect(
                            InetSocketAddress(
                                host, port
                            ), 600
                        )
                        open.add(port)
                    } catch (e: Exception) {
                        // Cerrado o filtrado: no se lista.
                    } finally {
                        try {
                            socket.close()
                        } catch (e: Exception) {
                            // Nada que hacer.
                        }
                    }
                }
                threads.add(thread)
                thread.start()
            }
            for (thread in threads) {
                try {
                    thread.join(3000)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            Collections.sort(open)
            val builder = StringBuilder()
            builder.append(host).append('\n')
            if (open.isEmpty()) {
                builder.append(
                    getString(
                        R.string.ui_adb_scan_none
                    )
                )
            } else {
                for (port in open) {
                    builder.append(
                        getString(
                            R.string.ui_adb_scan_result_open, port
                        )
                    )
                        .append('\n')
                }
            }
            val text = builder.toString().trim()
            runOnUiThread {
                setWorking(false)
                mScanOutput.text = text
            }
        }
    }

    private fun openExistingScanner() {
        if (System.getCurrentTarget() == null) {
            toast(R.string.ui_scan_unavailable)
            return
        }
        val plugins: ArrayList<Plugin>? = System.getPluginsForTarget()
        if (plugins != null) {
            for (plugin in plugins) {
                if (plugin is PortScanner) {
                    System.setCurrentPlugin(plugin)
                    val intent = Intent(this, plugin.javaClass)
                    intent.putExtra(
                        PortScanner.EXTRA_AUTO_START_SCAN,
                        true
                    )
                    startActivity(intent)
                    return
                }
            }
        }
        toast(R.string.ui_scan_unavailable)
    }

    // ------------------------------------------------------------------
    // ADB completo + USB universal
    // ------------------------------------------------------------------

    private fun setupAdvanced() {
        mAdvancedOutput = findViewById(R.id.adbAdvancedOutput)
        val box: LinearLayout =
            findViewById(R.id.adbAdvancedButtons)
        addAdvancedButton(box, "Información completa del aparato") {
            runAdvancedShell("echo Modelo:; getprop ro.product.manufacturer; getprop ro.product.model; echo Android:; getprop ro.build.version.release; getprop ro.build.version.sdk; echo Red:; ip addr 2>/dev/null | grep -E 'inet |wlan|eth'; dumpsys wifi 2>/dev/null | grep -m 5 -E 'SSID|mWifiInfo'; echo Almacenamiento:; df -h /data /sdcard 2>/dev/null; echo Bateria:; dumpsys battery")
        }
        addAdvancedButton(box, "Logcat (filtrar y guardar)") {
            inputDialog("Filtro logcat (vacío = todo)") { filter ->
                runAdvanced {
                    var log: String = shellBlocking(
                        "logcat -d -t 500"
                    )
                    if (filter.isNotEmpty()) {
                        val kept = StringBuilder()
                        for (line in log.split("\n")) {
                            if (line.lowercase(Locale.US)
                                    .contains(
                                        filter.lowercase(
                                            Locale.US
                                        )
                                    )
                            )
                                kept.append(line).append('\n')
                        }
                        log = kept.toString()
                    }
                    val file: File = savePrivate(
                        "adb-logcat-" + java.lang.System.currentTimeMillis() +
                                ".txt",
                        log.toByteArray(StandardCharsets.UTF_8)
                    )
                    log + "\nGuardado en " + file
                }
            }
        }
        addAdvancedButton(box, "Aplicaciones instaladas") {
            runAdvancedShell(
                "pm list packages -3; echo --- Sistema ---; pm list packages -s | head -n 100"
            )
        }
        addAdvancedButton(box, "Acción sobre aplicación…") {
            inputDialog("Paquete (ej. com.example.app)") { pkg ->
                packageActions(pkg.trim())
            }
        }
        addAdvancedButton(box, "Instalar APK en el aparato") {
            pickFile(REQ_INSTALL_APK)
        }
        addAdvancedButton(box, "Captura de pantalla") {
            runAdvanced {
                val png: ByteArray = shellBytesBlocking(
                    "screencap -p", 32L * 1024 * 1024
                )
                val file: File = savePrivate(
                    "adb-captura-" + java.lang.System.currentTimeMillis() +
                            ".png", png
                )
                openPrivateFile(file, "image/png")
                "Captura guardada: " + file + " (" + png.size +
                        " bytes)"
            }
        }
        addAdvancedButton(box, "Grabar pantalla 10 s") {
            confirmDialog(
                "Grabar pantalla",
                "Se grabarán 10 segundos en el aparato autorizado."
            ) {
                runAdvanced {
                    shellBlocking(
                        "screenrecord --time-limit 10 " +
                                "/data/local/tmp/csploit-record.mp4"
                    )
                    val mp4: ByteArray = shellBytesBlocking(
                        "cat /data/local/tmp/csploit-record.mp4",
                        128L * 1024 * 1024
                    )
                    val file: File = savePrivate(
                        "adb-grabacion-" +
                                java.lang.System.currentTimeMillis() +
                                ".mp4", mp4
                    )
                    openPrivateFile(file, "video/mp4")
                    "Grabación guardada: " + file
                }
            }
        }
        addAdvancedButton(box, "Control remoto…") { remoteControl() }
        addAdvancedButton(box, "Enviar archivo (push)…") {
            pickFile(REQ_PUSH_FILE)
        }
        addAdvancedButton(box, "Recibir archivo (pull)…") {
            inputDialog("Ruta en el aparato") { path ->
                runAdvanced {
                    val data: ByteArray = shellBytesBlocking(
                        "cat '" +
                                path.trim().replace("'", "'\\''") +
                                "'", 128L * 1024 * 1024
                    )
                    var name = path.trim()
                    name = name.substring(
                        name.lastIndexOf('/') + 1
                    )
                    val file: File = savePrivate(
                        if (name.isEmpty()) "adb-pull.bin" else name,
                        data
                    )
                    "Recibido: " + file + " (" +
                            data.size + " bytes)"
                }
            }
        }
        addAdvancedButton(box, "Escaneo desde el aparato…") {
            inputDialog("IP/host a escanear desde el aparato") { host ->
                runAdvancedShell(
                    "for p in 21 22 23 53 80 139 443 445 5555 8080 8443; do " +
                            "nc -z -w 1 " + shellWord(host) +
                            " \$p 2>/dev/null && echo abierto \$p; done; " +
                            "echo fin"
                )
            }
        }
        addAdvancedButton(box, "Reenvío de puertos ADB…") {
            inputDialog("Puerto local:remoto (ej. 8080:80)") { value ->
                runAdvanced { forwardPort(value) }
            }
        }
        addAdvancedButton(box, "Ajustes y dumpsys") {
            runAdvancedShell(
                "settings get global device_name; settings get secure android_id; dumpsys activity activities | grep -m 5 -E 'topResumedActivity|mResumedActivity'; dumpsys package | grep -m 5 version"
            )
        }
        addAdvancedButton(box, "Reiniciar aparato") {
            confirmDialog(
                "Reiniciar",
                "El aparato autorizado se reiniciará."
            ) {
                runAdvancedShell("reboot; echo reiniciando")
            }
        }
        addAdvancedButton(
            box,
            "Desconectar y olvidar emparejamiento"
        ) { forgetPairing() }
        addAdvancedButton(box, "USB universal: identificar aparatos") {
            runAdvanced({
                val devices: MutableList<UsbDevice> =
                    UsbInspector.devices(this)
                if (devices.isEmpty()) {
                    "Sin aparatos USB conectados."
                } else {
                    val builder = StringBuilder()
                    for (device in devices) {
                        builder.append(UsbInspector.describe(device))
                            .append("\n\n")
                    }
                    ActivityLog.record(
                        ActivityLog.Type.ADB, null,
                        devices.size
                    )
                    builder.toString().trim()
                }
            }, false)
        }
        addAdvancedButton(box, "USB universal: vulnerabilidades") {
            runAdvanced({
                val devices: MutableList<UsbDevice> =
                    UsbInspector.devices(this)
                if (devices.isEmpty()) {
                    "Sin aparatos USB conectados."
                } else {
                    val builder = StringBuilder()
                    for (device in devices) {
                        builder.append(UsbInspector.describe(device))
                            .append("\n\n")
                            .append(
                                UsbInspector.vulnerabilityReport(
                                    this, device, isConnected()
                                )
                            )
                            .append("\n\n")
                    }
                    builder.toString().trim()
                }
            }, false)
        }
        addAdvancedButton(box, "Importar base de avisos USB (JSON)") {
            pickFile(REQ_IMPORT_USB_DB)
        }
        addAdvancedButton(box, "Explicar USB con IA") {
            startActivity(Intent(this, AiActivity::class.java))
        }
    }

    private fun interface SimpleAction {
        fun run()
    }

    private fun interface InputAction {
        fun run(value: String)
    }

    private fun interface AdvancedTask {
        @Throws(Exception::class)
        fun run(): String?
    }

    /** Acciones en cuadrícula de dos columnas, como la imagen. */
    private fun addAdvancedButton(
        box: LinearLayout,
        label: String, action: SimpleAction
    ) {
        var row = mAdvancedRow
        if (row == null || row.childCount >= 2) {
            row = LinearLayout(this)
            row.orientation = LinearLayout.HORIZONTAL
            box.addView(row)
            mAdvancedRow = row
        }
        val button = Button(this)
        button.text = label
        button.isAllCaps = false
        button.setTextColor(Color.WHITE)
        button.textSize = 13f
        button.minHeight = dp(64)
        button.setBackgroundResource(R.drawable.bg_design04_card)
        val params = LinearLayout.LayoutParams(
            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
        )
        params.topMargin = dp(8)
        if (row.childCount == 1)
            params.marginStart = dp(9)
        button.layoutParams = params
        button.setOnClickListener { action.run() }
        row.addView(button)
    }

    private fun runAdvancedShell(command: String) {
        runAdvanced { shellBlocking(command) }
    }

    private fun runAdvanced(task: AdvancedTask) {
        runAdvanced(task, true)
    }

    private fun runAdvanced(task: AdvancedTask, needsAdb: Boolean) {
        if (needsAdb && !isConnected()) {
            toast(R.string.ui_adb_disconnected)
            return
        }
        setWorking(true)
        mAdvancedOutput.setText(R.string.ui_adb_working)
        mExecutor.execute {
            val output: String? = try {
                val result: String? = task.run()
                ActivityLog.record(ActivityLog.Type.ADB, null, 0)
                result
            } catch (e: Exception) {
                errorMessage(e, false)
            }
            val text = if (output == null || output.trim().isEmpty())
                "(sin salida)" else output.trim()
            runOnUiThread {
                setWorking(false)
                mAdvancedOutput.text = text
            }
        }
    }

    @Throws(Exception::class)
    private fun shellBytesBlocking(
        command: String,
        maxBytes: Long
    ): ByteArray {
        return if (mUsbMode) mUsbClient.shellBytes(command, maxBytes)
        else AdbWirelessManager.getInstance(this)
            .shellBytes(command, maxBytes)
    }

    @Throws(Exception::class)
    private fun pushBytesBlocking(remotePath: String, data: ByteArray) {
        if (mUsbMode)
            mUsbClient.pushBytes(remotePath, data)
        else
            AdbWirelessManager.getInstance(this)
                .pushBytes(remotePath, data)
    }

    private fun shellWord(value: String): String {
        return "'" + value.trim().replace("'", "'\\''") + "'"
    }

    @Throws(Exception::class)
    private fun savePrivate(name: String, data: ByteArray): File {
        val dir = File(filesDir, "adb")
        if (!dir.exists())
            dir.mkdirs()
        val file = File(
            dir,
            name.replace(Regex("[^A-Za-z0-9._-]"), "_")
        )
        val out = FileOutputStream(file)
        try {
            out.write(data)
        } finally {
            out.close()
        }
        return file
    }

    private fun openPrivateFile(file: File, type: String) {
        runOnUiThread {
            try {
                val uri: Uri = FileProvider
                    .getUriForFile(
                        this,
                        PrivateFiles.FILE_PROVIDER_AUTHORITY, file
                    )
                val intent = Intent(Intent.ACTION_VIEW)
                intent.setDataAndType(uri, type)
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                startActivity(intent)
            } catch (e: Exception) {
                toastText(file.absolutePath)
            }
        }
    }

    private fun inputDialog(title: String, action: InputAction) {
        val input = EditText(this)
        input.setSingleLine(true)
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                action.run(
                    input.text.toString()
                )
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun confirmDialog(
        title: String, message: String,
        action: SimpleAction
    ) {
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton("Sí") { _, _ -> action.run() }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun packageActions(pkg: String) {
        if (!Pattern.matches("[A-Za-z0-9._]+", pkg)) {
            toastText("Paquete no válido")
            return
        }
        val actions = arrayOf(
            "Abrir", "Forzar cierre", "Limpiar caché",
            "Limpiar datos", "Desactivar (preinstalada)",
            "Reactivar", "Desinstalar"
        )
        AlertDialog.Builder(this)
            .setTitle(pkg)
            .setItems(actions) { _, which ->
                when (which) {
                    0 ->
                        runAdvancedShell(
                            "monkey -p " + pkg +
                                    " -c android.intent.category.LAUNCHER 1"
                        )
                    1 ->
                        runAdvancedShell(
                            "am force-stop " + pkg +
                                    "; echo cerrado"
                        )
                    2 ->
                        confirmDialog("Limpiar caché", pkg) {
                            runAdvancedShell(
                                "pm clear --cache-only " + pkg +
                                        " 2>/dev/null || cmd package clear --cache-only " +
                                        pkg
                            )
                        }
                    3 ->
                        confirmDialog(
                            "Limpiar datos",
                            "Se borrarán los datos de " + pkg
                        ) {
                            runAdvancedShell(
                                "pm clear " + pkg
                            )
                        }
                    4 ->
                        confirmDialog(
                            "Desactivar aplicación",
                            "Desactivar una preinstalada puede afectar al sistema. " + pkg
                        ) {
                            runAdvancedShell(
                                "pm disable-user --user 0 " + pkg
                            )
                        }
                    5 ->
                        runAdvancedShell("pm enable " + pkg)
                    else ->
                        confirmDialog("Desinstalar", pkg) {
                            runAdvancedShell(
                                "pm uninstall " + pkg
                            )
                        }
                }
            }
            .show()
    }

    private fun remoteControl() {
        val actions = arrayOf(
            "Atrás", "Inicio", "Recientes", "Arriba",
            "Abajo", "Izquierda", "Derecha", "OK/Enter", "Volumen +",
            "Volumen -", "Encendido", "Escribir texto…", "Toque x,y…"
        )
        val codes = intArrayOf(4, 3, 187, 19, 20, 21, 22, 66, 24, 25, 26)
        AlertDialog.Builder(this)
            .setTitle("Control remoto")
            .setItems(actions) { _, which ->
                if (which < codes.size) {
                    runAdvancedShell(
                        "input keyevent " + codes[which] +
                                "; echo enviado"
                    )
                } else if (which == codes.size) {
                    inputDialog("Texto a escribir") { text ->
                        runAdvancedShell(
                            "input text " +
                                    shellWord(text.replace(" ", "%s")) +
                                    "; echo enviado"
                        )
                    }
                } else {
                    inputDialog("Toque x,y") { value ->
                        val parts = value.split(",")
                        if (parts.size == 2) {
                            runAdvancedShell(
                                "input tap " +
                                        parts[0].trim() + " " +
                                        parts[1].trim() +
                                        "; echo enviado"
                            )
                        }
                    }
                }
            }
            .show()
    }

    @Throws(Exception::class)
    private fun forwardPort(value: String): String {
        val parts = value.trim().split(":")
        if (parts.size != 2)
            throw IllegalArgumentException(
                "Formato puertoLocal:puertoRemoto"
            )
        val local = Integer.parseInt(parts[0].trim())
        val remote = Integer.parseInt(parts[1].trim())
        if (local < 1 || local > 65535 || remote < 1 || remote > 65535)
            throw IllegalArgumentException("Puerto no válido")
        // Reenvío real sin servidor adb: escucha local y puentea por
        // el servicio tcp: del aparato autorizado.
        if (mUsbMode)
            throw IllegalStateException(
                "Reenvío por USB no disponible en esta pasada; usa depuración inalámbrica"
            )
        val manager: AdbWirelessManager =
            AdbWirelessManager.getInstance(this)
        val server =
            ServerSocket(local)
        val thread = Thread({
            try {
                while (!server.isClosed) {
                    val client: Socket = server.accept()
                    Thread {
                        try {
                            val stream: AdbStream =
                                manager.openStreamPublic(
                                    "tcp:" + remote
                                )
                            val up = Thread {
                                try {
                                    val input =
                                        client.getInputStream()
                                    val out =
                                        stream.openOutputStream()
                                    val buffer = ByteArray(8192)
                                    var read: Int
                                    while (input.read(buffer)
                                            .also { read = it } != -1
                                    ) {
                                        out.write(buffer, 0, read)
                                        out.flush()
                                    }
                                } catch (ignored: Exception) {
                                }
                            }
                            up.start()
                            val input =
                                stream.openInputStream()
                            val out =
                                client.getOutputStream()
                            val buffer = ByteArray(8192)
                            var read: Int
                            while (input.read(buffer)
                                    .also { read = it } != -1
                            ) {
                                out.write(buffer, 0, read)
                                out.flush()
                            }
                            client.close()
                            stream.close()
                        } catch (ignored: Exception) {
                        }
                    }.start()
                }
            } catch (ignored: Exception) {
            }
        }, "adb-forward-" + local)
        thread.isDaemon = true
        thread.start()
        return "Reenviando 127.0.0.1:" + local + " -> aparato:" + remote +
                " mientras la app siga abierta."
    }

    private fun pickFile(requestCode: Int) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
        intent.type = "*/*"
        intent.addCategory(Intent.CATEGORY_OPENABLE)
        @Suppress("DEPRECATION")
        startActivityForResult(intent, requestCode)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(
        requestCode: Int, resultCode: Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data == null
            || data.data == null
        )
            return
        val uri: Uri = data.data!!
        if (requestCode == REQ_IMPORT_USB_DB) {
            runAdvanced({
                val bytes: ByteArray = readUri(uri, 4L * 1024 * 1024)
                val json = JSONObject(
                    String(
                        bytes,
                        StandardCharsets.UTF_8
                    )
                )
                if (!json.has("source") || !json.has("date")
                    || json.optJSONArray("advisories") == null
                )
                    throw IllegalArgumentException(
                        "JSON sin source/date/advisories"
                    )
                val file = File(
                    filesDir,
                    "usb-vuln-db.json"
                )
                val out =
                    FileOutputStream(file)
                try {
                    out.write(bytes)
                } finally {
                    out.close()
                }
                "Base USB actualizada: " +
                        json.optString("source") + " " +
                        json.optString("date") + ", avisos " +
                        json.optJSONArray("advisories")!!.length()
            }, false)
            return
        }
        if (!isConnected()) {
            toast(R.string.ui_adb_disconnected)
            return
        }
        runAdvanced {
            val bytes: ByteArray = readUri(uri, 512L * 1024 * 1024)
            if (requestCode == REQ_INSTALL_APK) {
                val remote = "/data/local/tmp/csploit-install.apk"
                pushBytesBlocking(remote, bytes)
                shellBlocking(
                    "pm install -r " + remote +
                            "; rm " + remote
                )
            } else {
                var name: String? = uri.lastPathSegment
                if (name == null || name.isEmpty())
                    name = "archivo.bin"
                name = name.substring(name.lastIndexOf('/') + 1)
                    .replace(Regex("[^A-Za-z0-9._-]"), "_")
                val remote = "/sdcard/Download/" + name
                pushBytesBlocking(remote, bytes)
                "Enviado a " + remote + " (" + bytes.size +
                        " bytes)"
            }
        }
    }

    @Throws(Exception::class)
    private fun readUri(uri: Uri, maxBytes: Long): ByteArray {
        val input = contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("No se pudo abrir el archivo")
        try {
            val out =
                ByteArrayOutputStream()
            val buffer = ByteArray(32768)
            var read: Int
            while (input.read(buffer).also { read = it } != -1) {
                out.write(buffer, 0, read)
                if (out.size() > maxBytes)
                    throw IllegalStateException("Archivo demasiado grande")
            }
            return out.toByteArray()
        } finally {
            input.close()
        }
    }

    // ------------------------------------------------------------------
    // Utilidades
    // ------------------------------------------------------------------

    /**
     * Ejecuta con timeout visible: si vence, se desconecta para no
     * dejar la librería colgada y se muestra el error de timeout.
     */
    private fun runAsync(
        task: Callable<String>,
        timeoutSeconds: Int,
        pairing: Boolean
    ) {
        mExecutor.execute {
            val future: Future<String> = mExecutor.submit(task)
            var message: String? = null
            var error: Exception? = null
            try {
                message = future.get(
                    timeoutSeconds.toLong(),
                    TimeUnit.SECONDS
                )
            } catch (e: TimeoutException) {
                future.cancel(true)
                AdbWirelessManager.getInstance(
                    this@AdbToolsActivity
                ).disconnectDevice()
                mUsbClient.disconnect()
                error = e
            } catch (e: Exception) {
                error = if (e.cause is Exception)
                    e.cause as Exception else e
            }
            val resultMessage: String? = message
            val resultError: Exception? = error
            runOnUiThread {
                setWorking(false)
                if (resultError != null) {
                    toastText(errorMessage(resultError, pairing))
                } else if (resultMessage != null) {
                    toastText(resultMessage)
                    if (!pairing && isConnected())
                        loadDeviceInfo()
                }
                refreshStatus()
            }
        }
    }

    /** Error visible y distinguible, sin tragar la causa real. */
    private fun errorMessage(error: Exception, pairing: Boolean): String {
        val detail: String? = error.message
        val lower = (error.javaClass.simpleName + " " +
                (detail ?: ""))
            .lowercase(Locale.US)
        if (error is TimeoutException
            || error is SocketTimeoutException
            || lower.contains("timed out")
            || lower.contains("timeout")
        )
            return getString(R.string.ui_adb_error_timeout)
        if (error is ConnectException
            || lower.contains("connection refused")
            || lower.contains("econnrefused")
        )
            return getString(R.string.ui_adb_error_refused)
        if (error is UnknownHostException)
            return getString(R.string.ui_adb_error_invalid_host)
        if (lower.contains("unauthorized")
            || lower.contains("not authorized")
            || lower.contains("pairing required")
            || lower.contains("authentication")
        )
            return getString(R.string.ui_adb_error_unauthorized)
        if (pairing)
            return getString(R.string.ui_adb_error_pairing)
        return getString(
            R.string.ui_adb_error_generic,
            if (detail == null || detail.isEmpty())
                error.javaClass.simpleName else detail
        )
    }

    private fun setWorking(working: Boolean) {
        mProgress.visibility = if (working) View.VISIBLE else View.GONE
        if (working)
            setText(
                R.id.adbStateChip,
                getString(R.string.ui_adb_working)
            )
        if (working)
            mStatus.setText(R.string.ui_adb_working)
        else
            refreshStatus()
    }

    private fun toast(resId: Int) {
        Toast.makeText(this, resId, Toast.LENGTH_LONG).show()
    }

    private fun toastText(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show()
    }

    companion object {
        const val EXTRA_MODE: String = "AdbToolsActivity.MODE"
        const val MODE_WIRELESS: String = "wireless"
        const val MODE_USB: String = "usb"

        private val ACTION_USB_PERMISSION: String =
            BuildConfig.APPLICATION_ID + ".USB_PERMISSION"
        private val COMMON_PORTS: IntArray = intArrayOf(
            21, 22, 23, 53, 80, 139, 443, 445, 5037, 5555, 8080, 8443
        )

        private const val REQ_INSTALL_APK: Int = 7201
        private const val REQ_PUSH_FILE: Int = 7202
        private const val REQ_IMPORT_USB_DB: Int = 7203
    }
}
