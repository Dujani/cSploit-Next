package org.csploit.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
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
import org.csploit.android.ui.compose.CSploitBrandHeader
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.CfgBottomNav
import org.csploit.android.ui.compose.CfgDesignBg
import org.csploit.android.ui.compose.CfgDesignBorder
import org.csploit.android.ui.compose.CfgDesignCard
import org.csploit.android.ui.compose.CfgDesignChip
import org.csploit.android.ui.compose.CfgDesignField
import org.csploit.android.ui.compose.CfgDesignIcon
import org.csploit.android.ui.compose.CfgDesignMuted
import org.csploit.android.ui.compose.CfgDesignOutlineButton
import org.csploit.android.ui.compose.CfgDialog
import org.csploit.android.ui.compose.CfgDialogHost
import org.csploit.android.ui.compose.CfgDialogState
import org.csploit.android.ui.compose.CfgInfoRow
import org.csploit.android.ui.compose.CfgPhosphor
import org.csploit.android.ui.compose.CfgPhosphorButton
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
 *
 * Migrada a Compose puro (setContent, diseno 04): todo el estado
 * visible es estado Compose; la logica ADB/USB no cambia.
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

    private val dialogs = CfgDialogState()
    private val hostFocus = FocusRequester()

    // Estado visible Compose (antes vistas del layout).
    private var statusText by mutableStateOf("")
    private var progressVisible by mutableStateOf(false)
    private var deviceInfoText by mutableStateOf("")
    private var shellOutputText by mutableStateOf("")
    private var scanOutputText by mutableStateOf("")
    private var advancedOutputText by mutableStateOf("")
    private var stateChipText by mutableStateOf("")
    private var stateChipOnline by mutableStateOf(false)
    private var heroDetailText by mutableStateOf("")
    private var stat1Value by mutableStateOf("—")
    private var stat2Value by mutableStateOf("—")
    private var stat3Value by mutableStateOf("")
    private var connDetailText by mutableStateOf("")
    private var connStateText by mutableStateOf("")
    private var netValueText by mutableStateOf("—")
    private var portValueText by mutableStateOf("—")
    private var usbDevicesText by mutableStateOf("")
    private var usbIdentifyText by mutableStateOf("")
    private var usbPermStateText by mutableStateOf("")
    private var usbPermChipText by mutableStateOf("—")
    private var usbAdbStateText by mutableStateOf("")
    private var usbAdbChipText by mutableStateOf("—")
    private var tetherInfoText by mutableStateOf("")
    private var activityLogText by mutableStateOf("")
    private var scanExistingVisible by mutableStateOf(false)

    private var hostField by mutableStateOf("")
    private var pairPortField by mutableStateOf("")
    private var connectPortField by mutableStateOf("")
    private var pairCodeField by mutableStateOf("")
    private var shellField by mutableStateOf("")

    /** Fila tarjeta diseno 04 (antes View construida a mano). */
    private data class InfoRowData(
        val title: String, val detail: String,
        val chip: String, val highlighted: Boolean
    )

    private val authorizedRows = mutableStateListOf<InfoRowData>()
    private val usbCapabilityRows = mutableStateListOf<InfoRowData>()
    private val advancedButtons =
        mutableStateListOf<Pair<String, SimpleAction>>()

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs: SharedPreferences =
            getSharedPreferences("THEME", 0)
        val dark = themePrefs.getBoolean("isDark", true)
        setTheme(if (dark) R.style.DarkTheme else R.style.AppTheme)
        super.onCreate(savedInstanceState)
        supportActionBar?.hide()

        val mode: String? = intent.getStringExtra(EXTRA_MODE)
        mUsbMode = MODE_USB == mode
        mUsbClient = AdbUsbClient(this)
        statusText = getString(R.string.ui_adb_disconnected)
        stateChipText = getString(R.string.ui_adb_disconnected)
        deviceInfoText = getString(R.string.ui_adb_no_info)
        usbDevicesText = getString(R.string.ui_adb_usb_none)
        tetherInfoText = getString(R.string.ui_adb_tether_none)

        // Si venimos de un objetivo, su IP es el host de partida real.
        val target: Target? = System.getCurrentTarget()
        if (target != null && target.getAddress() != null) {
            hostField = target.getAddress()!!.hostAddress ?: ""
        }

        setContent {
            CSploitTheme(dark = dark) {
                AdbScreen()
                CfgDialogHost(dialogs)
            }
        }

        if (mUsbMode) {
            registerUsbPermissionReceiver()
            refreshUsbDevices()
            refreshTether()
        }
        setupAdvanced()
        refreshStatus()
    }

    // ------------------------------------------------------------------
    // Pantalla Compose (diseno 04)
    // ------------------------------------------------------------------

    @Composable
    private fun AdbScreen() {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(CfgDesignBg)
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(start = 20.dp, top = 14.dp, end = 20.dp, bottom = 20.dp)
            ) {
                CSploitBrandHeader()
                Spacer(modifier = Modifier.height(10.dp))

                // Cabecera del rediseño: la marca va sola
                // arriba; acciones circulares y título grande.
                Spacer(modifier = Modifier.height(18.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(
                                androidx.compose.foundation.shape
                                    .CircleShape
                            )
                            .background(
                                MaterialTheme.colorScheme
                                    .surfaceContainerHigh
                            )
                            .border(
                                1.dp,
                                MaterialTheme.colorScheme
                                    .outlineVariant,
                                androidx.compose.foundation.shape
                                    .CircleShape
                            )
                            .clickable { finish() },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            "←",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontSize = 20.sp
                        )
                    }
                    Spacer(modifier = Modifier.weight(1f))
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(
                                androidx.compose.foundation.shape
                                    .CircleShape
                            )
                            .background(
                                MaterialTheme.colorScheme
                                    .surfaceContainerHigh
                            )
                            .border(
                                1.dp,
                                MaterialTheme.colorScheme
                                    .outlineVariant,
                                androidx.compose.foundation.shape
                                    .CircleShape
                            )
                            .clickable { showMenu() },
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            "⋮",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontSize = 20.sp
                        )
                    }
                }
                Spacer(modifier = Modifier.height(16.dp))
                Text(
                    stringResource(
                        if (mUsbMode) R.string.ui_module_usb
                        else R.string.ui_module_wireless_debug
                    ),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.headlineMedium
                )
                Text(
                    stringResource(
                        if (mUsbMode)
                            R.string.ui_adb_usb_subtitle
                        else
                            R.string.ui_adb_wireless_subtitle
                    ),
                    color = CfgDesignMuted,
                    fontSize = 14.sp,
                    modifier = Modifier.padding(top = 4.dp)
                )
                Spacer(modifier = Modifier.height(20.dp))
                // Héroe con chip de estado real.
                CfgDesignCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CfgDesignIcon(
                            if (mUsbMode) R.drawable.ic_hex_usb
                            else R.drawable.ic_hex_wireless_debug,
                            size = 56
                        )
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(start = 12.dp)
                        ) {
                            Text(
                                if (mUsbMode) "Dispositivo USB"
                                else stringResource(
                                    R.string.ui_module_wireless_debug
                                ),
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Row(
                                verticalAlignment =
                                    Alignment.CenterVertically,
                                modifier = Modifier.padding(top = 6.dp)
                            ) {
                                CfgDesignChip(
                                    stateChipText, stateChipOnline
                                )
                                if (progressVisible) {
                                    CircularProgressIndicator(
                                        color = CfgPhosphor,
                                        modifier = Modifier
                                            .padding(start = 10.dp)
                                            .size(18.dp)
                                    )
                                }
                            }
                            Text(
                                statusText,
                                color = CfgDesignMuted,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(top = 6.dp)
                            )
                            if (heroDetailText.isNotEmpty()) {
                                Text(
                                    heroDetailText,
                                    color = CfgDesignMuted,
                                    fontSize = 13.sp,
                                    modifier = Modifier.padding(top = 2.dp)
                                )
                            }
                        }
                        Image(
                            painter = painterResource(
                                R.drawable.ic_hex_radar
                            ),
                            contentDescription = null,
                            modifier = Modifier.size(40.dp),
                            contentScale = ContentScale.Fit
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                Row(modifier = Modifier.fillMaxWidth()) {
                    AdbStat(
                        R.drawable.ic_hex_shield, stat1Value,
                        if (mUsbMode) "Tipo" else "Autorizados",
                        Modifier.weight(1f)
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    AdbStat(
                        R.drawable.ic_hex_refresh, stat2Value,
                        if (mUsbMode) "Interfaces"
                        else "Última conexión",
                        Modifier.weight(1f)
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    AdbStat(
                        R.drawable.ic_hex_lock, stat3Value,
                        if (mUsbMode) "Permiso USB" else "ADB seguro",
                        Modifier.weight(1f)
                    )
                }

                if (!mUsbMode) {
                    Spacer(modifier = Modifier.height(12.dp))
                    // Emparejamiento Wi-Fi.
                    CfgDesignCard {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                "Emparejamiento",
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f)
                            )
                            CfgDesignChip("Wi-Fi", highlighted = true)
                        }
                        Text(
                            stringResource(R.string.ui_adb_wireless_help),
                            color = CfgDesignMuted,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(top = 8.dp)
                        )
                        CfgDesignField(
                            value = hostField,
                            onValueChange = { hostField = it },
                            hint = stringResource(R.string.ui_adb_host),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 10.dp)
                                .focusRequester(hostFocus)
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp)
                        ) {
                            CfgDesignField(
                                value = pairPortField,
                                onValueChange = { pairPortField = it },
                                hint = stringResource(
                                    R.string.ui_adb_pair_port
                                ),
                                keyboardType = KeyboardType.Number,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            CfgDesignField(
                                value = connectPortField,
                                onValueChange = {
                                    connectPortField = it
                                },
                                hint = stringResource(
                                    R.string.ui_adb_connect_port
                                ),
                                keyboardType = KeyboardType.Number,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Text(
                            stringResource(R.string.ui_adb_pair_code),
                            color = CfgDesignMuted,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(top = 10.dp)
                        )
                        CfgDesignField(
                            value = pairCodeField,
                            onValueChange = { pairCodeField = it },
                            hint = "------",
                            keyboardType = KeyboardType.NumberPassword,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 6.dp)
                        )
                        CfgPhosphorButton(
                            text = "Emparejar con código",
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 12.dp)
                        ) { pairWireless() }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    // Conexion ADB.
                    CfgDesignCard {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                "Conexión ADB",
                                color = MaterialTheme.colorScheme.onSurface,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                connDetailText,
                                color = CfgDesignMuted,
                                fontSize = 13.sp
                            )
                        }
                        Text(
                            connStateText,
                            color = CfgDesignMuted,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(top = 6.dp)
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 10.dp)
                        ) {
                            AdbMiniChip(
                                "Red", netValueText, Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            AdbMiniChip(
                                "Puerto ADB", portValueText,
                                Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            AdbMiniChip(
                                "Cifrado", "TLS", Modifier.weight(1f)
                            )
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 12.dp)
                        ) {
                            CfgPhosphorButton(
                                text = "CONECTAR DISPOSITIVO",
                                modifier = Modifier.weight(1f)
                            ) { connectWireless() }
                            Spacer(modifier = Modifier.width(8.dp))
                            CfgDesignOutlineButton(
                                text = stringResource(
                                    R.string.ui_adb_disconnect
                                ),
                                modifier = Modifier.weight(1f)
                            ) { disconnectAll() }
                        }
                    }

                    AdbSectionHeader("Dispositivos autorizados", "Escanear ⟳") {
                        refreshStatus()
                        if (isConnected())
                            loadDeviceInfo()
                    }
                    for (row in authorizedRows) {
                        CfgInfoRow(
                            R.drawable.ic_hex_phone, row.title,
                            row.detail, row.chip, row.highlighted
                        )
                    }

                    AdbSectionHeader("Acciones", null, null)
                    Row(modifier = Modifier.fillMaxWidth()) {
                        CfgDesignOutlineButton(
                            "+ Añadir", Modifier.weight(1f)
                        ) { hostFocus.requestFocus() }
                        Spacer(modifier = Modifier.width(8.dp))
                        CfgDesignOutlineButton(
                            "⟳ Sincronizar", Modifier.weight(1f)
                        ) {
                            refreshStatus()
                            if (isConnected())
                                loadDeviceInfo()
                            else
                                toast(R.string.ui_adb_disconnected)
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        CfgDesignOutlineButton(
                            "Limpiar", Modifier.weight(1f)
                        ) { forgetPairing() }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    CfgDesignCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CfgDesignIcon(R.drawable.ic_hex_shield)
                            Column(
                                modifier = Modifier.padding(start = 12.dp)
                            ) {
                                Text(
                                    "Acceso concedido",
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    "Solo los aparatos que emparejes y " +
                                        "autorices pueden conectarse " +
                                        "por ADB inalámbrico.",
                                    color = CfgDesignMuted,
                                    fontSize = 13.sp
                                )
                            }
                        }
                    }
                } else {
                    AdbSectionHeader(
                        "Modo de conexión · Capacidades", "Ver todas ⟳"
                    ) {
                        refreshUsbDevices()
                        refreshTether()
                    }
                    Text(
                        stringResource(R.string.ui_adb_usb_help),
                        color = CfgDesignMuted,
                        fontSize = 13.sp
                    )
                    for (row in usbCapabilityRows) {
                        CfgInfoRow(
                            R.drawable.ic_hex_usb, row.title,
                            row.detail, row.chip, row.highlighted
                        )
                    }

                    AdbSectionHeader("Permisos", null, null)
                    CfgDesignCard {
                        AdbPermRow(
                            R.drawable.ic_hex_key, "Acceso USB",
                            usbPermStateText, usbPermChipText
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        AdbPermRow(
                            R.drawable.ic_hex_lock, "Depuración ADB",
                            usbAdbStateText, usbAdbChipText
                        )
                    }
                    CfgPhosphorButton(
                        text = "CONECTAR DISPOSITIVO",
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 12.dp)
                    ) { connectUsb() }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) {
                        CfgDesignOutlineButton(
                            "⟳ Buscar de nuevo", Modifier.weight(1f)
                        ) { refreshUsbDevices() }
                        Spacer(modifier = Modifier.width(8.dp))
                        CfgDesignOutlineButton(
                            stringResource(R.string.ui_adb_usb_request),
                            Modifier.weight(1f)
                        ) { requestUsbPermission() }
                    }
                    CfgDesignOutlineButton(
                        text = "Desconectar",
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) { disconnectAll() }

                    AdbSectionHeader("Identificación", null, null)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(CfgDesignBg)
                            .padding(12.dp)
                    ) {
                        Text(
                            stringResource(R.string.ui_adb_usb_devices),
                            color = CfgPhosphor,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold
                        )
                        SelectionContainer {
                            Text(
                                usbDevicesText,
                                color = CfgDesignMuted,
                                fontSize = 13.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(top = 6.dp)
                            )
                        }
                        if (usbIdentifyText.isNotEmpty()) {
                            SelectionContainer {
                                Text(
                                    usbIdentifyText,
                                    color = CfgDesignMuted,
                                    fontSize = 12.sp,
                                    fontFamily = FontFamily.Monospace,
                                    modifier = Modifier.padding(top = 8.dp)
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    CfgDesignCard {
                        Text(
                            stringResource(R.string.ui_adb_tether),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            tetherInfoText,
                            color = CfgDesignMuted,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(top = 6.dp)
                        )
                        CfgDesignOutlineButton(
                            text = stringResource(
                                R.string.ui_adb_tether_scan
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 10.dp)
                        ) {
                            if (mTetherGateway != null)
                                scanHost(mTetherGateway!!)
                            else
                                toast(R.string.ui_adb_tether_none)
                        }
                    }
                }

                AdbSectionHeader(
                    stringResource(R.string.ui_adb_device_info),
                    null, null
                )
                CfgDesignCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CfgDesignIcon(R.drawable.ic_hex_phone)
                        SelectionContainer {
                            Text(
                                deviceInfoText,
                                color = CfgDesignMuted,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(start = 12.dp)
                            )
                        }
                    }
                }

                AdbSectionHeader("Terminal ADB", null, null)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(CfgDesignBg)
                        .padding(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Image(
                            painter = painterResource(
                                R.drawable.ic_hex_terminal
                            ),
                            contentDescription = null,
                            modifier = Modifier.size(24.dp),
                            contentScale = ContentScale.Fit
                        )
                        Text(
                            stringResource(R.string.ui_adb_shell),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(start = 8.dp)
                        )
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 10.dp)
                    ) {
                        CfgDesignField(
                            value = shellField,
                            onValueChange = { shellField = it },
                            hint = stringResource(
                                R.string.ui_adb_shell_hint
                            ),
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        CfgPhosphorButton(
                            text = stringResource(R.string.ui_adb_run)
                        ) { runShell() }
                    }
                    if (shellOutputText.isNotEmpty()) {
                        SelectionContainer {
                            Text(
                                shellOutputText,
                                color = CfgPhosphor,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(top = 10.dp)
                            )
                        }
                    }
                }

                AdbSectionHeader("Acciones", null, null)
                Text(
                    "ADB completo / USB universal · Solo aparatos que " +
                        "emparejes y autorices. USB identifica " +
                        "cualquier aparato y activa solo lo que exponga.",
                    color = CfgDesignMuted,
                    fontSize = 13.sp
                )
                // Cuadricula de dos columnas, como la imagen.
                val buttons = advancedButtons.toList()
                var index = 0
                while (index < buttons.size) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) {
                        val first = buttons[index]
                        CfgDesignOutlineButton(
                            text = first.first,
                            modifier = Modifier.weight(1f)
                        ) { first.second.run() }
                        Spacer(modifier = Modifier.width(9.dp))
                        if (index + 1 < buttons.size) {
                            val second = buttons[index + 1]
                            CfgDesignOutlineButton(
                                text = second.first,
                                modifier = Modifier.weight(1f)
                            ) { second.second.run() }
                        } else {
                            Spacer(modifier = Modifier.weight(1f))
                        }
                    }
                    index += 2
                }
                if (advancedOutputText.isNotEmpty()) {
                    SelectionContainer {
                        Text(
                            advancedOutputText,
                            color = CfgPhosphor,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 10.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(CfgDesignBg)
                                .padding(12.dp)
                        )
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                CfgDesignCard {
                    CfgDesignOutlineButton(
                        text = stringResource(R.string.ui_adb_scan_ports),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (mConnectedHost != null)
                            scanHost(mConnectedHost!!)
                        else
                            toast(R.string.ui_adb_no_info)
                    }
                    if (scanExistingVisible) {
                        CfgDesignOutlineButton(
                            text = stringResource(
                                R.string.ui_adb_scan_existing
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp)
                        ) { openExistingScanner() }
                    }
                    if (scanOutputText.isNotEmpty()) {
                        SelectionContainer {
                            Text(
                                scanOutputText,
                                color = CfgDesignMuted,
                                fontSize = 13.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(top = 10.dp)
                            )
                        }
                    }
                }

                AdbSectionHeader("Registro de actividad", null, null)
                CfgDesignCard {
                    Text(
                        activityLogText,
                        color = CfgDesignMuted,
                        fontSize = 13.sp
                    )
                }
                Spacer(modifier = Modifier.height(14.dp))
            }
            CfgBottomNav(this@AdbToolsActivity, BottomNav.TOOLS)
        }
    }

    @Composable
    private fun AdbStat(
        iconRes: Int, value: String, label: String,
        modifier: Modifier
    ) {
        Box(modifier = modifier) {
            CfgDesignCard {
                Image(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    modifier = Modifier.size(28.dp),
                    contentScale = ContentScale.Fit
                )
                Text(
                    value,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(top = 6.dp)
                )
                Text(label, color = CfgDesignMuted, fontSize = 12.sp)
            }
        }
    }

    @Composable
    private fun AdbMiniChip(
        label: String, value: String, modifier: Modifier
    ) {
        Column(
            modifier = modifier
                .clip(RoundedCornerShape(10.dp))
                .background(org.csploit.android.ui.compose.CSploitTokens.ConsoleBg)
                .padding(horizontal = 10.dp, vertical = 6.dp)
        ) {
            Text(label, color = CfgDesignMuted, fontSize = 11.sp)
            Text(
                value,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }

    @Composable
    private fun AdbPermRow(
        iconRes: Int, title: String, state: String, chip: String
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            CfgDesignIcon(iconRes)
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(start = 12.dp)
            ) {
                Text(
                    title,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(state, color = CfgDesignMuted, fontSize = 13.sp)
            }
            CfgDesignChip(chip)
        }
    }

    @Composable
    private fun AdbSectionHeader(
        title: String, action: String?, onAction: (() -> Unit)?
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 18.dp, bottom = 10.dp)
        ) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f)
            )
            if (action != null && onAction != null) {
                Text(
                    action,
                    color = CfgPhosphor,
                    fontSize = 13.sp,
                    modifier = Modifier
                        .clickable { onAction() }
                        .padding(4.dp)
                )
            }
        }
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
        return hostField.trim()
    }

    private fun portInput(value: String): Int {
        return try {
            val port = Integer.parseInt(value.trim())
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
        val pairPort: Int = portInput(pairPortField)
        val code: String = pairCodeField.trim()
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
        val port: Int = portInput(connectPortField)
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
        if (devices.isEmpty()) {
            mUsbDevice = null
            usbDevicesText = getString(R.string.ui_adb_usb_none)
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
        usbDevicesText = builder.toString()
        refreshUsbPanels(mUsbDevice)
    }

    /**
     * Héroe, estadísticas, capacidades, permisos e identificación
     * USB con datos reales del aparato (o su ausencia declarada).
     */
    private fun refreshUsbPanels(device: UsbDevice?) {
        usbCapabilityRows.clear()
        if (device == null) {
            heroDetailText = getString(R.string.ui_adb_usb_none)
            usbIdentifyText = ""
            stat1Value = ( "—")
            stat2Value = ( "0")
            stat3Value = ( "—")
            usbPermStateText = (
                "Sin aparato USB conectado"
            )
            usbPermChipText = ( "—")
            usbAdbStateText = (
                "Sin aparato USB conectado"
            )
            usbAdbChipText = ( "—")
            usbCapabilityRows.add(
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
        heroDetailText = (name ?: device.deviceName) +
                (if (maker != null) " · " + maker else "") +
                " · " + String.format(
            Locale.US, "%04x:%04x",
            device.vendorId, device.productId
        ) +
                (if (Build.VERSION.SDK_INT >= 23)
                    " · USB " + device.version else "")
        stat1Value = (
            UsbInspector.className(device.deviceClass)
        )
        stat2Value = (
            device.interfaceCount.toString()
        )
        stat3Value = (
            if (permission) "Concedido" else "Sin permiso"
        )
        usbPermStateText = ( if (permission)
                "Permitido para cSploit"
            else
                "Requiere autorización"
        )
        usbPermChipText = (
            if (permission) "● Concedido" else "○ Pendiente"
        )
        usbAdbStateText = ( if (adb)
                (if (isConnected()) "Conectado y autorizado"
                else "Interfaz ADB presente; falta conectar")
            else
                "Sin interfaz ADB en este aparato"
        )
        usbAdbChipText = (
            if (adb) "● Disponible" else "○ No expuesto"
        )
        for (capability in UsbInspector.capabilities(device)) {
            usbCapabilityRows.add(
                infoRow(
                    capability.label, capability.evidence,
                    if (capability.available) "Disponible"
                    else "No expuesto",
                    capability.available
                )
            )
        }
        usbIdentifyText = UsbInspector.describe(device)
    }

    /** Fila tarjeta de la imagen: icono, título, detalle y chip. */
    private fun infoRow(
        title: String, detail: String, chip: String,
        highlighted: Boolean
    ): InfoRowData {
        return InfoRowData(title, detail, chip, highlighted)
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
                    tetherInfoText = getString(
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
        tetherInfoText = getString(R.string.ui_adb_tether_none)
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
            statusText = getString(
                R.string.ui_adb_connected_to,
                where
            )
        } else {
            statusText = getString(R.string.ui_adb_disconnected)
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
        scanExistingVisible = existingFits
        refreshPanels()
    }

    /** Chip de estado, estadísticas, autorizados y registro reales. */
    private fun refreshPanels() {
        val connected = isConnected()
        stateChipText = if (connected) "● En línea"
        else "○ " + getString(R.string.ui_adb_disconnected)
        stateChipOnline = connected
        if (!mUsbMode) {
            val host: String = mConnectedHost ?: hostInput()
            val port = if (connected)
                AdbWirelessManager.getInstance(this)
                    .connectedPort()
            else
                portInput(connectPortField)
            connDetailText = ( if (host.isEmpty()) ""
                else host + (if (port > 0) " : " + port else "")
            )
            connStateText = ( if (connected)
                    "● Conexión segura establecida"
                else
                    "○ Sin conexión · Empareja y conecta"
            )
            val local: String? = localIpv4()
            netValueText = ( local ?: "—")
            portValueText = (
                if (port > 0) port.toString() else "—"
            )
            heroDetailText = ( if (connected)
                    host + ":" + port + " · ADB por Wi-Fi"
                else
                    "Permite depurar otro aparato por Wi-Fi sin cables"
            )
            stat1Value = ( if (connected) "1" else "0")
            stat2Value = ( lastAdbActivity())
            stat3Value = ( "TLS")
            authorizedRows.clear()
            if (connected) {
                authorizedRows.add(
                    infoRow(
                        mConnectedHost ?: "ADB",
                        "Puerto " + port +
                                " · Conexión segura TLS",
                        "Autorizado", true
                    )
                )
            } else if (host.isNotEmpty()) {
                authorizedRows.add(
                    infoRow(
                        host,
                        "Objetivo actual · Sin conectar todavía",
                        "Sin autorizar", false
                    )
                )
            } else {
                authorizedRows.add(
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
        activityLogText = ( if (shown == 0)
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
        val actions = listOf(
            "Sincronizar estado",
            getString(R.string.ui_adb_disconnect),
            "Desconectar y olvidar emparejamiento"
        )
        dialogs.show(
            CfgDialog.Items(
                title = getString(
                    if (mUsbMode) R.string.ui_module_usb
                    else R.string.ui_module_wireless_debug
                ),
                items = actions
            ) { which ->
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
        )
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
                deviceInfoText = getString(R.string.ui_adb_no_info)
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
                    deviceInfoText = if (text.isEmpty())
                        getString(R.string.ui_adb_no_info)
                    else
                        text
                }
            } catch (e: Exception) {
                runOnUiThread {
                    deviceInfoText = errorMessage(e, false)
                }
            }
        }
    }

    private fun runShell() {
        val command: String = shellField.trim()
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
                shellOutputText = text
            }
        }
    }

    /** Escaneo TCP real de puertos comunes contra ese aparato. */
    private fun scanHost(host: String) {
        setWorking(true)
        scanOutputText = getString(R.string.ui_adb_working)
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
                scanOutputText = text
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
        addAdvancedButton("Información completa del aparato") {
            runAdvancedShell("echo Modelo:; getprop ro.product.manufacturer; getprop ro.product.model; echo Android:; getprop ro.build.version.release; getprop ro.build.version.sdk; echo Red:; ip addr 2>/dev/null | grep -E 'inet |wlan|eth'; dumpsys wifi 2>/dev/null | grep -m 5 -E 'SSID|mWifiInfo'; echo Almacenamiento:; df -h /data /sdcard 2>/dev/null; echo Bateria:; dumpsys battery")
        }
        addAdvancedButton("Logcat (filtrar y guardar)") {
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
        addAdvancedButton("Aplicaciones instaladas") {
            runAdvancedShell(
                "pm list packages -3; echo --- Sistema ---; pm list packages -s | head -n 100"
            )
        }
        addAdvancedButton("Acción sobre aplicación…") {
            inputDialog("Paquete (ej. com.example.app)") { pkg ->
                packageActions(pkg.trim())
            }
        }
        addAdvancedButton("Instalar APK en el aparato") {
            pickFile(REQ_INSTALL_APK)
        }
        addAdvancedButton("Captura de pantalla") {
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
        addAdvancedButton("Grabar pantalla 10 s") {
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
        addAdvancedButton("Control remoto…") { remoteControl() }
        addAdvancedButton("Enviar archivo (push)…") {
            pickFile(REQ_PUSH_FILE)
        }
        addAdvancedButton("Recibir archivo (pull)…") {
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
        addAdvancedButton("Escaneo desde el aparato…") {
            inputDialog("IP/host a escanear desde el aparato") { host ->
                runAdvancedShell(
                    "for p in 21 22 23 53 80 139 443 445 5555 8080 8443; do " +
                            "nc -z -w 1 " + shellWord(host) +
                            " \$p 2>/dev/null && echo abierto \$p; done; " +
                            "echo fin"
                )
            }
        }
        addAdvancedButton("Reenvío de puertos ADB…") {
            inputDialog("Puerto local:remoto (ej. 8080:80)") { value ->
                runAdvanced { forwardPort(value) }
            }
        }
        addAdvancedButton("Ajustes y dumpsys") {
            runAdvancedShell(
                "settings get global device_name; settings get secure android_id; dumpsys activity activities | grep -m 5 -E 'topResumedActivity|mResumedActivity'; dumpsys package | grep -m 5 version"
            )
        }
        addAdvancedButton("Reiniciar aparato") {
            confirmDialog(
                "Reiniciar",
                "El aparato autorizado se reiniciará."
            ) {
                runAdvancedShell("reboot; echo reiniciando")
            }
        }
        addAdvancedButton(
                        "Desconectar y olvidar emparejamiento"
        ) { forgetPairing() }
        addAdvancedButton("USB universal: identificar aparatos") {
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
        addAdvancedButton("USB universal: vulnerabilidades") {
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
        addAdvancedButton("Importar base de avisos USB (JSON)") {
            pickFile(REQ_IMPORT_USB_DB)
        }
        addAdvancedButton("Explicar USB con IA") {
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
        label: String, action: SimpleAction
    ) {
        advancedButtons.add(label to action)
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
        advancedOutputText = getString(R.string.ui_adb_working)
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
                advancedOutputText = text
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
        dialogs.show(
            CfgDialog.Input(
                title = title,
                initial = "",
                positiveLabel = getString(android.R.string.ok),
                negativeLabel = getString(android.R.string.cancel)
            ) { value -> action.run(value) }
        )
    }

    private fun confirmDialog(
        title: String, message: String,
        action: SimpleAction
    ) {
        dialogs.show(
            CfgDialog.Message(
                title = title,
                message = message,
                positiveLabel = "Sí",
                onPositive = { action.run() },
                negativeLabel = getString(android.R.string.cancel)
            )
        )
    }

    private fun packageActions(pkg: String) {
        if (!Pattern.matches("[A-Za-z0-9._]+", pkg)) {
            toastText("Paquete no válido")
            return
        }
        val actions = listOf(
            "Abrir", "Forzar cierre", "Limpiar caché",
            "Limpiar datos", "Desactivar (preinstalada)",
            "Reactivar", "Desinstalar"
        )
        dialogs.show(
            CfgDialog.Items(title = pkg, items = actions) { which ->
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
        )
    }

    private fun remoteControl() {
        val actions = listOf(
            "Atrás", "Inicio", "Recientes", "Arriba",
            "Abajo", "Izquierda", "Derecha", "OK/Enter", "Volumen +",
            "Volumen -", "Encendido", "Escribir texto…", "Toque x,y…"
        )
        val codes = intArrayOf(4, 3, 187, 19, 20, 21, 22, 66, 24, 25, 26)
        dialogs.show(
            CfgDialog.Items(
                title = "Control remoto", items = actions
            ) { which ->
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
        )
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
        progressVisible = working
        if (working) {
            stateChipText = getString(R.string.ui_adb_working)
            statusText = getString(R.string.ui_adb_working)
        } else {
            refreshStatus()
        }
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
