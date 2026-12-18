package org.csploit.android

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.DialogInterface
import android.content.Intent
import android.content.SharedPreferences
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import org.csploit.android.ui.compose.CSploitTokens
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentActivity
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.AppLog
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.ui.compose.CSploitActivityChart
import org.csploit.android.ui.compose.CSploitNavScaffold
import org.csploit.android.ui.compose.CSploitCard
import org.csploit.android.ui.compose.CSploitChip
import org.csploit.android.ui.compose.CSploitDeviceIcon
import org.csploit.android.ui.compose.CSploitDivider
import org.csploit.android.ui.compose.CSploitSectionHeader
import org.csploit.android.ui.compose.CSploitStatTile
import org.csploit.android.ui.compose.CSploitOutlineButton
import org.csploit.android.ui.compose.CSploitPrimaryButton
import org.csploit.android.ui.compose.CSploitSearchBar
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.ChipKind
import org.csploit.android.ui.compose.CSploitStateKind
import org.csploit.android.ui.compose.CSploitStatePanel
import org.csploit.android.ui.compose.ComposeBrandTopBar
import org.csploit.android.ui.compose.DeviceIconKind
import org.csploit.android.ui.compose.Phosphor
import org.csploit.android.ui.compose.WarningAmber
import org.csploit.android.ui.compose.CSploitDesign
import org.csploit.android.ui.compose.CardOrientation
import org.csploit.android.ui.compose.LayoutBlock
import org.csploit.android.gui.dialogs.FinishDialog
import org.csploit.android.net.DeviceState
import org.csploit.android.net.Target
import org.csploit.android.plugins.PortScanner
import org.csploit.android.tools.CoreToolCatalog
import org.csploit.android.update.InstalledVersions
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.text.DateFormat
import java.text.SimpleDateFormat
import java.util.ArrayList
import java.util.Collections
import java.util.Comparator
import java.util.Date
import java.util.Locale

/**
 * Pantalla 02: detalle del dispositivo y módulos.
 *
 * Todos los datos mostrados son reales: estado de conexión, IP,
 * fabricante y MAC del objetivo, tipo/sistema solo cuando se conocen
 * (router por puerta de enlace, tipo y SO detectados por el
 * Inspector), latencia medida en segundo plano, puertos abiertos
 * detectados y último escaneo lanzado desde esta pantalla.
 *
 * La lista muestra primero los seis módulos de la imagen de
 * referencia, en su orden y con sus nombres (Escaneo de puertos,
 * Fingerprint, Vulnerabilidades, Consola remota, Descubrir
 * servicios y MitM), cableados a módulos reales; el resto de
 * módulos reales sigue en «Ver todos» de Herramientas (todos).
 * Sin pestaña Resumen: solo Servicios y Herramientas.
 * No hay interruptores decorativos: Consola remota (sesiones de
 * Metasploit) y MitM (sesión de spoofing interna de su actividad)
 * no exponen un estado activo comprobable desde esta pantalla ni
 * una acción segura de encendido sin configurar, así que ambas
 * tarjetas llevan chevron como las demás.
 */
open class ActionFragment : Fragment() {

    /** Módulos de la imagen; «Ver todos» muestra TODOS. */
    private var mShowAllModules by mutableStateOf(true) // TODOS por defecto

    private var mAvailable: ArrayList<Plugin>? = null

    /** Buscador/filtro del catálogo Core (imagen 04). */
    private var mCatalogQuery: String = ""
    private var mCatalogSearchText by mutableStateOf("")
    private var mCatalogFilter by mutableStateOf(
        CoreToolCatalog.Filter.TODOS
    )

    /** Caché por construcción de rejilla (se limpia en buildGrids). */
    private var mInstalledVersionsCache: Map<String, String>? = null
    private var mEntries: ArrayList<ModuleEntry>? = null

    /**
     * Una fila de la lista. La lista de entradas es extensible:
     * para añadir tarjetas nuevas (p. ej. «Depuración inalámbrica» y
     * «Conexión USB» de otro bloque) basta añadir su ModuleEntry en
     * buildModuleEntries() tras los seis de la imagen y los módulos
     * restantes; la lista, «Ver todos» y Herramientas las recogen
     * sin más cambios. titleRes/descriptionRes a 0 usan el nombre y
     * la descripción propios del plugin.
     *
     * En Java era package-private (clase, campos y constructores);
     * Kotlin no tiene package-private, así que queda internal
     * (público en bytecode, restringido al módulo en Kotlin).
     */
    internal class ModuleEntry private constructor(
        @JvmField val plugin: Plugin?,
        @JvmField val action: Int,
        @JvmField val titleRes: Int,
        @JvmField val descriptionRes: Int,
        @JvmField val iconRes: Int,
        @JvmField val tintColorRes: Int,
        /** Puertos preset de PortScanner, o null para el escaneo normal. */
        @JvmField val presetPorts: String?,
        /** Mostrar hallazgos reales del objetivo si constan. */
        @JvmField val findingsBadge: Boolean,
        /** Herramienta del core (catálogo), o null si es módulo. */
        @JvmField val coreTool: CoreToolCatalog.Entry?
    ) {

        internal constructor(
            plugin: Plugin?, titleRes: Int, descriptionRes: Int,
            iconRes: Int, tintColorRes: Int, presetPorts: String?,
            findingsBadge: Boolean
        ) : this(
            plugin, titleRes, descriptionRes, iconRes,
            tintColorRes, presetPorts, findingsBadge,
            ActionFragment.ACTION_NONE
        )

        internal constructor(
            plugin: Plugin?, titleRes: Int, descriptionRes: Int,
            iconRes: Int, tintColorRes: Int, presetPorts: String?,
            findingsBadge: Boolean, action: Int
        ) : this(
            plugin, action, titleRes, descriptionRes, iconRes,
            tintColorRes, presetPorts, findingsBadge, null
        )

        internal constructor(plugin: Plugin?) : this(
            plugin, 0, 0, 0, 0, null, false
        )

        internal constructor(
            coreTool: CoreToolCatalog.Entry, plugin: Plugin?
        ) : this(
            plugin, ActionFragment.ACTION_NONE, 0, 0, 0, 0, null, false, coreTool
        )
    }

    private var mTarget: Target? = null
    private var mLatencyMeasured: Boolean = false
    private var mTypeLabel: String? = null
    private var mSystemLabel: String? = null

    // Pantalla Herramientas en Compose puro: estado que antes
    // vivía en las vistas del layout, leído por ToolsScreen().
    private var mIsDark by mutableStateOf(true)
    private var mSelectedTab by mutableIntStateOf(TAB_TOOLS)
    private var mDetailName by mutableStateOf("")
    private var mDetailStatus by mutableStateOf("")
    /** 0 remoto, 1 en línea, 2 sin conexión. */
    private var mDetailStatusKind by mutableIntStateOf(2)
    private var mDetailAddress by mutableStateOf("")
    private var mDetailVendorMac by mutableStateOf<String?>(null)
    private var mDetailType by mutableStateOf("")
    private var mDetailSystem by mutableStateOf("")
    private var mDetailLatency by mutableStateOf("")
    private var mDetailLatencyMeasuredOk by mutableStateOf(false)
    private var mDetailIconRes by mutableIntStateOf(R.drawable.ic_ui_computer)
    private var mDetailIconKind by
        mutableStateOf(DeviceIconKind.GREEN)
    private var mServicesPorts by
        mutableStateOf<List<Target.Port>>(emptyList())
    private var mServicesEmptyText by mutableStateOf("")
    private var mLastScanText by mutableStateOf("")
    private var mOpenPortsText by mutableStateOf("")
    private var mActivityDaily by mutableStateOf(IntArray(0))
    private var mCoreVersionText by
        mutableStateOf("Comprobando núcleo…")
    private var mCoreStateText by mutableStateOf("● Comprobando")
    private var mCoreInstalledNow by mutableStateOf(false)
    private var mCorePercentText by mutableStateOf("—")
    private var mCatalogStatTools by mutableStateOf("—")
    private var mCatalogStatInstalled by mutableStateOf("—")
    private var mCatalogStatReady by mutableStateOf("—")
    private var mVisibleEntries by
        mutableStateOf<List<ModuleEntry>>(emptyList())
    private var mVisibleCount by mutableIntStateOf(0)
    private var mCatalogEmpty by mutableStateOf(false)
    private var mGridTick by mutableIntStateOf(0)
    private var mToolModeEntry by mutableStateOf<ModuleEntry?>(null)

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        super.onCreate(savedInstanceState)
        // Compose puro: sin layout XML ni búsqueda de vistas.
        return ComposeView(requireContext()).apply {
            setViewCompositionStrategy(
                ViewCompositionStrategy.DisposeOnViewTreeLifecycleDestroyed
            )
            setContent {
                CSploitTheme(dark = mIsDark) {
                    ToolsScreen()
                }
            }
        }
    }

    override fun onViewCreated(v: View, savedInstanceState: Bundle?) {
        super.onViewCreated(v, savedInstanceState)

        val activity: FragmentActivity? = getActivity()
        if (activity == null)
            return

        val themePrefs: SharedPreferences =
            activity.getSharedPreferences("THEME", 0)
        mIsDark = themePrefs.getBoolean("isDark", true)
        if (mIsDark) {
            activity.setTheme(R.style.DarkTheme)
        } else {
            activity.setTheme(R.style.AppTheme)
        }
        mDetailLatency = getString(R.string.ui_unknown)
        mDetailType = getString(R.string.ui_unknown)
        mDetailSystem = getString(R.string.ui_unknown)
        mServicesEmptyText = getString(R.string.ui_no_open_ports)
        mLastScanText = getString(R.string.ui_no_activity)
        mOpenPortsText = getString(R.string.ui_no_open_ports)

        activity.setTitle(R.string.ui_device_detail)
        // Sin ActionBar: cabecera de marca Compose con volver
        // en ToolsScreen().
        if (activity is AppCompatActivity)
            activity.supportActionBar?.hide()

        mTarget = System.getCurrentTarget()
        if (mTarget == null) {
            FinishDialog(
                getString(R.string.warning),
                getString(R.string.something_went_wrong), activity
            ).show()
            return
        }

        // TODOS los módulos registrados (plugins/*: RouterPwn,
        // Traceroute, PortScanner, Inspector, ExploitFinder,
        // LoginCracker, Sessions, MITM y PacketForger), sin
        // filtrar por objetivo: el que no aplique a este objetivo
        // o requiera root/core se muestra con su motivo real.
        mAvailable = ArrayList<Plugin>(System.getPlugins()!!)
        mEntries = buildModuleEntries()
        buildGrids()

        // Como la imagen central: Herramientas (módulos) primero
        // a la vista; Servicios queda en su pestaña.
        selectTab(TAB_TOOLS)
        refreshDynamic()
        measureLatency()
    }

    /** «Ver todos» / «Ver menos» de la cuadrícula de módulos. */
    private fun onViewAllModulesClick() {
        mShowAllModules = !mShowAllModules
        buildGrids()
    }

    /** Escanear ahora: escáner de puertos real de este objetivo. */
    private fun onScanNowClick() {
        val scanner: Plugin? = findPlugin("PortScanner")
        val blocked: String? = if (scanner == null) null
        else blockedReason(
            ModuleEntry(scanner)
        )
        if (blocked != null) {
            openBlockedModuleDetail(
                ModuleEntry(scanner),
                blocked
            )
            return
        }
        if (scanner == null) {
            Toast.makeText(
                requireActivity(),
                R.string.something_went_wrong,
                Toast.LENGTH_SHORT
            ).show()
            return
        }
        launchPlugin(
            scanner, null, true, null,
            R.string.ui_module_port_scan
        )
    }

    /** El héroe abre Actualizaciones: ahí se instala el core. */
    private fun onCoreHeroClick() {
        AppLog.button("Catálogo: cSploit Core")
        startActivity(
            Intent(
                requireActivity(),
                UpdatesSettingsActivity::class.java
            )
        )
        requireActivity().overridePendingTransition(
            R.anim.fadeout, R.anim.fadein
        )
    }

    override fun onResume() {
        super.onResume()
        // Al volver de un módulo (escaneo de puertos, Inspector) los
        // puertos, el sistema detectado y el registro pueden haber
        // cambiado: se refrescan con los datos actuales del objetivo.
        if (mTarget != null) {
            refreshDynamic()
            // Al volver de Vulnerabilidades, el conteo de hallazgos
            // de su tarjeta debe reflejar lo encontrado de verdad.
            buildGrids()
        }
    }

    open fun onBackPressed() {
        val activity: Activity? = getActivity()
        if (activity == null)
            return
        activity.finish()
        activity.overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    // ------------------------------------------------------------------
    // Cabecera, servicios y registro (datos reales del objetivo)
    // ------------------------------------------------------------------

    private fun refreshDynamic() {
        if (mTarget == null || getActivity() == null)
            return

        mDetailName = mTarget!!.toString()
        mDetailAddress = mTarget!!.getDisplayAddress() ?: ""

        if (mTarget!!.getType() == Target.Type.REMOTE) {
            // Remoto: no se comprueba si esta en linea.
            mDetailStatus = getString(R.string.ui_remote)
            mDetailStatusKind = 0
        } else if (mTarget!!.isConnected()) {
            mDetailStatus = getString(R.string.ui_online)
            mDetailStatusKind = 1
        } else {
            mDetailStatus = getString(R.string.ui_offline)
            mDetailStatusKind = 2
        }

        val vendorMacText: String? = vendorMacText()
        mDetailVendorMac =
            if (vendorMacText == null || vendorMacText.isEmpty())
                null else vendorMacText

        mTypeLabel = typeLabel()
        mDetailType = mTypeLabel ?: ""
        // Tarjeta de dispositivo como la imagen: glifo dentro de
        // cuadrado redondeado de color según el tipo.
        mDetailIconRes = typeGlyph()
        mDetailIconKind = when (typeBackground()) {
            R.drawable.bg_device_orange_ui -> DeviceIconKind.ORANGE
            R.drawable.bg_device_blue_ui -> DeviceIconKind.BLUE
            R.drawable.bg_device_purple_ui -> DeviceIconKind.PURPLE
            else -> DeviceIconKind.GREEN
        }

        val os: String? = mTarget!!.getDeviceOS()
        mSystemLabel = if (os != null && !os.trim().isEmpty())
            os.trim() else getString(R.string.ui_unknown)
        mDetailSystem = mSystemLabel ?: ""

        buildServices()
        refreshActivityLog()
    }

    /** Fabricante y MAC reales, o descripción real si no hay MAC. */
    private fun vendorMacText(): String? {
        if (mTarget!!.getType() == Target.Type.ENDPOINT
            && mTarget!!.getEndpoint() != null
        ) {
            val vendor: String? =
                System.getMacVendor(mTarget!!.getEndpoint()!!.getHardware())
            val mac: String? = mTarget!!.getEndpoint()!!.getHardwareAsString()
            val hasVendor: Boolean = vendor != null && !vendor.trim().isEmpty()
            val hasMac: Boolean = mac != null && !mac.isEmpty()
            if (hasVendor && hasMac)
                return vendor!!.trim() + " · " + mac
            if (hasVendor)
                return vendor!!.trim()
            if (hasMac)
                return mac
            return null
        }
        val description: String? = mTarget!!.getDescription()
        if (description == null || description.trim().isEmpty()
            || description.trim() == mTarget!!.getDisplayAddress()
        )
            return null
        return description.trim()
    }

    private fun deviceTypeLower(): String {
        val deviceType: String? = mTarget!!.getDeviceType()
        return if (deviceType == null) "" else deviceType.lowercase(Locale.US)
    }

    private fun aliasLower(): String {
        return if (mTarget!!.hasAlias())
            mTarget!!.getAlias()!!.lowercase(Locale.US) else ""
    }

    private fun vendorLower(): String {
        if (mTarget!!.getType() != Target.Type.ENDPOINT
            || mTarget!!.getEndpoint() == null
        )
            return ""
        val vendor: String? = System.getMacVendor(
            mTarget!!.getEndpoint()!!.getHardware()
        )
        return if (vendor == null) "" else vendor.lowercase(Locale.US)
    }

    private fun looksMobile(): Boolean {
        val deviceType: String = deviceTypeLower()
        val os: String? = mTarget!!.getDeviceOS()
        val osLower: String = if (os == null) "" else os.lowercase(Locale.US)
        if (deviceType.contains("phone") || deviceType.contains("mobile")
            || deviceType.contains("smartphone")
            || deviceType.contains("tablet")
            || osLower.contains("android") || osLower.contains("ios")
            || osLower.contains("iphone")
        )
            return true
        if (containsAny(
                aliasLower(), arrayOf(
                    "iphone", "ipad",
                    "galaxy", "pixel", "redmi", "poco", "oneplus", "xperia",
                    "android", "movil", "mobile", "phone", "telefono",
                    "tablet"
                )
            )
        )
            return true
        return containsAny(
            vendorLower(), arrayOf(
                "xiaomi",
                "redmi", "poco", "huawei", "honor", "oppo", "vivo",
                "realme", "oneplus", "motorola", "nokia", "zte",
                "alcatel", "infinix", "tecno", "nothing", "fairphone",
                "meizu", "wiko", "ulefone", "doogee", "cubot",
                "oukitel", "itel", "coolpad", "nubia", "iqoo",
                "samsung"
            )
        )
    }

    private fun looksTv(): Boolean {
        val deviceType: String = deviceTypeLower()
        if (deviceType.contains("tv")
            || deviceType.contains("television")
        )
            return true
        val tv: Array<String> = arrayOf(
            "lg electronics", "vizio", "tcl",
            "hisense", "philips", "panasonic", "sharp", "toshiba",
            "roku", "bravia", "smart tv", "fire tv", "chromecast",
            "oled", "qled", " tv", "television", "android tv",
            "apple tv", "shield tv"
        )
        return containsAny(aliasLower(), tv)
                || containsAny(vendorLower(), tv)
    }

    private fun looksRouter(): Boolean {
        if (mTarget!!.isRouter())
            return true
        val deviceType: String = deviceTypeLower()
        if (deviceType.contains("router")
            || deviceType.contains("gateway")
            || deviceType.contains("access point")
        )
            return true
        if (containsAny(
                aliasLower(), arrayOf(
                    "router", "gateway",
                    "puerta de enlace", "access point", "punto de acceso",
                    "repetidor", "extender"
                )
            )
        )
            return true
        return containsAny(
            vendorLower(), arrayOf(
                "ubiquiti",
                "mikrotik", "netgear", "tp-link", "tplink", "d-link",
                "linksys", "aruba", "ruckus", "zyxel", "fritz", "avm",
                "mercusys", "tenda", "edimax", "cudy", "gl.inet"
            )
        )
    }

    private fun looksComputer(): Boolean {
        val computer: Array<String> = arrayOf(
            "computer", "laptop",
            "desktop", "workstation", "notebook", "macbook",
            "imac", "thinkpad", "windows", "linux", "mac os",
            "macos", "ordenador", "computadora", "portatil", "pc-"
        )
        val os: String? = mTarget!!.getDeviceOS()
        val osLower: String = if (os == null) "" else os.lowercase(Locale.US)
        return containsAny(deviceTypeLower(), computer)
                || containsAny(osLower, computer)
                || containsAny(aliasLower(), computer)
    }

    private fun typeLabel(): String {
        if (mTarget!!.getType() == Target.Type.REMOTE)
            return getString(R.string.ui_remote)
        if (mTarget!!.getType() == Target.Type.NETWORK)
            return getString(R.string.ui_my_local_network)
        if (looksRouter())
            return getString(R.string.ui_router)
        if (looksTv()) {
            val deviceType: String? = mTarget!!.getDeviceType()
            return if (deviceType != null && !deviceType.trim().isEmpty())
                deviceType.trim()
            else
                getString(R.string.ui_equipment)
        }
        if (looksMobile())
            return getString(R.string.ui_mobile)
        if (looksComputer())
            return getString(R.string.ui_computer)
        // Sin evidencia suficiente no se inventa una computadora.
        return getString(R.string.ui_unknown)
    }

    private fun typeIcon(): Int {
        if (mTarget!!.getType() == Target.Type.REMOTE)
            return R.drawable.ic_hex_globe
        if (mTarget!!.getType() == Target.Type.NETWORK)
            return R.drawable.ic_hex_wifi
        if (looksRouter())
            return R.drawable.ic_hex_router
        if (looksTv())
            return R.drawable.ic_hex_tv
        if (looksMobile())
            return R.drawable.ic_hex_phone
        if (looksComputer())
            return R.drawable.ic_hex_computer
        return R.drawable.ic_ui_tools
    }



    private fun typeGlyph(): Int {
        if (mTarget!!.getType() == Target.Type.REMOTE)
            return R.drawable.ic_ui_globe
        if (mTarget!!.getType() == Target.Type.NETWORK)
            return R.drawable.ic_ui_wifi
        if (looksRouter())
            return R.drawable.ic_ui_router
        if (looksTv())
            return R.drawable.ic_ui_tv
        if (looksMobile())
            return R.drawable.ic_ui_phone
        if (looksComputer())
            return R.drawable.ic_ui_computer
        return R.drawable.ic_ui_tools
    }

    private fun typeBackground(): Int {
        if (looksTv())
            return R.drawable.bg_device_orange_ui
        if (looksComputer()
            && mTarget!!.getType() != Target.Type.NETWORK
        )
            return R.drawable.bg_device_blue_ui
        if (mTarget!!.getType() == Target.Type.REMOTE)
            return R.drawable.bg_device_purple_ui
        return R.drawable.bg_device_green_ui
    }

    /**
     * Latencia real: tiempo de respuesta de InetAddress.isReachable
     * medido en un hilo de fondo. Si no responde, se muestra
     * «Desconocido», nunca un valor de ejemplo.
     */
    private fun measureLatency() {
        if (mLatencyMeasured || mTarget == null)
            return
        mLatencyMeasured = true
        val address: InetAddress? = mTarget!!.getAddress()
        if (address == null) {
            mDetailLatency = getString(R.string.ui_unknown)
            return
        }
        Thread {
            var measured: Long = -1
            try {
                val start: Long = java.lang.System.currentTimeMillis()
                if (address.isReachable(2000))
                    measured = java.lang.System.currentTimeMillis() - start
            } catch (e: Exception) {
                measured = -1
            }
            val result: Long = measured
            val activity = getActivity() ?: return@Thread
            activity.runOnUiThread {
                if (!isAdded || getActivity() == null)
                    return@runOnUiThread
                if (result >= 0) {
                    mDetailLatency = result.toString() + " ms"
                    mDetailLatencyMeasuredOk = true
                } else {
                    mDetailLatency = getString(R.string.ui_unknown)
                }
            }
        }.start()
    }

    private fun sortedOpenPorts(): List<Target.Port> {
        val ports: ArrayList<Target.Port> =
            ArrayList<Target.Port>(mTarget!!.getOpenPorts())
        Collections.sort(ports, Comparator<Target.Port> { a, b ->
            if (a.getNumber() != b.getNumber())
                a.getNumber() - b.getNumber()
            else
                a.getProtocol()!!.name.compareTo(b.getProtocol()!!.name)
        })
        return ports
    }

    private fun buildServices() {
        val ports: List<Target.Port> = sortedOpenPorts()
        mServicesPorts = ports
        if (ports.isEmpty())
            mServicesEmptyText = getString(
                if (DeviceState.hasCompletedPortScan(mTarget))
                    R.string.ui_no_open_ports
                else
                    R.string.ui_not_scanned
            )
    }

    private fun lastScanKey(): String {
        return "UI_LAST_SCAN_" + mTarget!!.getCommandLineRepresentation()
    }

    private fun lastScanTimestamp(): Long {
        try {
            return System.getSettings().getLong(lastScanKey(), 0L)
        } catch (e: Exception) {
            return 0L
        }
    }

    private fun refreshActivityLog() {
        val targetKey: String? = DeviceState.keyOf(mTarget)
        val timestamp: Long = Math.max(
            lastScanTimestamp(),
            Math.max(
                ActivityLog.lastScanTimestamp(targetKey),
                DeviceState.lastPortScanTimestamp(mTarget)
            )
        )
        val lastScanText: String
        if (timestamp > 0) {
            lastScanText = getString(
                R.string.ui_last_scan_ago,
                relativeTime(timestamp)
            )
        } else {
            lastScanText = getString(R.string.ui_no_activity)
        }

        val count: Int = mTarget!!.getOpenPorts().size
        val openPortsText: String
        if (count > 0)
            openPortsText = getString(R.string.ui_open_ports, count)
        else if (DeviceState.hasCompletedPortScan(mTarget))
            openPortsText = getString(R.string.ui_ports_count, 0)
        else
            openPortsText = getString(R.string.ui_not_scanned)

        val daily: IntArray = ActivityLog.dailyCounts(targetKey, 7)
        mLastScanText = lastScanText
        mOpenPortsText = openPortsText
        mActivityDaily = daily
    }

    /** «hace X» con el tiempo real desde el ultimo escaneo. */
    private fun relativeTime(timestamp: Long): String {
        val diffMs: Long = Math.max(
            0L,
            java.lang.System.currentTimeMillis() - timestamp
        )
        val minutes: Long = diffMs / 60000L
        if (minutes < 1)
            return getString(R.string.ui_time_just_now)
        if (minutes < 60)
            return getString(R.string.ui_time_minutes, minutes)
        val hours: Long = minutes / 60L
        if (hours < 24)
            return getString(R.string.ui_time_hours, hours)
        return getString(R.string.ui_time_days, hours / 24L)
    }

    /** Detalle real del registro: ultimos eventos guardados. */
    private fun showActivityDetail() {
        val activity: Activity? = getActivity()
        if (activity == null || mTarget == null)
            return
        val events: List<ActivityLog.Event> =
            ActivityLog.eventsFor(DeviceState.keyOf(mTarget))
        val message = StringBuilder()
        if (events.isEmpty()) {
            message.append(getString(R.string.ui_activity_empty_chart))
        } else {
            var shown: Int = 0
            var i: Int = events.size - 1
            while (i >= 0 && shown < 20) {
                val event: ActivityLog.Event = events[i]
                if (message.length > 0)
                    message.append("\n")
                message.append(
                    DateFormat.getDateTimeInstance(
                        DateFormat.MEDIUM, DateFormat.SHORT
                    )
                        .format(Date(event.timestamp))
                )
                    .append(" · ")
                    .append(getString(activityEventLabel(event.type)))
                if (event.type == ActivityLog.Type.SCAN)
                    message.append(" · ")
                        .append(
                            getString(
                                R.string.ui_ports_count,
                                event.value
                            )
                        )
                i--
                shown++
            }
        }
        AlertDialog.Builder(activity)
            .setTitle(R.string.ui_activity_log)
            .setMessage(message.toString())
            .setPositiveButton(R.string.ui_close, null)
            .show()
    }

    private fun activityEventLabel(type: ActivityLog.Type?): Int {
        return when (type) {
            ActivityLog.Type.SCAN ->
                R.string.ui_activity_event_scan
            ActivityLog.Type.MODULE ->
                R.string.ui_activity_event_module
            ActivityLog.Type.EXPORT ->
                R.string.ui_activity_event_export
            ActivityLog.Type.ADB ->
                R.string.ui_activity_event_adb
            ActivityLog.Type.ROOT ->
                R.string.ui_activity_event_root
            ActivityLog.Type.SHIZUKU ->
                R.string.ui_activity_event_shizuku
            else ->
                R.string.ui_activity_log
        }
    }

    // ------------------------------------------------------------------
    // Pestañas y lista de módulos
    // ------------------------------------------------------------------

    private fun selectTab(tab: Int) {
        mSelectedTab = tab
    }

    private fun findPlugin(className: String): Plugin? {
        if (mAvailable == null)
            return null
        for (plugin in mAvailable!!) {
            if (pluginClassName(plugin) == className)
                return plugin
        }
        return null
    }

    private fun addEntry(
        entries: ArrayList<ModuleEntry>, entry: ModuleEntry?
    ) {
        if (entry != null && (entry.plugin != null
                    || entry.coreTool != null
                    || entry.action != ACTION_NONE)
        )
            entries.add(entry)
    }

    /**
     * Orden de la lista: primero los seis de la imagen, en su
     * orden y solo si el módulo admite este tipo de objetivo
     * (p. ej. en un objetivo de red solo MitM de los seis), y
     * después el resto de módulos reales disponibles sin perder
     * ninguno. «Descubrir servicios» no es un plugin aparte: es el
     * escáner de puertos real lanzado sobre los puertos TCP de
     * SMB/HTTP/FTP/DNS. «Consola remota» abre Sessions, la consola
     * real existente (sesiones de Metasploit); no hay cliente
     * SSH/Telnet en la app y la descripción lo dice tal cual.
     */
    private fun buildModuleEntries(): ArrayList<ModuleEntry> {
        val entries = ArrayList<ModuleEntry>()
        val portScanner: Plugin? = findPlugin("PortScanner")

        addEntry(
            entries, if (portScanner == null) null else ModuleEntry(
                portScanner, R.string.ui_module_port_scan,
                R.string.ui_module_port_scan_desc, 0, 0, null, false
            )
        )
        val inspector: Plugin? = findPlugin("Inspector")
        addEntry(
            entries, if (inspector == null) null else ModuleEntry(
                inspector, R.string.ui_module_fingerprint,
                R.string.ui_module_fingerprint_desc, 0, 0, null, false
            )
        )
        val exploitFinder: Plugin? = findPlugin("ExploitFinder")
        addEntry(
            entries, if (exploitFinder == null) null else ModuleEntry(
                exploitFinder, R.string.ui_module_vulns,
                R.string.ui_module_vulns_desc, 0, 0, null, true
            )
        )
        val sessions: Plugin? = findPlugin("Sessions")
        addEntry(
            entries, if (sessions == null) null else ModuleEntry(
                sessions, R.string.ui_module_remote_console,
                R.string.ui_module_remote_console_desc, 0,
                R.color.md_primary_dark, null, false
            )
        )
        addEntry(
            entries, if (portScanner == null) null else ModuleEntry(
                portScanner, R.string.ui_module_discover,
                R.string.ui_module_discover_desc, R.drawable.ic_ui_radar,
                R.color.md_secondary_dark, DISCOVER_SERVICES_PORTS, false
            )
        )
        val mitm: Plugin? = findPlugin("MITM")
        addEntry(
            entries, if (mitm == null) null else ModuleEntry(
                mitm, R.string.ui_module_mitm,
                R.string.ui_module_mitm_desc, 0, 0, null, false
            )
        )

        // Bloque G: tras los seis de la imagen, depuración
        // inalámbrica y conexión USB (sin plugin: abren su pantalla
        // de opciones). Visibles en Herramientas / «Ver todos».
        addEntry(
            entries, ModuleEntry(
                null,
                R.string.ui_module_wireless_debug,
                R.string.ui_module_wireless_debug_desc,
                R.drawable.ic_hex_wireless_debug,
                R.color.md_primary_dark, null, false,
                ACTION_WIRELESS_DEBUG
            )
        )
        addEntry(
            entries, ModuleEntry(
                null,
                R.string.ui_module_usb,
                R.string.ui_module_usb_desc,
                R.drawable.ic_hex_usb,
                R.color.md_secondary_dark, null, false,
                ACTION_USB
            )
        )
        addEntry(
            entries, ModuleEntry(
                null,
                R.string.ui_module_ai,
                R.string.ui_module_ai_desc,
                R.drawable.ic_hex_ai,
                R.color.md_primary_dark, null, false,
                ACTION_AI
            )
        )
        addEntry(
            entries, ModuleEntry(
                null,
                R.string.ui_module_terminal,
                R.string.ui_module_terminal_desc,
                R.drawable.ic_hex_terminal,
                R.color.md_secondary_dark, null, false,
                ACTION_TERMINAL
            )
        )

        // Resto de módulos reales (Trazar ruta, Descifrador de
        // inicios de sesión, Forjador de paquetes, Router PWN y
        // cualquier plugin futuro registrado), en su orden de
        // registro y sin duplicar los seis de arriba.
        if (mAvailable != null) {
            for (plugin in mAvailable!!) {
                var alreadyListed: Boolean = false
                for (entry in entries) {
                    if (entry.plugin == plugin) {
                        alreadyListed = true
                        break
                    }
                }
                if (!alreadyListed)
                    entries.add(ModuleEntry(plugin))
            }
        }

        // Catálogo completo de herramientas del core
        // (core-v2.0.1): cada una con su estado real para este
        // objetivo. Van tras los módulos, así el Resumen (seis
        // de la imagen) no cambia y Herramientas las muestra
        // todas, funcionen o expliquen por qué no.
        for (tool in CoreToolCatalog.all()) {
            val plugin: Plugin? = if (tool.pluginClassName == null)
                null else findPlugin(tool.pluginClassName!!)
            entries.add(ModuleEntry(tool, plugin))
        }

        return entries
    }

    private fun buildGrids() {
        if (mEntries == null || getActivity() == null)
            return
        // Estado de herramientas fresco en cada reconstrucción
        // (p. ej. al volver de Actualizaciones), pero leído una
        // sola vez para todas las tarjetas. Sin apartado Resumen:
        // Herramientas muestra todos los módulos.
        mInstalledVersionsCache = null
        refreshCatalogPanel()
        val visible: ArrayList<ModuleEntry> = visibleCatalogEntries()
        val filtering: Boolean = mCatalogFilter !=
                CoreToolCatalog.Filter.TODOS ||
                !mCatalogQuery.trim().isEmpty()
        mVisibleEntries = visible
        mVisibleCount = if (mShowAllModules || filtering)
            visible.size
        else
            Math.min(INITIAL_MODULES, visible.size)
        mCatalogEmpty = visible.isEmpty()
        mGridTick++
    }

    /** Buscador del catálogo Compose: mismo filtrado real. */
    private fun onCatalogSearchChanged(text: String) {
        mCatalogSearchText = text
        mCatalogQuery = text
        buildGrids()
    }

    /** Chip de filtro del catálogo Compose. */
    private fun onCatalogFilterSelected(
        filter: CoreToolCatalog.Filter
    ) {
        mCatalogFilter = filter
        buildGrids()
    }

    /** Instalada: core en disco; módulo integrado en la app. */
    private fun entryInstalled(entry: ModuleEntry): Boolean {
        return entry.coreTool == null
                || coreToolInstalled(entry.coreTool!!)
    }

    private fun entryReady(entry: ModuleEntry): Boolean {
        return if (entry.coreTool != null)
            coreToolStatus(entry).isReady()
        else
            blockedReason(entry) == null
    }

    private fun visibleCatalogEntries(): ArrayList<ModuleEntry> {
        val visible =
            ArrayList<ModuleEntry>()
        for (entry in mEntries!!) {
            val searchOk: Boolean = if (entry.coreTool != null)
                CoreToolCatalog.matchesSearch(
                    entry.coreTool, mCatalogQuery
                )
            else
                mCatalogQuery.trim().isEmpty()
                        || (entryName(entry) + " "
                        + entryDescription(entry))
                        .lowercase(Locale.ROOT).contains(
                            mCatalogQuery.trim()
                                .lowercase(
                                    Locale.ROOT
                                )
                        )
            if (!searchOk)
                continue
            val filterOk: Boolean
            if (entry.coreTool != null) {
                filterOk = CoreToolCatalog.matchesFilter(
                    entry.coreTool, mCatalogFilter,
                    coreToolInstalled(entry.coreTool!!),
                    coreToolStatus(entry)
                )
            } else if (mCatalogFilter
                == CoreToolCatalog.Filter.INSTALADAS
            ) {
                filterOk = true // integrada en la app
            } else if (mCatalogFilter
                == CoreToolCatalog.Filter.LISTAS
            ) {
                filterOk = entryReady(entry)
            } else if (mCatalogFilter
                == CoreToolCatalog.Filter.NO_INSTALADAS
            ) {
                filterOk = false
            } else {
                filterOk = true
            }
            if (filterOk)
                visible.add(entry)
        }
        return visible
    }

    /** Héroe y conteos del catálogo, todo medido ahora. */
    private fun refreshCatalogPanel() {
        if (mEntries == null)
            return
        var installed: Int = 0
        var ready: Int = 0
        var coreWithComponent: Int = 0
        var coreInstalled: Int = 0
        for (entry in mEntries!!) {
            if (entryInstalled(entry))
                installed++
            if (entryReady(entry))
                ready++
            if (entry.coreTool != null
                && entry.coreTool!!.componentId != null
            ) {
                coreWithComponent++
                if (coreToolInstalled(entry.coreTool!!))
                    coreInstalled++
            }
        }
        val coreVersion: String? = System.getCoreVersion()
        val coreInstalledNow: Boolean = System.isCoreInstalled()
        mCoreInstalledNow = coreInstalledNow
        mCoreVersionText =
            if (coreInstalledNow)
                (if (coreVersion == null)
                    "Core instalado · versión no registrada"
                else
                    "v" + coreVersion + " · Instalado")
            else
                "Core no instalado · toca para instalarlo"
        mCoreStateText =
            if (coreInstalledNow)
                "● Núcleo activo" else "○ Núcleo no instalado"
        mCorePercentText =
            if (coreWithComponent == 0) "—"
            else
                Math.round(
                    100f * coreInstalled
                            / coreWithComponent
                ).toString() + "%"
        mCatalogStatTools = mEntries!!.size.toString()
        mCatalogStatInstalled = installed.toString()
        mCatalogStatReady = ready.toString()
    }

    /** Versión instalada real del componente, o null. */
    private fun coreToolVersion(entry: ModuleEntry): String? {
        val coreTool: CoreToolCatalog.Entry? = entry.coreTool
        val componentId: String? = coreTool?.componentId
        if (coreTool == null
            || componentId == null
            || !coreToolInstalled(coreTool)
            || mInstalledVersionsCache == null
        )
            return null
        return mInstalledVersionsCache!!.get(
            componentId
        )
    }

    /**
     * Motivo real por el que un módulo no puede ejecutarse ahora
     * con este objetivo, o null si puede. Nunca se oculta el
     * módulo: Herramientas los muestra todos con su estado.
     */
    private fun blockedReason(entry: ModuleEntry?): String? {
        if (entry == null || entry.plugin == null
            || mTarget == null
        )
            return null
        val className: String = pluginClassName(entry.plugin!!)
        if (!entry.plugin!!.isAllowedTarget(mTarget)) {
            if ("RouterPwn" == className)
                return getString(R.string.ui_module_requires_router)
            return getString(R.string.ui_module_not_for_target)
        }
        if (PrivilegeProvider.requiresRoot(className)
            && !PrivilegeProvider.isRootActive()
        )
            return getString(R.string.ui_module_requires_root)
        if (requiresCore(className) && !System.isCoreInstalled())
            return getString(R.string.ui_module_requires_core)
        return null
    }

    /**
     * Módulos que de verdad ejecutan herramientas del core
     * descargable. Escaneo de puertos, Fingerprint, Trazar ruta
     * y Vulnerabilidades ya funcionan sin core ni root (TCP
     * connect + banner, ICMP/TTL y búsqueda por servicios), así
     * que sus tarjetas nunca quedan muertas por falta de core.
     */
    private fun requiresCore(className: String): Boolean {
        return "LoginCracker" == className
                || "Sessions" == className
                || "MITM" == className
                || "PacketForger" == className
        // RouterPwn es web: no requiere core.
    }

    /** Datos reales de una tarjeta de módulo para Compose. */
    private class ModuleCardData(
        val iconRes: Int,
        val name: String,
        val description: String,
        val descriptionMaxLines: Int,
        val badge: String?,
        val badgeColor: Color,
        val alpha: Float
    )

    private fun moduleCardData(entry: ModuleEntry): ModuleCardData {
        val plugin: Plugin? = entry.plugin
        val iconRes: Int =
            if (entry.iconRes != 0)
                entry.iconRes
            else if (entry.coreTool != null)
                coreToolIcon(entry.coreTool!!)
            else
                moduleIcon(plugin!!)
        if (entry.coreTool != null) {
            // Herramienta del core: nombre, qué hace y estado
            // real (instalada / requiere root / interna / no
            // viene en el core), sin fingir disponibilidad.
            val status: CoreToolCatalog.Status =
                coreToolStatus(entry)
            return ModuleCardData(
                iconRes = iconRes,
                name = entry.coreTool!!.name,
                description = entry.coreTool!!.category.label
                        + " · " + entry.coreTool!!.description,
                descriptionMaxLines = 4,
                badge = coreToolBadge(status),
                badgeColor = if (status.isReady()) Phosphor
                else if (status.state
                    == CoreToolCatalog.State.NOT_IN_CORE
                )
                    Color(0xFFB9D8C0) else WarningAmber,
                alpha = 1f
            )
        }
        val name: String = if (entry.titleRes != 0)
            getString(entry.titleRes)
        else
            getString(plugin!!.getName())
        val description: String = if (entry.descriptionRes != 0)
            getString(entry.descriptionRes)
        else
            getString(plugin!!.getDescription())
        val blocked: String? = blockedReason(entry)
        val findings: Int = if (entry.findingsBadge && mTarget != null
            && mTarget!!.getExploits() != null
        )
            mTarget!!.getExploits().size else 0
        return ModuleCardData(
            iconRes = iconRes,
            name = name,
            description = description,
            descriptionMaxLines = Int.MAX_VALUE,
            badge = when {
                blocked != null -> blocked
                findings > 0 -> getString(
                    R.string.ui_module_findings, findings
                )
                else -> null
            },
            badgeColor = Phosphor,
            alpha = if (blocked != null) 0.65f else 1f
        )
    }

    private fun pluginClassName(plugin: Plugin): String {
        return plugin.javaClass.simpleName
    }

    private fun moduleIcon(plugin: Plugin): Int {
        val name: String = pluginClassName(plugin)
        if (name == "PortScanner")
            return R.drawable.ic_ui_radar
        if (name == "Inspector")
            return R.drawable.ic_ui_fingerprint
        if (name == "ExploitFinder")
            return R.drawable.ic_ui_bug
        if (name == "MITM")
            return R.drawable.ic_ui_lock
        if (name == "Sessions")
            return R.drawable.ic_ui_terminal
        if (name == "Traceroute")
            return R.drawable.ic_ui_share
        if (name == "RouterPwn")
            return R.drawable.ic_ui_router
        if (name == "PacketForger")
            return R.drawable.ic_ui_cube
        if (name == "LoginCracker")
            return R.drawable.ic_ui_key
        return R.drawable.ic_ui_tools
    }

    private fun coreToolIcon(tool: CoreToolCatalog.Entry): Int {
        if ("nmap" == tool.id)
            return R.drawable.ic_ui_radar
        if ("hydra" == tool.id)
            return R.drawable.ic_ui_key
        if ("ettercap" == tool.id || "arpspoof" == tool.id)
            return R.drawable.ic_ui_lock
        if ("dnsspoof" == tool.id)
            return R.drawable.ic_ui_globe
        if ("tcpdump" == tool.id)
            return R.drawable.ic_ui_signal
        if ("msf" == tool.id || "msfrpcd" == tool.id)
            return R.drawable.ic_ui_terminal
        if ("network-radar" == tool.id)
            return R.drawable.ic_ui_radar
        return R.drawable.ic_ui_tools
    }

    /**
     * ¿Está instalado el componente de esta herramienta? Versión
     * registrada (puntero/marcador/VERSION) o carpeta real con
     * contenido en tools/<id> (handlers: fichero en handlers/).
     * Sin ninguna de las dos, no instalada de verdad.
     */
    private fun coreToolInstalled(tool: CoreToolCatalog.Entry): Boolean {
        val componentId: String? = tool.componentId
        if (componentId == null || getActivity() == null)
            return false
        try {
            if (mInstalledVersionsCache == null)
                mInstalledVersionsCache = InstalledVersions.readAll(
                    requireActivity().getFilesDir(),
                    File(System.getRubyPath()!!),
                    File(System.getMsfPath()!!),
                    System.getAppVersionName()
                )
            val versions: Map<String, String> = mInstalledVersionsCache!!
            if (versions.containsKey(componentId))
                return true
            val filesDir: File = requireActivity().getFilesDir()
            if (componentId.startsWith("handler-")) {
                val handlers = File(filesDir, "handlers")
                val names: Array<String>? = handlers.list()
                if (names != null) {
                    val wanted: String = componentId
                        .substring("handler-".length)
                    for (name in names)
                        if (name.contains(wanted))
                            return true
                }
                return false
            }
            val dir = File(
                filesDir,
                "tools/" + componentId
            )
            val names: Array<String>? = dir.list()
            return dir.isDirectory && names != null
                    && names.size > 0
        } catch (e: Exception) {
            AppLog.error(
                "No se pudo comprobar si «" + tool.name
                        + "» está instalada", e
            )
            return false
        }
    }

    private fun coreToolStatus(
        entry: ModuleEntry
    ): CoreToolCatalog.Status {
        return CoreToolCatalog.evaluate(
            entry.coreTool,
            coreToolInstalled(entry.coreTool!!),
            PrivilegeProvider.isRootActive(),
            entry.plugin != null
        )
    }

    private fun coreToolBadge(status: CoreToolCatalog.Status): String {
        return when (status.state) {
            CoreToolCatalog.State.READY ->
                "● Lista para usar"
            CoreToolCatalog.State.NOT_INSTALLED ->
                "● No instalada · ve a Actualizaciones"
            CoreToolCatalog.State.REQUIRES_ROOT ->
                "● Instalada · requiere root/daemon"
            CoreToolCatalog.State.NO_PLUGIN_FOR_TARGET ->
                "● No disponible para este objetivo"
            CoreToolCatalog.State.INTERNAL_ONLY ->
                "● Servicio interno del daemon"
            else ->
                "● No viene en el core"
        }
    }


    // ------------------------------------------------------------------
    // Acciones: ejecutar módulo, botón central, exportar informe
    // ------------------------------------------------------------------

    /**
     * Comportamiento de siempre (checkNetworking, setCurrentPlugin,
     * startActivity/onActionClick), con confirmación previa si el
     * ajuste real PREF_SAFE_MODE está activo.
     */
    /**
     * Tarjeta de la rejilla: «Descubrir servicios» arranca el
     * escaneo preset al abrir; el resto abre su módulo como siempre.
     * El título de la confirmación es el de la tarjeta pulsada.
     */
    /** Nombre visible de una tarjeta de Herramientas. */
    private fun entryName(entry: ModuleEntry): String {
        if (entry.coreTool != null)
            return entry.coreTool!!.name
        if (entry.titleRes != 0)
            return getString(entry.titleRes)
        return if (entry.plugin != null)
            getString(entry.plugin!!.getName()) else "Herramienta"
    }

    private fun entryDescription(entry: ModuleEntry): String {
        if (entry.coreTool != null)
            return entry.coreTool!!.description
        if (entry.descriptionRes != 0)
            return getString(entry.descriptionRes)
        return if (entry.plugin != null)
            getString(entry.plugin!!.getDescription()) else ""
    }

    private fun targetHost(): String {
        if (mTarget == null || mTarget!!.getAddress() == null)
            return ""
        return mTarget!!.getAddress()!!.getHostAddress()
    }

    /** Herramienta de terminal equivalente en ToolCatalog. */
    private fun terminalToolId(entry: ModuleEntry): String {
        if (entry.coreTool != null) {
            val id: String = entry.coreTool!!.id
            if ("dnsspoof" == id || "arpspoof" == id)
                return "ettercap"
            if ("msf" == id || "msfrpcd" == id)
                return "metasploit"
            if ("network-radar" == id)
                return "nmap"
            if ("fusemounts" == id)
                return "python3"
            if ("sslstrip" == id)
                return "nikto"
            return id
        }
        if (entry.action == ACTION_WIRELESS_DEBUG
            || entry.action == ACTION_USB
        )
            return "netcat"
        val className: String = if (entry.plugin == null) ""
        else pluginClassName(entry.plugin!!)
        if ("PortScanner" == className
            || "Inspector" == className
        )
            return "nmap"
        if ("ExploitFinder" == className)
            return "nikto"
        if ("Sessions" == className)
            return "metasploit"
        if ("MITM" == className)
            return "ettercap"
        if ("Traceroute" == className)
            return "traceroute"
        if ("LoginCracker" == className)
            return "hydra"
        if ("PacketForger" == className)
            return "hping3"
        if ("RouterPwn" == className)
            return "curl"
        return "nmap"
    }

    private fun shellQuote(value: String): String {
        return "'" + value.replace("'", "'\\''") + "'"
    }

    /** Comando real que arranca al elegir Terminal. */
    private fun terminalCommand(entry: ModuleEntry): String {
        val host: String = targetHost()
        val quoted: String = shellQuote(host)
        if (entry.action == ACTION_WIRELESS_DEBUG
            || entry.action == ACTION_USB
        )
            return "adb devices"
        if (entry.coreTool != null) {
            val id: String = entry.coreTool!!.id
            if ("ruby" == id)
                return "ruby -v"
            if ("msf" == id || "msfrpcd" == id)
                return "msfconsole -q"
            if ("network-radar" == id) {
                var subnet: String = host
                val dot: Int = host.lastIndexOf('.')
                if (dot > 0)
                    subnet = host.substring(0, dot) + ".0/24"
                return "nmap -sn " + shellQuote(subnet)
            }
            if ("fusemounts" == id)
                return "mount | grep -i fuse || echo 'Sin montajes FUSE visibles'"
            if ("sslstrip" == id)
                return "echo 'sslstrip no viene en el core; se comprueba el servicio web con Nikto'; nikto -h http://" + host
            if ("dnsspoof" == id || "arpspoof" == id
                || "ettercap" == id
            )
                return "ettercap -T -M arp:remote /" + host + "//"
            if ("tcpdump" == id)
                return "tcpdump -n host " + quoted
            if ("hydra" == id)
                return "hydra -h"
            if ("nmap" == id)
                return "nmap -sV " + quoted
        }
        val className: String = if (entry.plugin == null) ""
        else pluginClassName(entry.plugin!!)
        if ("PortScanner" == className) {
            return if (entry.presetPorts == null)
                "nmap -sV " + quoted
            else
                "nmap -sV -p " + entry.presetPorts + " " + quoted
        }
        if ("Inspector" == className)
            return "nmap -sV " + quoted
        if ("ExploitFinder" == className)
            return "nikto -h http://" + host
        if ("Sessions" == className)
            return "msfconsole -q"
        if ("MITM" == className)
            return "ettercap -T -M arp:remote /" + host + "//"
        if ("Traceroute" == className)
            return "traceroute " + quoted
        if ("LoginCracker" == className)
            return "hydra -h"
        if ("PacketForger" == className)
            return "hping3 -S -p 80 " + quoted
        if ("RouterPwn" == className)
            return "curl -I http://" + host
        return "nmap -sV " + quoted
    }

    /** Petición real que se envía a la IA al elegir IA. */
    private fun aiToolPrompt(entry: ModuleEntry): String {
        val name: String = entryName(entry)
        val host: String = targetHost()
        val base: String = "Usa la herramienta «" + name + "» sobre el objetivo " +
                host + ". Ejecuta el proceso adecuado con las " +
                "herramientas internas disponibles y el permiso que " +
                "tengo elegido; no inventes resultados. Si la acción " +
                "es intrusiva o necesita datos que faltan, pide mi " +
                "confirmación o esos datos antes de actuar. "
        val className: String = if (entry.plugin == null) ""
        else pluginClassName(entry.plugin!!)
        if (entry.presetPorts != null)
            return base + "Descubre servicios con discover_services " +
                    "para ese host y resume puerto, servicio, estado " +
                    "y versión real si aparece."
        if ("PortScanner" == className
            || (entry.coreTool != null
                    && "nmap" == entry.coreTool!!.id)
        )
            return base + "Haz port_scan de los puertos comunes " +
                    "21,22,23,25,53,80,110,139,143,443,445,3306,3389,5900,8080 " +
                    "y resume puerto, servicio, estado y detalle."
        if ("Inspector" == className)
            return base + "Haz fingerprint de ese host y resume " +
                    "servicios y versiones reales detectadas."
        if ("ExploitFinder" == className)
            return base + "Consulta vulnerabilities del objetivo actual " +
                    "y fingerprint si hace falta; separa hallazgos " +
                    "reales de posibilidades sin confirmar."
        if (entry.action == ACTION_WIRELESS_DEBUG
            || entry.action == ACTION_USB
        )
            return base + "Consulta adb_status y usb_info y dime el " +
                    "estado real y el siguiente paso."
        return base + "Si no hay una herramienta interna equivalente, " +
                "dilo claramente, consulta lo que sí puedas " +
                "(dispositivos, privilegios o vulnerabilidades) y " +
                "prepara los pasos exactos sin fingir que la " +
                "herramienta ya se ejecutó."
    }

    /**
     * Al seleccionar una herramienta: IA, Terminal o Manualmente.
     * Las tarjetas IA y Terminal se abren directo para no pedir
     * el modo dentro de sí mismas.
     */
    private fun showToolModeDialog(entry: ModuleEntry) {
        val activity: Activity? = getActivity()
        if (activity == null)
            return
        if (entry.action == ACTION_AI || entry.action == ACTION_TERMINAL) {
            launchPlugin(entry)
            return
        }
        // Diálogo Compose en ToolsScreen() con las mismas tres
        // acciones reales: IA, Terminal o Manualmente.
        mToolModeEntry = entry
    }

    private fun onToolModeAi(entry: ModuleEntry) {
        val activity: Activity = getActivity() ?: return
        mToolModeEntry = null
        AppLog.button("Herramientas: " + entryName(entry) + " con IA")
        val intent = Intent(activity, AiActivity::class.java)
        intent.putExtra(AiActivity.EXTRA_TOOL_NAME, entryName(entry))
        intent.putExtra(
            AiActivity.EXTRA_TOOL_PROMPT,
            aiToolPrompt(entry)
        )
        intent.putExtra(AiActivity.EXTRA_AUTO_SEND, true)
        startActivity(intent)
        activity.overridePendingTransition(
            R.anim.fadeout,
            R.anim.fadein
        )
    }

    private fun onToolModeTerminal(entry: ModuleEntry) {
        val activity: Activity = getActivity() ?: return
        mToolModeEntry = null
        AppLog.button(
            "Herramientas: " + entryName(entry)
                    + " con Terminal"
        )
        val intent = Intent(activity, TerminalActivity::class.java)
        intent.putExtra(
            TerminalActivity.EXTRA_TOOL_NAME,
            entryName(entry)
        )
        intent.putExtra(
            TerminalActivity.EXTRA_TERMINAL_TOOL_ID,
            terminalToolId(entry)
        )
        intent.putExtra(
            TerminalActivity.EXTRA_COMMAND,
            terminalCommand(entry)
        )
        intent.putExtra(
            TerminalActivity.EXTRA_TARGET_HOST,
            targetHost()
        )
        startActivity(intent)
        activity.overridePendingTransition(
            R.anim.fadeout,
            R.anim.fadein
        )
    }

    private fun onToolModeManual(entry: ModuleEntry) {
        mToolModeEntry = null
        AppLog.button(
            "Herramientas: " + entryName(entry)
                    + " manualmente"
        )
        launchPlugin(entry)
    }

    private fun launchPlugin(entry: ModuleEntry?) {
        if (entry == null)
            return
        if (entry.coreTool != null) {
            launchCoreTool(entry)
            return
        }
        val activity: Activity? = getActivity()
        if (activity == null)
            return
        if (entry.action != ACTION_NONE) {
            if (activity == null)
                return
            if (entry.action == ACTION_AI) {
                startActivity(Intent(activity, AiActivity::class.java))
                activity.overridePendingTransition(
                    R.anim.fadeout,
                    R.anim.fadein
                )
                return
            }
            if (entry.action == ACTION_TERMINAL) {
                startActivity(
                    Intent(
                        activity,
                        TerminalActivity::class.java
                    )
                )
                activity.overridePendingTransition(
                    R.anim.fadeout,
                    R.anim.fadein
                )
                return
            }
            val intent = Intent(
                activity,
                AdbToolsActivity::class.java
            )
            intent.putExtra(
                AdbToolsActivity.EXTRA_MODE,
                if (entry.action == ACTION_USB)
                    AdbToolsActivity.MODE_USB
                else
                    AdbToolsActivity.MODE_WIRELESS
            )
            startActivity(intent)
            activity.overridePendingTransition(
                R.anim.fadeout,
                R.anim.fadein
            )
            return
        }
        val blocked: String? = blockedReason(entry)
        if (blocked != null) {
            openBlockedModuleDetail(entry, blocked)
            return
        }
        launchPlugin(
            entry.plugin, null, entry.presetPorts != null,
            entry.presetPorts,
            if (entry.titleRes != 0) entry.titleRes else entry.plugin!!.getName()
        )
    }

    private fun launchPlugin(
        plugin: Plugin?,
        beforeRun: Runnable?,
        autoStartScan: Boolean
    ) {
        launchPlugin(
            plugin, beforeRun, autoStartScan, null,
            if (plugin == null) 0 else plugin.getName()
        )
    }

    private fun launchPlugin(
        plugin: Plugin?,
        beforeRun: Runnable?,
        autoStartScan: Boolean,
        presetPorts: String?,
        titleRes: Int
    ) {
        launchPlugin(
            plugin, beforeRun, autoStartScan, presetPorts,
            if (titleRes != 0) getString(titleRes) else ""
        )
    }

    private fun launchPlugin(
        plugin: Plugin?,
        beforeRun: Runnable?,
        autoStartScan: Boolean,
        presetPorts: String?,
        titleText: String
    ) {
        val activity: FragmentActivity? = getActivity()
        if (activity == null || plugin == null)
            return
        if (!System.checkNetworking(activity))
            return

        // MITM/PacketForger exigen root (CAP_NET_RAW/CAP_NET_ADMIN):
        // con solo Shizuku (shell) o sin privilegios se abre su
        // pantalla detallada diseño 03 con el motivo, la acción
        // que desbloquea y alternativa sin root. Nada muerto.
        if (PrivilegeProvider.requiresRoot(pluginClassName(plugin))
            && !PrivilegeProvider.isRootActive()
        ) {
            openBlockedModuleDetail(
                ModuleEntry(plugin),
                getString(R.string.ui_module_requires_root)
            )
            return
        }

        var safeMode: Boolean = false
        try {
            safeMode = System.getSettings().getBoolean("PREF_SAFE_MODE", false)
        } catch (e: Exception) {
            safeMode = false
        }

        if (safeMode) {
            AlertDialog.Builder(activity)
                .setTitle(titleText)
                .setMessage(
                    getString(
                        R.string.ui_confirm_run,
                        titleText,
                        if (mTarget == null) "" else mTarget!!.toString()
                    )
                )
                .setPositiveButton(
                    R.string.yes,
                    DialogInterface.OnClickListener { dialog, which ->
                        runPlugin(
                            plugin, beforeRun, autoStartScan,
                            presetPorts, titleText
                        )
                    }
                )
                .setNegativeButton(R.string.no, null)
                .show()
        } else {
            runPlugin(
                plugin, beforeRun, autoStartScan, presetPorts,
                titleText
            )
        }
    }

    private fun runPlugin(
        plugin: Plugin, beforeRun: Runnable?,
        autoStartScan: Boolean, presetPorts: String?,
        titleText: String
    ) {
        val activity: Activity? = getActivity()
        if (activity == null)
            return
        if (beforeRun != null)
            beforeRun.run()
        ActivityLog.record(
            ActivityLog.Type.MODULE,
            DeviceState.keyOf(mTarget), 0
        )
        System.setCurrentPlugin(plugin)
        if (plugin.hasLayoutToShow()) {
            Toast.makeText(
                activity,
                getString(R.string.selected).trim() + " " + titleText,
                Toast.LENGTH_SHORT
            ).show()
            val intent = Intent(activity, plugin.javaClass)
            if (autoStartScan)
                intent.putExtra(PortScanner.EXTRA_AUTO_START_SCAN, true)
            if (presetPorts != null)
                intent.putExtra(PortScanner.EXTRA_PRESET_PORTS, presetPorts)
            startActivity(intent)
            activity.overridePendingTransition(R.anim.fadeout, R.anim.fadein)
        } else {
            // Respaldo sin layout propio: pantalla detallada
            // con proceso/resultado y botón que abre la web.
            // RouterPwn ya tiene su panel propio (layout).
            openToolDetail(
                titleText,
                getString(plugin.getDescription()),
                moduleIcon(plugin), "● Lista para usar",
                "Herramienta web para routers: se abre en el " +
                        "navegador con el objetivo actual " +
                        "como referencia. No requiere root " +
                        "ni core.",
                null, System.isCoreInstalled(), false, null,
                "web", "Abrir RouterPwn",
                pluginClassName(plugin), null,
                "https://routerpwn.com/", null, null
            )
        }
    }

    /**
     * Abre la pantalla detallada diseño 03 de una herramienta:
     * proceso de comprobación en vivo, tabla, resultado y botón
     * con la acción real. Sustituye a los diálogos pelados para
     * que ninguna tarjeta de Herramientas quede muerta.
     */
    private fun openToolDetail(
        name: String, description: String,
        iconRes: Int, state: String,
        reason: String?, note: String?,
        installed: Boolean,
        requiresRoot: Boolean,
        component: String?, action: String,
        actionLabel: String,
        pluginClass: String?,
        daemonCommand: String?, url: String?,
        altPluginClass: String?,
        altLabel: String?
    ) {
        openToolDetail(
            name, description, iconRes, state, reason,
            note, installed, requiresRoot, component, action,
            actionLabel, pluginClass, daemonCommand, url,
            altPluginClass, altLabel, null
        )
    }

    private fun openToolDetail(
        name: String, description: String,
        iconRes: Int, state: String,
        reason: String?, note: String?,
        installed: Boolean,
        requiresRoot: Boolean,
        component: String?, action: String,
        actionLabel: String,
        pluginClass: String?,
        daemonCommand: String?, url: String?,
        altPluginClass: String?,
        altLabel: String?, version: String?
    ) {
        val activity: Activity? = getActivity()
        if (activity == null)
            return
        val intent = Intent(
            activity,
            ToolDetailActivity::class.java
        )
        intent.putExtra(
            ToolDetailActivity.EXTRA_VERSION,
            version
        )
        intent.putExtra(ToolDetailActivity.EXTRA_NAME, name)
        intent.putExtra(
            ToolDetailActivity.EXTRA_DESCRIPTION,
            description
        )
        intent.putExtra(ToolDetailActivity.EXTRA_ICON, iconRes)
        intent.putExtra(ToolDetailActivity.EXTRA_STATE, state)
        intent.putExtra(ToolDetailActivity.EXTRA_REASON, reason)
        intent.putExtra(ToolDetailActivity.EXTRA_NOTE, note)
        intent.putExtra(
            ToolDetailActivity.EXTRA_INSTALLED,
            installed
        )
        intent.putExtra(
            ToolDetailActivity.EXTRA_REQUIRES_ROOT,
            requiresRoot
        )
        intent.putExtra(
            ToolDetailActivity.EXTRA_COMPONENT,
            component
        )
        intent.putExtra(ToolDetailActivity.EXTRA_ACTION, action)
        intent.putExtra(
            ToolDetailActivity.EXTRA_ACTION_LABEL,
            actionLabel
        )
        intent.putExtra(
            ToolDetailActivity.EXTRA_PLUGIN_CLASS,
            pluginClass
        )
        intent.putExtra(
            ToolDetailActivity.EXTRA_DAEMON_COMMAND,
            daemonCommand
        )
        intent.putExtra(ToolDetailActivity.EXTRA_URL, url)
        intent.putExtra(
            ToolDetailActivity.EXTRA_ALT_PLUGIN_CLASS,
            altPluginClass
        )
        intent.putExtra(
            ToolDetailActivity.EXTRA_ALT_LABEL,
            altLabel
        )
        startActivity(intent)
        activity.overridePendingTransition(
            R.anim.fadeout,
            R.anim.fadein
        )
    }

    /** Detalle de un módulo bloqueado, con acción que desbloquea. */
    private fun openBlockedModuleDetail(
        entry: ModuleEntry,
        blocked: String
    ) {
        val plugin: Plugin? = entry.plugin
        val className: String = pluginClassName(plugin!!)
        val rootBlocked: Boolean =
            PrivilegeProvider.requiresRoot(className)
                    && !PrivilegeProvider.isRootActive()
        val coreBlocked: Boolean = requiresCore(className)
                && !System.isCoreInstalled()
        val action: String = if (coreBlocked) "updates"
        else if (rootBlocked) "settings" else "recheck"
        val actionLabel: String = if (coreBlocked)
            "Ir a Actualizaciones"
        else if (rootBlocked) "Ir a Ajustes (root/daemon)"
        else "Comprobar de nuevo"
        var alt: String? = null
        var altLabel: String? = null
        if ("MITM" == className
            || "PacketForger" == className
        ) {
            alt = "PortScanner"
            altLabel = "Alternativa sin root: puertos"
        } else if ("LoginCracker" == className
            || "Sessions" == className
        ) {
            alt = "Inspector"
            altLabel = "Alternativa sin root: fingerprint"
        }
        openToolDetail(
            if (entry.titleRes != 0) getString(entry.titleRes)
            else getString(plugin.getName()),
            if (entry.descriptionRes != 0)
                getString(entry.descriptionRes)
            else
                getString(plugin.getDescription()),
            if (entry.iconRes != 0) entry.iconRes
            else moduleIcon(plugin),
            "● " + blocked, blocked,
            if (rootBlocked)
                "La red cruda (CAP_NET_RAW/CAP_NET_ADMIN) " +
                        "exige root/daemon; Shizuku (shell) no " +
                        "basta. Mientras tanto, la alternativa " +
                        "sin root sí funciona de verdad."
            else if (coreBlocked)
                "Este módulo ejecuta una herramienta del " +
                        "core descargable: instálala en " +
                        "Actualizaciones y vuelve aquí."
            else
                "Elige un objetivo compatible en " +
                        "Dispositivos y vuelve a intentarlo.",
            System.isCoreInstalled(),
            PrivilegeProvider.requiresRoot(className),
            null, action, actionLabel, className, null, null,
            alt, altLabel
        )
    }

    /**
     * Tarjeta de herramienta del core: si está lista se lanza de
     * verdad (su módulo con el objetivo, o el comando fijo del
     * daemon para Ruby); si no, diálogo en español con el motivo
     * real y el botón que lo desbloquea (Actualizaciones si
     * falta el componente, Ajustes si falta root). Las internas
     * y sslstrip explican por qué no hay nada que lanzar.
     */
    private fun launchCoreTool(entry: ModuleEntry) {
        val activity: Activity? = getActivity()
        if (activity == null)
            return
        val tool: CoreToolCatalog.Entry = entry.coreTool!!
        val status: CoreToolCatalog.Status = coreToolStatus(entry)
        AppLog.button(
            "Herramientas: " + tool.name + " ("
                    + status.state + ")"
        )
        if (status.isReady()) {
            if (tool.launch == CoreToolCatalog.Launch.PLUGIN
                && entry.plugin != null
            ) {
                launchPlugin(
                    entry.plugin, null,
                    "nmap" == tool.id, null, tool.name
                )
                return
            }
            if (tool.launch
                == CoreToolCatalog.Launch.DAEMON_COMMAND
            ) {
                openToolDetail(
                    tool.name, tool.description,
                    coreToolIcon(tool),
                    coreToolBadge(status), status.reason,
                    tool.note, coreToolInstalled(tool),
                    tool.requiresRoot, tool.componentId,
                    "daemon",
                    "Ejecutar \u00ab" + tool.daemonCommand
                            + "\u00bb",
                    null, tool.daemonCommand, null, null, null,
                    coreToolVersion(entry)
                )
                return
            }
        }
        val action: String
        val actionLabel: String
        var alt: String? = null
        var altLabel: String? = null
        when (status.state) {
            CoreToolCatalog.State.NOT_INSTALLED -> {
                action = "updates"
                actionLabel = "Ir a Actualizaciones"
            }
            CoreToolCatalog.State.REQUIRES_ROOT -> {
                action = "settings"
                actionLabel = "Ir a Ajustes (root/daemon)"
            }
            CoreToolCatalog.State.NOT_IN_CORE -> {
                action = "updates"
                actionLabel = "Comprobar en Actualizaciones"
            }
            else -> {
                action = "recheck"
                actionLabel = "Comprobar estado"
            }
        }
        if (tool.pluginClassName != null
            && ("MITM" == tool.pluginClassName
                    || "LoginCracker" == tool.pluginClassName
                    || "Sessions" == tool.pluginClassName)
        ) {
            alt = if ("MITM" == tool.pluginClassName)
                "PortScanner" else "Inspector"
            altLabel = "Alternativa sin root"
        }
        var note: String? = tool.note
        if (status.state == CoreToolCatalog.State.NOT_INSTALLED
            && tool.requiresRoot
            && !PrivilegeProvider.isRootActive()
        )
            note = (if (note == null) "" else note + "\n\n") +
                    "Además, cuando esté instalada necesitará " +
                    "root/daemon activo (Ajustes); Shizuku " +
                    "(shell) no basta para esta herramienta."
        openToolDetail(
            tool.name, tool.description,
            coreToolIcon(tool), coreToolBadge(status),
            status.reason, note, coreToolInstalled(tool),
            tool.requiresRoot, tool.componentId, action,
            actionLabel, tool.pluginClassName,
            tool.daemonCommand, null, alt, altLabel,
            coreToolVersion(entry)
        )
    }

    private fun buildReport(): String {
        val report = StringBuilder()
        report.append(getString(R.string.ui_report_title)).append('\n')
        report.append('\n')
        report.append(mTarget!!.toString()).append('\n')
        report.append(mTarget!!.getDisplayAddress()).append('\n')
        val vendorMac: String? = vendorMacText()
        if (vendorMac != null && !vendorMac.isEmpty())
            report.append(vendorMac).append('\n')
        report.append(getString(R.string.ui_type)).append(": ")
            .append(if (mTypeLabel == null) typeLabel() else mTypeLabel)
            .append('\n')
        report.append(getString(R.string.ui_system)).append(": ")
            .append(
                if (mSystemLabel == null) getString(R.string.ui_unknown)
                else mSystemLabel
            ).append('\n')
        val timestamp: Long = lastScanTimestamp()
        if (timestamp > 0) {
            val `when`: String = DateFormat.getDateTimeInstance(
                DateFormat.MEDIUM, DateFormat.SHORT
            ).format(Date(timestamp))
            report.append(getString(R.string.ui_last_scan, `when`)).append('\n')
        }
        report.append('\n')
        report.append(getString(R.string.ui_services)).append(":\n")
        val ports: List<Target.Port> = sortedOpenPorts()
        if (ports.isEmpty()) {
            report.append(
                getString(
                    if (DeviceState.hasCompletedPortScan(mTarget))
                        R.string.ui_no_open_ports
                    else
                        R.string.ui_not_scanned
                )
            ).append('\n')
        } else {
            for (port in ports) {
                report.append(port.getNumber()).append('/')
                    .append(port.getProtocol()!!.name.lowercase(Locale.US))
                if (port.haveService())
                    report.append(' ').append(port.getService()!!.trim())
                if (port.haveVersion())
                    report.append(" - ").append(port.getVersion()!!.trim())
                report.append('\n')
            }
        }
        return report.toString()
    }

    /**
     * Comparte el informe de texto real. Si el ajuste
     * PREF_SAVE_RESULTS está activo, antes lo guarda como .txt en
     * el almacenamiento interno de la app (filesDir/reports).
     */
    private fun exportReport() {
        val activity: Activity? = getActivity()
        if (activity == null || mTarget == null)
            return

        val report: String = buildReport()

        var saveResults: Boolean = false
        try {
            saveResults =
                System.getSettings().getBoolean("PREF_SAVE_RESULTS", false)
        } catch (e: Exception) {
            saveResults = false
        }
        if (saveResults)
            saveReportToFile(activity, report)

        val send = Intent(Intent.ACTION_SEND)
        send.setType("text/plain")
        send.putExtra(
            Intent.EXTRA_SUBJECT,
            getString(R.string.ui_report_title) + " - " + mTarget!!.toString()
        )
        send.putExtra(Intent.EXTRA_TEXT, report)
        try {
            startActivity(
                Intent.createChooser(
                    send,
                    getString(R.string.ui_export_report)
                )
            )
            ActivityLog.record(
                ActivityLog.Type.EXPORT,
                DeviceState.keyOf(mTarget), 0
            )
            refreshActivityLog()
        } catch (e: ActivityNotFoundException) {
            Toast.makeText(
                activity, R.string.something_went_wrong,
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    private fun saveReportToFile(activity: Activity, report: String) {
        var output: FileOutputStream? = null
        try {
            val dir = File(activity.getFilesDir(), "reports")
            if (!dir.exists() && !dir.mkdirs())
                return
            val stamp: String =
                SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US)
                    .format(Date())
            val file = File(dir, "report-" + stamp + ".txt")
            output = FileOutputStream(file)
            output.write(report.toByteArray(StandardCharsets.UTF_8))
            output.flush()
            Toast.makeText(
                activity, file.getAbsolutePath(),
                Toast.LENGTH_LONG
            ).show()
        } catch (e: IOException) {
            Toast.makeText(
                activity, R.string.something_went_wrong,
                Toast.LENGTH_SHORT
            ).show()
        } finally {
            if (output != null) {
                try {
                    output.close()
                } catch (e: IOException) {
                    // Nada que hacer al cerrar.
                }
            }
        }
    }

    // ---- Pantalla Herramientas en Compose puro (diseño 03) ----

    @Composable
    private fun ToolsScreen() {
        val colors = MaterialTheme.colorScheme
        @Suppress("UNUSED_EXPRESSION") mGridTick
        Surface(modifier = Modifier.fillMaxSize(), color = colors.background) {
            // Contenido desplazable; distribución (orden,
            // columnas, orientación) según el diseño. El
            // escaneo central lleva a Dispositivos.
            CSploitNavScaffold(
                selected = BottomNav.TOOLS
            ) { contentModifier ->
                Column(
                    modifier = contentModifier
                        .verticalScroll(rememberScrollState())
                        .padding(
                            start = CSploitTokens.ScreenPadding,
                            top = 16.dp,
                            end = CSploitTokens.ScreenPadding,
                            bottom = 20.dp
                        )
                ) {
                    ComposeBrandTopBar(onBack = { onBackPressed() })
                    Spacer(Modifier.height(14.dp))
                    DeviceDetailCard()
                    Spacer(Modifier.height(16.dp))
                    ToolsTabs()
                    if (mSelectedTab == TAB_SERVICES) {
                        ServicesSection()
                    } else {
                        ToolsSection()
                    }
                }
            }
        }
        ToolModeDialog()
    }

    @Composable
    private fun DeviceDetailCard() {
        val colors = MaterialTheme.colorScheme
        CSploitCard(
            modifier = Modifier.fillMaxWidth(),
            gradient = true,
            contentPadding = 16.dp
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = mDetailName,
                            color = colors.onSurface,
                            fontSize = 20.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        Spacer(Modifier.width(8.dp))
                        CSploitChip(
                            text = mDetailStatus,
                            kind = if (mDetailStatusKind == 1)
                                ChipKind.ONLINE else ChipKind.NEUTRAL
                        )
                    }
                    Text(
                        text = mDetailAddress,
                        color = colors.secondary,
                        fontSize = 15.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (mDetailVendorMac != null) {
                        Text(
                            text = mDetailVendorMac!!,
                            color = colors.onSurfaceVariant,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                CSploitDeviceIcon(
                    iconRes = mDetailIconRes,
                    kind = mDetailIconKind,
                    size = 72.dp,
                    iconPadding = 17.dp,
                    contentDescriptionRes = R.string.image,
                    modifier = Modifier.padding(start = 12.dp)
                )
            }
            Spacer(Modifier.height(16.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                CSploitStatTile(
                    value = mDetailType,
                    label = stringResource(R.string.ui_type),
                    iconRes = R.drawable.ic_ui_computer,
                    modifier = Modifier.weight(1f)
                )
                CSploitStatTile(
                    value = mDetailSystem,
                    label = stringResource(R.string.ui_system),
                    iconRes = R.drawable.ic_ui_globe,
                    modifier = Modifier.weight(1f)
                )
                CSploitStatTile(
                    value = mDetailLatency,
                    label = stringResource(R.string.ui_latency),
                    iconRes = R.drawable.ic_ui_radar,
                    valueColor = if (mDetailLatencyMeasuredOk)
                        Phosphor else colors.onSurface,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }

    /** Pestañas como dos baldosas grandes con icono. */
    @Composable
    private fun ToolsTabs() {
        val colors = MaterialTheme.colorScheme
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            listOf(
                Triple(
                    TAB_SERVICES, R.string.ui_services,
                    R.drawable.ic_hex_service
                ),
                Triple(
                    TAB_TOOLS, R.string.ui_tools,
                    R.drawable.ic_hex_tools
                )
            ).forEach { (tab, labelRes, iconRes) ->
                val selected = mSelectedTab == tab
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .height(86.dp)
                        .shadow(
                            if (selected) 11.dp else 5.dp,
                            RoundedCornerShape(22.dp), clip = false
                        )
                        .clip(RoundedCornerShape(22.dp))
                        .background(
                            if (selected)
                                CSploitTokens.cardContainerBrush()
                            else CSploitTokens.controlBrush()
                        )
                        .border(
                            1.5.dp,
                            CSploitTokens.reliefBorderBrush(),
                            RoundedCornerShape(22.dp)
                        )
                        .clickable(role = Role.Tab) { selectTab(tab) }
                        .padding(vertical = 10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center
                ) {
                    Image(
                        painter = painterResource(iconRes),
                        contentDescription = stringResource(labelRes),
                        modifier = Modifier.size(34.dp),
                        contentScale = ContentScale.Fit
                    )
                    Spacer(Modifier.height(5.dp))
                    Text(
                        text = stringResource(labelRes),
                        color = if (selected)
                            colors.onPrimaryContainer
                        else colors.onSurfaceVariant,
                        fontSize = 15.sp,
                        fontWeight = if (selected) FontWeight.Bold
                            else FontWeight.Medium,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }
    }

    @Composable
    private fun ServicesSection() {
        val colors = MaterialTheme.colorScheme
        Column(modifier = Modifier.padding(top = 24.dp)) {
            CSploitSectionHeader(
                title = stringResource(R.string.ui_services)
            )
            Spacer(Modifier.height(14.dp))
            if (mServicesPorts.isEmpty()) {
                CSploitStatePanel(
                    kind = CSploitStateKind.EMPTY,
                    title = mServicesEmptyText
                )
            } else {
                mServicesPorts.chunked(
                    CSploitDesign.layout.tools.columns
                ).forEach { pair ->
                  Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(IntrinsicSize.Max)
                        .padding(bottom = CSploitTokens.ItemGap),
                    horizontalArrangement = Arrangement.spacedBy(
                        CSploitTokens.ItemGap
                    )
                  ) {
                   pair.forEach { port ->
                    CSploitCard(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight(),
                        contentPadding = 14.dp
                    ) {
                        // Orientación del diseño; en 2 columnas
                        // la baldosa vertical conserva la
                        // legibilidad del puerto/servicio.
                        val toolsLayout =
                            CSploitDesign.layout.tools
                        val vertical =
                            toolsLayout.orientation ==
                                CardOrientation.VERTICAL ||
                                toolsLayout.columns > 1

                        @Composable
                        fun serviceIcon() {
                            Image(
                                painter = painterResource(
                                    R.drawable.ic_hex_service
                                ),
                                contentDescription = null,
                                modifier = Modifier
                                    .size(40.dp)
                                    .padding(2.dp),
                                contentScale = ContentScale.Fit
                            )
                        }

                        @Composable
                        fun serviceTexts(
                            modifier: Modifier = Modifier
                        ) {
                            Column(modifier = modifier) {
                                val title = StringBuilder()
                                title.append(port.getNumber())
                                    .append('/')
                                    .append(
                                        port.getProtocol()!!.name
                                            .lowercase(Locale.US)
                                    )
                                if (port.haveService())
                                    title.append(" · ")
                                        .append(
                                            port.getService()!!
                                                .trim()
                                        )
                                Text(
                                    text = title.toString(),
                                    color = colors.onSurface,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                if (port.haveVersion()) {
                                    Text(
                                        text = port.getVersion()!!
                                            .trim(),
                                        color =
                                            colors.onSurfaceVariant,
                                        fontSize = 12.sp,
                                        modifier = Modifier
                                            .padding(top = 3.dp)
                                    )
                                }
                            }
                        }

                        when {
                            vertical -> Column {
                                serviceIcon()
                                serviceTexts(
                                    Modifier.padding(top = 8.dp)
                                )
                            }
                            toolsLayout.orientation ==
                                CardOrientation
                                    .HORIZONTAL_ICON_RIGHT -> Row(
                                verticalAlignment =
                                    Alignment.CenterVertically
                            ) {
                                serviceTexts(Modifier.weight(1f))
                                Spacer(Modifier.width(12.dp))
                                serviceIcon()
                            }
                            else -> Row(
                                verticalAlignment =
                                    Alignment.CenterVertically
                            ) {
                                serviceIcon()
                                Spacer(Modifier.width(12.dp))
                                serviceTexts(Modifier.weight(1f))
                            }
                        }
                    }
                   }
                   repeat(
                        CSploitDesign.layout.tools.columns -
                            pair.size
                    ) { Spacer(Modifier.weight(1f)) }
                  }
                }
            }
        }
    }

    @Composable
    private fun ToolsSection() {
        val colors = MaterialTheme.colorScheme
        // Distribución del diseño activo (LayoutSpec).
        val layout = CSploitDesign.layout.tools
        Column(modifier = Modifier.padding(top = 24.dp)) {
            // Bloques reordenables: buscador, filtros y
            // héroe (acciones rápidas + core + estadísticas
            // reales). El diseño 3 conserva buscador >
            // filtros > héroe, como estaba.
            layout.order.forEachIndexed { index, block ->
                if (index > 0)
                    Spacer(
                        Modifier.height(CSploitTokens.ItemGap)
                    )
                when (block) {
                    LayoutBlock.SEARCH -> CSploitSearchBar(
                        value = mCatalogSearchText,
                        onValueChange = {
                            onCatalogSearchChanged(it)
                        },
                        hint = "Buscar herramienta…"
                    )
                    LayoutBlock.FILTERS -> Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement =
                            Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(
                            CoreToolCatalog.Filter.TODOS to "Todos",
                            CoreToolCatalog.Filter.INSTALADAS to
                                "Instaladas",
                            CoreToolCatalog.Filter.LISTAS to "Listas",
                            CoreToolCatalog.Filter.NO_INSTALADAS to
                                "No instaladas"
                        ).forEach { (filter, label) ->
                            CSploitChip(
                                text = label,
                                kind = if (filter == mCatalogFilter)
                                    ChipKind.FILTER_SELECTED
                                else ChipKind.FILTER,
                                onClick = {
                                    onCatalogFilterSelected(filter)
                                }
                            )
                        }
                    }
                    LayoutBlock.HERO -> {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement =
                                Arrangement.spacedBy(10.dp)
                        ) {
                            CSploitPrimaryButton(
                                text = stringResource(
                                    R.string.ui_scan_now
                                ),
                                iconRes = R.drawable.ic_ui_radar,
                                onClick = { onScanNowClick() },
                                modifier = Modifier.weight(1f)
                            )
                            CSploitOutlineButton(
                                text = stringResource(
                                    R.string.ui_export_report
                                ),
                                iconRes = R.drawable.ic_ui_export,
                                onClick = { exportReport() },
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(Modifier.height(16.dp))
                        CoreHeroCard()
                        Spacer(Modifier.height(12.dp))
                        CatalogStatsCard()
                    }
                }
            }
            Spacer(Modifier.height(24.dp))
            CSploitSectionHeader(
                title = stringResource(R.string.ui_modules)
            ) {
                Text(
                    text = stringResource(
                        if (mShowAllModules) R.string.ui_view_less
                        else R.string.ui_view_all
                    ),
                    color = colors.primary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier
                        .clickable(role = Role.Button) {
                            onViewAllModulesClick()
                        }
                        .padding(6.dp)
                )
            }
            Spacer(Modifier.height(10.dp))
            // Tarjetas en las columnas del diseño, AGRUPADAS
            // por categoría real con encabezado.
            val shown = mVisibleEntries.take(mVisibleCount)
            val categories = LinkedHashMap<String, MutableList<ModuleEntry>>()
            for (entry in shown) {
                val label = when {
                    entry.coreTool != null ->
                        entry.coreTool!!.category.label
                    entry.action != ACTION_NONE -> "Acceso y consola"
                    else -> "Módulos del objetivo"
                }
                categories.getOrPut(label) { mutableListOf() }.add(entry)
            }
            for ((label, entries) in categories) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(top = 10.dp, bottom = 10.dp)
                ) {
                    Text(
                        text = label.uppercase(),
                        color = colors.primary,
                        style = MaterialTheme.typography.labelSmall
                    )
                    Spacer(Modifier.width(8.dp))
                    CSploitChip(
                        text = entries.size.toString(),
                        kind = ChipKind.NEUTRAL
                    )
                }
                entries.chunked(layout.columns).forEach { rowEntries ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Max)
                            .padding(
                                bottom = CSploitTokens.ItemGap
                            ),
                        horizontalArrangement =
                            Arrangement.spacedBy(
                                CSploitTokens.ItemGap
                            )
                    ) {
                        rowEntries.forEach { entry ->
                            ModuleCard(
                                entry = entry,
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxHeight()
                            )
                        }
                        repeat(layout.columns - rowEntries.size) {
                            Spacer(Modifier.weight(1f))
                        }
                    }
                }
            }
            if (mCatalogEmpty) {
                CSploitStatePanel(
                    kind = CSploitStateKind.EMPTY,
                    title = "Ninguna herramienta coincide con la " +
                        "búsqueda o el filtro."
                )
            }
            Spacer(Modifier.height(24.dp))
            ActivityLogCard()
        }
    }

    @Composable
    private fun CoreHeroCard() {
        val colors = MaterialTheme.colorScheme
        CSploitCard(
            modifier = Modifier.fillMaxWidth(),
            design04 = true,
            onClick = { onCoreHeroClick() }
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                CSploitDeviceIcon(
                    iconRes = R.drawable.ic_hex_tools,
                    kind = DeviceIconKind.GREEN,
                    size = 54.dp,
                    iconPadding = 10.dp
                )
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .padding(start = 12.dp)
                ) {
                    Text(
                        text = "cSploit Core",
                        color = colors.onSurface,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                    Text(
                        text = mCoreVersionText,
                        color = colors.onSurfaceVariant,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = mCoreStateText,
                        color = if (mCoreInstalledNow) Phosphor
                        else WarningAmber,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1
                    )
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Image(
                        painter = painterResource(
                            R.drawable.ic_hex_radar
                        ),
                        contentDescription = null,
                        modifier = Modifier.size(52.dp),
                        contentScale = ContentScale.Fit
                    )
                    Text(
                        text = mCorePercentText,
                        color = colors.onSurface,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "del core instalado",
                        color = colors.onSurfaceVariant,
                        fontSize = 10.sp,
                        maxLines = 1
                    )
                }
            }
        }
    }

    @Composable
    private fun CatalogStatsCard() {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            CSploitStatTile(
                value = mCatalogStatTools, label = "Herramientas",
                modifier = Modifier.weight(1f)
            )
            CSploitStatTile(
                value = mCatalogStatInstalled, label = "Instaladas",
                modifier = Modifier.weight(1f)
            )
            CSploitStatTile(
                value = mCatalogStatReady, label = "Listas para usar",
                modifier = Modifier.weight(1f)
            )
        }
    }

    @Composable
    private fun ModuleCard(entry: ModuleEntry, modifier: Modifier) {
        // Orientación según el diseño activo; mismo toque
        // real (diálogo IA/Terminal/Manualmente) y mismos
        // datos/estado en las tres orientaciones.
        val colors = MaterialTheme.colorScheme
        val data = moduleCardData(entry)
        val orientation = CSploitDesign.layout.tools.orientation

        @Composable
        fun moduleIcon() {
            Box(
                modifier = Modifier
                    .size(58.dp)
                    .shadow(10.dp, RoundedCornerShape(18.dp), clip = false)
                    .clip(RoundedCornerShape(18.dp))
                    .background(CSploitTokens.cardContainerBrush())
                    .border(
                        1.5.dp,
                        CSploitTokens.reliefBorderBrush(),
                        RoundedCornerShape(18.dp)
                    ),
                contentAlignment = Alignment.Center
            ) {
                Image(
                    painter = painterResource(data.iconRes),
                    contentDescription = null,
                    modifier = Modifier.size(34.dp),
                    contentScale = ContentScale.Fit
                )
            }
        }

        @Composable
        fun moduleTexts(modifier: Modifier = Modifier) {
            Column(modifier = modifier) {
                Text(
                    text = data.name,
                    color = colors.onSurface,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(3.dp))
                Text(
                    text = data.description,
                    color = colors.onSurfaceVariant,
                    fontSize = 12.sp,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis
                )
                if (data.badge != null) {
                    Spacer(Modifier.height(8.dp))
                    CSploitChip(
                        text = data.badge,
                        kind = ChipKind.ONLINE
                    )
                }
            }
        }

        @Composable
        fun moduleChevron() {
            Image(
                painter = painterResource(R.drawable.ic_ui_chevron),
                contentDescription = null,
                modifier = Modifier.size(20.dp),
                contentScale = ContentScale.Fit
            )
        }

        CSploitCard(
            modifier = modifier.alpha(data.alpha),
            design04 = true,
            onClick = { showToolModeDialog(entry) },
            contentPadding = 14.dp
        ) {
            when (orientation) {
                CardOrientation.VERTICAL -> Column {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        moduleIcon()
                        Spacer(Modifier.weight(1f))
                        moduleChevron()
                    }
                    Spacer(Modifier.height(10.dp))
                    moduleTexts()
                }
                CardOrientation.HORIZONTAL_ICON_RIGHT -> Row(
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    moduleTexts(
                        Modifier.weight(1f).padding(end = 12.dp)
                    )
                    moduleIcon()
                    Spacer(Modifier.width(6.dp))
                    moduleChevron()
                }
                CardOrientation.HORIZONTAL_ICON_LEFT -> Row(
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    moduleIcon()
                    moduleTexts(
                        Modifier.weight(1f).padding(start = 12.dp)
                    )
                    moduleChevron()
                }
            }
        }
    }

    @Composable
    private fun ActivityLogCard() {
        val colors = MaterialTheme.colorScheme
        CSploitCard(
            modifier = Modifier.fillMaxWidth(),
            onClick = { showActivityDetail() }
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = stringResource(R.string.ui_activity_log),
                    color = colors.onSurface,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f)
                )
                Image(
                    painter = painterResource(R.drawable.ic_ui_chevron),
                    contentDescription = null,
                    modifier = Modifier.size(24.dp),
                    contentScale = ContentScale.Fit
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = mLastScanText,
                color = colors.onSurfaceVariant,
                fontSize = 12.sp
            )
            Text(
                text = mOpenPortsText,
                color = colors.onSurfaceVariant,
                fontSize = 12.sp
            )
            Spacer(Modifier.height(12.dp))
            Box(modifier = Modifier.fillMaxWidth()) {
                CSploitActivityChart(values = mActivityDaily)
                if (mActivityDaily.all { it <= 0 }) {
                    Text(
                        text = stringResource(
                            R.string.ui_activity_empty_chart
                        ),
                        color = colors.onSurfaceVariant,
                        fontSize = 12.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier
                            .align(Alignment.Center)
                            .fillMaxWidth()
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(
                    R.string.ui_activity_last_7_days
                ),
                color = colors.onSurfaceVariant,
                fontSize = 11.sp
            )
        }
    }

    /** IA, Terminal o Manualmente, como el diálogo de siempre. */
    @Composable
    private fun ToolModeDialog() {
        val entry = mToolModeEntry ?: return
        AlertDialog(
            onDismissRequest = { mToolModeEntry = null },
            title = { Text(entryName(entry)) },
            text = {
                Column {
                    Text(
                        entryDescription(entry) +
                            "\n\nElige cómo usarla sobre " +
                            targetHost() + ":"
                    )
                    Spacer(Modifier.height(14.dp))
                    CSploitPrimaryButton(
                        text = "IA",
                        onClick = { onToolModeAi(entry) },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    CSploitOutlineButton(
                        text = "Terminal",
                        onClick = { onToolModeTerminal(entry) },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(10.dp))
                    CSploitOutlineButton(
                        text = "Manualmente",
                        onClick = { onToolModeManual(entry) },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { mToolModeEntry = null }) {
                    Text(stringResource(R.string.cancel))
                }
            }
        )
    }

    companion object {

        private const val TAB_SERVICES: Int = 0
        private const val TAB_TOOLS: Int = 1

        private const val INITIAL_MODULES: Int = 6

        /** Tarjetas sin plugin (bloque G): abren AdbToolsActivity. */
        internal const val ACTION_NONE: Int = 0
        internal const val ACTION_WIRELESS_DEBUG: Int = 1
        internal const val ACTION_USB: Int = 2
        internal const val ACTION_AI: Int = 3
        internal const val ACTION_TERMINAL: Int = 4

        /**
         * Puertos TCP de «Descubrir servicios»: FTP, SSH, Telnet,
         * SMTP, DNS, HTTP, POP3, NetBIOS/SMB, IMAP, HTTPS, SMB,
         * MySQL, RDP, VNC y HTTP alternativo. Cada abierto se
         * confirma con su banner real sin root.
         */
        private const val DISCOVER_SERVICES_PORTS: String =
            "21,22,23,25,53,80,110,139,143,443,445,3306,3389," +
                    "5900,8080"

        private fun containsAny(
            haystack: String,
            keywords: Array<String>
        ): Boolean {
            for (keyword in keywords)
                if (haystack.contains(keyword))
                    return true
            return false
        }
    }
}
