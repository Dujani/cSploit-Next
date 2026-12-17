package org.csploit.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.view.inputmethod.InputMethodManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AlertDialog
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import kotlinx.coroutines.delay
import org.csploit.android.gui.dialogs.InputDialog
import org.csploit.android.ui.compose.CSploitTheme
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import org.csploit.android.core.AppLog
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.TerminalView
import org.csploit.android.terminal.AdbBridge
import org.csploit.android.terminal.DistroCatalog
import org.csploit.android.terminal.DistroManager
import org.csploit.android.terminal.EntryMode
import org.csploit.android.terminal.RootfsInstaller
import org.csploit.android.terminal.TermuxRepo
import org.csploit.android.terminal.ToolCatalog
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStream
import java.util.LinkedHashSet
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Terminal integrada de Herramientas.
 *
 * Entrada manual: comandos libres en el shell de Android o dentro de
 * una distribucion instalada, gestor de paquetes de la distribucion
 * (apt/apk/pacman/dnf/zypper/xbps/emerge) y cualquier otra
 * herramienta que el usuario instale con sus propios comandos (p.
 * ej. scripts por curl que el pida). La app no descarga ni ejecuta
 * scripts por su cuenta sin que el lo pida: solo ejecuta lo que el
 * escribe y las instalaciones que el confirma.
 *
 * Al abrir se detecta el mejor modo disponible: root entra con
 * chroot y privilegios reales; solo Shizuku o modo normal entran
 * con proot, que va dentro del APK. La distribucion se descarga
 * igual en los tres modos. Sin proot ni root se dice en pantalla
 * y la terminal ejecuta en el shell de Android, sin fingir que
 * corre dentro de la distribucion. El comando adb lo
 * atiende AdbBridge sobre la infraestructura ADB existente
 * (inalambrico emparejado/autorizado y USB), en cualquier modo.
 */
/**
 * Pantalla Compose pura con [CSploitTheme]. La consola es
 * [TerminalView] (EditText con prompt, historial y Ctrl+C)
 * alojada en `AndroidView` porque es imprescindible: no hay
 * equivalente Compose con ese comportamiento.
 */
class TerminalActivity : AppCompatActivity() {

    private lateinit var distroManager: DistroManager
    private lateinit var termuxRepo: TermuxRepo
    private lateinit var adbBridge: AdbBridge
    private val executor: ExecutorService =
        Executors.newSingleThreadExecutor()
    private val installCancelled: AtomicBoolean =
        AtomicBoolean(false)

    // Estado Compose (antes vistas del layout terminal).
    private var statusText by mutableStateOf("")
    private var toolIndex by mutableIntStateOf(0)
    private var toolExpanded by mutableStateOf(false)
    private var toolInfoText by mutableStateOf("")
    private var installProgressValue by mutableIntStateOf(0)
    private var installProgressVisible by mutableStateOf(false)
    private var installStatusText by mutableStateOf("")
    private var installStatusVisible by mutableStateOf(false)
    private var cancelInstallVisible by mutableStateOf(false)
    private val modeLabels = mutableStateListOf<String>()
    private var modeIndex by mutableIntStateOf(0)
    private var modeExpanded by mutableStateOf(false)
    private var modeInfoText by mutableStateOf("")
    private var commandText by mutableStateOf("")
    private val commandFocus = FocusRequester()
    private var sessionPromptText by mutableStateOf("csploit@android:~$")
    private var sessionStateText by mutableStateOf("● Activa")
    private var consoleTitleText by mutableStateOf("sh • 80×24")
    private var consoleFullscreen: Boolean by mutableStateOf(false)
    private var showAllDistros: Boolean by mutableStateOf(false)
    private var listsTick by mutableIntStateOf(0)
    private lateinit var outputView: TerminalView
    private var stopEnabled by mutableStateOf(false)

    /** Último modo anotado, para no repetirlo al reconstruir. */
    private var lastModeLogged: String? = null

    private var installed: List<DistroManager.Installed> =
        ArrayList()

    /** Tipo de shell elegido en el selector de arriba. */
    private enum class ShellKind { ANDROID, SHIZUKU, ROOT, DISTRO }

    private var shellKind: ShellKind = ShellKind.ANDROID

    /** Distribución elegida si shellKind == DISTRO. */
    private var selectedDistro: DistroManager.Installed? = null

    @Volatile
    private var currentProcess: Process? = null

    @Volatile
    private var currentStdin: OutputStream? = null

    @Volatile
    private var commandRunning: Boolean = false

    /** El usuario eligio entrar en una distribucion a mano. */
    private var userPickedInsideMode: Boolean = false
    private var usbPermissionReceiver: BroadcastReceiver? = null

    /** Herramienta pedida desde Herramientas > Terminal. */
    private var pendingTool: ToolCatalog.Tool? = null
    private var pendingToolName: String? = null
    private var pendingCommand: String? = null
    private var pendingAutoRun: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setTheme(R.style.DarkTheme)
        // Sin título de ActionBar sobre la marca: la pantalla
        // ya trae su cabecera con cSploit y botón de volver.
        if (supportActionBar != null)
            supportActionBar!!.hide()
        distroManager = DistroManager(this)
        termuxRepo = TermuxRepo(this)
        adbBridge = AdbBridge(
            this,
            object : AdbBridge.UsbPermissionRequester {
                override fun request(device: UsbDevice?) {
                    requestUsbPermission(device!!)
                }
            }
        )
        bindViews()
        registerUsbPermissionReceiver()
        setupToolSpinner()
        refreshAll()
        setContent {
            CSploitTheme(dark = true) {
                TerminalScreen()
            }
        }
        AppLog.navigation(
            "Terminal abierta · modo " +
                    privilegeLabel()
        )
        // Prompt visible desde el principio: la bienvenida se
        // imprime encima y se escribe en la propia terminal.
        outputView.showPrompt(promptText())
        appendOutput(
            EntryMode.notice(
                privilege(),
                distroManager.findProot(this) != null
            )
        )
        appendOutput(
            "Terminal de cSploit. Escribe comandos libres; " +
                    "con una distribución instalada puedes entrar en " +
                    "ella (proot o root) y usar su gestor de paquetes, " +
                    "o instalar cualquier otra herramienta con tus " +
                    "propios comandos (p. ej. un script por curl que " +
                    "tú pidas). La app no descarga ni ejecuta scripts " +
                    "por su cuenta. «adb» atiende aparatos emparejados/" +
                    "autorizados por USB o inalámbrico: prueba " +
                    "«adb devices» o «adb help». Repositorios de " +
                    "Termux: «termux update», «termux install " +
                    "<paquete>» y «termux run <comando>». Instalar " +
                    "herramientas: «pkg install <herramienta>» o " +
                    "«apt install <herramienta>» según el shell " +
                    "elegido arriba (Android/Shizuku/Root usan el " +
                    "repositorio de Termux; una distribución usa " +
                    "su gestor real)."
        )
        if (installed.isEmpty())
            appendOutput(
                "Aún no hay ninguna distribución instalada: " +
                        "elige una de la lista para instalarla. " +
                        "Mientras tanto, el shell de Android ya funciona."
            )
        handleRequestedTool()
    }

    /**
     * Herramienta elegida en Herramientas > Terminal. Si una
     * distribución compatible ya está instalada se usa esa sin
     * descargar nada; si no, se pregunta cuál de las 12 descargar
     * y después Mínima/Máxima/Ultra, con la recomendada marcada.
     * Al terminar la instalación el proceso arranca solo.
     */
    private fun handleRequestedTool() {
        val intent: Intent? = this.intent
        if (intent == null)
            return
        val toolId: String? =
            intent.getStringExtra(EXTRA_TERMINAL_TOOL_ID)
        if (toolId == null)
            return
        val tool: ToolCatalog.Tool? = ToolCatalog.byId(toolId)
        pendingToolName = intent.getStringExtra(EXTRA_TOOL_NAME)
        pendingCommand = intent.getStringExtra(EXTRA_COMMAND)
        pendingAutoRun = true
        if (tool == null) {
            appendOutput("Herramienta de terminal desconocida: " + toolId)
            return
        }
        pendingTool = tool
        val index = ToolCatalog.all().indexOf(tool)
        if (index >= 0)
            toolIndex = index
        refreshToolInfo()
        refreshDistroList()
        val shownName: String = pendingToolName ?: tool.name
        appendOutput(
            "Herramienta elegida con Terminal: " + shownName +
                    ". Comando preparado: " + pendingCommand
        )
        if (!toolCompatibleWithPrivilege(tool)) {
            appendOutput(
                tool.name + " no es compatible en modo " +
                        privilegeLabel() + ": necesita root (red cruda, " +
                        "CAP_NET_RAW/CAP_NET_ADMIN). No se descarga " +
                        "ninguna distribución porque dentro de proot " +
                        "tampoco tendría ese privilegio. Activa root " +
                        "en Ajustes o usa Manualmente."
            )
            return
        }
        val compatible: DistroManager.Installed? =
            distroManager.compatibleInstalledFor(tool)
        if (compatible != null) {
            appendOutput(
                "Se usará " + compatible.label() +
                        ", ya instalada, por ser compatible. " +
                        "No se descarga ninguna distribución."
            )
            runToolInDistro(compatible, tool, pendingCommand)
            return
        }
        appendOutput(
            "Ninguna distribución instalada es compatible con " +
                    tool.name + ": elige cuál descargar."
        )
        showDistroChooser(tool, pendingCommand, true)
    }

    /** Lista las 12 distribuciones para descargar una. */
    private fun showDistroChooser(
        tool: ToolCatalog.Tool,
        command: String?,
        autoRun: Boolean
    ) {
        pendingTool = tool
        pendingCommand = command
        pendingAutoRun = autoRun
        val distros: List<DistroCatalog.Distro> =
            DistroCatalog.all()
        val labels = Array<String>(distros.size) { "" }
        for (i in distros.indices) {
            val distro: DistroCatalog.Distro = distros[i]
            val label = StringBuilder()
            if (distro.id == tool.recommendedDistroId)
                label.append("★ ")
            label.append(distro.name).append(" · ")
                .append(distro.family.manager)
            if (distro.installable) {
                label.append(" · ≈ ").append(distro.baseDownloadMb)
                    .append(" MiB base")
                if (tool.packageFor(distro) == null)
                    label.append(" · sin paquete para ")
                        .append(tool.name)
            } else {
                label.append(" · no instalable todavía")
            }
            if (distro.id == tool.recommendedDistroId)
                label.append(" · recomendada ")
                    .append(tool.recommendedVariant?.label ?: "-")
            labels[i] = label.toString()
        }
        val recommended: DistroCatalog.Distro? =
            DistroCatalog.byId(tool.recommendedDistroId)
        AlertDialog.Builder(this)
            .setTitle(
                "¿Qué distribución descargar para " +
                        tool.name + "?"
            )
            .setItems(
                labels,
                object : DialogInterface.OnClickListener {
                    override fun onClick(dialog: DialogInterface, which: Int) {
                        val distro: DistroCatalog.Distro = distros[which]
                        AppLog.button(
                            "Terminal: distribución elegida " +
                                    distro.name + " para " + tool.name
                        )
                        if (!distro.installable) {
                            AlertDialog.Builder(this@TerminalActivity)
                                .setTitle(distro.name)
                                .setMessage(distro.notInstallableReason)
                                .setPositiveButton(
                                    "Ver distribuciones",
                                    object :
                                        DialogInterface.OnClickListener {
                                        override fun onClick(
                                            d: DialogInterface,
                                            w: Int
                                        ) {
                                            showDistroChooser(
                                                tool,
                                                command, autoRun
                                            )
                                        }
                                    }
                                )
                                .setNegativeButton(R.string.cancel, null)
                                .show()
                            return
                        }
                        if (tool.packageFor(distro) == null) {
                            AlertDialog.Builder(this@TerminalActivity)
                                .setTitle(distro.name)
                                .setMessage(
                                    "En " + distro.name +
                                            " no consta paquete de " +
                                            tool.name + ". Elige otra " +
                                            "distribución; la recomendada es " +
                                            (recommended?.name ?: "-") +
                                            " en tamaño " +
                                            (tool.recommendedVariant?.label ?: "-") +
                                            "."
                                )
                                .setPositiveButton(
                                    "Ver distribuciones",
                                    object :
                                        DialogInterface.OnClickListener {
                                        override fun onClick(
                                            d: DialogInterface,
                                            w: Int
                                        ) {
                                            showDistroChooser(
                                                tool,
                                                command, autoRun
                                            )
                                        }
                                    }
                                )
                                .setNegativeButton(R.string.cancel, null)
                                .show()
                            return
                        }
                        chooseVariant(distro, tool)
                    }
                }
            )
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    /** Ejecuta la herramienta dentro de una distro ya instalada. */
    private fun runToolInDistro(
        entry: DistroManager.Installed,
        tool: ToolCatalog.Tool,
        command: String?
    ) {
        selectedDistro = entry
        shellKind = ShellKind.DISTRO
        userPickedInsideMode = true
        refreshModeSpinner()
        if (entryMethod(entry) == null) {
            appendOutput(
                "No se puede entrar en " + entry.label() +
                        " todavía (sin proot en el APK y sin root " +
                        "activo), así que " + tool.name +
                        " no se ejecuta dentro. Activa root en Ajustes " +
                        "para entrar por chroot."
            )
            return
        }
        val run: String = if (command == null || command.trim().isEmpty())
            (tool.exampleCommand ?: "") else command
        if (AdbBridge.isAdbCommand(run)) {
            appendOutput("Arrancando proceso en Terminal: " + run)
            runCommand(run)
            return
        }
        if (distroManager.toolPresent(entry, tool)) {
            appendOutput(
                tool.name + " ya está dentro de " +
                        entry.label() + ". Arrancando proceso: " + run
            )
            runCommand(run)
            return
        }
        val pkg: String? = tool.packageFor(entry.distro)
        if (pkg == null) {
            appendOutput(
                "En " + entry.label() + " no consta paquete de " +
                        tool.name + "; elige otra distribución."
            )
            showDistroChooser(tool, run, pendingAutoRun)
            return
        }
        val packages: LinkedHashSet<String> =
            LinkedHashSet()
        for (pending in entry.pendingPackages!!)
            packages.add(pending)
        packages.add(pkg)
        val packageArray: Array<String> = packages.toTypedArray()
        appendOutput(
            "Falta " + tool.name + " dentro de " +
                    entry.label() + ": se instalará solo lo necesario (" +
                    join(packageArray) + ") con " +
                    entry.distro!!.family.manager +
                    " y después arrancará el proceso."
        )
        val prepare: String? = DistroCatalog.prepareCommand(entry.distro)
        val install: String = DistroCatalog.installCommand(
            entry.distro!!.family, packageArray
        )
        val chain = (if (prepare != null) prepare + "; " else "") +
                install + " && " + run
        runCommand(chain)
    }

    /** Tras instalar una distro, continúa con la herramienta. */
    private fun continuePendingTool(entry: DistroManager.Installed?) {
        val tool = pendingTool
        if (entry == null || tool == null)
            return
        selectedDistro = entry
        shellKind = ShellKind.DISTRO
        userPickedInsideMode = true
        refreshModeSpinner()
        if (pendingAutoRun) {
            runToolInDistro(entry, tool, pendingCommand)
        } else {
            appendOutput(
                "Distribución lista: " + entry.label() +
                        ". Comando de ejemplo preparado: " +
                        tool.exampleCommand
            )
            outputView.setInputText(tool.exampleCommand)
        }
    }

    override fun onDestroy() {
        stopCurrentProcess()
        executor.shutdownNow()
        val receiver = usbPermissionReceiver
        if (receiver != null) {
            try {
                unregisterReceiver(receiver)
            } catch (e: Exception) {
                // Ya desregistrado.
            }
        }
        super.onDestroy()
    }

    private fun bindViews() {
        // TerminalView creada en código para AndroidView.
        outputView = TerminalView(this)
        // Mismo aspecto que traía el layout: transparente,
        // monoespaciada 13sp fosforescente, arriba a la izquierda.
        outputView.setBackgroundColor(android.graphics.Color.TRANSPARENT)
        outputView.typeface = android.graphics.Typeface.MONOSPACE
        outputView.gravity = android.view.Gravity.TOP or
            android.view.Gravity.START
        outputView.hint = getString(R.string.ui_terminal_tap_hint)
        outputView.imeOptions =
            android.view.inputmethod.EditorInfo.IME_ACTION_NONE
        outputView.inputType = android.text.InputType.TYPE_CLASS_TEXT or
            android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        outputView.minHeight = (160 * resources.displayMetrics.density)
            .toInt()
        val pad = (6 * resources.displayMetrics.density).toInt()
        outputView.setPadding(pad, pad, pad, pad)
        outputView.scrollBarStyle =
            android.view.View.SCROLLBARS_INSIDE_INSET
        val phosphor = androidx.core.content.ContextCompat.getColor(
            this, R.color.md_primary_dark
        )
        outputView.setTextColor(phosphor)
        outputView.setHintTextColor(phosphor)
        outputView.textSize = 13f
        outputView.setOnSubmitListener(
            object : TerminalView.OnSubmitListener {
                override fun onSubmit(line: String): Boolean {
                    return submitInput(line)
                }

                override fun onInterrupt() {
                    AppLog.button("Terminal: Ctrl+C")
                    if (commandRunning)
                        stopCurrentProcess()
                    else
                        appendOutput("^C")
                }

                override fun onClear() {
                    clearConsole()
                }
            }
        )
    }

    private fun onStopClick() {
        AppLog.button("Terminal: Detener")
        stopCurrentProcess()
    }

    private fun onRunToolClick() {
        AppLog.button(
            "Terminal: Ejecutar herramienta " + selectedTool().name
        )
        runSelectedTool()
    }

    private fun onCancelInstallClick() {
        AppLog.button("Terminal: Cancelar instalación")
        installCancelled.set(true)
        installStatusText = getString(R.string.ui_terminal_cancelling)
    }

    private fun onPkgUpdateClick() {
        AppLog.button("Terminal: Actualizar índices")
        packageManagerAction(true)
    }

    private fun onPkgInstallClick() {
        AppLog.button("Terminal: Instalar paquete")
        packageManagerAction(false)
    }

    // ------------------------------------------------------------------
    // Estado, instaladas, herramientas y distribuciones
    // ------------------------------------------------------------------

    /** Diseño 04: menú, copiar, pantalla completa y comandos rápidos. */
    private fun onMenuClick() {
        val items = arrayOf(
            "Detener proceso", "Limpiar consola",
            "Actualizar índices", "Instalar paquete...",
            "Tipo de shell"
        )
        AlertDialog.Builder(this)
            .setTitle("Terminal")
            .setItems(items) { _, which ->
                if (which == 0)
                    stopCurrentProcess()
                else if (which == 1)
                    clearConsole()
                else if (which == 2)
                    packageManagerAction(true)
                else if (which == 3)
                    packageManagerAction(false)
                else
                    modeExpanded = true
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun onCopyClick() {
        val clipboard =
            getSystemService(Context.CLIPBOARD_SERVICE)
                    as ClipboardManager?
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText(
                "Terminal cSploit", outputView.text
            ))
            Toast.makeText(
                this, "Salida copiada",
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    private fun onFullscreenClick() {
        consoleFullscreen = !consoleFullscreen
    }

    private fun onQuickCommand(command: String) {
        AppLog.button("Terminal comando rápido: " + command)
        if (command == "+") {
            packageManagerAction(false)
        } else if (command == "ls -la") {
            runCommand(command)
        } else {
            commandText = command + " "
            commandFocus.requestFocus()
        }
    }

    private fun onKeyboardClick() {
        outputView.requestFocusAndKeyboard()
        val imm =
            getSystemService(Context.INPUT_METHOD_SERVICE)
                    as InputMethodManager?
        imm?.showSoftInput(
            outputView,
            InputMethodManager.SHOW_IMPLICIT
        )
    }

    private fun submitCommandBar() {
        val command = commandText.trim()
        if (command.isEmpty()) {
            outputView.requestFocusAndKeyboard()
            return
        }
        commandText = ""
        submitInput(command)
    }

    private fun updateSessionCard() {
        sessionPromptText = promptText().trim()
        sessionStateText = if (commandRunning)
            "● Ejecutando" else "● Activa"
        val shell = if (shellKind == ShellKind.DISTRO
            && selectedDistro != null
        )
            selectedDistro!!.distro!!.family.manager
        else if (shellKind == ShellKind.ROOT) "root"
        else if (shellKind == ShellKind.SHIZUKU) "shizuku" else "sh"
        consoleTitleText = shell + " • 80×24"
    }

    /** Chips horizontales de las 12 distribuciones. */
    private fun refreshDistroChips() {
        listsTick++
    }

    private fun onDistroChosen(distro: DistroCatalog.Distro) {
        AppLog.button("Terminal: distribución " + distro.name)
        for (entry in installed) {
            if (entry.distro!!.id == distro.id) {
                selectedDistro = entry
                shellKind = ShellKind.DISTRO
                userPickedInsideMode = true
                refreshModeSpinner()
                updateSessionCard()
                appendOutput(
                    "Distribución elegida: " + entry.label() +
                            ", ya instalada. No se descarga nada."
                )
                return
            }
        }
        if (!distro.installable) {
            AlertDialog.Builder(this)
                .setTitle(distro.name)
                .setMessage(distro.notInstallableReason)
                .setPositiveButton(R.string.ui_close, null)
                .show()
            return
        }
        chooseVariant(distro)
    }

    private fun showDistroDetail(distro: DistroCatalog.Distro) {
        val message = distro.description + "\n\n" + distro.features +
                (if (distro.installable)
                    "\n\nDescarga base aproximada: " +
                            distro.baseDownloadMb + " MiB · " +
                            distro.family.manager
                else
                    "\n\nNo instalable todavía: " +
                            distro.notInstallableReason) +
                (if (distro.warning == null) ""
                else "\n\nAviso: " + distro.warning)
        val builder: AlertDialog.Builder = AlertDialog.Builder(this)
            .setTitle(distro.name)
            .setMessage(message)
            .setNegativeButton(R.string.cancel, null)
        if (distro.installable)
            builder.setPositiveButton("Instalar") { _, _ ->
                onDistroChosen(distro)
            }
        builder.show()
    }

    private fun refreshAll() {
        installed = distroManager.listInstalled()
        val selected = selectedDistro
        if (selected != null) {
            val stillThere: DistroManager.Installed? =
                distroManager.find(
                    selected.distro!!.id, selected.variant
                )
            selectedDistro = stillThere
        }
        // El shell lo elige el usuario arriba; por defecto
        // Android. Una distribución solo entra si la elige.
        if (shellKind == ShellKind.DISTRO
            && selectedDistro == null
        )
            shellKind = ShellKind.ANDROID
        refreshStatus()
        refreshInstalledList()
        refreshToolInfo()
        refreshDistroChips()
        refreshDistroList()
        refreshModeSpinner()
        updateSessionCard()
    }

    /** Mejor modo disponible: Root > Shizuku > normal. */
    private fun privilege(): EntryMode.Privilege {
        val level: PrivilegeProvider.Level = PrivilegeProvider.getLevel()
        if (level == PrivilegeProvider.Level.ROOT)
            return EntryMode.Privilege.ROOT
        if (level == PrivilegeProvider.Level.SHIZUKU)
            return EntryMode.Privilege.SHIZUKU
        return EntryMode.Privilege.NORMAL
    }

    private fun privilegeLabel(): String {
        val privilege: EntryMode.Privilege = privilege()
        if (privilege == EntryMode.Privilege.ROOT)
            return "Root activo"
        if (privilege == EntryMode.Privilege.SHIZUKU)
            return "Shizuku (shell, sin red cruda)"
        return "Normal (sin privilegios)"
    }

    private fun refreshStatus() {
        val proot: File? = distroManager.findProot(this)
        val builder = StringBuilder()
        builder.append("Modo: ").append(privilegeLabel()).append(". ")
        builder.append(
            EntryMode.notice(
                privilege(),
                proot != null
            )
        ).append(" ")
        builder.append(
            if (installed.isEmpty())
                "Sin distribuciones instaladas."
            else
                installed.size.toString() +
                        " distribución(es) instalada(s), " +
                        "cada una aislada en su carpeta."
        )
        statusText = builder.toString()
    }

    private fun refreshInstalledList() {
        listsTick++
    }

    private fun onUseInstalled(entry: DistroManager.Installed) {
        AppLog.button("Terminal: Usar " + entry.label())
        selectedDistro = entry
        shellKind = ShellKind.DISTRO
        userPickedInsideMode = true
        refreshModeSpinner()
        appendOutput("Distribución elegida: " + entry.label())
    }

    private fun onInstallPending(entry: DistroManager.Installed) {
        AppLog.button(
            "Terminal: Instalar pendientes en " + entry.label()
        )
        selectedDistro = entry
        shellKind = ShellKind.DISTRO
        refreshModeSpinner()
        installPendingPackages(entry)
    }

    private fun onDeleteInstalled(entry: DistroManager.Installed) {
        AppLog.button("Terminal: Eliminar " + entry.label())
        confirmDelete(entry)
    }

    private fun confirmDelete(entry: DistroManager.Installed) {
        AlertDialog.Builder(this)
            .setTitle(R.string.ui_terminal_delete)
            .setMessage(
                getString(
                    R.string.ui_terminal_delete_msg,
                    entry.label()
                )
            )
            .setPositiveButton(
                R.string.yes,
                object : DialogInterface.OnClickListener {
                    override fun onClick(
                        dialog: DialogInterface,
                        which: Int
                    ) {
                        executor.execute {
                            val ok: Boolean =
                                distroManager.delete(entry)
                            runOnUiThread {
                                appendOutput(
                                    if (ok)
                                        "Borrada " +
                                                entry.label()
                                    else
                                        "No se pudo " +
                                                "borrar " +
                                                entry.label()
                                )
                                if (selectedDistro === entry)
                                    selectedDistro = null
                                refreshAll()
                            }
                        }
                    }
                }
            )
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun setupToolSpinner() {
        toolIndex = 0
    }

    private fun onToolSelected(position: Int) {
        toolIndex = position
        refreshToolInfo()
        refreshDistroList()
    }

    private fun selectedTool(): ToolCatalog.Tool {
        val position = toolIndex
        if (position < 0 || position >= ToolCatalog.all().size)
            return ToolCatalog.all()[0]
        return ToolCatalog.all()[position]
    }

    private fun toolCompatibleWithPrivilege(
        tool: ToolCatalog.Tool
    ): Boolean {
        // Red cruda solo con root; Shizuku (shell) no lo da.
        return tool.privilege != ToolCatalog.Privilege.ROOT_RAW
                || EntryMode.rawNetworkCompatible(privilege())
    }

    private fun refreshToolInfo() {
        val tool: ToolCatalog.Tool = selectedTool()
        val recommended: DistroCatalog.Distro? =
            DistroCatalog.byId(tool.recommendedDistroId)
        val builder = StringBuilder()
        builder.append(tool.description).append("\n")
        builder.append("Distribución recomendada: ")
            .append(recommended?.name ?: "-")
            .append(" · Tamaño recomendado: ")
            .append(tool.recommendedVariant?.label ?: "-").append(" — ")
            .append(tool.variantReason).append("\n")
        builder.append("Dependencias: ").append(tool.dependencies)
            .append("\n")
        if (tool.privilege == ToolCatalog.Privilege.ROOT_RAW) {
            builder.append(
                if (PrivilegeProvider.isRootActive())
                    "Privilegio: root (red cruda), activo.\n"
                else
                    "No compatible en modo " +
                            (if (PrivilegeProvider.getLevel()
                                == PrivilegeProvider.Level.SHIZUKU
                            )
                                "Shizuku" else "Normal") +
                            ": necesita root (red cruda, " +
                            "CAP_NET_RAW/CAP_NET_ADMIN) y Android no " +
                            "lo permite sin root. Shizuku corre como " +
                            "shell y tampoco lo da.\n"
            )
        } else {
            builder.append("Privilegio: usuario normal.\n")
        }
        if (tool.existingModule != null)
            builder.append("Ya en cSploit: ").append(tool.existingModule)
                .append("\n")
        if (tool.warning != null)
            builder.append("Aviso: ").append(tool.warning).append("\n")
        val compatible: DistroManager.Installed? =
            distroManager.compatibleInstalledFor(tool)
        if (compatible != null)
            builder.append("Se usará ").append(compatible.label())
                .append(
                    ", ya instalada, por ser compatible. " +
                            "No se descarga nada" +
                            (if (distroManager.toolPresent(
                                    compatible, tool
                                )
                            )
                                "; la herramienta ya está dentro."
                            else
                                "; falta la herramienta y se " +
                                        "instalará solo su paquete.")
                )
                .append("\n")
        toolInfoText = builder.toString()
    }

    private fun refreshDistroList() {
        listsTick++
    }

    // ------------------------------------------------------------------
    // Instalacion de distribuciones
    // ------------------------------------------------------------------

    private fun chooseVariant(distro: DistroCatalog.Distro) {
        val tool: ToolCatalog.Tool = selectedTool()
        pendingTool = tool
        pendingCommand = tool.exampleCommand
        pendingAutoRun = false
        chooseVariant(distro, tool)
    }

    private fun chooseVariant(
        distro: DistroCatalog.Distro,
        tool: ToolCatalog.Tool
    ) {
        val variants: Array<DistroCatalog.Variant> =
            DistroCatalog.Variant.values()
        val labels = Array<String>(variants.size) { "" }
        var checked = 0
        for (i in variants.indices) {
            val label = StringBuilder()
            label.append(variants[i].label).append(" — ≈ ")
                .append(distro.approxDownloadMb(variants[i]))
                .append(" MiB de descarga")
            if (variants[i] == DistroCatalog.Variant.MINIMA)
                label.append(
                    ". Solo el rootfs; al ejecutar una " +
                            "herramienta se instala solo lo necesario."
                )
            else if (variants[i] == DistroCatalog.Variant.MAXIMA)
                label.append(
                    ". Rootfs + conjunto de herramientas de " +
                            "red/seguridad."
                )
            else
                label.append(
                    ". Suite completa" +
                            (if (distro.ultraDirectUrl != null
                                || distro.ultraListingPattern != null
                            )
                                " (rootfs completo oficial)"
                            else
                                " de herramientas") + "."
                )
            if (distro.id == tool.recommendedDistroId
                && variants[i] == tool.recommendedVariant
            ) {
                label.append(" ★ Recomendado para ").append(tool.name)
                    .append(": ").append(tool.variantReason)
                checked = i
            }
            labels[i] = label.toString()
        }
        val chosen = intArrayOf(checked)
        AlertDialog.Builder(this)
            .setTitle(
                getString(
                    R.string.ui_terminal_choose_size,
                    distro.name
                )
            )
            .setSingleChoiceItems(
                labels, checked,
                object : DialogInterface.OnClickListener {
                    override fun onClick(
                        dialog: DialogInterface,
                        which: Int
                    ) {
                        chosen[0] = which
                    }
                }
            )
            .setPositiveButton(
                R.string.ui_terminal_install,
                object : DialogInterface.OnClickListener {
                    override fun onClick(
                        dialog: DialogInterface,
                        which: Int
                    ) {
                        confirmInstall(
                            distro,
                            variants[chosen[0]], tool
                        )
                    }
                }
            )
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun confirmInstall(
        distro: DistroCatalog.Distro,
        variant: DistroCatalog.Variant,
        tool: ToolCatalog.Tool
    ) {
        val existing: DistroManager.Installed? =
            distroManager.find(distro.id, variant)
        if (existing != null) {
            appendOutput(
                "Se usará " + existing.label() +
                        ", ya instalada, por ser compatible. No se " +
                        "descarga nada."
            )
            selectedDistro = existing
            shellKind = ShellKind.DISTRO
            refreshModeSpinner()
            if (pendingTool != null)
                continuePendingTool(existing)
            return
        }
        val message = "Se descargará el rootfs ARM64 oficial de " +
                distro.name + " (" + variant.label + ", ≈ " +
                distro.approxDownloadMb(variant) +
                " MiB; el tamaño real se comprueba al descargar) y " +
                "se extraerá en " +
                distroManager.rootfsDir(distro, variant).path +
                ". Ocupa en disco unas 2-3 veces la descarga. " +
                "Mejor con Wi-Fi." +
                (if (distro.extraPackages(variant).isNotEmpty())
                    "\n\nLos paquetes del tamaño elegido se " +
                            "instalan dentro con " +
                            distro.family.manager +
                            " cuando se pueda entrar en la " +
                            "distribución (proot o root); si no, " +
                            "quedan pendientes y se dice."
                else
                    "")
        AlertDialog.Builder(this)
            .setTitle(
                getString(
                    R.string.ui_terminal_install_distro,
                    distro.name
                )
            )
            .setMessage(message)
            .setPositiveButton(
                R.string.ui_terminal_install,
                object : DialogInterface.OnClickListener {
                    override fun onClick(
                        dialog: DialogInterface,
                        which: Int
                    ) {
                        installDistro(distro, variant) {
                            continuePendingTool(
                                distroManager.find(
                                    distro.id,
                                    variant
                                )
                            )
                        }
                    }
                }
            )
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun installDistro(
        distro: DistroCatalog.Distro,
        variant: DistroCatalog.Variant
    ) {
        installDistro(distro, variant, null)
    }

    private fun installDistro(
        distro: DistroCatalog.Distro,
        variant: DistroCatalog.Variant,
        afterInstall: Runnable?
    ) {
        installCancelled.set(false)
        installProgressVisible = true
        installProgressValue = 0
        installStatusVisible = true
        cancelInstallVisible = true
        installStatusText = getString(
            R.string.ui_terminal_installing, distro.name
        )
        executor.execute {
            val archive = File(
                cacheDir,
                distro.id + "-" + variant.id + ".rootfs"
            )
            val partial = File(
                distroManager.distrosDir(),
                distro.id + "-" + variant.id + ".partial"
            )
            val target: File = distroManager.rootfsDir(distro, variant)
            try {
                val url: String = RootfsInstaller.resolveUrl(
                    distro,
                    variant, installCancelled
                )
                appendOutput("Descargando rootfs oficial: " + url)
                val result: RootfsInstaller.Result =
                    RootfsInstaller.download(
                        url, archive,
                        object : RootfsInstaller.Progress {
                            override fun onProgress(
                                phase: String?, done: Long,
                                total: Long
                            ) {
                                updateInstallProgress(
                                    done,
                                    total
                                )
                            }
                        }, installCancelled
                    )
                appendOutput(
                    "Descarga verificada: " +
                            result.downloadedBytes + " bytes, " +
                            "SHA-256 " + result.sha256
                )
                RootfsInstaller.deleteRecursively(partial)
                RootfsInstaller.extract(
                    archive, distro.archiveKind,
                    partial, distroManager.symlinkCreator(),
                    object : RootfsInstaller.Progress {
                        override fun onProgress(
                            phase: String?,
                            done: Long,
                            total: Long
                        ) {
                            updateInstallStatus(
                                "Extrayendo… " +
                                        done + " archivos"
                            )
                        }
                    }, installCancelled, result
                )
                appendOutput(
                    "Extraídos " + result.filesExtracted +
                            " archivos y " + result.symlinksCreated +
                            " enlaces; omitidos " +
                            result.skippedEntries + " (nodos de " +
                            "dispositivo o rutas fuera del rootfs, " +
                            "que sin root no se pueden crear)."
                )
                if (!File(partial, "etc").isDirectory)
                    throw IOException(
                        "El rootfs extraído no contiene etc/: " +
                                "no se marca como instalado."
                    )
                RootfsInstaller.deleteRecursively(target)
                if (!partial.renameTo(target))
                    throw IOException(
                        "No se pudo mover el rootfs a su carpeta"
                    )
                val entry: DistroManager.Installed =
                    distroManager.newInstalled(
                        distro, variant,
                        target,
                        distro.extraPackages(variant),
                        result.sourceUrl, result.sha256
                    )
                distroManager.writeMarker(entry)
                ensureAdbShim(entry)
                appendOutput(
                    distro.name + " (" + variant.label +
                            ") instalada en " + target.path
                )
                if (entry.pendingPackages!!.isNotEmpty())
                    appendOutput(
                        "Paquetes pendientes de instalar " +
                                "dentro con " + distro.family.manager +
                                ": " + join(entry.pendingPackages!!) +
                                ". Se instalan al entrar en la " +
                                "distribución (proot o root)."
                    )
                runOnUiThread {
                    selectedDistro = distroManager.find(
                        distro.id, variant
                    )
                    if (selectedDistro != null)
                        shellKind = ShellKind.DISTRO
                    refreshAll()
                    afterInstall?.run()
                }
            } catch (e: Exception) {
                AppLog.error(
                    "Instalación de " + distro.name +
                            " (" + variant.label + ") falló", e
                )
                RootfsInstaller.deleteRecursively(partial)
                appendOutput(
                    "Instalación de " + distro.name +
                            " falló: " + e.message
                )
            } finally {
                archive.delete()
                runOnUiThread {
                    installProgressVisible = false
                    installStatusVisible = false
                    cancelInstallVisible = false
                }
            }
        }
    }

    private fun updateInstallProgress(done: Long, total: Long) {
        runOnUiThread {
            if (total > 0)
                installProgressValue =
                    (done * 100 / total).toInt()
            installStatusText = "Descargando… " +
                    formatMb(done) +
                    (if (total > 0) " de " + formatMb(total) else "")
        }
    }

    private fun updateInstallStatus(text: String) {
        runOnUiThread {
            installStatusText = text
        }
    }

    /**
     * Shim informativo en el rootfs: el adb real es el puente de la
     * terminal, no un binario dentro de la distribucion.
     */
    private fun ensureAdbShim(entry: DistroManager.Installed) {
        try {
            val binDir = File(entry.rootfsDir, "usr/local/bin")
            if (!binDir.exists())
                binDir.mkdirs()
            val shim = File(binDir, "adb")
            if (shim.exists())
                return
            val out = FileOutputStream(shim)
            try {
                out.write(
                    ("#!/bin/sh\n" +
                            "echo \"adb en cSploit es un puente de la " +
                            "Terminal (USB e inalámbrico autorizados), " +
                            "no un binario dentro de la distribución. " +
                            "Escribe el comando adb directamente en la " +
                            "Terminal de cSploit: adb devices, adb " +
                            "shell ..., adb push/pull.\"\n")
                        .toByteArray(Charsets.UTF_8)
                )
            } finally {
                out.close()
            }
            shim.setExecutable(true, false)
        } catch (e: Exception) {
            // El shim es informativo; si no se puede, el puente
            // sigue atendiendo el comando adb en la terminal.
        }
    }

    // ------------------------------------------------------------------
    // Modo de ejecucion y consola
    // ------------------------------------------------------------------

    private fun refreshModeSpinner() {
        val labels: MutableList<String> = ArrayList()
        labels.add(getString(R.string.ui_terminal_mode_android))
        labels.add(getString(R.string.ui_terminal_mode_shizuku))
        labels.add(getString(R.string.ui_terminal_mode_root))
        for (entry in installed)
            labels.add(
                getString(
                    R.string.ui_terminal_mode_inside,
                    entry.label()
                )
            )
        modeLabels.clear()
        modeLabels.addAll(labels)
        var selection = 0
        if (shellKind == ShellKind.SHIZUKU)
            selection = 1
        else if (shellKind == ShellKind.ROOT)
            selection = 2
        else if (shellKind == ShellKind.DISTRO
            && selectedDistro != null
        ) {
            for (i in installed.indices)
                if (installed[i].rootfsDir ==
                    selectedDistro!!.rootfsDir
                )
                    selection = i + 3
        }
        modeIndex = selection
        onModeSelected(selection)
    }

    private fun onModeSelected(position: Int) {
        val before: ShellKind = shellKind
        val beforeDistro: DistroManager.Installed? =
            selectedDistro
        if (position == 0) {
            shellKind = ShellKind.ANDROID
        } else if (position == 1) {
            shellKind = ShellKind.SHIZUKU
        } else if (position == 2) {
            shellKind = ShellKind.ROOT
        } else {
            shellKind = ShellKind.DISTRO
            selectedDistro =
                installed[position - 3]
            userPickedInsideMode = true
        }
        modeIndex = position
        refreshModeInfo()
        val mode: String = shellLabel()
        if (mode != lastModeLogged) {
            lastModeLogged = mode
            AppLog.button("Terminal: shell " + mode)
            if (before != shellKind
                || beforeDistro !== selectedDistro
            )
                appendOutput(
                    "Shell cambiado a: " +
                            mode + ". Los próximos " +
                            "comandos se ejecutan ahí."
                )
        }
        if (!commandRunning && ::outputView.isInitialized)
            outputView.setPromptText(promptText())
    }

    private fun shellLabel(): String {
        return when (shellKind) {
            ShellKind.SHIZUKU ->
                getString(R.string.ui_terminal_mode_shizuku)
            ShellKind.ROOT ->
                getString(R.string.ui_terminal_mode_root)
            ShellKind.DISTRO ->
                selectedDistro?.label()
                    ?: getString(R.string.ui_terminal_mode_android)
            ShellKind.ANDROID ->
                getString(R.string.ui_terminal_mode_android)
        }
    }

    /**
     * Como se entra en la distribucion elegida, si se puede:
     * deteccion automatica del mejor modo, root con chroot primero.
     */
    private fun entryMethod(entry: DistroManager.Installed?): String? {
        if (entry == null)
            return null
        return EntryMode.label(
            EntryMode.method(
                privilege(),
                distroManager.findProot(this) != null
            )
        )
    }

    private fun refreshModeInfo() {
        updateSessionCard()
        if (shellKind == ShellKind.SHIZUKU) {
            modeInfoText = getString(R.string.ui_terminal_mode_shizuku_info)
            return
        }
        if (shellKind == ShellKind.ROOT) {
            modeInfoText = getString(R.string.ui_terminal_mode_root_info)
            return
        }
        val entry = selectedDistro
        if (shellKind != ShellKind.DISTRO
            || entry == null
        ) {
            modeInfoText = getString(R.string.ui_terminal_mode_android_info)
            return
        }
        val method: String? = entryMethod(entry)
        if (method != null) {
            modeInfoText = getString(
                R.string.ui_terminal_mode_inside_info,
                entry.label(), method,
                entry.distro!!.family.manager
            )
        } else {
            modeInfoText = getString(
                R.string.ui_terminal_mode_unavailable,
                entry.label()
            )
        }
    }

    /**
     * Enter en la propia terminal. Devuelve true si la línea fue
     * un comando (historial); la entrada estándar de un proceso
     * en marcha devuelve false y nunca se anota su contenido
     * (puede ser una contraseña): solo que se envió.
     */
    private fun submitInput(line: String?): Boolean {
        val command: String = line?.trim() ?: ""
        if (command.isEmpty()) {
            val stdin = currentStdin
            if (!commandRunning) {
                outputView.showPrompt(promptText())
            } else if (stdin != null) {
                // Enter vacío también es entrada para el proceso.
                try {
                    stdin.write("\n".toByteArray(Charsets.UTF_8))
                    stdin.flush()
                } catch (ignored: Exception) {
                    // El proceso ya terminó; el prompt vuelve solo.
                }
            }
            return false
        }
        val stdin = currentStdin
        if (commandRunning && stdin != null
            && !AdbBridge.isAdbCommand(command)
            && !TermuxRepo.isTermuxCommand(command)
        ) {
            try {
                stdin.write((command + "\n").toByteArray(Charsets.UTF_8))
                stdin.flush()
                AppLog.log(
                    "ENTRADA",
                    "Línea enviada a la entrada del proceso " +
                            "(contenido oculto, " +
                            command.length + " caracteres)"
                )
            } catch (e: Exception) {
                AppLog.error("No se pudo enviar la entrada", e)
                appendOutput(
                    "No se pudo enviar la entrada: " +
                            e.message
                )
            }
            return false
        }
        runCommand(command, null, false)
        return true
    }

    /** Prompt visible según el modo elegido. */
    private fun promptText(): String {
        when (shellKind) {
            ShellKind.SHIZUKU ->
                return "csploit@shizuku:~$ "
            ShellKind.ROOT ->
                return "csploit@root:~# "
            ShellKind.DISTRO -> {
                val entry = selectedDistro
                if (entry != null)
                    return "csploit@" + entry.distro!!.id +
                            ":~" +
                            (if (privilege()
                                == EntryMode.Privilege.ROOT
                            )
                                "# " else "$ ")
            }
            ShellKind.ANDROID -> {
            }
        }
        return "csploit@android:~$ "
    }

    private fun clearConsole() {
        AppLog.button("Terminal: Limpiar")
        outputView.clearConsole(promptText())
        outputView.requestFocusAndKeyboard()
    }

    /**
     * Ejecuta un comando real: puente adb, dentro de la distribucion
     * (proot/chroot) o shell de Android, segun el modo elegido.
     */
    private fun runCommand(command: String) {
        runCommand(command, null, true)
    }

    private fun runCommand(
        command: String,
        onDone: Runnable?
    ) {
        runCommand(command, onDone, true)
    }

    /**
     * @param echo true si el comando viene de un botón (se imprime
     * en la consola); false si lo tecleó el usuario tras el
     * prompt, porque ya se ve.
     */
    private fun runCommand(
        command: String,
        onDone: Runnable?, echo: Boolean
    ) {
        if (commandRunning) {
            appendOutput(
                "Ya hay un comando en marcha; deténlo con " +
                        "el botón Detener o envíale entrada."
            )
            return
        }
        val kind: ShellKind = shellKind
        val entry: DistroManager.Installed? =
            if (kind == ShellKind.DISTRO) selectedDistro else null
        if (echo)
            appendOutput("$ " + command)
        // La línea tecleada ya se ve tras el prompt; al registro
        // va redactada por AppLog.
        AppLog.command(
            command + "  [shell: " + shellLabel() +
                    ", " + privilegeLabel() + "]"
        )
        commandRunning = true
        stopEnabled = true
        updateSessionCard()
        executor.execute {
            try {
                // pkg/apt install <herramienta> según el modo:
                // distribución = su gestor real; Android/
                // Shizuku/Root = repositorio Termux (en esos
                // shells no hay apt del sistema).
                if (TermuxRepo.isPackageCommand(command)
                    && !command.trim().startsWith("termux run")
                ) {
                    runPackageCommand(command, kind, entry)
                } else if (TermuxRepo.isTermuxCommand(command)) {
                    runTermuxCommand(command)
                } else if (kind == ShellKind.SHIZUKU
                    && !AdbBridge.isAdbCommand(command)
                ) {
                    runShizukuCommand(command)
                } else if (AdbBridge.isAdbCommand(command)) {
                    val base: File = entry?.rootfsDir ?: filesDir
                    adbBridge.execute(
                        command, base,
                        object : AdbBridge.Output {
                            override fun line(text: String?) {
                                appendOutput(text)
                            }
                        }
                    )
                } else {
                    val argv: MutableList<String>? =
                        buildArgv(command, entry)
                    if (argv != null)
                        runProcess(argv, entry)
                }
            } catch (e: Exception) {
                AppLog.error(
                    "Comando de terminal falló: " +
                            command, e
                )
                appendOutput("Error: " + e.message)
            } finally {
                commandRunning = false
                runOnUiThread { updateSessionCard() }
                currentProcess = null
                currentStdin = null
                runOnUiThread {
                    stopEnabled = false
                    outputView.showPrompt(promptText())
                    onDone?.run()
                }
            }
        }
    }

    /**
     * pkg/apt según el shell elegido. En una distribución se
     * traduce a su gestor real (apt/apk/pacman/dnf/zypper/xbps/
     * emerge) instalando cada herramienta pedida; en Android,
     * Shizuku o Root se usa el repositorio oficial de Termux
     * sobre el prefijo propio, porque esos shells no traen apt.
     */
    @Throws(Exception::class)
    private fun runPackageCommand(
        command: String, kind: ShellKind,
        entry: DistroManager.Installed?
    ) {
        val sub: String? = TermuxRepo.packageSubcommand(command)
        if (kind == ShellKind.DISTRO && entry != null) {
            var translated: String? = null
            if (sub == "install") {
                val packages: List<String> =
                    TermuxRepo.installPackages(command)
                if (packages.isEmpty()) {
                    appendOutput(
                        "Uso: pkg/apt install " +
                                "<herramienta> [otra...]"
                    )
                    return
                }
                appendOutput(
                    "Instalando en " + entry.label() +
                            " con " + entry.distro!!.family.manager +
                            ": " + packages
                )
                translated = DistroCatalog.installCommand(
                    entry.distro!!.family,
                    packages.toTypedArray()
                )
            } else if (sub == "update") {
                translated = DistroCatalog.updateIndexCommand(
                    entry.distro!!.family
                )
            } else if (sub == "search") {
                val parts = command.trim().split(Regex("\\s+"))
                translated = DistroCatalog.searchCommand(
                    entry.distro!!.family,
                    if (parts.size > 2) parts[2] else ""
                )
            } else if (sub == "list"
                || sub == "list-installed"
            ) {
                translated = "ls /usr/bin /usr/local/bin 2>/dev/null"
            }
            if (translated == null || translated.isEmpty()) {
                appendOutput(
                    "Subcomando no soportado en " +
                            entry.label() + ": " + sub +
                            ". Usa install/update/search/list o el " +
                            "gestor " + entry.distro!!.family.manager +
                            " directamente."
                )
                return
            }
            val argv: MutableList<String>? = buildArgv(translated, entry)
            if (argv != null)
                runProcess(argv, entry)
            return
        }
        // Android/Shizuku/Root: normalizar apt/apt-get/pkg a
        // termux y ejecutar contra el repositorio oficial.
        var normalized = command.trim()
            .replaceFirst(Regex("^(apt-get|apt|pkg)\\b"), "termux")
        if (normalized == "termux")
            normalized = "termux help"
        appendOutput(
            "Sin apt del sistema en este shell: se usa " +
                    "el repositorio de Termux (prefijo propio)."
        )
        runTermuxCommand(normalized)
    }

    /** Comando real en el proceso de Shizuku (uid shell/root). */
    private fun runShizukuCommand(command: String) {
        if (!PrivilegeProvider.isShizukuActive()) {
            appendOutput(
                "Shizuku no está activo: actívalo en " +
                        "Ajustes (debajo de Modo seguro) y vuelve a " +
                        "elegir el shell de Shizuku. El comando NO " +
                        "se ejecutó en otro shell."
            )
            return
        }
        val output: String? = PrivilegeProvider.execTerminalShell(command)
        if (output == null) {
            appendOutput(
                "Shizuku no respondió (servicio sin " +
                        "enlazar o permiso retirado). El comando NO " +
                        "se ejecutó en otro shell."
            )
            return
        }
        for (line in output.split("\n"))
            appendOutput(line)
    }

    /**
     * Comandos termux/pkg: gestor de paquetes del repositorio
     * oficial de Termux sobre el prefijo propio, y «termux run»
     * para ejecutar lo instalado. Ejecutar binarios Termux exige
     * proot empaquetado (enlaza el prefijo propio sobre
     * /data/data/com.termux/files/usr y su loader mapea el binario
     * pese a W^X) o root; sin eso se intenta directo y el error
     * real de Android se muestra, sin fingir que corrio.
     */
    @Throws(Exception::class)
    private fun runTermuxCommand(command: String) {
        val trimmed = command.trim()
        val parts = trimmed.split(Regex("\\s+"), 3)
        if (parts.size >= 2 && parts[1] == "run") {
            if (parts.size < 3) {
                appendOutput("Uso: termux run <comando...>")
                return
            }
            val inner: String = parts[2]
            val proot: File? = distroManager.findProot(this)
            val argv: MutableList<String> = ArrayList()
            if (proot != null) {
                argv.add(proot.absolutePath)
                argv.add("-b")
                argv.add(
                    termuxRepo.prefixDir().absolutePath +
                            ":" + TermuxRepo.TERMUX_PREFIX
                )
                argv.add("-b")
                argv.add("/dev")
                argv.add("-b")
                argv.add("/proc")
                argv.add("-b")
                argv.add("/sys")
                argv.add("-w")
                argv.add(filesDir.absolutePath)
                argv.add("/system/bin/sh")
                argv.add("-c")
                argv.add(
                    "export PATH=" + TermuxRepo.TERMUX_PREFIX +
                            "/bin:\$PATH; export LD_LIBRARY_PATH=" +
                            TermuxRepo.TERMUX_PREFIX + "/lib; " +
                            "export PREFIX=" + TermuxRepo.TERMUX_PREFIX +
                            "; " + inner
                )
            } else {
                appendOutput(
                    "Aviso: el APK no incluye proot y sin " +
                            "root Android (W^X, targetSdk 34) puede " +
                            "impedir ejecutar binarios desde datos de " +
                            "la app; se intenta directo y el error, " +
                            "si lo hay, es el real."
                )
                argv.add("/system/bin/sh")
                argv.add("-c")
                argv.add(
                    "export PATH=" +
                            termuxRepo.binDir().absolutePath +
                            ":\$PATH; export LD_LIBRARY_PATH=" +
                            termuxRepo.prefixDir().absolutePath +
                            "/lib; export PREFIX=" +
                            termuxRepo.prefixDir().absolutePath +
                            "; " + inner
                )
            }
            runProcess(argv, null)
            return
        }
        termuxRepo.execute(
            command,
            object : TermuxRepo.Output {
                override fun line(text: String?) {
                    appendOutput(text)
                }
            }
        )
    }

    private fun buildArgv(
        command: String,
        entry: DistroManager.Installed?
    ): MutableList<String>? {
        val argv: MutableList<String> = ArrayList()
        if (entry == null) {
            if (shellKind == ShellKind.ROOT) {
                // Shell root real vía su; si no está concedido,
                // el error de su se muestra tal cual.
                argv.add("su")
                argv.add("-c")
                argv.add(command)
                return argv
            }
            argv.add("/system/bin/sh")
            argv.add("-c")
            argv.add(command)
            return argv
        }
        val shell: String? = distroManager.shellInside(entry)
        if (shell == null) {
            appendOutput(
                "El rootfs de " + entry.label() +
                        " no trae shell (/bin/sh): no se puede entrar."
            )
            return null
        }
        if (EntryMode.method(
                privilege(),
                distroManager.findProot(this) != null
            )
            == EntryMode.Method.CHROOT
        ) {
            prepareChrootFiles(entry)
            val rootfs: String = entry.rootfsDir!!.absolutePath
            val script = "mount -t proc proc " + rootfs +
                    "/proc 2>/dev/null; " +
                    "mount --bind /dev " + rootfs + "/dev 2>/dev/null; " +
                    "mount --bind /sys " + rootfs + "/sys 2>/dev/null; " +
                    "chroot " + rootfs + " " + shell + " -c '" +
                    command.replace("'", "'\\''") + "'; rc=\$?; " +
                    "umount " + rootfs + "/proc 2>/dev/null; " +
                    "umount " + rootfs + "/dev 2>/dev/null; " +
                    "umount " + rootfs + "/sys 2>/dev/null; " +
                    "exit \$rc"
            argv.add("su")
            argv.add("-c")
            argv.add(script)
            return argv
        }
        val proot: File? = distroManager.findProot(this)
        if (proot != null && EntryMode.method(privilege(), true)
            == EntryMode.Method.PROOT
        ) {
            argv.add(proot.absolutePath)
            argv.add("-r")
            argv.add(entry.rootfsDir!!.absolutePath)
            argv.add("-b")
            argv.add("/dev")
            argv.add("-b")
            argv.add("/proc")
            argv.add("-b")
            argv.add("/sys")
            argv.add("-w")
            argv.add("/root")
            argv.add(shell)
            argv.add("-c")
            argv.add(command)
            return argv
        }
        appendOutput(
            "No se puede entrar en " + entry.label() +
                    " todavía: el APK no incluye proot y no hay root " +
                    "activo para chroot. El comando NO se ejecutó " +
                    "dentro de la distribución; cambia al shell de " +
                    "Android o activa root en Ajustes."
        )
        return null
    }

    /** resolv.conf/hosts minimos para que el chroot tenga DNS. */
    private fun prepareChrootFiles(entry: DistroManager.Installed) {
        try {
            val resolv = File(entry.rootfsDir, "etc/resolv.conf")
            if (!resolv.exists() || resolv.length() == 0L)
                writeText(
                    resolv, "nameserver 1.1.1.1\n" +
                            "nameserver 8.8.8.8\n"
                )
            val hosts = File(entry.rootfsDir, "etc/hosts")
            if (!hosts.exists() || hosts.length() == 0L)
                writeText(hosts, "127.0.0.1 localhost\n")
        } catch (e: Exception) {
            // Si no se puede, el error de DNS saldra en la salida.
        }
    }

    @Throws(Exception::class)
    private fun writeText(file: File, text: String) {
        val parent: File? = file.parentFile
        if (parent != null && !parent.exists())
            parent.mkdirs()
        val out = FileOutputStream(file)
        try {
            out.write(text.toByteArray(Charsets.UTF_8))
        } finally {
            out.close()
        }
    }

    @Throws(Exception::class)
    private fun runProcess(
        argv: MutableList<String>,
        entry: DistroManager.Installed?
    ) {
        val builder = ProcessBuilder(argv)
        builder.redirectErrorStream(true)
        builder.directory(
            entry?.rootfsDir ?: filesDir
        )
        builder.environment()["TERM"] = "xterm"
        builder.environment()["HOME"] =
            if (entry != null) "/root" else filesDir.path
        if (entry != null)
            builder.environment()["PATH"] =
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:" +
                        "/usr/bin:/sbin:/bin"
        else
            builder.environment()["PATH"] =
                termuxRepo.binDir().absolutePath +
                        ":/system/bin:/system/xbin"
        val loader: File? = distroManager.findProotLoader(this)
        if (loader != null)
            builder.environment()["PROOT_LOADER"] =
                loader.absolutePath
        val process: Process = builder.start()
        currentProcess = process
        currentStdin = process.outputStream
        val reader = BufferedReader(
            InputStreamReader(
                process.inputStream,
                Charsets.UTF_8
            )
        )
        var line: String?
        while (reader.readLine().also { line = it } != null)
            appendOutput(line)
        val exit = process.waitFor()
        appendOutput("[proceso terminado, código " + exit + "]")
    }

    private fun stopCurrentProcess() {
        val process: Process? = currentProcess
        if (process == null)
            return
        appendOutput("Deteniendo proceso…")
        process.destroy()
        if (Build.VERSION.SDK_INT >= 26) {
            val target: Process = process
            Thread {
                try {
                    Thread.sleep(2000)
                } catch (e: InterruptedException) {
                    return@Thread
                }
                // Sin efecto si ya termino.
                target.destroyForcibly()
            }.start()
        }
    }

    // ------------------------------------------------------------------
    // Herramientas y gestor de paquetes
    // ------------------------------------------------------------------

    private fun runSelectedTool() {
        val tool: ToolCatalog.Tool = selectedTool()
        if (!toolCompatibleWithPrivilege(tool)) {
            appendOutput(
                tool.name + " no es compatible en modo " +
                        privilegeLabel() + ": necesita root (red cruda, " +
                        "CAP_NET_RAW/CAP_NET_ADMIN). Android no lo " +
                        "permite sin root y Shizuku (shell) tampoco lo " +
                        "da. Activa root en Ajustes o usa el módulo ya " +
                        "existente de cSploit si lo hay."
            )
            return
        }
        val compatible: DistroManager.Installed? =
            distroManager.compatibleInstalledFor(tool)
        if (compatible == null) {
            val recommended: DistroCatalog.Distro? =
                DistroCatalog.byId(tool.recommendedDistroId)
            appendOutput(
                "Ninguna distribución instalada es " +
                        "compatible con " + tool.name + ". Recomendada: " +
                        (recommended?.name ?: "-") +
                        " en tamaño " + (tool.recommendedVariant?.label ?: "-") +
                        " (" + tool.variantReason + ") Elige cuál de " +
                        "las 12 distribuciones descargar; la " +
                        "recomendada va marcada con ★."
            )
            showDistroChooser(tool, tool.exampleCommand, false)
            return
        }
        appendOutput(
            "Se usará " + compatible.label() +
                    ", ya instalada, por ser compatible. No se descarga " +
                    "ninguna distribución."
        )
        selectedDistro = compatible
        shellKind = ShellKind.DISTRO
        refreshModeSpinner()
        if (entryMethod(compatible) == null) {
            appendOutput(
                "Pero no se puede entrar en " +
                        compatible.label() + " todavía (sin proot en " +
                        "el APK y sin root activo), así que " +
                        tool.name + " no se ejecuta dentro. Activa " +
                        "root en Ajustes para entrar por chroot."
            )
            return
        }
        if (distroManager.toolPresent(compatible, tool)) {
            appendOutput(
                tool.name + " ya está dentro de " +
                        compatible.label() + ". Comando de ejemplo " +
                        "preparado en la terminal: edítalo y pulsa " +
                        "Enter."
            )
            outputView.setInputText(tool.exampleCommand)
            return
        }
        val pkg: String? = tool.packageFor(compatible.distro)
        appendOutput(
            "Falta " + tool.name + " dentro de " +
                    compatible.label() +
                    ": se instalará solo lo necesario (paquete " +
                    pkg + ") con " + compatible.distro!!.family.manager +
                    "."
        )
        val prepare: String? =
            DistroCatalog.prepareCommand(compatible.distro)
        val install: String = DistroCatalog.installCommand(
            compatible.distro!!.family, arrayOf(pkg ?: "null")
        )
        runCommand(
            if (prepare != null)
                prepare + "; " + install else install
        )
        appendOutput(
            "Cuando termine, ejecuta: " +
                    tool.exampleCommand
        )
    }

    private fun installPendingPackages(
        entry: DistroManager.Installed
    ) {
        if (entryMethod(entry) == null) {
            appendOutput(
                "No se puede entrar en " + entry.label() +
                        " todavía (sin proot en el APK y sin root " +
                        "activo): los paquetes siguen pendientes."
            )
            return
        }
        val prepare: String? = DistroCatalog.prepareCommand(entry.distro)
        val install: String = DistroCatalog.installCommand(
            entry.distro!!.family, entry.pendingPackages
        )
        appendOutput(
            "Instalando paquetes del tamaño elegido en " +
                    entry.label() + " con " +
                    entry.distro!!.family.manager + ": " +
                    join(entry.pendingPackages!!)
        )
        // El marcador se limpia solo cuando el gestor termina y el
        // usuario confirma que fue bien: la salida real manda.
        runCommand(
            if (prepare != null)
                prepare + "; " + install else install
        ) {
            confirmPendingInstalled(entry)
        }
    }

    private fun confirmPendingInstalled(
        entry: DistroManager.Installed
    ) {
        AlertDialog.Builder(this)
            .setTitle(R.string.ui_terminal_install_pending)
            .setMessage(R.string.ui_terminal_pending_confirm)
            .setPositiveButton(
                R.string.yes,
                object : DialogInterface.OnClickListener {
                    override fun onClick(
                        dialog: DialogInterface,
                        which: Int
                    ) {
                        try {
                            distroManager.clearPending(entry)
                        } catch (e: Exception) {
                            appendOutput(
                                "No se pudo " +
                                        "actualizar el marcador: " +
                                        e.message
                            )
                        }
                        refreshAll()
                    }
                }
            )
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun packageManagerAction(updateOnly: Boolean) {
        // Botones pkg: mismo camino que teclear apt/pkg, según
        // el shell elegido arriba.
        if (updateOnly) {
            runCommand("apt update")
            return
        }
        InputDialog(
            getString(
                R.string.ui_terminal_pkg_install_in,
                shellLabel(),
                if (shellKind == ShellKind.DISTRO
                    && selectedDistro != null
                )
                    selectedDistro!!.distro!!.family.manager
                else
                    "pkg/apt (Termux)"
            ),
            getString(R.string.ui_terminal_pkg_hint),
            "",
            true,
            false,
            this,
            object : InputDialog.InputDialogListener {
                override fun onInputEntered(input: String) {
                    val text: String = input.trim()
                    if (text.isEmpty())
                        return
                    runCommand("apt install " + text)
                }
            }
        ).show()
    }

    // ------------------------------------------------------------------
    // USB (permiso para el puente adb) y utilidades
    // ------------------------------------------------------------------

    private fun registerUsbPermissionReceiver() {
        usbPermissionReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (ACTION_USB_PERMISSION != intent.action)
                    return
                val granted = intent.getBooleanExtra(
                    UsbManager.EXTRA_PERMISSION_GRANTED, false
                )
                appendOutput(
                    if (granted)
                        "Permiso USB concedido. Escribe: adb usb"
                    else
                        "Permiso USB denegado."
                )
            }
        }
        ContextCompat.registerReceiver(
            this, usbPermissionReceiver,
            IntentFilter(ACTION_USB_PERMISSION),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    private fun requestUsbPermission(device: UsbDevice) {
        val manager =
            getSystemService(Context.USB_SERVICE) as UsbManager?
        if (manager == null)
            return
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            flags = flags or PendingIntent.FLAG_MUTABLE
        val intent = PendingIntent.getBroadcast(
            this, 0,
            Intent(ACTION_USB_PERMISSION), flags
        )
        manager.requestPermission(device, intent)
    }

    private fun appendOutput(text: String?) {
        // Resultado completo al registro persistente (redactado).
        AppLog.log("TERMINAL", text)
        runOnUiThread {
            outputView.appendOutputLine(text)
        }
    }

    private fun formatMb(bytes: Long): String {
        return String.format(
            Locale.US, "%.1f MiB",
            bytes / 1048576.0
        )
    }

    private fun join(values: Array<String>): String {
        val builder = StringBuilder()
        for (value in values) {
            if (builder.isNotEmpty())
                builder.append(' ')
            builder.append(value)
        }
        return builder.toString()
    }


    // ------------------------------------------------------------------
    // Compose puro (diseño 04)
    // ------------------------------------------------------------------

    @Composable
    private fun TerminalScreen() {
        val phosphor = Color(0xFF39FF6A)
        val pale = Color(0xFFB9D8C0)
        // Con el teclado visible se ocultan sesión, chips,
        // distribuciones y avanzado para no aplastar la consola
        // (mismo criterio que el ajuste por insets anterior).
        val imeBottom = WindowInsets.ime.getBottom(LocalDensity.current)
        val keyboardVisible = imeBottom > 120
        val collapsed = keyboardVisible || consoleFullscreen
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = Color(0xFF020604)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // Cabecera
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Image(
                            painter = painterResource(R.drawable.ic_hex_back),
                            contentDescription = "Volver",
                            modifier = Modifier
                                .size(44.dp)
                                .clickable {
                                    AppLog.button("Terminal: atrás")
                                    finish()
                                }
                                .padding(8.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                stringResource(R.string.ui_terminal_title),
                                color = Color.White,
                                fontSize = 20.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                stringResource(
                                    R.string.ui_terminal_subtitle
                                ),
                                color = pale,
                                fontSize = 13.sp
                            )
                        }
                        Text(
                            "⋮",
                            color = Color.White,
                            fontSize = 24.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .size(44.dp)
                                .clickable { onMenuClick() }
                                .padding(top = 6.dp)
                        )
                    }

                    if (!collapsed) {
                        // Sesión local
                        TermCard {
                            Row(
                                verticalAlignment =
                                    Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(58.dp)
                                        .clip(RoundedCornerShape(14.dp))
                                        .background(Color(0xFF0B3316))
                                        .padding(11.dp)
                                ) {
                                    Image(
                                        painter = painterResource(
                                            R.drawable.ic_hex_terminal
                                        ),
                                        contentDescription = null,
                                        contentScale = ContentScale.Fit,
                                        modifier = Modifier.fillMaxSize()
                                    )
                                }
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .padding(start = 14.dp)
                                ) {
                                    Text(
                                        "Sesión local",
                                        color = Color.White,
                                        fontSize = 19.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        sessionPromptText,
                                        color = phosphor,
                                        fontSize = 14.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                                Column(
                                    horizontalAlignment =
                                        Alignment.End
                                ) {
                                    Text(
                                        sessionStateText,
                                        color = phosphor,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(50))
                                            .background(Color(0xFF0B3316))
                                            .padding(
                                                horizontal = 11.dp,
                                                vertical = 4.dp
                                            )
                                    )
                                    Image(
                                        painter = painterResource(
                                            R.drawable.ic_hex_radar
                                        ),
                                        contentDescription = null,
                                        modifier = Modifier
                                            .padding(top = 6.dp)
                                            .size(28.dp)
                                    )
                                }
                            }
                        }

                        // Chips de distribuciones
                        @Suppress("UNUSED_EXPRESSION")
                        listsTick
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement =
                                Arrangement.spacedBy(8.dp)
                        ) {
                            val tool = selectedTool()
                            for (distro in DistroCatalog.all()) {
                                var installedDistro = false
                                for (entry in installed)
                                    if (entry.distro!!.id == distro.id)
                                        installedDistro = true
                                val recommended =
                                    distro.id == tool.recommendedDistroId
                                val highlighted =
                                    installedDistro || recommended
                                Text(
                                    (if (recommended) "★ " else "") +
                                        distro.name
                                            .replace(" Linux", "")
                                            .replace(" ARM", "") +
                                        (if (installedDistro) " ✓" else ""),
                                    color = if (highlighted)
                                        Color(0xFF021006)
                                    else
                                        Color(0xFFD7E8DA),
                                    fontSize = 13.sp,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(
                                            if (highlighted) phosphor
                                            else Color(0xFF0B3316)
                                        )
                                        .clickable {
                                            onDistroChosen(distro)
                                        }
                                        .padding(
                                            horizontal = 14.dp,
                                            vertical = 10.dp
                                        )
                                )
                            }
                        }
                    }

                    // Consola (TerminalView en AndroidView)
                    TermCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                "● ● ●",
                                color = pale,
                                fontSize = 12.sp
                            )
                            Text(
                                consoleTitleText,
                                color = Color.White,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                "⧉",
                                color = pale,
                                fontSize = 18.sp,
                                modifier = Modifier
                                    .clickable { onCopyClick() }
                                    .padding(6.dp)
                            )
                            Text(
                                "⛶",
                                color = pale,
                                fontSize = 18.sp,
                                modifier = Modifier
                                    .clickable { onFullscreenClick() }
                                    .padding(6.dp)
                            )
                        }
                        AndroidView(
                            factory = { outputView },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(
                                    if (consoleFullscreen) 520.dp
                                    else 300.dp
                                )
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp)
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement =
                                Arrangement.spacedBy(8.dp)
                        ) {
                            for (command in arrayOf(
                                "nmap", "ping", "whois", "ssh", "curl",
                                "ls -la", "+"
                            )) {
                                Text(
                                    command,
                                    color = Color(0xFFD7E8DA),
                                    fontSize = 13.sp,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(Color(0xFF0B3316))
                                        .clickable {
                                            onQuickCommand(command)
                                        }
                                        .padding(
                                            horizontal = 14.dp,
                                            vertical = 7.dp
                                        )
                                )
                            }
                        }
                    }

                    if (!collapsed) {
                        // Distribuciones
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                stringResource(R.string.ui_terminal_distros),
                                color = Color.White,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                if (showAllDistros) "Ver menos ‹"
                                else "Ver todas ›",
                                color = phosphor,
                                fontSize = 14.sp,
                                modifier = Modifier.clickable {
                                    showAllDistros = !showAllDistros
                                    refreshDistroList()
                                }
                            )
                        }
                        @Suppress("UNUSED_EXPRESSION")
                        listsTick
                        val tool = selectedTool()
                        val distros = DistroCatalog.all()
                        val count = if (showAllDistros) distros.size
                        else Math.min(4, distros.size)
                        for (i in 0 until count) {
                            val distro = distros[i]
                            var installedEntry:
                                DistroManager.Installed? = null
                            for (entry in installed)
                                if (entry.distro!!.id == distro.id)
                                    installedEntry = entry
                            val isInstalled = installedEntry != null
                            val recommended =
                                distro.id == tool.recommendedDistroId
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(16.dp))
                                    .background(Color(0xFF07110A))
                                    .border(
                                        1.dp, Color(0xFF1E4D2A),
                                        RoundedCornerShape(16.dp)
                                    )
                                    .clickable {
                                        showDistroDetail(distro)
                                    }
                                    .padding(12.dp),
                                verticalAlignment =
                                    Alignment.CenterVertically
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(48.dp)
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(Color(0xFF0B3316)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Text(
                                        distro.name.substring(0, 1),
                                        color = phosphor,
                                        fontSize = 20.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .padding(start = 12.dp)
                                ) {
                                    Text(
                                        distro.name +
                                            if (recommended)
                                                "  ★ recomendada" else "",
                                        color = Color.White,
                                        fontSize = 16.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        distro.family.manager + " · " +
                                            (if (distro.installable)
                                                "≈ " +
                                                    distro.baseDownloadMb +
                                                    " MiB base"
                                            else
                                                "no instalable todavía") +
                                            (if (isInstalled)
                                                " · " +
                                                    installedEntry!!
                                                        .variant!!.label
                                            else ""),
                                        color = pale,
                                        fontSize = 13.sp
                                    )
                                }
                                if (isInstalled)
                                    Button(onClick = {
                                        onDistroChosen(distro)
                                    }) { Text("Instalada ✓") }
                                else
                                    OutlinedButton(onClick = {
                                        onDistroChosen(distro)
                                    }) {
                                        Text(
                                            if (distro.installable)
                                                "Instalar" else "Ver motivo"
                                        )
                                    }
                            }
                        }
                        if (installProgressVisible)
                            LinearProgressIndicator(
                                progress = {
                                    installProgressValue / 100f
                                },
                                color = phosphor,
                                modifier = Modifier.fillMaxWidth()
                            )
                        if (installStatusVisible)
                            Text(
                                installStatusText,
                                color = pale,
                                fontSize = 13.sp
                            )
                        if (cancelInstallVisible)
                            OutlinedButton(
                                onClick = { onCancelInstallClick() },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    stringResource(
                                        R.string.ui_terminal_cancel_install
                                    )
                                )
                            }

                        // Avanzado: shell, estado, botones, herramientas
                        Text(
                            stringResource(
                                R.string.ui_terminal_shell_type
                            ),
                            color = Color.White,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Box(modifier = Modifier.fillMaxWidth()) {
                            OutlinedButton(
                                onClick = { modeExpanded = true },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    if (modeLabels.isEmpty()) ""
                                    else modeLabels[
                                        modeIndex.coerceIn(
                                            modeLabels.indices
                                        )
                                    ]
                                )
                            }
                            DropdownMenu(
                                expanded = modeExpanded,
                                onDismissRequest = {
                                    modeExpanded = false
                                }
                            ) {
                                for (i in modeLabels.indices) {
                                    DropdownMenuItem(
                                        text = { Text(modeLabels[i]) },
                                        onClick = {
                                            modeExpanded = false
                                            onModeSelected(i)
                                        }
                                    )
                                }
                            }
                        }
                        Text(modeInfoText, color = pale, fontSize = 13.sp)
                        Text(statusText, color = pale, fontSize = 13.sp)
                        Row(
                            horizontalArrangement =
                                Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { onStopClick() },
                                enabled = stopEnabled,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    stringResource(R.string.ui_terminal_stop)
                                )
                            }
                            OutlinedButton(
                                onClick = { clearConsole() },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    stringResource(
                                        R.string.ui_terminal_clear
                                    )
                                )
                            }
                        }
                        Row(
                            horizontalArrangement =
                                Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = { onPkgUpdateClick() },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    stringResource(
                                        R.string.ui_terminal_pkg_update
                                    )
                                )
                            }
                            OutlinedButton(
                                onClick = { onPkgInstallClick() },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(
                                    stringResource(
                                        R.string.ui_terminal_pkg_install
                                    )
                                )
                            }
                        }
                        Text(
                            stringResource(
                                R.string.ui_terminal_tools_distros
                            ),
                            color = Color.White,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            stringResource(R.string.ui_terminal_installed),
                            color = pale,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold
                        )
                        @Suppress("UNUSED_EXPRESSION")
                        listsTick
                        if (installed.isEmpty()) {
                            Text(
                                stringResource(
                                    R.string.ui_terminal_none_installed
                                ),
                                color = pale,
                                fontSize = 13.sp
                            )
                        } else {
                            for (entry in installed) {
                                TermCard {
                                    Text(
                                        entry.label() + " · " +
                                            entry.distro!!.family.manager,
                                        color = Color.White,
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    val usage = distroManager
                                        .diskUsageBytes(entry.rootfsDir)
                                    val detail = StringBuilder()
                                    detail.append(entry.rootfsDir!!.path)
                                        .append("\n≈ ")
                                        .append(formatMb(usage))
                                        .append(" en disco")
                                    if (entry.pendingPackages!!
                                            .isNotEmpty()
                                    )
                                        detail.append(
                                            "\nPaquetes del tamaño " +
                                                "elegido pendientes de " +
                                                "instalar dentro: "
                                        ).append(
                                            join(entry.pendingPackages!!)
                                        )
                                    Text(
                                        detail.toString(),
                                        color = pale,
                                        fontSize = 12.sp
                                    )
                                    Row(
                                        horizontalArrangement =
                                            Arrangement.spacedBy(8.dp),
                                        modifier = Modifier
                                            .padding(top = 8.dp)
                                    ) {
                                        Button(onClick = {
                                            onUseInstalled(entry)
                                        }) {
                                            Text(
                                                stringResource(
                                                    R.string.ui_terminal_use
                                                )
                                            )
                                        }
                                        if (entry.pendingPackages!!
                                                .isNotEmpty()
                                        )
                                            OutlinedButton(onClick = {
                                                onInstallPending(entry)
                                            }) {
                                                Text(
                                                    stringResource(
                                                        R.string
                                                            .ui_terminal_install_pending
                                                    )
                                                )
                                            }
                                        OutlinedButton(onClick = {
                                            onDeleteInstalled(entry)
                                        }) {
                                            Text(
                                                stringResource(
                                                    R.string
                                                        .ui_terminal_delete
                                                )
                                            )
                                        }
                                    }
                                }
                            }
                        }
                        Text(
                            stringResource(R.string.ui_terminal_tools),
                            color = pale,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Box(modifier = Modifier.fillMaxWidth()) {
                            OutlinedButton(
                                onClick = { toolExpanded = true },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(selectedTool().name)
                            }
                            DropdownMenu(
                                expanded = toolExpanded,
                                onDismissRequest = {
                                    toolExpanded = false
                                }
                            ) {
                                val tools = ToolCatalog.all()
                                for (i in tools.indices) {
                                    DropdownMenuItem(
                                        text = { Text(tools[i].name) },
                                        onClick = {
                                            toolExpanded = false
                                            onToolSelected(i)
                                        }
                                    )
                                }
                            }
                        }
                        Text(toolInfoText, color = pale, fontSize = 13.sp)
                        Button(
                            onClick = { onRunToolClick() },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                stringResource(
                                    R.string.ui_terminal_run_tool
                                )
                            )
                        }
                    }
                }

                // Barra de comando
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = commandText,
                        onValueChange = { commandText = it },
                        placeholder = { Text("Escribe un comando...") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            imeAction = ImeAction.Send
                        ),
                        keyboardActions = KeyboardActions(
                            onSend = { submitCommandBar() }
                        ),
                        textStyle = MaterialTheme.typography.bodyLarge
                            .copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier
                            .weight(1f)
                            .focusRequester(commandFocus)
                    )
                    Text(
                        "➤",
                        color = phosphor,
                        fontSize = 22.sp,
                        modifier = Modifier
                            .clickable { submitCommandBar() }
                            .padding(8.dp)
                    )
                    Text(
                        "⌨",
                        color = pale,
                        fontSize = 22.sp,
                        modifier = Modifier
                            .clickable { onKeyboardClick() }
                            .padding(8.dp)
                    )
                }
                TerminalBottomNav(phosphor, pale)
            }
        }
    }

    @Composable
    private fun TermCard(content: @Composable () -> Unit) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(Color(0xFF07110A))
                .border(1.dp, Color(0xFF1E4D2A), RoundedCornerShape(16.dp))
                .padding(14.dp)
        ) {
            content()
        }
    }

    /** Barra inferior del diseño, cableada a pantallas reales. */
    @Composable
    private fun TerminalBottomNav(phosphor: Color, pale: Color) {
        var scanning by mutableStateOf(BottomNav.isScanningReal())
        LaunchedEffect(Unit) {
            while (true) {
                scanning = BottomNav.isScanningReal()
                delay(500)
            }
        }
        Box(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 22.dp)
                    .clip(
                        RoundedCornerShape(
                            topStart = 20.dp, topEnd = 20.dp
                        )
                    )
                    .background(Color(0xFF07110A))
                    .padding(
                        start = 8.dp, top = 8.dp,
                        end = 8.dp, bottom = 10.dp
                    ),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TerminalBottomNavItem(
                    R.drawable.ic_ui_home, R.string.ui_devices,
                    false, phosphor, pale
                ) { navigateTerminalBottom(BottomNav.DEVICES) }
                TerminalBottomNavItem(
                    R.drawable.ic_ui_globe, R.string.ui_network,
                    false, phosphor, pale
                ) { navigateTerminalBottom(BottomNav.NETWORK) }
                Spacer(modifier = Modifier.weight(1f))
                TerminalBottomNavItem(
                    R.drawable.ic_ui_tools, R.string.ui_tools,
                    true, phosphor, pale
                ) { }
                TerminalBottomNavItem(
                    R.drawable.ic_ui_settings,
                    R.string.ui_settings_short,
                    false, phosphor, pale
                ) { navigateTerminalBottom(BottomNav.SETTINGS) }
            }
            val transition = rememberInfiniteTransition(label = "radar")
            val rotation by transition.animateFloat(
                initialValue = 0f,
                targetValue = 360f,
                animationSpec = infiniteRepeatable(
                    animation = tween(1600, easing = LinearEasing),
                    repeatMode = RepeatMode.Restart
                ),
                label = "radarRotation"
            )
            val pulse by transition.animateFloat(
                initialValue = 1f,
                targetValue = 1.07f,
                animationSpec = infiniteRepeatable(
                    animation = tween(650),
                    repeatMode = RepeatMode.Reverse
                ),
                label = "radarPulse"
            )
            Box(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .size(64.dp)
                    .scale(if (scanning) pulse else 1f)
                    .clip(CircleShape)
                    .background(phosphor)
                    .clickable {
                        AppLog.button("Barra inferior: escaneo central")
                        val intent = Intent(
                            this@TerminalActivity, MainActivity::class.java
                        )
                        intent.addFlags(
                            Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP
                        )
                        intent.putExtra(
                            MainActivity.EXTRA_START_NETWORK_SCAN, true
                        )
                        startActivity(intent)
                    }
                    .padding(13.dp)
            ) {
                Image(
                    painter = painterResource(R.drawable.ic_radar_sweep),
                    contentDescription = stringResource(R.string.ui_scan),
                    modifier = Modifier
                        .fillMaxSize()
                        .rotate(if (scanning) rotation else 0f)
                )
            }
        }
    }

    @Composable
    private fun androidx.compose.foundation.layout.RowScope.TerminalBottomNavItem(
        iconRes: Int,
        labelRes: Int,
        selected: Boolean,
        phosphor: Color,
        pale: Color,
        onClick: () -> Unit
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .clip(RoundedCornerShape(50))
                .background(
                    if (selected) Color(0xFF0B3316) else Color.Transparent
                )
                .clickable { onClick() }
                .padding(vertical = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Image(
                painter = painterResource(iconRes),
                contentDescription = stringResource(labelRes),
                modifier = Modifier.size(24.dp)
            )
            Text(
                stringResource(labelRes),
                color = if (selected) phosphor else pale,
                fontSize = 11.sp,
                modifier = Modifier.padding(top = 2.dp)
            )
        }
    }

    private fun navigateTerminalBottom(index: Int) {
        val names = arrayOf(
            "Dispositivos", "Red", "Herramientas", "Ajustes"
        )
        AppLog.navigation("Barra inferior → " + names[index])
        when (index) {
            BottomNav.DEVICES -> {
                val intent = Intent(this, MainActivity::class.java)
                intent.addFlags(
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                )
                startActivity(intent)
            }
            BottomNav.NETWORK ->
                startActivity(
                    Intent(this, WifiScannerActivity::class.java)
                )
            BottomNav.TOOLS ->
                if (System.getCurrentTarget() != null) {
                    startActivity(
                        Intent(this, ActionActivity::class.java)
                    )
                } else {
                    Toast.makeText(
                        this, R.string.select_target, Toast.LENGTH_SHORT
                    ).show()
                    val intent = Intent(this, MainActivity::class.java)
                    intent.addFlags(
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP
                    )
                    startActivity(intent)
                }
            BottomNav.SETTINGS ->
                startActivity(
                    Intent(this, SettingsUiActivity::class.java)
                )
        }
    }

    companion object {
        const val EXTRA_TOOL_NAME: String = "terminal_tool_name"
        const val EXTRA_TERMINAL_TOOL_ID: String =
            "terminal_tool_id"
        const val EXTRA_COMMAND: String = "terminal_command"
        const val EXTRA_TARGET_HOST: String = "terminal_target_host"

        private val ACTION_USB_PERMISSION: String =
            BuildConfig.APPLICATION_ID + ".TERMINAL_USB_PERMISSION"
    }
}
