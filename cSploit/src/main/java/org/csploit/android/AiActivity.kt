package org.csploit.android

import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.speech.RecognizerIntent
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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.csploit.android.ui.compose.CSploitTheme
import androidx.appcompat.app.AppCompatActivity
import org.csploit.android.ai.AiActionParser
import org.csploit.android.ai.AiClient
import org.csploit.android.ai.AiModelCatalog
import org.csploit.android.ai.AiPolicy
import org.csploit.android.ai.AiProvider
import org.csploit.android.ai.AiSettings
import org.csploit.android.ai.AiTools
import org.csploit.android.ai.LocalLlamaEngine
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Apartado Inteligencia artificial: API en la nube, servidor local
 * en LAN (Ollama/LM Studio) y GGUF local en el telefono. La IA
 * propone herramientas; AiPolicy y la confirmacion del usuario
 * deciden si se ejecutan. Sin respuestas simuladas.
 */
class AiActivity : AppCompatActivity() {

    private lateinit var settings: AiSettings
    private val client: AiClient = AiClient()
    private val localEngine: LocalLlamaEngine = LocalLlamaEngine()
    private val history: MutableList<AiClient.Message> =
        ArrayList()

    @Volatile
    private var busy: Boolean = false

    @Volatile
    private var downloadCancelled: Boolean = false

    @Volatile
    private var activeDownloadName: String? = null

    // Estado Compose (antes vistas del layout ai_tools).
    private var providerIndex by mutableIntStateOf(0)
    private var providerExpanded by mutableStateOf(false)
    private var permissionIndex by mutableIntStateOf(0)
    private var permissionExpanded by mutableStateOf(false)
    private var baseUrlText by mutableStateOf("")
    private var modelText by mutableStateOf("")
    private var apiKeyText by mutableStateOf("")
    private var apiKeyEnabled by mutableStateOf(true)
    private var baseUrlEnabled by mutableStateOf(true)
    private var modelEnabled by mutableStateOf(true)
    private var cloudConsentChecked by mutableStateOf(false)
    private var statusText by mutableStateOf("")
    private var transcriptText by mutableStateOf("")
    private var localModelInfoText by mutableStateOf("")
    private var inputText by mutableStateOf("")
    private var downloadUrlText by mutableStateOf("")
    private var downloadShaText by mutableStateOf("")
    private var catalogVisible by mutableStateOf(false)
    private var downloadProgressValue by mutableIntStateOf(0)
    private var downloadProgressVisible by mutableStateOf(false)
    private var downloadProgressTextValue by mutableStateOf("")
    private var keyVisible: Boolean = false
    private var assistantDetailText by mutableStateOf("Listo")
    private var assistantStateText by mutableStateOf("● Activo")
    private var statModelsText by mutableStateOf("0")
    private var statStorageText by mutableStateOf("0 GB")
    private var statCpuText by mutableStateOf("CPU")
    private var temperatureValueFloat by mutableFloatStateOf(0.7f)
    private var contextValueText by mutableStateOf("4096 tokens")
    private var offlineChecked by mutableStateOf(false)
    private var showAllModels: Boolean by mutableStateOf(false)
    private var downloadsTick by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setTheme(R.style.DarkTheme)
        if (supportActionBar != null)
            supportActionBar!!.hide()
        settings = AiSettings(this)
        bindViews()
        setupDesign04()
        setupProviderSpinner()
        setupPermissionSpinner()
        setupCatalog()
        setupDownloads()
        setContent {
            CSploitTheme(dark = true) {
                AiScreen()
            }
        }
        refreshLocalModelInfo()
        appendTranscript(
            "IA", "Configura un proveedor por API, un servidor "
                    + "local Ollama/LM Studio en tu red, o importa/descarga un "
                    + "modelo GGUF para este telefono. Las herramientas se "
                    + "ejecutan segun el permiso elegido; MITM, root y acciones "
                    + "intrusivas siempre piden confirmacion."
        )
        updateStatus("Listo. Proveedor: " + settings.provider().label)
        handleToolRequest()
    }

    /** Herramienta elegida en Herramientas > IA: se pide de verdad. */
    private fun handleToolRequest() {
        val intent: Intent? = this.intent
        if (intent == null)
            return
        val prompt: String? = intent.getStringExtra(EXTRA_TOOL_PROMPT)
        if (prompt == null || prompt.trim().isEmpty())
            return
        val toolName: String? = intent.getStringExtra(EXTRA_TOOL_NAME)
        appendTranscript(
            "Sistema", "Herramienta elegida para usar con IA: "
                    + (toolName ?: "herramienta")
                    + ". Se ejecutará con el proveedor y el permiso "
                    + "elegidos; las acciones intrusivas pedirán confirmación."
        )
        inputText = prompt
        if (intent.getBooleanExtra(EXTRA_AUTO_SEND, false))
            window.decorView.post { sendChat() }
    }

    private fun bindViews() {
        cloudConsentChecked = settings.cloudConsent()
    }

    private fun onCloudConsentChanged(checked: Boolean) {
        cloudConsentChecked = checked
        settings.setCloudConsent(checked)
        if (checked)
            previewCloudData()
    }

    private fun onDeleteKey() {
        settings.clearApiKey(currentProvider())
        apiKeyText = ""
        updateStatus("Clave borrada para " + currentProvider().label)
    }

    private fun onCancel() {
        client.cancel()
        downloadCancelled = true
        updateStatus("Cancelando...")
    }

    /** Diseño 04: ajustes, micrófono, enviar y Ver todos reales. */
    private fun setupDesign04() {
        temperatureValueFloat = settings.temperature()
        contextValueText = settings.contextTokens().toString() + " tokens"
        offlineChecked = settings.offlineMode()
    }

    private fun onTemperatureChanged(value: Float) {
        temperatureValueFloat = value
        settings.setTemperature(value)
    }

    private fun onTemperatureFinished() {
        updateStatus(
            "Temperatura guardada: " + String.format(
                Locale.ROOT, "%.1f", temperatureValueFloat
            )
        )
    }

    private fun onContextRowClick() {
        val values = intArrayOf(2048, 4096, 8192, 16384)
        val labels = arrayOf(
            "2048 tokens", "4096 tokens",
            "8192 tokens", "16384 tokens"
        )
        var checked = 1
        for (i in values.indices)
            if (values[i] == settings.contextTokens())
                checked = i
        AlertDialog.Builder(this)
            .setTitle("Contexto")
            .setSingleChoiceItems(labels, checked) { dialog, which ->
                settings.setContextTokens(values[which])
                contextValueText = labels[which]
                updateStatus(
                    "Contexto guardado: " + labels[which]
                )
                dialog.dismiss()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun onOfflineChanged(checked: Boolean) {
        offlineChecked = checked
        settings.setOfflineMode(checked)
        if (checked) {
            settings.setProvider(AiProvider.LOCAL_PHONE)
            providerIndex = AiProvider.LOCAL_PHONE.ordinal
            loadProviderFields(AiProvider.LOCAL_PHONE)
            updateStatus(
                "Modo sin conexión obligatorio activado: " +
                        "solo GGUF local, nada sale del teléfono."
            )
        } else {
            updateStatus(
                "Modo sin conexión desactivado: ya puedes " +
                        "elegir API o servidor LAN."
            )
        }
        refreshLocalModelInfo()
    }

    private fun onMicClick() {
        val intent = Intent(
            RecognizerIntent.ACTION_RECOGNIZE_SPEECH
        )
        intent.putExtra(
            RecognizerIntent.EXTRA_LANGUAGE_MODEL,
            RecognizerIntent.LANGUAGE_MODEL_FREE_FORM
        )
        intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE, "es-MX")
        intent.putExtra(
            RecognizerIntent.EXTRA_PROMPT,
            "Pregunta a la IA local..."
        )
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, REQUEST_SPEECH)
        } catch (e: Exception) {
            updateStatus(
                "Reconocimiento de voz no disponible en " +
                        "este teléfono: " + e.message
            )
            Toast.makeText(
                this,
                "Reconocimiento de voz no disponible",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun setupProviderSpinner() {
        providerIndex = settings.provider().ordinal
        loadProviderFields(settings.provider())
    }

    private fun onProviderSelected(position: Int) {
        val provider = AiProvider.values()[position]
        if (settings.offlineMode()
            && provider != AiProvider.LOCAL_PHONE
        ) {
            providerIndex = AiProvider.LOCAL_PHONE.ordinal
            updateStatus(
                "Modo sin conexión obligatorio: " +
                        "solo modelo local en el teléfono. " +
                        "Apágalo en Ajustes de IA para usar " +
                        "API o servidor LAN."
            )
            return
        }
        providerIndex = position
        settings.setProvider(provider)
        loadProviderFields(provider)
        updateStatus(
            "Proveedor: " + provider.label
                    + (if (provider.cloud)
                ". Nivel gratuito segun proveedor, con limites."
            else
                ". Local: no sale a la nube.")
        )
        refreshLocalModelInfo()
    }

    private val permissionModes = arrayOf(
        "Solo consultar",
        "Preguntar antes de actuar",
        "Actuar sin preguntar solo en funciones marcadas"
    )

    private fun setupPermissionSpinner() {
        permissionIndex = settings.permissionMode()
    }

    private fun onPermissionSelected(position: Int) {
        permissionIndex = position
        settings.setPermissionMode(position)
        if (position == AiPolicy.MODE_AUTO_MARKED)
            chooseAutoMarkedTools()
    }

    private fun chooseAutoMarkedTools() {
        val tools = arrayOf(
            "network_scan_start", "port_scan", "fingerprint",
            "discover_services", "export_report"
        )
        val checked = BooleanArray(tools.size)
        for (i in tools.indices)
            checked[i] = settings.autoMarked(tools[i])
        AlertDialog.Builder(this)
            .setTitle("Funciones sin preguntar")
            .setMultiChoiceItems(tools, checked) { _, which, isChecked ->
                settings.setAutoMarked(tools[which], isChecked)
            }
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun currentProvider(): AiProvider {
        return AiProvider.values()[providerIndex]
    }

    private fun loadProviderFields(provider: AiProvider) {
        baseUrlText = settings.baseUrl(provider)
        modelText = settings.model(provider)
        apiKeyText =
            if (settings.hasApiKey(provider)) "********" else ""
        apiKeyEnabled = provider.cloud
        baseUrlEnabled = provider != AiProvider.LOCAL_PHONE
        modelEnabled = provider != AiProvider.LOCAL_PHONE
    }

    private fun saveSettings(announce: Boolean): Boolean {
        val provider: AiProvider = currentProvider()
        settings.setProvider(provider)
        settings.setBaseUrl(provider, baseUrlText)
        settings.setModel(provider, modelText)
        val key = apiKeyText.trim()
        try {
            if (key.isNotEmpty() && key != "********")
                settings.setApiKey(provider, key)
        } catch (e: Exception) {
            updateStatus("No se pudo cifrar la clave: " + e.message)
            return false
        }
        settings.setCloudConsent(cloudConsentChecked)
        if (announce)
            updateStatus(
                "Guardado: " + provider.label + " / "
                        + settings.model(provider)
            )
        return true
    }

    private fun toggleKey() {
        keyVisible = !keyVisible
        if (keyVisible) {
            apiKeyText = settings.apiKey(currentProvider())
        } else {
            apiKeyText =
                if (settings.hasApiKey(currentProvider()))
                    "********" else ""
        }
    }

    private fun previewCloudData() {
        AlertDialog.Builder(this)
            .setTitle("Datos que pueden salir a la nube")
            .setMessage(
                "Solo si la IA llama herramientas de consulta: "
                        + "dispositivos detectados, IP/MAC/nombres, redes WiFi, "
                        + "puertos/servicios, hallazgos, estado Root/Shizuku, "
                        + "USB y ADB. Tu clave API va solo al proveedor elegido. "
                        + "Sin este consentimiento, las consultas no se envian."
            )
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun testConnection() {
        if (!saveSettings(false) || busy)
            return
        val provider: AiProvider = currentProvider()
        if (provider == AiProvider.LOCAL_PHONE) {
            updateStatus(localEngineStatus())
            return
        }
        runBackground("Probando conexion...") {
            val result: String = client.testConnection(
                provider,
                settings.baseUrl(provider), settings.model(provider),
                settings.apiKey(provider)
            )
            runOnUiThread {
                updateStatus(result)
                appendTranscript("Sistema", result)
            }
        }
    }

    private fun listModels() {
        if (!saveSettings(false) || busy)
            return
        val provider: AiProvider = currentProvider()
        if (provider == AiProvider.LOCAL_PHONE) {
            refreshLocalModelInfo()
            return
        }
        runBackground("Listando modelos...") {
            val models: MutableList<String> = client.listModels(
                provider,
                settings.baseUrl(provider), settings.apiKey(provider)
            )
            runOnUiThread {
                if (models.isEmpty()) {
                    updateStatus("El servidor no devolvio modelos.")
                } else {
                    val items: Array<String> = models.toTypedArray()
                    AlertDialog.Builder(this)
                        .setTitle("Modelos reales del servidor")
                        .setItems(items) { _, which ->
                            modelText = items[which]
                            saveSettings(true)
                        }
                        .setNegativeButton(android.R.string.cancel, null)
                        .show()
                }
            }
        }
    }

    private fun localEngineStatus(): String {
        val path: String? = settings.localModelPath()
        if (!LocalLlamaEngine.isSupported())
            return "Motor GGUF local: requiere Android 9 o superior."
        if (path == null || path.isEmpty() || !File(path).isFile)
            return "Motor GGUF local listo; falta importar/descargar un modelo."
        return "Motor GGUF local listo con " + File(path).name
    }

    private fun sendChat() {
        val text = inputText.trim()
        if (text.isEmpty() || busy)
            return
        if (!saveSettings(false))
            return
        var provider: AiProvider = currentProvider()
        if (settings.offlineMode())
            provider = AiProvider.LOCAL_PHONE
        if (provider.cloud && !settings.cloudConsent()) {
            AlertDialog.Builder(this)
                .setTitle("Consentimiento nube")
                .setMessage(
                    "Para usar " + provider.label
                            + " tu mensaje y, si la IA consulta herramientas, "
                            + "contexto de red/dispositivos saldra a ese proveedor. "
                            + "Activa el consentimiento si estas de acuerdo."
                )
                .setPositiveButton("Activar y enviar") { _, _ ->
                    cloudConsentChecked = true
                    settings.setCloudConsent(true)
                    sendChat()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
            return
        }
        inputText = ""
        appendTranscript("Tu", text)
        history.add(AiClient.Message("user", text))
        val chosenProvider: AiProvider = provider
        runBackground(
            "Pensando con " + chosenProvider.label + "..."
        ) { chatLoop(chosenProvider) }
    }

    @Throws(Exception::class)
    private fun chatLoop(provider: AiProvider) {
        val toolNames = StringBuilder()
        for (tool in AiTools.TOOL_NAMES) {
            if (toolNames.isNotEmpty())
                toolNames.append(", ")
            toolNames.append(tool)
        }
        val system = "Eres la IA integrada de cSploit. Responde en espanol. " +
                "Usa herramientas reales cuando necesites datos o acciones. " +
                "Herramientas internas disponibles: " + toolNames + ". " +
                "Si no tienes tool-calling, pide UNA accion por bloque " +
                "```csploit-action {\"tool\":\"query_devices\",\"arguments\":{}}``` " +
                "y espera el resultado antes de responder. Para port_scan usa " +
                "arguments {\"host\":\"192.168.1.1\",\"ports\":\"80,443\"}; " +
                "para fingerprint/discover_services {\"host\":\"192.168.1.1\"}. " +
                "Nunca inventes dispositivos, puertos, vulnerabilidades ni resultados. " +
                "Las herramientas se ejecutan con el permiso elegido por el usuario; " +
                "MITM, root y explotacion requieren confirmacion expresa."
        for (round in 0 until 6) {
            val response: AiClient.Response
            if (provider == AiProvider.LOCAL_PHONE) {
                val text: String = localEngine.chat(
                    settings.localModelPath(),
                    system, history, settings.temperature(),
                    settings.contextTokens()
                )
                val calls: MutableList<AiClient.ToolCall> = ArrayList()
                var index = 0
                for (action in AiActionParser.parse(text)) {
                    calls.add(
                        AiClient.ToolCall(
                            "local_" + index++,
                            action.tool, action.arguments
                        )
                    )
                }
                response = AiClient.Response(
                    AiActionParser.stripActions(text), calls
                )
            } else {
                response = client.chat(
                    provider, settings.baseUrl(provider),
                    settings.model(provider), settings.apiKey(provider),
                    system, history, true, settings.temperature(),
                    settings.contextTokens()
                )
            }
            if (response.text.trim().isNotEmpty()) {
                val shown = response.text.trim()
                runOnUiThread { appendTranscript("IA", shown) }
                history.add(AiClient.Message("assistant", shown))
            }
            if (response.toolCalls!!.isEmpty())
                return
            for (call in response.toolCalls!!) {
                val result: String = executeWithPermission(provider, call)
                history.add(
                    AiClient.Message(
                        "tool", result, call.id,
                        call.name
                    )
                )
                runOnUiThread {
                    appendTranscript(
                        "Herramienta " + call.name, result
                    )
                }
            }
        }
        runOnUiThread {
            appendTranscript(
                "Sistema",
                "Limite de rondas de herramientas alcanzado."
            )
        }
    }

    private fun executeWithPermission(
        provider: AiProvider,
        call: AiClient.ToolCall
    ): String {
        var safeMode = false
        try {
            safeMode = System.getSettings()
                .getBoolean("PREF_SAFE_MODE", false)
        } catch (ignored: Exception) {
        }
        val decision: AiPolicy.Decision = AiPolicy.decide(
            call.name,
            settings.permissionMode(), safeMode,
            settings.autoMarked(call.name)
        )
        if (decision == AiPolicy.Decision.DENY) {
            return "Accion denegada por el permiso elegido: " + call.name
        }
        if (decision == AiPolicy.Decision.ASK && !confirmTool(call)) {
            return "Accion cancelada por el usuario: " + call.name
        }
        return try {
            val result: String = AiTools.execute(
                this, call.name, call.arguments,
                provider.label + "/" + settings.model(provider)
            )
            ActivityLog.record(ActivityLog.Type.MODULE, null, 0)
            result
        } catch (e: Exception) {
            "Error real en " + call.name + ": " + e.message
        }
    }

    private fun confirmTool(call: AiClient.ToolCall): Boolean {
        val latch = CountDownLatch(1)
        val accepted = AtomicBoolean(false)
        runOnUiThread {
            AlertDialog.Builder(this)
                .setTitle("La IA quiere actuar")
                .setMessage(
                    call.name + "\n" + call.arguments.toString()
                            + "\n\nPermitir esta accion?"
                )
                .setPositiveButton("Permitir") { _, _ ->
                    accepted.set(true)
                    latch.countDown()
                }
                .setNegativeButton("Denegar") { _, _ -> latch.countDown() }
                .setOnCancelListener { latch.countDown() }
                .show()
        }
        try {
            latch.await()
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            return false
        }
        return accepted.get()
    }

    private fun importModel() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
        intent.type = "*/*"
        intent.addCategory(Intent.CATEGORY_OPENABLE)
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQUEST_IMPORT_MODEL)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(
        requestCode: Int, resultCode: Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_SPEECH) {
            if (resultCode == RESULT_OK && data != null) {
                val results: ArrayList<String>? =
                    data.getStringArrayListExtra(
                        RecognizerIntent.EXTRA_RESULTS
                    )
                if (results != null && results.isNotEmpty()) {
                    inputText = results[0]
                    updateStatus("Dictado recibido. Revisa y pulsa Enviar.")
                    return
                }
            }
            updateStatus("Dictado no disponible o cancelado.")
            return
        }
        if (requestCode != REQUEST_IMPORT_MODEL
            || resultCode != RESULT_OK || data == null
            || data.data == null
        )
            return
        val uri: Uri = data.data!!
        downloadCancelled = false
        runBackground("Importando modelo GGUF...", {
            var name: String? = queryDisplayName(uri)
            if (name == null || name.isEmpty())
                name = "modelo.gguf"
            if (!name.lowercase(Locale.ROOT).endsWith(".gguf"))
                throw IllegalArgumentException(
                    "El archivo no parece GGUF: " + name
                )
            val dir: File = modelsDir()
            val target = File(dir, name)
            contentResolver.openInputStream(uri).use { input ->
                FileOutputStream(target).use { out ->
                    if (input == null)
                        throw IllegalStateException(
                            "No se pudo abrir el archivo"
                        )
                    copy(input, out, -1, null)
                }
            }
            integrateLocalModel(
                target, target.name,
                "Importado desde archivo."
            )
        }, false)
    }

    /** Descarga manual desde la URL pegada por el usuario. */
    private fun downloadModel() {
        val url = downloadUrlText.trim()
        if (!url.startsWith("https://") && !url.startsWith("http://")) {
            updateStatus("Pega una URL directa de descarga GGUF.")
            return
        }
        val expectedSha = downloadShaText.trim()
            .lowercase(Locale.ROOT)
        var name = url.substring(url.lastIndexOf('/') + 1)
        val query = name.indexOf('?')
        if (query >= 0)
            name = name.substring(0, query)
        if (name.isEmpty() || !name.lowercase(Locale.ROOT)
                .endsWith(".gguf")
        )
            name = "modelo-descargado.gguf"
        startDownload(url, name, expectedSha, -1L, name)
    }

    /**
     * Descarga dentro de la app con progreso, verifica tamano y
     * SHA-256 si estan disponibles (en el catalogo siempre) y la
     * cabecera GGUF, y deja el modelo integrado como proveedor
     * local usable con las herramientas y permisos existentes.
     */
    private fun startDownload(
        url: String?, fileName: String?,
        expectedSha: String?, expectedSize: Long,
        displayName: String
    ) {
        if (busy) {
            updateStatus("Espera a que termine la tarea actual o pulsa Cancelar.")
            return
        }
        downloadCancelled = false
        activeDownloadName = displayName
        showDownloadProgress(0, "Descargando " + displayName + "...")
        runBackground("Descargando " + displayName + "...", {
            try {
                val target = File(modelsDir(), fileName!!)
                // Ya descargado y verificado: integrar sin re-descargar.
                if (target.isFile && expectedSize > 0
                    && target.length() == expectedSize
                    && (expectedSha == null || expectedSha.isEmpty()
                            || expectedSha == sha256Of(target))
                ) {
                    integrateLocalModel(
                        target, displayName,
                        "Ya estaba descargado y verificado (SHA-256 OK)."
                    )
                    return@runBackground
                }
                if (expectedSize > 0) {
                    val free = modelsDir().usableSpace
                    if (free > 0 && free < expectedSize + 64L * 1024L * 1024L)
                        throw IllegalStateException(
                            "Espacio insuficiente: quedan "
                                    + AiModelCatalog.formatSize(free)
                                    + " y el modelo ocupa "
                                    + AiModelCatalog.formatSize(expectedSize)
                        )
                }
                val partial = File(modelsDir(), fileName + ".part")
                val connection = URL(url).openConnection()
                        as HttpURLConnection
                connection.connectTimeout = 20000
                connection.readTimeout = 120000
                connection.instanceFollowRedirects = true
                connection.setRequestProperty("User-Agent", "cSploit-Next")
                val code = connection.responseCode
                if (code < 200 || code >= 300)
                    throw IllegalStateException("Descarga HTTP " + code)
                var total = connection.contentLengthLong
                if (total <= 0)
                    total = expectedSize
                val digest: MessageDigest =
                    MessageDigest.getInstance("SHA-256")
                var downloaded = 0L
                try {
                    connection.inputStream.use { input ->
                        FileOutputStream(partial).use { out ->
                            downloaded = copy(
                                input, out, total, digest
                            ) { done, size ->
                                val percent = if (size > 0)
                                    Math.min(
                                        100L, done * 100L / size
                                    ).toInt()
                                else
                                    0
                                runOnUiThread {
                                    showDownloadProgress(
                                        percent,
                                        "Descargando " + displayName + ": "
                                                + percent + "% ("
                                                + AiModelCatalog.formatSize(done)
                                                + " / "
                                                + AiModelCatalog.formatSize(size)
                                                + ")"
                                    )
                                }
                            }
                        }
                    }
                } catch (e: Exception) {
                    partial.delete()
                    throw e
                }
                if (downloadCancelled) {
                    partial.delete()
                    throw IllegalStateException("Descarga cancelada")
                }
                if (expectedSize > 0 && downloaded != expectedSize) {
                    partial.delete()
                    throw IllegalStateException(
                        "Tamano no coincide: descargados "
                                + downloaded + " de " + expectedSize
                                + " bytes; modelo descartado."
                    )
                }
                val sha = hex(digest.digest())
                if (expectedSha != null && expectedSha.isNotEmpty()
                    && !expectedSha.equals(sha, ignoreCase = true)
                ) {
                    partial.delete()
                    throw IllegalStateException(
                        "SHA-256 no coincide. Calculado: " + sha
                                + "; modelo descartado."
                    )
                }
                if (!hasGgufMagic(partial)) {
                    partial.delete()
                    throw IllegalStateException(
                        "El archivo descargado no es GGUF "
                                + "(sin cabecera GGUF); descartado."
                    )
                }
                if (target.exists())
                    target.delete()
                if (!partial.renameTo(target))
                    throw IllegalStateException(
                        "No se pudo guardar el modelo"
                    )
                integrateLocalModel(
                    target, displayName,
                    "Descargado y verificado. SHA-256 " + sha
                )
            } finally {
                activeDownloadName = null
                runOnUiThread { hideDownloadProgress() }
            }
        }, false)
    }

    /** Deja el GGUF como modelo local activo y proveedor seleccionado. */
    private fun integrateLocalModel(
        target: File, displayName: String,
        detail: String
    ) {
        settings.setLocalModelPath(target.absolutePath)
        settings.setProvider(AiProvider.LOCAL_PHONE)
        runOnUiThread {
            providerIndex = AiProvider.LOCAL_PHONE.ordinal
            setupDownloads()
            refreshLocalModelInfo()
            updateStatus(
                "Modelo local integrado: " + displayName + ". "
                        + detail
            )
            appendTranscript(
                "Sistema", "Modelo local integrado: "
                        + displayName + " (" + target.name + ", "
                        + AiModelCatalog.formatSize(target.length())
                        + "). Ya puedes preguntarle abajo; usara las "
                        + "herramientas internas segun el permiso elegido "
                        + "(solo consultar / preguntar / marcadas)."
            )
        }
    }

    private fun showDownloadProgress(percent: Int, text: String) {
        downloadProgressVisible = true
        downloadProgressValue = percent
        downloadProgressTextValue = text
        updateStatus(text)
    }

    private fun hideDownloadProgress() {
        downloadProgressVisible = false
    }

    @Throws(Exception::class)
    private fun sha256Of(file: File): String {
        val digest: MessageDigest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(128 * 1024)
            var read: Int
            while (input.read(buffer).also { read = it } != -1)
                digest.update(buffer, 0, read)
        }
        return hex(digest.digest())
    }

    private fun hasGgufMagic(file: File): Boolean {
        return try {
            FileInputStream(file).use { input ->
                val magic = ByteArray(4)
                input.read(magic) == 4
                        && magic[0] == 'G'.code.toByte()
                        && magic[1] == 'G'.code.toByte()
                        && magic[2] == 'U'.code.toByte()
                        && magic[3] == 'F'.code.toByte()
            }
        } catch (e: Exception) {
            false
        }
    }

    private fun interface CopyProgress {
        fun onProgress(done: Long, total: Long)
    }

    @Throws(Exception::class)
    private fun copy(
        input: InputStream, out: OutputStream, total: Long,
        digest: MessageDigest?
    ): Long {
        return copy(input, out, total, digest, null)
    }

    @Throws(Exception::class)
    private fun copy(
        input: InputStream, out: OutputStream, total: Long,
        digest: MessageDigest?, progress: CopyProgress?
    ): Long {
        val buffer = ByteArray(128 * 1024)
        var done = 0L
        var lastPercent = -1
        var read: Int
        while (input.read(buffer).also { read = it } != -1) {
            if (downloadCancelled)
                throw IllegalStateException("Descarga cancelada")
            out.write(buffer, 0, read)
            digest?.update(buffer, 0, read)
            done += read
            if (progress != null && total > 0) {
                val percent = (done * 100L / total).toInt()
                if (percent != lastPercent) {
                    lastPercent = percent
                    progress.onProgress(done, total)
                }
            }
        }
        return done
    }

    private fun modelsDir(): File {
        val dir = File(filesDir, "ai-models")
        if (!dir.exists())
            dir.mkdirs()
        return dir
    }

    private fun refreshLocalModelInfo() {
        val path: String? = settings.localModelPath()
        val file: File? = if (path == null) null else File(path)
        if (file == null || !file.isFile) {
            localModelInfoText = localEngineStatus() +
                    "\nModelos en " + modelsDir().absolutePath
        } else {
            val ram = AiModelCatalog.estimatedRamBytes(file.length())
            localModelInfoText = file.name + "\n" +
                    formatBytes(file.length()) + " - RAM estimada " +
                    formatBytes(ram) +
                    " - ARM64/Android 9+ para inferencia"
        }
        val files: Array<File>? = modelsDir().listFiles { _, name ->
            name.lowercase(Locale.ROOT).endsWith(".gguf")
        }
        val count = files?.size ?: 0
        var used = 0L
        if (files != null)
            for (model in files)
                used += model.length()
        val free = modelsDir().usableSpace
        statModelsText = count.toString()
        statStorageText = formatBytes(used) + " / " +
                formatBytes(free) + " libre"
        statCpuText = Runtime.getRuntime().availableProcessors()
            .toString() + " núcleos · GGUF"
        val provider: AiProvider = if (settings.offlineMode())
            AiProvider.LOCAL_PHONE else settings.provider()
        if (provider == AiProvider.LOCAL_PHONE) {
            assistantDetailText = if (file != null && file.isFile)
                file.name + " · " + count +
                        " modelo(s) descargado(s)"
            else
                "Sin modelo local · " + count +
                        " descargado(s). Elige uno abajo."
        } else {
            assistantDetailText = provider.label + " · " +
                    settings.model(provider)
        }
        assistantStateText = if (file != null && file.isFile
            || provider != AiProvider.LOCAL_PHONE
        )
            "● Activo" else "● Sin modelo"
    }

    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024L * 1024L)
            return (bytes / 1024L).toString() + " KB"
        if (bytes < 1024L * 1024L * 1024L)
            return String.format(
                Locale.ROOT, "%.1f MB",
                bytes / (1024.0 * 1024.0)
            )
        return String.format(
            Locale.ROOT, "%.2f GB",
            bytes / (1024.0 * 1024.0 * 1024.0)
        )
    }

    private fun queryDisplayName(uri: Uri): String? {
        var cursor: Cursor? = null
        try {
            cursor = contentResolver.query(uri, null, null, null, null)
            if (cursor != null && cursor.moveToFirst()) {
                val index =
                    cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0)
                    return cursor.getString(index)
            }
        } catch (ignored: Exception) {
        } finally {
            cursor?.close()
        }
        return null
    }

    /**
     * Boton "Paginas de descarga y plataformas": despliega/oculta
     * la lista de paginas (Hugging Face, Ollama, etc.).
     */
    private fun toggleCatalog() {
        catalogVisible = !catalogVisible
    }

    private fun setupCatalog() {
        catalogVisible = false
    }

    /**
     * Modelos disponibles diseño 04: filas con letra, nombre,
     * parámetros/Q/tamaño y botón Descargar/Cargar/Cargado.
     * Al tocar fila o botón: Descargar / Cancelar descarga,
     * y cargar si ya está descargado. Sin botón general.
     */
    private fun setupDownloads() {
        // La lista Compose se redibuja con datos reales del
        // catálogo y del disco al cambiar este contador.
        downloadsTick++
    }

    /** Opciones al pulsar un modelo: descargar/cargar o cancelar. */
    private fun showModelDownloadOptions(
        model: AiModelCatalog.DownloadableModel
    ) {
        val active: String? = activeDownloadName
        val downloaded = File(modelsDir(), model.fileName!!)
        val isDownloaded = downloaded.isFile &&
                downloaded.length() == model.sizeBytes
        val message = model.label() + "\n" + model.note +
                " RAM estimada " +
                AiModelCatalog.formatSize(
                    AiModelCatalog.estimatedRamBytes(model.sizeBytes)
                ) +
                ".\n\n" +
                (if (isDownloaded)
                    "Ya está descargado dentro de la app. " +
                            "Puedes cargarlo como modelo local " +
                            "sin volver a descargarlo."
                else
                    "Se descargará dentro de la app, se " +
                            "verificará el SHA-256 y quedará " +
                            "integrado como modelo local.") +
                (if (active == null) ""
                else "\n\nDescarga en curso: " + active + ".")
        AlertDialog.Builder(this)
            .setTitle(model.name)
            .setMessage(message)
            .setPositiveButton(
                if (isDownloaded) "Cargar" else "Descargar"
            ) { _, _ ->
                if (isDownloaded)
                    integrateLocalModel(
                        downloaded, model.name,
                        "Cargado desde Descargas, sin " +
                                "volver a descargar."
                    )
                else
                    startDownload(
                        model.url, model.fileName,
                        model.sha256, model.sizeBytes,
                        model.name
                    )
            }
            .setNegativeButton("Cancelar descarga") { _, _ ->
                if (activeDownloadName == null) {
                    updateStatus("No hay ninguna descarga en curso.")
                } else {
                    downloadCancelled = true
                    updateStatus(
                        "Cancelando descarga de " +
                                activeDownloadName + "..."
                    )
                }
            }
            .show()
    }

    private fun interface BackgroundTask {
        @Throws(Exception::class)
        fun run()
    }

    private fun runBackground(status: String, task: BackgroundTask) {
        runBackground(status, task, true)
    }

    private fun runBackground(
        status: String, task: BackgroundTask,
        announceReady: Boolean
    ) {
        if (busy)
            return
        busy = true
        updateStatus(status)
        Thread({
            try {
                task.run()
                if (announceReady)
                    runOnUiThread { updateStatus("Listo.") }
            } catch (e: Exception) {
                val message = e.message ?: e.toString()
                runOnUiThread {
                    updateStatus("Error: " + message)
                    appendTranscript("Error", message)
                }
            } finally {
                busy = false
            }
        }, "csploit-ai").start()
    }

    private fun appendTranscript(who: String, text: String) {
        val current = transcriptText
        transcriptText = if (current.isEmpty())
            who + ": " + text
        else
            current + "\n\n" + who + ": " + text
    }

    private fun updateStatus(status: String) {
        statusText = getString(R.string.ui_ai_status) + ": " + status
    }

    private fun hex(bytes: ByteArray): String {
        val builder = StringBuilder()
        for (value in bytes)
            builder.append(String.format(Locale.ROOT, "%02x", value))
        return builder.toString()
    }

    override fun onResume() {
        super.onResume()
        setupDownloads()
        refreshLocalModelInfo()
    }

    override fun onDestroy() {
        client.cancel()
        localEngine.close()
        super.onDestroy()
    }


    // ------------------------------------------------------------------
    // Compose puro (diseño 04)
    // ------------------------------------------------------------------

    @Composable
    private fun AiScreen() {
        val phosphor = Color(0xFF39FF6A)
        val pale = Color(0xFFB9D8C0)
        val scroll = rememberScrollState()
        val scope = rememberCoroutineScope()
        var providerCardY by remember { mutableIntStateOf(0) }
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = Color(0xFF020604)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(scroll)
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
                                .clickable { finish() }
                                .padding(8.dp)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                stringResource(R.string.ui_ai_title),
                                color = Color.White,
                                fontSize = 20.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                stringResource(R.string.ui_ai_subtitle),
                                color = pale,
                                fontSize = 13.sp
                            )
                        }
                        Image(
                            painter = painterResource(
                                R.drawable.ic_hex_settings
                            ),
                            contentDescription = "Ajustes de IA",
                            modifier = Modifier
                                .size(44.dp)
                                .clickable {
                                    scope.launch {
                                        scroll.animateScrollTo(
                                            providerCardY
                                        )
                                    }
                                }
                                .padding(8.dp)
                        )
                    }

                    // Asistente local
                    AiCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(58.dp)
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(Color(0xFF0B3316))
                                    .padding(11.dp)
                            ) {
                                Image(
                                    painter = painterResource(
                                        R.drawable.ic_hex_ai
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
                                    "Asistente local",
                                    color = Color.White,
                                    fontSize = 19.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    assistantDetailText,
                                    color = pale,
                                    fontSize = 14.sp,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    assistantStateText,
                                    color = phosphor,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier
                                        .padding(top = 6.dp)
                                        .clip(RoundedCornerShape(50))
                                        .background(Color(0xFF0B3316))
                                        .padding(
                                            horizontal = 11.dp,
                                            vertical = 4.dp
                                        )
                                )
                            }
                        }
                        Text(
                            "▁▂▅▃▇▅▂▆▃▅▇▂▅▃▆▅▂▇▅▃",
                            color = phosphor,
                            fontSize = 16.sp,
                            modifier = Modifier.padding(top = 8.dp)
                        )
                    }

                    // Estadísticas reales
                    Row(modifier = Modifier.fillMaxWidth()) {
                        AiStat(statModelsText, "Modelos", pale)
                        AiStat(statStorageText, "Almacenamiento", pale)
                        AiStat(statCpuText, "Acelerado", pale)
                    }

                    if (statusText.isNotEmpty())
                        Text(statusText, color = pale, fontSize = 13.sp)

                    // Modelos disponibles
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "Modelos disponibles",
                            color = Color.White,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            if (showAllModels) "Ver menos ‹"
                            else "Ver todos ›",
                            color = phosphor,
                            fontSize = 14.sp,
                            modifier = Modifier.clickable {
                                showAllModels = !showAllModels
                                setupDownloads()
                            }
                        )
                    }
                    Text(
                        stringResource(R.string.ui_ai_downloads_note),
                        color = pale,
                        fontSize = 13.sp
                    )
                    if (downloadProgressVisible) {
                        LinearProgressIndicator(
                            progress = { downloadProgressValue / 100f },
                            color = phosphor,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text(
                            downloadProgressTextValue,
                            color = pale,
                            fontSize = 13.sp
                        )
                    }
                    @Suppress("UNUSED_EXPRESSION")
                    downloadsTick
                    val count = if (showAllModels)
                        AiModelCatalog.DOWNLOADS.size
                    else
                        Math.min(4, AiModelCatalog.DOWNLOADS.size)
                    val activePath: String? = settings.localModelPath()
                    for (i in 0 until count) {
                        val model = AiModelCatalog.DOWNLOADS[i]
                        val downloaded = File(modelsDir(), model.fileName!!)
                        val isDownloaded = downloaded.isFile &&
                            downloaded.length() == model.sizeBytes
                        val isActive = isDownloaded &&
                            activePath != null &&
                            activePath == downloaded.absolutePath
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
                                    showModelDownloadOptions(model)
                                }
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(48.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(Color(0xFF0B3316)),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    model.name.substring(0, 1),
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
                                    model.name,
                                    color = Color.White,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    model.label() + " · RAM " +
                                        AiModelCatalog.formatSize(
                                            AiModelCatalog
                                                .estimatedRamBytes(
                                                    model.sizeBytes
                                                )
                                        ),
                                    color = pale,
                                    fontSize = 13.sp
                                )
                            }
                            if (isActive)
                                Button(onClick = {
                                    showModelDownloadOptions(model)
                                }) { Text("Cargado") }
                            else
                                OutlinedButton(onClick = {
                                    showModelDownloadOptions(model)
                                }) {
                                    Text(
                                        if (isDownloaded) "Cargar"
                                        else "Descargar"
                                    )
                                }
                        }
                    }

                    // Ajustes de IA
                    Text(
                        "Ajustes de IA",
                        color = Color.White,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold
                    )
                    AiCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                "Temperatura",
                                color = Color.White,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                String.format(
                                    Locale.ROOT, "%.1f",
                                    temperatureValueFloat
                                ),
                                color = phosphor
                            )
                        }
                        Slider(
                            value = temperatureValueFloat,
                            onValueChange = { onTemperatureChanged(it) },
                            onValueChangeFinished = {
                                onTemperatureFinished()
                            },
                            valueRange = 0f..1f
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onContextRowClick() }
                                .padding(vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                "Contexto",
                                color = Color.White,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                contextValueText + " ›",
                                color = phosphor
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "Modo sin conexión",
                                    color = Color.White
                                )
                                Text(
                                    "Obligatorio",
                                    color = pale,
                                    fontSize = 13.sp
                                )
                            }
                            Switch(
                                checked = offlineChecked,
                                onCheckedChange = { onOfflineChanged(it) }
                            )
                        }
                    }

                    // Conversación
                    if (transcriptText.isNotEmpty())
                        AiCard {
                            SelectionContainer {
                                Text(
                                    transcriptText,
                                    color = Color.White,
                                    fontSize = 14.sp,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(max = 320.dp)
                                        .verticalScroll(
                                            rememberScrollState()
                                        )
                                )
                            }
                        }

                    // Proveedor y modelos locales
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .onGloballyPositioned {
                                providerCardY =
                                    it.positionInParent().y.toInt()
                            }
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .background(Color(0xFF07110A))
                                .border(
                                    1.dp, Color(0xFF1E4D2A),
                                    RoundedCornerShape(16.dp)
                                )
                                .padding(14.dp),
                            verticalArrangement =
                                Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                stringResource(R.string.ui_ai_provider),
                                color = Color.White,
                                fontWeight = FontWeight.Bold
                            )
                            Box(modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(
                                    onClick = { providerExpanded = true },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        AiProvider.values()[providerIndex]
                                            .label
                                    )
                                }
                                DropdownMenu(
                                    expanded = providerExpanded,
                                    onDismissRequest = {
                                        providerExpanded = false
                                    }
                                ) {
                                    for (i in AiProvider.values().indices) {
                                        DropdownMenuItem(
                                            text = {
                                                Text(
                                                    AiProvider.values()[i]
                                                        .label
                                                )
                                            },
                                            onClick = {
                                                providerExpanded = false
                                                onProviderSelected(i)
                                            }
                                        )
                                    }
                                }
                            }
                            OutlinedTextField(
                                value = baseUrlText,
                                onValueChange = { baseUrlText = it },
                                enabled = baseUrlEnabled,
                                label = {
                                    Text(
                                        stringResource(
                                            R.string.ui_ai_base_url
                                        )
                                    )
                                },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = modelText,
                                onValueChange = { modelText = it },
                                enabled = modelEnabled,
                                label = {
                                    Text(
                                        stringResource(R.string.ui_ai_model)
                                    )
                                },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = apiKeyText,
                                onValueChange = { apiKeyText = it },
                                enabled = apiKeyEnabled,
                                label = {
                                    Text(
                                        stringResource(
                                            R.string.ui_ai_api_key
                                        )
                                    )
                                },
                                singleLine = true,
                                visualTransformation = if (keyVisible)
                                    VisualTransformation.None
                                else
                                    PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth()
                            )
                            Text(
                                stringResource(R.string.ui_ai_free_note),
                                color = pale,
                                fontSize = 13.sp
                            )
                            Row(
                                horizontalArrangement =
                                    Arrangement.spacedBy(8.dp)
                            ) {
                                Button(
                                    onClick = { saveSettings(true) },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        stringResource(R.string.ui_ai_save)
                                    )
                                }
                                OutlinedButton(
                                    onClick = { testConnection() },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        stringResource(R.string.ui_ai_test)
                                    )
                                }
                            }
                            Row(
                                horizontalArrangement =
                                    Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedButton(
                                    onClick = { listModels() },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        stringResource(
                                            R.string.ui_ai_list_models
                                        )
                                    )
                                }
                                OutlinedButton(
                                    onClick = { toggleKey() },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        stringResource(
                                            R.string.ui_ai_show_key
                                        )
                                    )
                                }
                                OutlinedButton(
                                    onClick = { onDeleteKey() },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(
                                        stringResource(
                                            R.string.ui_ai_delete_key
                                        )
                                    )
                                }
                            }
                            Text(
                                stringResource(
                                    R.string.ui_ai_permission
                                ),
                                color = Color.White,
                                fontWeight = FontWeight.Bold
                            )
                            Box(modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(
                                    onClick = {
                                        permissionExpanded = true
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(permissionModes[permissionIndex])
                                }
                                DropdownMenu(
                                    expanded = permissionExpanded,
                                    onDismissRequest = {
                                        permissionExpanded = false
                                    }
                                ) {
                                    for (i in permissionModes.indices) {
                                        DropdownMenuItem(
                                            text = {
                                                Text(permissionModes[i])
                                            },
                                            onClick = {
                                                permissionExpanded = false
                                                onPermissionSelected(i)
                                            }
                                        )
                                    }
                                }
                            }
                            Row(
                                verticalAlignment =
                                    Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = cloudConsentChecked,
                                    onCheckedChange = {
                                        onCloudConsentChanged(it)
                                    }
                                )
                                Text(
                                    stringResource(
                                        R.string.ui_ai_cloud_consent
                                    ),
                                    color = pale,
                                    fontSize = 13.sp,
                                    modifier = Modifier
                                        .weight(1f)
                                        .clickable {
                                            onCloudConsentChanged(
                                                !cloudConsentChecked
                                            )
                                        }
                                )
                            }
                            Text(
                                stringResource(
                                    R.string.ui_ai_local_models
                                ),
                                color = Color.White,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                localModelInfoText,
                                color = pale,
                                fontSize = 13.sp
                            )
                            OutlinedButton(
                                onClick = { importModel() },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    stringResource(
                                        R.string.ui_ai_import_model
                                    )
                                )
                            }
                            OutlinedTextField(
                                value = downloadUrlText,
                                onValueChange = { downloadUrlText = it },
                                label = {
                                    Text(
                                        stringResource(
                                            R.string.ui_ai_download_url
                                        )
                                    )
                                },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Uri
                                ),
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = downloadShaText,
                                onValueChange = { downloadShaText = it },
                                label = { Text("SHA-256 (opcional)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedButton(
                                onClick = { downloadModel() },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    stringResource(
                                        R.string.ui_ai_download_from_url
                                    )
                                )
                            }
                            OutlinedButton(
                                onClick = { toggleCatalog() },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    stringResource(R.string.ui_ai_catalog) +
                                        if (catalogVisible) " ▲" else " ▼"
                                )
                            }
                            if (catalogVisible) {
                                for (entry in AiModelCatalog.ENTRIES) {
                                    OutlinedButton(
                                        onClick = {
                                            try {
                                                startActivity(
                                                    Intent(
                                                        Intent.ACTION_VIEW,
                                                        Uri.parse(entry.url)
                                                    )
                                                )
                                            } catch (e: Exception) {
                                                Toast.makeText(
                                                    this@AiActivity,
                                                    entry.url,
                                                    Toast.LENGTH_LONG
                                                ).show()
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text(
                                            entry.name + " - " + entry.note
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // Entrada de chat
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = inputText,
                            onValueChange = { inputText = it },
                            placeholder = {
                                Text(
                                    stringResource(
                                        R.string.ui_ai_chat_hint
                                    )
                                )
                            },
                            keyboardOptions = KeyboardOptions(
                                imeAction = ImeAction.Send
                            ),
                            keyboardActions = KeyboardActions(
                                onSend = { sendChat() }
                            ),
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            "🎙",
                            fontSize = 22.sp,
                            modifier = Modifier
                                .clickable { onMicClick() }
                                .padding(8.dp)
                        )
                        Text(
                            "↑",
                            color = phosphor,
                            fontSize = 26.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(Color(0xFF0B3316))
                                .clickable { sendChat() }
                                .padding(
                                    horizontal = 14.dp, vertical = 8.dp
                                )
                        )
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { onCancel() },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(stringResource(R.string.ui_ai_cancel))
                        }
                        Button(
                            onClick = { sendChat() },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(stringResource(R.string.ui_ai_send))
                        }
                    }
                }
                AiBottomNav(phosphor, pale)
            }
        }
    }

    @Composable
    private fun AiCard(content: @Composable () -> Unit) {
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

    @Composable
    private fun androidx.compose.foundation.layout.RowScope.AiStat(
        value: String,
        label: String,
        pale: Color
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                value,
                color = Color.White,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(label, color = pale, fontSize = 13.sp)
        }
    }

    /** Barra inferior del diseño, cableada a pantallas reales. */
    @Composable
    private fun AiBottomNav(phosphor: Color, pale: Color) {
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
                AiBottomNavItem(
                    R.drawable.ic_ui_home, R.string.ui_devices,
                    false, phosphor, pale
                ) { navigateAiBottom(BottomNav.DEVICES) }
                AiBottomNavItem(
                    R.drawable.ic_ui_globe, R.string.ui_network,
                    false, phosphor, pale
                ) { navigateAiBottom(BottomNav.NETWORK) }
                Spacer(modifier = Modifier.weight(1f))
                AiBottomNavItem(
                    R.drawable.ic_ui_tools, R.string.ui_tools,
                    true, phosphor, pale
                ) { }
                AiBottomNavItem(
                    R.drawable.ic_ui_settings,
                    R.string.ui_settings_short,
                    false, phosphor, pale
                ) { navigateAiBottom(BottomNav.SETTINGS) }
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
                        org.csploit.android.core.AppLog.button(
                            "Barra inferior: escaneo central"
                        )
                        val intent = Intent(
                            this@AiActivity, MainActivity::class.java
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
    private fun androidx.compose.foundation.layout.RowScope.AiBottomNavItem(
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

    private fun navigateAiBottom(index: Int) {
        val names = arrayOf(
            "Dispositivos", "Red", "Herramientas", "Ajustes"
        )
        org.csploit.android.core.AppLog.navigation(
            "Barra inferior → " + names[index]
        )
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
        const val EXTRA_TOOL_NAME: String = "ai_tool_name"
        const val EXTRA_TOOL_PROMPT: String = "ai_tool_prompt"
        const val EXTRA_AUTO_SEND: String = "ai_auto_send"

        private const val REQUEST_IMPORT_MODEL: Int = 7101
        private const val REQUEST_SPEECH: Int = 7102
    }
}
