package org.csploit.android

import android.content.Intent
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.speech.RecognizerIntent
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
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

    private lateinit var providerSpinner: Spinner
    private lateinit var permissionSpinner: Spinner
    private lateinit var baseUrlInput: EditText
    private lateinit var modelInput: EditText
    private lateinit var apiKeyInput: EditText
    private lateinit var cloudConsent: CheckBox
    private lateinit var statusView: TextView
    private lateinit var transcriptView: TextView
    private lateinit var localModelInfo: TextView
    private lateinit var inputView: EditText
    private lateinit var downloadUrlInput: EditText
    private lateinit var downloadShaInput: EditText
    private lateinit var catalogToggle: Button
    private lateinit var catalogLayout: LinearLayout
    private lateinit var downloadProgress: ProgressBar
    private lateinit var downloadProgressText: TextView
    private var keyVisible: Boolean = false
    private lateinit var assistantDetail: TextView
    private lateinit var assistantState: TextView
    private lateinit var statModels: TextView
    private lateinit var statStorage: TextView
    private lateinit var statCpu: TextView
    private lateinit var temperatureBar: SeekBar
    private lateinit var temperatureValue: TextView
    private lateinit var contextValue: TextView
    private lateinit var offlineSwitch: Switch
    private var showAllModels: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setTheme(R.style.DarkTheme)
        setContentView(R.layout.ai_tools)
        settings = AiSettings(this)
        bindViews()
        BottomNav.setup(
            this, findViewById(R.id.aiRoot),
            BottomNav.TOOLS, null
        )
        setupDesign04()
        setupProviderSpinner()
        setupPermissionSpinner()
        setupCatalog()
        setupDownloads()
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
        inputView.setText(prompt)
        inputView.setSelection(inputView.text.length)
        if (intent.getBooleanExtra(EXTRA_AUTO_SEND, false))
            inputView.post { sendChat() }
    }

    private fun bindViews() {
        providerSpinner = findViewById(R.id.aiProvider)
        permissionSpinner = findViewById(R.id.aiPermission)
        baseUrlInput = findViewById(R.id.aiBaseUrl)
        modelInput = findViewById(R.id.aiModel)
        apiKeyInput = findViewById(R.id.aiApiKey)
        cloudConsent = findViewById(R.id.aiCloudConsent)
        statusView = findViewById(R.id.aiStatus)
        transcriptView = findViewById(R.id.aiTranscript)
        localModelInfo = findViewById(R.id.aiLocalModelInfo)
        inputView = findViewById(R.id.aiInput)
        downloadUrlInput = findViewById(R.id.aiDownloadUrl)
        downloadShaInput = findViewById(R.id.aiDownloadSha)
        catalogToggle = findViewById(R.id.aiCatalogToggle)
        catalogLayout = findViewById(R.id.aiCatalog)
        downloadProgress = findViewById(R.id.aiDownloadProgress)
        downloadProgressText = findViewById(R.id.aiDownloadProgressText)
        assistantDetail = findViewById(R.id.aiAssistantDetail)
        assistantState = findViewById(R.id.aiAssistantState)
        statModels = findViewById(R.id.aiStatModels)
        statStorage = findViewById(R.id.aiStatStorage)
        statCpu = findViewById(R.id.aiStatCpu)
        temperatureBar = findViewById(R.id.aiTemperature)
        temperatureValue = findViewById(R.id.aiTemperatureValue)
        contextValue = findViewById(R.id.aiContextValue)
        offlineSwitch = findViewById(R.id.aiOfflineSwitch)

        findViewById<View>(R.id.aiBack).setOnClickListener { finish() }
        findViewById<View>(R.id.aiSave)
            .setOnClickListener { saveSettings(true) }
        findViewById<View>(R.id.aiTest)
            .setOnClickListener { testConnection() }
        findViewById<View>(R.id.aiListModels)
            .setOnClickListener { listModels() }
        findViewById<View>(R.id.aiShowKey)
            .setOnClickListener { toggleKey() }
        findViewById<View>(R.id.aiDeleteKey).setOnClickListener {
            settings.clearApiKey(currentProvider())
            apiKeyInput.setText("")
            updateStatus("Clave borrada para " + currentProvider().label)
        }
        findViewById<View>(R.id.aiSend).setOnClickListener { sendChat() }
        findViewById<View>(R.id.aiCancel).setOnClickListener {
            client.cancel()
            downloadCancelled = true
            updateStatus("Cancelando...")
        }
        findViewById<View>(R.id.aiImportModel)
            .setOnClickListener { importModel() }
        findViewById<View>(R.id.aiDownload)
            .setOnClickListener { downloadModel() }
        catalogToggle.setOnClickListener { toggleCatalog() }
        updateCatalogToggleLabel()
        inputView.setOnEditorActionListener { _, actionId, _ ->
            if (actionId
                == android.view.inputmethod.EditorInfo.IME_ACTION_SEND
            ) {
                sendChat()
                true
            } else {
                false
            }
        }
        cloudConsent.isChecked = settings.cloudConsent()
        cloudConsent.setOnCheckedChangeListener { _, checked ->
            settings.setCloudConsent(checked)
            if (checked)
                previewCloudData()
        }
    }

    /** Diseño 04: ajustes, micrófono, enviar y Ver todos reales. */
    private fun setupDesign04() {
        findViewById<View>(R.id.aiSettingsButton).setOnClickListener {
            val card: View = findViewById(R.id.aiProviderCard)
            val scroll: ScrollView = findViewById(R.id.aiScroll)
            scroll.post { scroll.smoothScrollTo(0, card.top) }
        }
        findViewById<View>(R.id.aiModelsVerTodos).setOnClickListener { v ->
            showAllModels = !showAllModels
            (v as TextView).text = if (showAllModels)
                "Ver menos ‹" else "Ver todos ›"
            setupDownloads()
        }
        temperatureBar.progress =
            Math.round(settings.temperature() * 100f)
        temperatureValue.text = String.format(
            Locale.ROOT, "%.1f",
            settings.temperature()
        )
        temperatureBar.setOnSeekBarChangeListener(
            object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(
                    seekBar: SeekBar,
                    progress: Int,
                    fromUser: Boolean
                ) {
                    val value = progress / 100f
                    settings.setTemperature(value)
                    temperatureValue.text = String.format(
                        Locale.ROOT, "%.1f", value
                    )
                }

                override fun onStartTrackingTouch(seekBar: SeekBar) {
                }

                override fun onStopTrackingTouch(seekBar: SeekBar) {
                    updateStatus(
                        "Temperatura guardada: "
                                + temperatureValue.text
                    )
                }
            }
        )
        contextValue.text = settings.contextTokens().toString() + " tokens"
        findViewById<View>(R.id.aiContextRow).setOnClickListener {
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
                    contextValue.text = labels[which]
                    updateStatus(
                        "Contexto guardado: "
                                + labels[which]
                    )
                    dialog.dismiss()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
        }
        offlineSwitch.isChecked = settings.offlineMode()
        offlineSwitch.setOnCheckedChangeListener { _, checked ->
            settings.setOfflineMode(checked)
            if (checked) {
                settings.setProvider(AiProvider.LOCAL_PHONE)
                providerSpinner.setSelection(
                    AiProvider.LOCAL_PHONE.ordinal
                )
                loadProviderFields(AiProvider.LOCAL_PHONE)
                updateStatus(
                    "Modo sin conexión obligatorio activado: "
                            + "solo GGUF local, nada sale del teléfono."
                )
            } else {
                updateStatus(
                    "Modo sin conexión desactivado: ya puedes "
                            + "elegir API o servidor LAN."
                )
            }
            refreshLocalModelInfo()
        }
        findViewById<View>(R.id.aiSendUp).setOnClickListener { sendChat() }
        findViewById<View>(R.id.aiMic).setOnClickListener {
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
                    "Reconocimiento de voz no disponible en "
                            + "este teléfono: " + e.message
                )
                Toast.makeText(
                    this,
                    "Reconocimiento de voz no disponible",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun dp(value: Int): Int {
        return Math.round(
            value * resources
                .displayMetrics.density
        )
    }

    private fun setupProviderSpinner() {
        val labels: MutableList<String> = ArrayList()
        for (provider in AiProvider.values())
            labels.add(provider.label)
        providerSpinner.adapter = ArrayAdapter<String>(
            this,
            android.R.layout.simple_spinner_dropdown_item, labels
        )
        providerSpinner.setSelection(settings.provider().ordinal)
        loadProviderFields(settings.provider())
        providerSpinner.onItemSelectedListener =
            object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: AdapterView<*>, view: View?,
                    position: Int, id: Long
                ) {
                    val provider = AiProvider.values()[position]
                    if (settings.offlineMode()
                        && provider != AiProvider.LOCAL_PHONE
                    ) {
                        providerSpinner.setSelection(
                            AiProvider.LOCAL_PHONE.ordinal
                        )
                        updateStatus(
                            "Modo sin conexión obligatorio: "
                                    + "solo modelo local en el teléfono. "
                                    + "Apágalo en Ajustes de IA para usar "
                                    + "API o servidor LAN."
                        )
                        return
                    }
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

                override fun onNothingSelected(parent: AdapterView<*>) {
                }
            }
    }

    private fun setupPermissionSpinner() {
        val modes = arrayOf(
            "Solo consultar",
            "Preguntar antes de actuar",
            "Actuar sin preguntar solo en funciones marcadas"
        )
        permissionSpinner.adapter = ArrayAdapter<String>(
            this,
            android.R.layout.simple_spinner_dropdown_item, modes
        )
        permissionSpinner.setSelection(settings.permissionMode())
        permissionSpinner.onItemSelectedListener =
            object : AdapterView.OnItemSelectedListener {
                override fun onItemSelected(
                    parent: AdapterView<*>, view: View?,
                    position: Int, id: Long
                ) {
                    settings.setPermissionMode(position)
                    if (position == AiPolicy.MODE_AUTO_MARKED)
                        chooseAutoMarkedTools()
                }

                override fun onNothingSelected(parent: AdapterView<*>) {
                }
            }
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
        return AiProvider.values()[providerSpinner.selectedItemPosition]
    }

    private fun loadProviderFields(provider: AiProvider) {
        baseUrlInput.setText(settings.baseUrl(provider))
        modelInput.setText(settings.model(provider))
        apiKeyInput.setText(
            if (settings.hasApiKey(provider)) "********" else ""
        )
        apiKeyInput.isEnabled = provider.cloud
        baseUrlInput.isEnabled = provider != AiProvider.LOCAL_PHONE
        modelInput.isEnabled = provider != AiProvider.LOCAL_PHONE
    }

    private fun saveSettings(announce: Boolean): Boolean {
        val provider: AiProvider = currentProvider()
        settings.setProvider(provider)
        settings.setBaseUrl(provider, baseUrlInput.text.toString())
        settings.setModel(provider, modelInput.text.toString())
        val key = apiKeyInput.text.toString().trim()
        try {
            if (key.isNotEmpty() && key != "********")
                settings.setApiKey(provider, key)
        } catch (e: Exception) {
            updateStatus("No se pudo cifrar la clave: " + e.message)
            return false
        }
        settings.setCloudConsent(cloudConsent.isChecked)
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
            apiKeyInput.setText(settings.apiKey(currentProvider()))
            apiKeyInput.inputType = InputType.TYPE_CLASS_TEXT
        } else {
            apiKeyInput.setText(
                if (settings.hasApiKey(currentProvider()))
                    "********" else ""
            )
            apiKeyInput.inputType = InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        apiKeyInput.setSelection(apiKeyInput.text.length)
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
                            modelInput.setText(items[which])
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
        val text = inputView.text.toString().trim()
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
                    cloudConsent.isChecked = true
                    settings.setCloudConsent(true)
                    sendChat()
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
            return
        }
        inputView.setText("")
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
                    inputView.setText(results[0])
                    inputView.setSelection(inputView.text.length)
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
        val url = downloadUrlInput.text.toString().trim()
        if (!url.startsWith("https://") && !url.startsWith("http://")) {
            updateStatus("Pega una URL directa de descarga GGUF.")
            return
        }
        val expectedSha = downloadShaInput.text.toString().trim()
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
            providerSpinner.setSelection(AiProvider.LOCAL_PHONE.ordinal)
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
        downloadProgress.visibility = View.VISIBLE
        downloadProgress.progress = percent
        downloadProgressText.visibility = View.VISIBLE
        downloadProgressText.text = text
        updateStatus(text)
    }

    private fun hideDownloadProgress() {
        downloadProgress.visibility = View.GONE
        downloadProgressText.visibility = View.GONE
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
            localModelInfo.text = localEngineStatus() +
                    "\nModelos en " + modelsDir().absolutePath
        } else {
            val ram = AiModelCatalog.estimatedRamBytes(file.length())
            localModelInfo.text = file.name + "\n" +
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
        statModels.text = count.toString()
        statStorage.text = formatBytes(used) + " / " +
                formatBytes(free) + " libre"
        statCpu.text = Runtime.getRuntime().availableProcessors()
            .toString() + " núcleos · GGUF"
        val provider: AiProvider = if (settings.offlineMode())
            AiProvider.LOCAL_PHONE else settings.provider()
        if (provider == AiProvider.LOCAL_PHONE) {
            assistantDetail.text = if (file != null && file.isFile)
                file.name + " · " + count +
                        " modelo(s) descargado(s)"
            else
                "Sin modelo local · " + count +
                        " descargado(s). Elige uno abajo."
        } else {
            assistantDetail.text = provider.label + " · " +
                    settings.model(provider)
        }
        assistantState.text = if (file != null && file.isFile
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
        val show = catalogLayout.visibility != View.VISIBLE
        catalogLayout.visibility = if (show) View.VISIBLE else View.GONE
        updateCatalogToggleLabel()
    }

    private fun updateCatalogToggleLabel() {
        val shown = catalogLayout.visibility == View.VISIBLE
        catalogToggle.text = getString(R.string.ui_ai_catalog) +
                (if (shown) " \u25B2" else " \u25BC")
    }

    private fun setupCatalog() {
        for (entry in AiModelCatalog.ENTRIES) {
            val button = Button(this)
            button.text = entry.name + " - " + entry.note
            button.isAllCaps = false
            button.setBackgroundResource(R.drawable.bg_button_outline_ui)
            button.setOnClickListener {
                try {
                    startActivity(
                        Intent(
                            Intent.ACTION_VIEW,
                            Uri.parse(entry.url)
                        )
                    )
                } catch (e: Exception) {
                    Toast.makeText(this, entry.url, Toast.LENGTH_LONG).show()
                }
            }
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            params.topMargin = 8
            button.layoutParams = params
            catalogLayout.addView(button)
        }
        catalogLayout.visibility = View.GONE
        updateCatalogToggleLabel()
    }

    /**
     * Modelos disponibles diseño 04: filas con letra, nombre,
     * parámetros/Q/tamaño y botón Descargar/Cargar/Cargado.
     * Al tocar fila o botón: Descargar / Cancelar descarga,
     * y cargar si ya está descargado. Sin botón general.
     */
    private fun setupDownloads() {
        val list: LinearLayout = findViewById(R.id.aiDownloadList)
        list.removeAllViews()
        val count = if (showAllModels) AiModelCatalog.DOWNLOADS.size
        else Math.min(4, AiModelCatalog.DOWNLOADS.size)
        val activePath: String? = settings.localModelPath()
        for (i in 0 until count) {
            val model: AiModelCatalog.DownloadableModel =
                AiModelCatalog.DOWNLOADS[i]
            val downloaded = File(modelsDir(), model.fileName!!)
            val isDownloaded = downloaded.isFile &&
                    downloaded.length() == model.sizeBytes
            val isActive = isDownloaded && activePath != null &&
                    activePath == downloaded.absolutePath

            val row = LinearLayout(this)
            row.orientation = LinearLayout.HORIZONTAL
            row.gravity = Gravity.CENTER_VERTICAL
            row.setBackgroundResource(R.drawable.bg_design04_card)
            row.setPadding(dp(12), dp(10), dp(12), dp(10))
            val rowParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            rowParams.topMargin = dp(8)
            row.layoutParams = rowParams
            row.isClickable = true
            row.isFocusable = true
            row.setOnClickListener { showModelDownloadOptions(model) }

            val icon = TextView(this)
            icon.text = model.name.substring(0, 1)
            icon.gravity = Gravity.CENTER
            icon.setTextColor(0xFF39FF6A.toInt())
            icon.textSize = 20f
            icon.typeface = android.graphics.Typeface.DEFAULT_BOLD
            icon.setBackgroundResource(R.drawable.bg_design04_icon)
            row.addView(icon, LinearLayout.LayoutParams(dp(48), dp(48)))

            val texts = LinearLayout(this)
            texts.orientation = LinearLayout.VERTICAL
            val textParams = LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f
            )
            textParams.marginStart = dp(12)
            texts.layoutParams = textParams
            val title = TextView(this)
            title.text = model.name
            title.setTextColor(0xFFFFFFFF.toInt())
            title.textSize = 16f
            title.typeface = android.graphics.Typeface.DEFAULT_BOLD
            texts.addView(title)
            val detail = TextView(this)
            detail.text = model.label() + " · RAM " +
                    AiModelCatalog.formatSize(
                        AiModelCatalog.estimatedRamBytes(
                            model.sizeBytes
                        )
                    )
            detail.setTextColor(0xFFB9D8C0.toInt())
            detail.textSize = 13f
            texts.addView(detail)
            row.addView(texts)

            val action = Button(this)
            action.text = if (isActive) "Cargado"
            else if (isDownloaded) "Cargar" else "Descargar"
            action.isAllCaps = false
            action.textSize = 13f
            action.setTextColor(
                if (isActive) 0xFF021006.toInt() else 0xFF39FF6A.toInt()
            )
            action.setBackgroundResource(
                if (isActive)
                    R.drawable.bg_button_primary_ui
                else
                    R.drawable.bg_button_outline_ui
            )
            action.minWidth = 0
            action.setPadding(dp(14), 0, dp(14), 0)
            action.setOnClickListener { showModelDownloadOptions(model) }
            row.addView(
                action, LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, dp(42)
                )
            )
            list.addView(row)
        }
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
        val current = transcriptView.text.toString()
        transcriptView.text = if (current.isEmpty())
            who + ": " + text
        else
            current + "\n\n" + who + ": " + text
    }

    private fun updateStatus(status: String) {
        statusView.text = getString(R.string.ui_ai_status) + ": " + status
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

    companion object {
        const val EXTRA_TOOL_NAME: String = "ai_tool_name"
        const val EXTRA_TOOL_PROMPT: String = "ai_tool_prompt"
        const val EXTRA_AUTO_SEND: String = "ai_auto_send"

        private const val REQUEST_IMPORT_MODEL: Int = 7101
        private const val REQUEST_SPEECH: Int = 7102
    }
}
