package org.csploit.android;

import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import org.csploit.android.ai.AiActionParser;
import org.csploit.android.ai.AiClient;
import org.csploit.android.ai.AiModelCatalog;
import org.csploit.android.ai.AiPolicy;
import org.csploit.android.ai.AiProvider;
import org.csploit.android.ai.AiSettings;
import org.csploit.android.ai.AiTools;
import org.csploit.android.ai.LocalLlamaEngine;
import org.csploit.android.core.ActivityLog;
import org.csploit.android.core.System;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Apartado Inteligencia artificial: API en la nube, servidor local
 * en LAN (Ollama/LM Studio) y GGUF local en el telefono. La IA
 * propone herramientas; AiPolicy y la confirmacion del usuario
 * deciden si se ejecutan. Sin respuestas simuladas.
 */
public class AiActivity extends AppCompatActivity {
    public static final String EXTRA_TOOL_NAME = "ai_tool_name";
    public static final String EXTRA_TOOL_PROMPT = "ai_tool_prompt";
    public static final String EXTRA_AUTO_SEND = "ai_auto_send";

    private static final int REQUEST_IMPORT_MODEL = 7101;

    private AiSettings settings;
    private final AiClient client = new AiClient();
    private final LocalLlamaEngine localEngine = new LocalLlamaEngine();
    private final List<AiClient.Message> history =
            new ArrayList<AiClient.Message>();
    private volatile boolean busy;
    private volatile boolean downloadCancelled;
    private volatile String activeDownloadName;

    private Spinner providerSpinner;
    private Spinner permissionSpinner;
    private EditText baseUrlInput;
    private EditText modelInput;
    private EditText apiKeyInput;
    private CheckBox cloudConsent;
    private TextView statusView;
    private TextView transcriptView;
    private TextView localModelInfo;
    private EditText inputView;
    private EditText downloadUrlInput;
    private EditText downloadShaInput;
    private Button catalogToggle;
    private LinearLayout catalogLayout;
    private ProgressBar downloadProgress;
    private TextView downloadProgressText;
    private boolean keyVisible;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTheme(R.style.DarkTheme);
        setContentView(R.layout.ai_tools);
        settings = new AiSettings(this);
        bindViews();
        setupProviderSpinner();
        setupPermissionSpinner();
        setupCatalog();
        setupDownloads();
        refreshLocalModelInfo();
        appendTranscript("IA", "Configura un proveedor por API, un servidor "
                + "local Ollama/LM Studio en tu red, o importa/descarga un "
                + "modelo GGUF para este telefono. Las herramientas se "
                + "ejecutan segun el permiso elegido; MITM, root y acciones "
                + "intrusivas siempre piden confirmacion.");
        updateStatus("Listo. Proveedor: " + settings.provider().label);
        handleToolRequest();
    }

    /** Herramienta elegida en Herramientas > IA: se pide de verdad. */
    private void handleToolRequest() {
        Intent intent = getIntent();
        if (intent == null)
            return;
        String prompt = intent.getStringExtra(EXTRA_TOOL_PROMPT);
        if (prompt == null || prompt.trim().isEmpty())
            return;
        String toolName = intent.getStringExtra(EXTRA_TOOL_NAME);
        appendTranscript("Sistema", "Herramienta elegida para usar con IA: "
                + (toolName == null ? "herramienta" : toolName)
                + ". Se ejecutará con el proveedor y el permiso "
                + "elegidos; las acciones intrusivas pedirán confirmación.");
        inputView.setText(prompt);
        inputView.setSelection(inputView.getText().length());
        if (intent.getBooleanExtra(EXTRA_AUTO_SEND, false))
            inputView.post(this::sendChat);
    }

    private void bindViews() {
        providerSpinner = findViewById(R.id.aiProvider);
        permissionSpinner = findViewById(R.id.aiPermission);
        baseUrlInput = findViewById(R.id.aiBaseUrl);
        modelInput = findViewById(R.id.aiModel);
        apiKeyInput = findViewById(R.id.aiApiKey);
        cloudConsent = findViewById(R.id.aiCloudConsent);
        statusView = findViewById(R.id.aiStatus);
        transcriptView = findViewById(R.id.aiTranscript);
        localModelInfo = findViewById(R.id.aiLocalModelInfo);
        inputView = findViewById(R.id.aiInput);
        downloadUrlInput = findViewById(R.id.aiDownloadUrl);
        downloadShaInput = findViewById(R.id.aiDownloadSha);
        catalogToggle = findViewById(R.id.aiCatalogToggle);
        catalogLayout = findViewById(R.id.aiCatalog);
        downloadProgress = findViewById(R.id.aiDownloadProgress);
        downloadProgressText = findViewById(R.id.aiDownloadProgressText);

        findViewById(R.id.aiBack).setOnClickListener(v -> finish());
        findViewById(R.id.aiSave).setOnClickListener(v -> saveSettings(true));
        findViewById(R.id.aiTest).setOnClickListener(v -> testConnection());
        findViewById(R.id.aiListModels).setOnClickListener(v -> listModels());
        findViewById(R.id.aiShowKey).setOnClickListener(v -> toggleKey());
        findViewById(R.id.aiDeleteKey).setOnClickListener(v -> {
            settings.clearApiKey(currentProvider());
            apiKeyInput.setText("");
            updateStatus("Clave borrada para " + currentProvider().label);
        });
        findViewById(R.id.aiSend).setOnClickListener(v -> sendChat());
        findViewById(R.id.aiCancel).setOnClickListener(v -> {
            client.cancel();
            downloadCancelled = true;
            updateStatus("Cancelando...");
        });
        findViewById(R.id.aiImportModel).setOnClickListener(v -> importModel());
        findViewById(R.id.aiDownload).setOnClickListener(v -> downloadModel());
        catalogToggle.setOnClickListener(v -> toggleCatalog());
        updateCatalogToggleLabel();
        inputView.setOnEditorActionListener((view, actionId, event) -> {
            if (actionId == android.view.inputmethod.EditorInfo.IME_ACTION_SEND) {
                sendChat();
                return true;
            }
            return false;
        });
        cloudConsent.setChecked(settings.cloudConsent());
        cloudConsent.setOnCheckedChangeListener((button, checked) -> {
            settings.setCloudConsent(checked);
            if (checked)
                previewCloudData();
        });
    }

    private void setupProviderSpinner() {
        List<String> labels = new ArrayList<String>();
        for (AiProvider provider : AiProvider.values())
            labels.add(provider.label);
        providerSpinner.setAdapter(new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_dropdown_item, labels));
        providerSpinner.setSelection(settings.provider().ordinal());
        loadProviderFields(settings.provider());
        providerSpinner.setOnItemSelectedListener(
                new AdapterView.OnItemSelectedListener() {
                    @Override
                    public void onItemSelected(AdapterView<?> parent, View view,
                                               int position, long id) {
                        AiProvider provider = AiProvider.values()[position];
                        settings.setProvider(provider);
                        loadProviderFields(provider);
                        updateStatus("Proveedor: " + provider.label
                                + (provider.cloud
                                ? ". Nivel gratuito segun proveedor, con limites."
                                : ". Local: no sale a la nube."));
                    }

                    @Override
                    public void onNothingSelected(AdapterView<?> parent) {
                    }
                });
    }

    private void setupPermissionSpinner() {
        String[] modes = {
                "Solo consultar",
                "Preguntar antes de actuar",
                "Actuar sin preguntar solo en funciones marcadas"
        };
        permissionSpinner.setAdapter(new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_dropdown_item, modes));
        permissionSpinner.setSelection(settings.permissionMode());
        permissionSpinner.setOnItemSelectedListener(
                new AdapterView.OnItemSelectedListener() {
                    @Override
                    public void onItemSelected(AdapterView<?> parent, View view,
                                               int position, long id) {
                        settings.setPermissionMode(position);
                        if (position == AiPolicy.MODE_AUTO_MARKED)
                            chooseAutoMarkedTools();
                    }

                    @Override
                    public void onNothingSelected(AdapterView<?> parent) {
                    }
                });
    }

    private void chooseAutoMarkedTools() {
        String[] tools = {"network_scan_start", "port_scan", "fingerprint",
                "discover_services", "export_report"};
        boolean[] checked = new boolean[tools.length];
        for (int i = 0; i < tools.length; i++)
            checked[i] = settings.autoMarked(tools[i]);
        new AlertDialog.Builder(this)
                .setTitle("Funciones sin preguntar")
                .setMultiChoiceItems(tools, checked,
                        (dialog, which, isChecked) ->
                                settings.setAutoMarked(tools[which], isChecked))
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    private AiProvider currentProvider() {
        return AiProvider.values()[providerSpinner.getSelectedItemPosition()];
    }

    private void loadProviderFields(AiProvider provider) {
        baseUrlInput.setText(settings.baseUrl(provider));
        modelInput.setText(settings.model(provider));
        apiKeyInput.setText(settings.hasApiKey(provider) ? "********" : "");
        apiKeyInput.setEnabled(provider.cloud);
        baseUrlInput.setEnabled(provider != AiProvider.LOCAL_PHONE);
        modelInput.setEnabled(provider != AiProvider.LOCAL_PHONE);
    }

    private boolean saveSettings(boolean announce) {
        AiProvider provider = currentProvider();
        settings.setProvider(provider);
        settings.setBaseUrl(provider, baseUrlInput.getText().toString());
        settings.setModel(provider, modelInput.getText().toString());
        String key = apiKeyInput.getText().toString().trim();
        try {
            if (!key.isEmpty() && !"********".equals(key))
                settings.setApiKey(provider, key);
        } catch (Exception e) {
            updateStatus("No se pudo cifrar la clave: " + e.getMessage());
            return false;
        }
        settings.setCloudConsent(cloudConsent.isChecked());
        if (announce)
            updateStatus("Guardado: " + provider.label + " / "
                    + settings.model(provider));
        return true;
    }

    private void toggleKey() {
        keyVisible = !keyVisible;
        if (keyVisible) {
            apiKeyInput.setText(settings.apiKey(currentProvider()));
            apiKeyInput.setInputType(InputType.TYPE_CLASS_TEXT);
        } else {
            apiKeyInput.setText(settings.hasApiKey(currentProvider())
                    ? "********" : "");
            apiKeyInput.setInputType(InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        }
        apiKeyInput.setSelection(apiKeyInput.getText().length());
    }

    private void previewCloudData() {
        new AlertDialog.Builder(this)
                .setTitle("Datos que pueden salir a la nube")
                .setMessage("Solo si la IA llama herramientas de consulta: "
                        + "dispositivos detectados, IP/MAC/nombres, redes WiFi, "
                        + "puertos/servicios, hallazgos, estado Root/Shizuku, "
                        + "USB y ADB. Tu clave API va solo al proveedor elegido. "
                        + "Sin este consentimiento, las consultas no se envian.")
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    private void testConnection() {
        if (!saveSettings(false) || busy)
            return;
        AiProvider provider = currentProvider();
        if (provider == AiProvider.LOCAL_PHONE) {
            updateStatus(localEngineStatus());
            return;
        }
        runBackground("Probando conexion...", () -> {
            String result = client.testConnection(provider,
                    settings.baseUrl(provider), settings.model(provider),
                    settings.apiKey(provider));
            runOnUiThread(() -> {
                updateStatus(result);
                appendTranscript("Sistema", result);
            });
        });
    }

    private void listModels() {
        if (!saveSettings(false) || busy)
            return;
        AiProvider provider = currentProvider();
        if (provider == AiProvider.LOCAL_PHONE) {
            refreshLocalModelInfo();
            return;
        }
        runBackground("Listando modelos...", () -> {
            List<String> models = client.listModels(provider,
                    settings.baseUrl(provider), settings.apiKey(provider));
            runOnUiThread(() -> {
                if (models.isEmpty()) {
                    updateStatus("El servidor no devolvio modelos.");
                    return;
                }
                String[] items = models.toArray(new String[0]);
                new AlertDialog.Builder(this)
                        .setTitle("Modelos reales del servidor")
                        .setItems(items, (dialog, which) -> {
                            modelInput.setText(items[which]);
                            saveSettings(true);
                        })
                        .setNegativeButton(android.R.string.cancel, null)
                        .show();
            });
        });
    }

    private String localEngineStatus() {
        String path = settings.localModelPath();
        if (!LocalLlamaEngine.isSupported())
            return "Motor GGUF local: requiere Android 9 o superior.";
        if (path == null || path.isEmpty() || !new File(path).isFile())
            return "Motor GGUF local listo; falta importar/descargar un modelo.";
        return "Motor GGUF local listo con " + new File(path).getName();
    }

    private void sendChat() {
        String text = inputView.getText().toString().trim();
        if (text.isEmpty() || busy)
            return;
        if (!saveSettings(false))
            return;
        AiProvider provider = currentProvider();
        if (provider.cloud && !settings.cloudConsent()) {
            new AlertDialog.Builder(this)
                    .setTitle("Consentimiento nube")
                    .setMessage("Para usar " + provider.label
                            + " tu mensaje y, si la IA consulta herramientas, "
                            + "contexto de red/dispositivos saldra a ese proveedor. "
                            + "Activa el consentimiento si estas de acuerdo.")
                    .setPositiveButton("Activar y enviar", (dialog, which) -> {
                        cloudConsent.setChecked(true);
                        settings.setCloudConsent(true);
                        sendChat();
                    })
                    .setNegativeButton(android.R.string.cancel, null)
                    .show();
            return;
        }
        inputView.setText("");
        appendTranscript("Tu", text);
        history.add(new AiClient.Message("user", text));
        runBackground("Pensando con " + provider.label + "...",
                () -> chatLoop(provider));
    }

    private void chatLoop(AiProvider provider) throws Exception {
        StringBuilder toolNames = new StringBuilder();
        for (String tool : AiTools.TOOL_NAMES) {
            if (toolNames.length() > 0)
                toolNames.append(", ");
            toolNames.append(tool);
        }
        String system = "Eres la IA integrada de cSploit. Responde en espanol. "
                + "Usa herramientas reales cuando necesites datos o acciones. "
                + "Herramientas internas disponibles: " + toolNames + ". "
                + "Si no tienes tool-calling, pide UNA accion por bloque "
                + "```csploit-action {\"tool\":\"query_devices\",\"arguments\":{}}``` "
                + "y espera el resultado antes de responder. Para port_scan usa "
                + "arguments {\"host\":\"192.168.1.1\",\"ports\":\"80,443\"}; "
                + "para fingerprint/discover_services {\"host\":\"192.168.1.1\"}. "
                + "Nunca inventes dispositivos, puertos, vulnerabilidades ni resultados. "
                + "Las herramientas se ejecutan con el permiso elegido por el usuario; "
                + "MITM, root y explotacion requieren confirmacion expresa.";
        for (int round = 0; round < 6; round++) {
            AiClient.Response response;
            if (provider == AiProvider.LOCAL_PHONE) {
                String text = localEngine.chat(settings.localModelPath(),
                        system, history);
                List<AiClient.ToolCall> calls = new ArrayList<AiClient.ToolCall>();
                int index = 0;
                for (AiActionParser.Action action : AiActionParser.parse(text)) {
                    calls.add(new AiClient.ToolCall("local_" + index++,
                            action.tool, action.arguments));
                }
                response = new AiClient.Response(
                        AiActionParser.stripActions(text), calls);
            } else {
                response = client.chat(provider, settings.baseUrl(provider),
                        settings.model(provider), settings.apiKey(provider),
                        system, history, true);
            }
            if (!response.text.trim().isEmpty()) {
                String shown = response.text.trim();
                runOnUiThread(() -> appendTranscript("IA", shown));
                history.add(new AiClient.Message("assistant", shown));
            }
            if (response.toolCalls.isEmpty())
                return;
            for (AiClient.ToolCall call : response.toolCalls) {
                String result = executeWithPermission(provider, call);
                history.add(new AiClient.Message("tool", result, call.id,
                        call.name));
                runOnUiThread(() -> appendTranscript(
                        "Herramienta " + call.name, result));
            }
        }
        runOnUiThread(() -> appendTranscript("Sistema",
                "Limite de rondas de herramientas alcanzado."));
    }

    private String executeWithPermission(AiProvider provider,
                                         AiClient.ToolCall call) {
        boolean safeMode = false;
        try {
            safeMode = System.getSettings()
                    .getBoolean("PREF_SAFE_MODE", false);
        } catch (Exception ignored) {
        }
        AiPolicy.Decision decision = AiPolicy.decide(call.name,
                settings.permissionMode(), safeMode,
                settings.autoMarked(call.name));
        if (decision == AiPolicy.Decision.DENY) {
            return "Accion denegada por el permiso elegido: " + call.name;
        }
        if (decision == AiPolicy.Decision.ASK && !confirmTool(call)) {
            return "Accion cancelada por el usuario: " + call.name;
        }
        try {
            String result = AiTools.execute(this, call.name, call.arguments,
                    provider.label + "/" + settings.model(provider));
            ActivityLog.record(ActivityLog.Type.MODULE, null, 0);
            return result;
        } catch (Exception e) {
            return "Error real en " + call.name + ": " + e.getMessage();
        }
    }

    private boolean confirmTool(AiClient.ToolCall call) {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicBoolean accepted = new AtomicBoolean(false);
        runOnUiThread(() -> new AlertDialog.Builder(this)
                .setTitle("La IA quiere actuar")
                .setMessage(call.name + "\n" + call.arguments.toString()
                        + "\n\nPermitir esta accion?")
                .setPositiveButton("Permitir", (dialog, which) -> {
                    accepted.set(true);
                    latch.countDown();
                })
                .setNegativeButton("Denegar", (dialog, which) -> latch.countDown())
                .setOnCancelListener(dialog -> latch.countDown())
                .show());
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        return accepted.get();
    }

    private void importModel() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.setType("*/*");
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(intent, REQUEST_IMPORT_MODEL);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode,
                                    Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_IMPORT_MODEL
                || resultCode != RESULT_OK || data == null
                || data.getData() == null)
            return;
        Uri uri = data.getData();
        downloadCancelled = false;
        runBackground("Importando modelo GGUF...", () -> {
            String name = queryDisplayName(uri);
            if (name == null || name.isEmpty())
                name = "modelo.gguf";
            if (!name.toLowerCase(Locale.ROOT).endsWith(".gguf"))
                throw new IllegalArgumentException(
                        "El archivo no parece GGUF: " + name);
            File dir = modelsDir();
            File target = new File(dir, name);
            try (InputStream in = getContentResolver().openInputStream(uri);
                 OutputStream out = new FileOutputStream(target)) {
                if (in == null)
                    throw new IllegalStateException("No se pudo abrir el archivo");
                copy(in, out, -1, null);
            }
            integrateLocalModel(target, target.getName(),
                    "Importado desde archivo.");
        }, false);
    }

    /** Descarga manual desde la URL pegada por el usuario. */
    private void downloadModel() {
        String url = downloadUrlInput.getText().toString().trim();
        if (!url.startsWith("https://") && !url.startsWith("http://")) {
            updateStatus("Pega una URL directa de descarga GGUF.");
            return;
        }
        String expectedSha = downloadShaInput.getText().toString().trim()
                .toLowerCase(Locale.ROOT);
        String name = url.substring(url.lastIndexOf('/') + 1);
        int query = name.indexOf('?');
        if (query >= 0)
            name = name.substring(0, query);
        if (name.isEmpty() || !name.toLowerCase(Locale.ROOT)
                .endsWith(".gguf"))
            name = "modelo-descargado.gguf";
        startDownload(url, name, expectedSha, -1L, name);
    }

    /**
     * Descarga dentro de la app con progreso, verifica tamano y
     * SHA-256 si estan disponibles (en el catalogo siempre) y la
     * cabecera GGUF, y deja el modelo integrado como proveedor
     * local usable con las herramientas y permisos existentes.
     */
    private void startDownload(String url, String fileName,
                               String expectedSha, long expectedSize,
                               String displayName) {
        if (busy) {
            updateStatus("Espera a que termine la tarea actual o pulsa Cancelar.");
            return;
        }
        downloadCancelled = false;
        activeDownloadName = displayName;
        showDownloadProgress(0, "Descargando " + displayName + "...");
        runBackground("Descargando " + displayName + "...", () -> {
            try {
                File target = new File(modelsDir(), fileName);
                // Ya descargado y verificado: integrar sin re-descargar.
                if (target.isFile() && expectedSize > 0
                        && target.length() == expectedSize
                        && (expectedSha == null || expectedSha.isEmpty()
                        || expectedSha.equals(sha256Of(target)))) {
                    integrateLocalModel(target, displayName,
                            "Ya estaba descargado y verificado (SHA-256 OK).");
                    return;
                }
                if (expectedSize > 0) {
                    long free = modelsDir().getUsableSpace();
                    if (free > 0 && free < expectedSize + 64L * 1024L * 1024L)
                        throw new IllegalStateException(
                                "Espacio insuficiente: quedan "
                                        + AiModelCatalog.formatSize(free)
                                        + " y el modelo ocupa "
                                        + AiModelCatalog.formatSize(expectedSize));
                }
                File partial = new File(modelsDir(), fileName + ".part");
                HttpURLConnection connection = (HttpURLConnection)
                        new URL(url).openConnection();
                connection.setConnectTimeout(20000);
                connection.setReadTimeout(120000);
                connection.setInstanceFollowRedirects(true);
                connection.setRequestProperty("User-Agent", "cSploit-Next");
                int code = connection.getResponseCode();
                if (code < 200 || code >= 300)
                    throw new IllegalStateException("Descarga HTTP " + code);
                long total = connection.getContentLengthLong();
                if (total <= 0)
                    total = expectedSize;
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                long[] downloaded = new long[1];
                try (InputStream in = connection.getInputStream();
                     OutputStream out = new FileOutputStream(partial)) {
                    downloaded[0] = copy(in, out, total, digest,
                            (done, size) -> {
                                int percent = size > 0
                                        ? (int) Math.min(100L, done * 100L / size)
                                        : 0;
                                runOnUiThread(() -> showDownloadProgress(
                                        percent,
                                        "Descargando " + displayName + ": "
                                                + percent + "% ("
                                                + AiModelCatalog.formatSize(done)
                                                + " / "
                                                + AiModelCatalog.formatSize(size)
                                                + ")"));
                            });
                } catch (Exception e) {
                    partial.delete();
                    throw e;
                }
                if (downloadCancelled) {
                    partial.delete();
                    throw new IllegalStateException("Descarga cancelada");
                }
                if (expectedSize > 0 && downloaded[0] != expectedSize) {
                    partial.delete();
                    throw new IllegalStateException(
                            "Tamano no coincide: descargados "
                                    + downloaded[0] + " de " + expectedSize
                                    + " bytes; modelo descartado.");
                }
                String sha = hex(digest.digest());
                if (expectedSha != null && !expectedSha.isEmpty()
                        && !expectedSha.equalsIgnoreCase(sha)) {
                    partial.delete();
                    throw new IllegalStateException(
                            "SHA-256 no coincide. Calculado: " + sha
                                    + "; modelo descartado.");
                }
                if (!hasGgufMagic(partial)) {
                    partial.delete();
                    throw new IllegalStateException(
                            "El archivo descargado no es GGUF "
                                    + "(sin cabecera GGUF); descartado.");
                }
                if (target.exists())
                    target.delete();
                if (!partial.renameTo(target))
                    throw new IllegalStateException(
                            "No se pudo guardar el modelo");
                integrateLocalModel(target, displayName,
                        "Descargado y verificado. SHA-256 " + sha);
            } finally {
                activeDownloadName = null;
                runOnUiThread(this::hideDownloadProgress);
            }
        }, false);
    }

    /** Deja el GGUF como modelo local activo y proveedor seleccionado. */
    private void integrateLocalModel(File target, String displayName,
                                     String detail) {
        settings.setLocalModelPath(target.getAbsolutePath());
        settings.setProvider(AiProvider.LOCAL_PHONE);
        runOnUiThread(() -> {
            providerSpinner.setSelection(AiProvider.LOCAL_PHONE.ordinal());
            refreshLocalModelInfo();
            updateStatus("Modelo local integrado: " + displayName + ". "
                    + detail);
            appendTranscript("Sistema", "Modelo local integrado: "
                    + displayName + " (" + target.getName() + ", "
                    + AiModelCatalog.formatSize(target.length())
                    + "). Ya puedes preguntarle abajo; usara las "
                    + "herramientas internas segun el permiso elegido "
                    + "(solo consultar / preguntar / marcadas).");
        });
    }

    private void showDownloadProgress(int percent, String text) {
        downloadProgress.setVisibility(View.VISIBLE);
        downloadProgress.setProgress(percent);
        downloadProgressText.setVisibility(View.VISIBLE);
        downloadProgressText.setText(text);
        updateStatus(text);
    }

    private void hideDownloadProgress() {
        downloadProgress.setVisibility(View.GONE);
        downloadProgressText.setVisibility(View.GONE);
    }

    private String sha256Of(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[128 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1)
                digest.update(buffer, 0, read);
        }
        return hex(digest.digest());
    }

    private boolean hasGgufMagic(File file) {
        try (InputStream in = new FileInputStream(file)) {
            byte[] magic = new byte[4];
            return in.read(magic) == 4
                    && magic[0] == 'G' && magic[1] == 'G'
                    && magic[2] == 'U' && magic[3] == 'F';
        } catch (Exception e) {
            return false;
        }
    }

    private interface CopyProgress {
        void onProgress(long done, long total);
    }

    private long copy(InputStream in, OutputStream out, long total,
                      MessageDigest digest) throws Exception {
        return copy(in, out, total, digest, null);
    }

    private long copy(InputStream in, OutputStream out, long total,
                      MessageDigest digest, CopyProgress progress)
            throws Exception {
        byte[] buffer = new byte[128 * 1024];
        long done = 0;
        int lastPercent = -1;
        int read;
        while ((read = in.read(buffer)) != -1) {
            if (downloadCancelled)
                throw new IllegalStateException("Descarga cancelada");
            out.write(buffer, 0, read);
            if (digest != null)
                digest.update(buffer, 0, read);
            done += read;
            if (progress != null && total > 0) {
                int percent = (int) (done * 100L / total);
                if (percent != lastPercent) {
                    lastPercent = percent;
                    progress.onProgress(done, total);
                }
            }
        }
        return done;
    }

    private File modelsDir() {
        File dir = new File(getFilesDir(), "ai-models");
        if (!dir.exists())
            dir.mkdirs();
        return dir;
    }

    private void refreshLocalModelInfo() {
        String path = settings.localModelPath();
        File file = path == null ? null : new File(path);
        if (file == null || !file.isFile()) {
            localModelInfo.setText(localEngineStatus()
                    + "\nModelos en " + modelsDir().getAbsolutePath());
            return;
        }
        long ram = AiModelCatalog.estimatedRamBytes(file.length());
        localModelInfo.setText(file.getName() + "\n"
                + formatBytes(file.length()) + " - RAM estimada "
                + formatBytes(ram) + " - ARM64/Android 9+ para inferencia");
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024L * 1024L)
            return (bytes / 1024L) + " KB";
        if (bytes < 1024L * 1024L * 1024L)
            return String.format(Locale.ROOT, "%.1f MB",
                    bytes / (1024d * 1024d));
        return String.format(Locale.ROOT, "%.2f GB",
                bytes / (1024d * 1024d * 1024d));
    }

    private String queryDisplayName(Uri uri) {
        Cursor cursor = null;
        try {
            cursor = getContentResolver().query(uri, null, null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                int index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (index >= 0)
                    return cursor.getString(index);
            }
        } catch (Exception ignored) {
        } finally {
            if (cursor != null)
                cursor.close();
        }
        return null;
    }

    /**
     * Boton "Paginas de descarga y plataformas": despliega/oculta
     * la lista de paginas (Hugging Face, Ollama, etc.).
     */
    private void toggleCatalog() {
        boolean show = catalogLayout.getVisibility() != View.VISIBLE;
        catalogLayout.setVisibility(show ? View.VISIBLE : View.GONE);
        updateCatalogToggleLabel();
    }

    private void updateCatalogToggleLabel() {
        boolean shown = catalogLayout != null
                && catalogLayout.getVisibility() == View.VISIBLE;
        catalogToggle.setText(getString(R.string.ui_ai_catalog)
                + (shown ? " \u25B2" : " \u25BC"));
    }

    private void setupCatalog() {
        for (AiModelCatalog.Entry entry : AiModelCatalog.ENTRIES) {
            Button button = new Button(this);
            button.setText(entry.name + " - " + entry.note);
            button.setAllCaps(false);
            button.setBackgroundResource(R.drawable.bg_button_outline_ui);
            button.setOnClickListener(v -> {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW,
                            Uri.parse(entry.url)));
                } catch (Exception e) {
                    Toast.makeText(this, entry.url, Toast.LENGTH_LONG).show();
                }
            });
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            params.topMargin = 8;
            button.setLayoutParams(params);
            catalogLayout.addView(button);
        }
        catalogLayout.setVisibility(View.GONE);
        updateCatalogToggleLabel();
    }

    /**
     * Apartado Descargas: lista visible de IA locales GGUF
     * compatibles (instruct/chat Q4/Q5, con tamano). Al tocar
     * un modelo aparecen Descargar y Cancelar descarga; no hay
     * boton Descargar general.
     */
    private void setupDownloads() {
        LinearLayout list = findViewById(R.id.aiDownloadList);
        for (AiModelCatalog.DownloadableModel model
                : AiModelCatalog.DOWNLOADS) {
            Button button = new Button(this);
            button.setText(model.label() + "\n" + model.note
                    + " RAM estimada "
                    + AiModelCatalog.formatSize(
                            AiModelCatalog.estimatedRamBytes(model.sizeBytes))
                    + ".");
            button.setAllCaps(false);
            button.setGravity(android.view.Gravity.START
                    | android.view.Gravity.CENTER_VERTICAL);
            button.setBackgroundResource(R.drawable.bg_button_outline_ui);
            button.setOnClickListener(v -> showModelDownloadOptions(model));
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            params.topMargin = 8;
            button.setLayoutParams(params);
            list.addView(button);
        }
    }

    /** Opciones al pulsar un modelo: descargar o cancelar. */
    private void showModelDownloadOptions(
            AiModelCatalog.DownloadableModel model) {
        String active = activeDownloadName;
        String message = model.label() + "\n" + model.note
                + " RAM estimada "
                + AiModelCatalog.formatSize(
                        AiModelCatalog.estimatedRamBytes(model.sizeBytes))
                + ".\n\nSe descargará dentro de la app, se verificará "
                + "el SHA-256 y quedará integrado como modelo local."
                + (active == null ? ""
                        : "\n\nDescarga en curso: " + active + ".");
        new AlertDialog.Builder(this)
                .setTitle(model.name)
                .setMessage(message)
                .setPositiveButton("Descargar", (dialog, which) ->
                        startDownload(model.url, model.fileName,
                                model.sha256, model.sizeBytes, model.name))
                .setNegativeButton("Cancelar descarga", (dialog, which) -> {
                    if (activeDownloadName == null) {
                        updateStatus("No hay ninguna descarga en curso.");
                    } else {
                        downloadCancelled = true;
                        updateStatus("Cancelando descarga de "
                                + activeDownloadName + "...");
                    }
                })
                .show();
    }

    private interface BackgroundTask {
        void run() throws Exception;
    }

    private void runBackground(String status, BackgroundTask task) {
        runBackground(status, task, true);
    }

    private void runBackground(String status, BackgroundTask task,
                               boolean announceReady) {
        if (busy)
            return;
        busy = true;
        updateStatus(status);
        new Thread(() -> {
            try {
                task.run();
                if (announceReady)
                    runOnUiThread(() -> updateStatus("Listo."));
            } catch (Exception e) {
                String message = e.getMessage() == null
                        ? e.toString() : e.getMessage();
                runOnUiThread(() -> {
                    updateStatus("Error: " + message);
                    appendTranscript("Error", message);
                });
            } finally {
                busy = false;
            }
        }, "csploit-ai").start();
    }

    private void appendTranscript(String who, String text) {
        String current = transcriptView.getText().toString();
        transcriptView.setText(current.isEmpty()
                ? who + ": " + text
                : current + "\n\n" + who + ": " + text);
    }

    private void updateStatus(String status) {
        statusView.setText(getString(R.string.ui_ai_status) + ": " + status);
    }

    private String hex(byte[] bytes) {
        StringBuilder builder = new StringBuilder();
        for (byte value : bytes)
            builder.append(String.format(Locale.ROOT, "%02x", value));
        return builder.toString();
    }

    @Override
    protected void onDestroy() {
        client.cancel();
        localEngine.close();
        super.onDestroy();
    }
}
