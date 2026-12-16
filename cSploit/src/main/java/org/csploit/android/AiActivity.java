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
    private static final int REQUEST_IMPORT_MODEL = 7101;

    private AiSettings settings;
    private final AiClient client = new AiClient();
    private final LocalLlamaEngine localEngine = new LocalLlamaEngine();
    private final List<AiClient.Message> history =
            new ArrayList<AiClient.Message>();
    private volatile boolean busy;
    private volatile boolean downloadCancelled;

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
        refreshLocalModelInfo();
        appendTranscript("IA", "Configura un proveedor por API, un servidor "
                + "local Ollama/LM Studio en tu red, o importa/descarga un "
                + "modelo GGUF para este telefono. Las herramientas se "
                + "ejecutan segun el permiso elegido; MITM, root y acciones "
                + "intrusivas siempre piden confirmacion.");
        updateStatus("Listo. Proveedor: " + settings.provider().label);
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
        String system = "Eres la IA integrada de cSploit. Responde en espanol. "
                + "Usa herramientas reales cuando necesites datos o acciones. "
                + "Si no tienes tool-calling, pide una accion con un bloque "
                + "```csploit-action {\"tool\":\"query_devices\",\"arguments\":{}}```. "
                + "Nunca inventes dispositivos, puertos, vulnerabilidades ni resultados. "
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
            settings.setLocalModelPath(target.getAbsolutePath());
            runOnUiThread(() -> {
                refreshLocalModelInfo();
                updateStatus("Modelo importado: " + target.getName());
            });
        });
    }

    private void downloadModel() {
        String url = downloadUrlInput.getText().toString().trim();
        if (!url.startsWith("https://") && !url.startsWith("http://")) {
            updateStatus("Pega una URL directa de descarga GGUF.");
            return;
        }
        String expectedSha = downloadShaInput.getText().toString().trim()
                .toLowerCase(Locale.ROOT);
        downloadCancelled = false;
        runBackground("Descargando modelo...", () -> {
            String name = url.substring(url.lastIndexOf('/') + 1);
            int query = name.indexOf('?');
            if (query >= 0)
                name = name.substring(0, query);
            if (name.isEmpty() || !name.toLowerCase(Locale.ROOT)
                    .endsWith(".gguf"))
                name = "modelo-descargado.gguf";
            File target = new File(modelsDir(), name);
            File partial = new File(modelsDir(), name + ".part");
            HttpURLConnection connection = (HttpURLConnection)
                    new URL(url).openConnection();
            connection.setConnectTimeout(20000);
            connection.setReadTimeout(120000);
            connection.setInstanceFollowRedirects(true);
            int code = connection.getResponseCode();
            if (code < 200 || code >= 300)
                throw new IllegalStateException("Descarga HTTP " + code);
            long total = connection.getContentLengthLong();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream in = connection.getInputStream();
                 OutputStream out = new FileOutputStream(partial)) {
                copy(in, out, total, digest);
            }
            if (downloadCancelled) {
                partial.delete();
                throw new IllegalStateException("Descarga cancelada");
            }
            String sha = hex(digest.digest());
            if (!expectedSha.isEmpty() && !expectedSha.equals(sha)) {
                partial.delete();
                throw new IllegalStateException(
                        "SHA-256 no coincide. Calculado: " + sha);
            }
            if (target.exists())
                target.delete();
            if (!partial.renameTo(target))
                throw new IllegalStateException("No se pudo guardar el modelo");
            settings.setLocalModelPath(target.getAbsolutePath());
            runOnUiThread(() -> {
                refreshLocalModelInfo();
                updateStatus("Modelo descargado: " + target.getName()
                        + " SHA-256 " + sha);
            });
        });
    }

    private interface ProgressCopy {
    }

    private void copy(InputStream in, OutputStream out, long total,
                      MessageDigest digest) throws Exception {
        byte[] buffer = new byte[128 * 1024];
        long done = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            if (downloadCancelled)
                throw new IllegalStateException("Cancelado");
            out.write(buffer, 0, read);
            if (digest != null)
                digest.update(buffer, 0, read);
            done += read;
            if (total > 0) {
                int percent = (int) (done * 100 / total);
                runOnUiThread(() -> updateStatus(
                        "Descargando modelo: " + percent + "%"));
            }
        }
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

    private void setupCatalog() {
        LinearLayout catalog = findViewById(R.id.aiCatalog);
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
            catalog.addView(button);
        }
    }

    private interface BackgroundTask {
        void run() throws Exception;
    }

    private void runBackground(String status, BackgroundTask task) {
        if (busy)
            return;
        busy = true;
        updateStatus(status);
        new Thread(() -> {
            try {
                task.run();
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
