package org.csploit.android;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import org.csploit.android.core.AppLog;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.TerminalView;
import org.csploit.android.terminal.AdbBridge;
import org.csploit.android.terminal.DistroCatalog;
import org.csploit.android.terminal.DistroManager;
import org.csploit.android.terminal.EntryMode;
import org.csploit.android.terminal.RootfsInstaller;
import org.csploit.android.terminal.TermuxRepo;
import org.csploit.android.terminal.ToolCatalog;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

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
public class TerminalActivity extends AppCompatActivity {

    public static final String EXTRA_TOOL_NAME = "terminal_tool_name";
    public static final String EXTRA_TERMINAL_TOOL_ID =
            "terminal_tool_id";
    public static final String EXTRA_COMMAND = "terminal_command";
    public static final String EXTRA_TARGET_HOST = "terminal_target_host";

    private static final String ACTION_USB_PERMISSION =
            BuildConfig.APPLICATION_ID + ".TERMINAL_USB_PERMISSION";

    private DistroManager distroManager;
    private TermuxRepo termuxRepo;
    private AdbBridge adbBridge;
    private final ExecutorService executor =
            Executors.newSingleThreadExecutor();
    private final AtomicBoolean installCancelled =
            new AtomicBoolean(false);

    private TextView statusView;
    private LinearLayout installedList;
    private Spinner toolSpinner;
    private TextView toolInfo;
    private LinearLayout distroList;
    private ProgressBar installProgress;
    private TextView installStatus;
    private Button cancelInstallButton;
    private Spinner modeSpinner;
    private TextView modeInfo;
    private LinearLayout distroChips;
    private EditText commandInput;
    private TextView sessionPrompt;
    private TextView sessionState;
    private TextView consoleTitle;
    private boolean consoleFullscreen;
    private boolean showAllDistros;
    private TerminalView outputView;
    private Button stopButton;
    /** Último modo anotado, para no repetirlo al reconstruir. */
    private String lastModeLogged;

    private List<DistroManager.Installed> installed =
            new ArrayList<DistroManager.Installed>();
    /** Tipo de shell elegido en el selector de arriba. */
    private enum ShellKind {ANDROID, SHIZUKU, ROOT, DISTRO}
    private ShellKind shellKind = ShellKind.ANDROID;
    /** Distribución elegida si shellKind == DISTRO. */
    private DistroManager.Installed selectedDistro;
    private volatile Process currentProcess;
    private volatile OutputStream currentStdin;
    private volatile boolean commandRunning;
    /** El usuario eligio entrar en una distribucion a mano. */
    private boolean userPickedInsideMode;
    private BroadcastReceiver usbPermissionReceiver;
    /** Herramienta pedida desde Herramientas > Terminal. */
    private ToolCatalog.Tool pendingTool;
    private String pendingToolName;
    private String pendingCommand;
    private boolean pendingAutoRun;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTheme(R.style.DarkTheme);
        setContentView(R.layout.terminal);
        // Sin título de ActionBar sobre la marca: la pantalla
        // ya trae su cabecera con cSploit y botón de volver.
        if (getSupportActionBar() != null)
            getSupportActionBar().hide();
        distroManager = new DistroManager(this);
        termuxRepo = new TermuxRepo(this);
        adbBridge = new AdbBridge(this,
                new AdbBridge.UsbPermissionRequester() {
                    @Override
                    public void request(UsbDevice device) {
                        requestUsbPermission(device);
                    }
                });
        bindViews();
        BottomNav.setup(this, findViewById(R.id.terminalRoot),
                BottomNav.TOOLS, null);
        setupDesign04();
        setupKeyboardInsets();
        registerUsbPermissionReceiver();
        setupToolSpinner();
        refreshAll();
        AppLog.navigation("Terminal abierta · modo "
                + privilegeLabel());
        // Prompt visible desde el principio: la bienvenida se
        // imprime encima y se escribe en la propia terminal.
        outputView.showPrompt(promptText());
        appendOutput(EntryMode.notice(privilege(),
                distroManager.findProot(this) != null));
        appendOutput("Terminal de cSploit. Escribe comandos libres; "
                + "con una distribución instalada puedes entrar en "
                + "ella (proot o root) y usar su gestor de paquetes, "
                + "o instalar cualquier otra herramienta con tus "
                + "propios comandos (p. ej. un script por curl que "
                + "tú pidas). La app no descarga ni ejecuta scripts "
                + "por su cuenta. «adb» atiende aparatos emparejados/"
                + "autorizados por USB o inalámbrico: prueba "
                + "«adb devices» o «adb help». Repositorios de "
                + "Termux: «termux update», «termux install "
                + "<paquete>» y «termux run <comando>». Instalar "
                + "herramientas: «pkg install <herramienta>» o "
                + "«apt install <herramienta>» según el shell "
                + "elegido arriba (Android/Shizuku/Root usan el "
                + "repositorio de Termux; una distribución usa "
                + "su gestor real).");
        if (installed.isEmpty())
            appendOutput("Aún no hay ninguna distribución instalada: "
                    + "elige una de la lista para instalarla. "
                    + "Mientras tanto, el shell de Android ya funciona.");
        handleRequestedTool();
    }


    /**
     * Herramienta elegida en Herramientas > Terminal. Si una
     * distribución compatible ya está instalada se usa esa sin
     * descargar nada; si no, se pregunta cuál de las 12 descargar
     * y después Mínima/Máxima/Ultra, con la recomendada marcada.
     * Al terminar la instalación el proceso arranca solo.
     */
    private void handleRequestedTool() {
        Intent intent = getIntent();
        if (intent == null)
            return;
        String toolId = intent.getStringExtra(EXTRA_TERMINAL_TOOL_ID);
        if (toolId == null)
            return;
        ToolCatalog.Tool tool = ToolCatalog.byId(toolId);
        pendingToolName = intent.getStringExtra(EXTRA_TOOL_NAME);
        pendingCommand = intent.getStringExtra(EXTRA_COMMAND);
        pendingAutoRun = true;
        if (tool == null) {
            appendOutput("Herramienta de terminal desconocida: " + toolId);
            return;
        }
        pendingTool = tool;
        int index = ToolCatalog.all().indexOf(tool);
        if (index >= 0)
            toolSpinner.setSelection(index);
        refreshToolInfo();
        refreshDistroList();
        String shownName = pendingToolName == null
                ? tool.name : pendingToolName;
        appendOutput("Herramienta elegida con Terminal: " + shownName
                + ". Comando preparado: " + pendingCommand);
        if (!toolCompatibleWithPrivilege(tool)) {
            appendOutput(tool.name + " no es compatible en modo "
                    + privilegeLabel() + ": necesita root (red cruda, "
                    + "CAP_NET_RAW/CAP_NET_ADMIN). No se descarga "
                    + "ninguna distribución porque dentro de proot "
                    + "tampoco tendría ese privilegio. Activa root "
                    + "en Ajustes o usa Manualmente.");
            return;
        }
        DistroManager.Installed compatible =
                distroManager.compatibleInstalledFor(tool);
        if (compatible != null) {
            appendOutput("Se usará " + compatible.label()
                    + ", ya instalada, por ser compatible. "
                    + "No se descarga ninguna distribución.");
            runToolInDistro(compatible, tool, pendingCommand);
            return;
        }
        appendOutput("Ninguna distribución instalada es compatible con "
                + tool.name + ": elige cuál descargar.");
        showDistroChooser(tool, pendingCommand, true);
    }

    /** Lista las 12 distribuciones para descargar una. */
    private void showDistroChooser(final ToolCatalog.Tool tool,
                                   final String command,
                                   final boolean autoRun) {
        pendingTool = tool;
        pendingCommand = command;
        pendingAutoRun = autoRun;
        final List<DistroCatalog.Distro> distros = DistroCatalog.all();
        String[] labels = new String[distros.size()];
        for (int i = 0; i < distros.size(); i++) {
            DistroCatalog.Distro distro = distros.get(i);
            StringBuilder label = new StringBuilder();
            if (distro.id.equals(tool.recommendedDistroId))
                label.append("★ ");
            label.append(distro.name).append(" · ")
                    .append(distro.family.manager);
            if (distro.installable) {
                label.append(" · ≈ ").append(distro.baseDownloadMb)
                        .append(" MiB base");
                if (tool.packageFor(distro) == null)
                    label.append(" · sin paquete para ")
                            .append(tool.name);
            } else {
                label.append(" · no instalable todavía");
            }
            if (distro.id.equals(tool.recommendedDistroId))
                label.append(" · recomendada ")
                        .append(tool.recommendedVariant.label);
            labels[i] = label.toString();
        }
        DistroCatalog.Distro recommended =
                DistroCatalog.byId(tool.recommendedDistroId);
        new AlertDialog.Builder(this)
                .setTitle("¿Qué distribución descargar para "
                        + tool.name + "?")
                .setItems(labels, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        DistroCatalog.Distro distro = distros.get(which);
                        AppLog.button("Terminal: distribución elegida "
                                + distro.name + " para " + tool.name);
                        if (!distro.installable) {
                            new AlertDialog.Builder(TerminalActivity.this)
                                    .setTitle(distro.name)
                                    .setMessage(distro.notInstallableReason)
                                    .setPositiveButton("Ver distribuciones",
                                            new DialogInterface.OnClickListener() {
                                                @Override
                                                public void onClick(
                                                        DialogInterface d,
                                                        int w) {
                                                    showDistroChooser(tool,
                                                            command, autoRun);
                                                }
                                            })
                                    .setNegativeButton(R.string.cancel, null)
                                    .show();
                            return;
                        }
                        if (tool.packageFor(distro) == null) {
                            new AlertDialog.Builder(TerminalActivity.this)
                                    .setTitle(distro.name)
                                    .setMessage("En " + distro.name
                                            + " no consta paquete de "
                                            + tool.name + ". Elige otra "
                                            + "distribución; la recomendada es "
                                            + (recommended == null ? "-"
                                                    : recommended.name)
                                            + " en tamaño "
                                            + tool.recommendedVariant.label
                                            + ".")
                                    .setPositiveButton("Ver distribuciones",
                                            new DialogInterface.OnClickListener() {
                                                @Override
                                                public void onClick(
                                                        DialogInterface d,
                                                        int w) {
                                                    showDistroChooser(tool,
                                                            command, autoRun);
                                                }
                                            })
                                    .setNegativeButton(R.string.cancel, null)
                                    .show();
                            return;
                        }
                        chooseVariant(distro, tool);
                    }
                })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    /** Ejecuta la herramienta dentro de una distro ya instalada. */
    private void runToolInDistro(DistroManager.Installed entry,
                                 ToolCatalog.Tool tool,
                                 String command) {
        selectedDistro = entry;
        shellKind = ShellKind.DISTRO;
        userPickedInsideMode = true;
        refreshModeSpinner();
        if (entryMethod(entry) == null) {
            appendOutput("No se puede entrar en " + entry.label()
                    + " todavía (sin proot en el APK y sin root "
                    + "activo), así que " + tool.name
                    + " no se ejecuta dentro. Activa root en Ajustes "
                    + "para entrar por chroot.");
            return;
        }
        String run = command == null || command.trim().isEmpty()
                ? tool.exampleCommand : command;
        if (AdbBridge.isAdbCommand(run)) {
            appendOutput("Arrancando proceso en Terminal: " + run);
            runCommand(run);
            return;
        }
        if (distroManager.toolPresent(entry, tool)) {
            appendOutput(tool.name + " ya está dentro de "
                    + entry.label() + ". Arrancando proceso: " + run);
            runCommand(run);
            return;
        }
        String pkg = tool.packageFor(entry.distro);
        if (pkg == null) {
            appendOutput("En " + entry.label() + " no consta paquete de "
                    + tool.name + "; elige otra distribución.");
            showDistroChooser(tool, run, pendingAutoRun);
            return;
        }
        java.util.LinkedHashSet<String> packages =
                new java.util.LinkedHashSet<String>();
        for (String pending : entry.pendingPackages)
            packages.add(pending);
        packages.add(pkg);
        String[] packageArray = packages.toArray(new String[0]);
        appendOutput("Falta " + tool.name + " dentro de "
                + entry.label() + ": se instalará solo lo necesario ("
                + join(packageArray) + ") con "
                + entry.distro.family.manager
                + " y después arrancará el proceso.");
        String prepare = DistroCatalog.prepareCommand(entry.distro);
        String install = DistroCatalog.installCommand(
                entry.distro.family, packageArray);
        String chain = (prepare != null ? prepare + "; " : "")
                + install + " && " + run;
        runCommand(chain);
    }

    /** Tras instalar una distro, continúa con la herramienta. */
    private void continuePendingTool(DistroManager.Installed entry) {
        if (entry == null || pendingTool == null)
            return;
        selectedDistro = entry;
        shellKind = ShellKind.DISTRO;
        userPickedInsideMode = true;
        refreshModeSpinner();
        if (pendingAutoRun) {
            runToolInDistro(entry, pendingTool, pendingCommand);
        } else {
            appendOutput("Distribución lista: " + entry.label()
                    + ". Comando de ejemplo preparado: "
                    + pendingTool.exampleCommand);
            outputView.setInputText(pendingTool.exampleCommand);
        }
    }

    @Override
    protected void onDestroy() {
        stopCurrentProcess();
        executor.shutdownNow();
        if (usbPermissionReceiver != null) {
            try {
                unregisterReceiver(usbPermissionReceiver);
            } catch (Exception e) {
                // Ya desregistrado.
            }
        }
        super.onDestroy();
    }

    /**
     * Con el teclado visible (IME) se ocultan el selector de
     * shell, los botones y la zona de herramientas/
     * distribuciones: con adjustResize la ventana se encoge y
     * esas zonas fijas (botones 2x2 + ScrollView de 220dp)
     * aplastaban la consola hasta no poder ver ni escribir.
     * Al cerrar el teclado todo vuelve a su sitio. La consola
     * conserva además minHeight en el layout.
     */
    private void setupKeyboardInsets() {
        final View[] collapsible = new View[]{
                findViewById(R.id.terminalSessionCard),
                findViewById(R.id.terminalDistroChipsScroll),
                findViewById(R.id.terminalDistributionsSection),
                findViewById(R.id.terminalAdvancedSection)};
        View root = findViewById(R.id.terminalRoot);
        if (root == null)
            return;
        final float density = getResources()
                .getDisplayMetrics().density;
        // Con adjustResize y decorFitsSystemWindows por defecto
        // el inset IME no siempre llega a la raíz (comprobado
        // en el clon: la consola quedaba a 0 con el teclado
        // abierto): el marco visible manda como respaldo.
        root.getViewTreeObserver().addOnGlobalLayoutListener(
                new android.view.ViewTreeObserver
                        .OnGlobalLayoutListener() {
                    @Override
                    public void onGlobalLayout() {
                        android.graphics.Rect frame =
                                new android.graphics.Rect();
                        root.getWindowVisibleDisplayFrame(frame);
                        int hidden = root.getRootView()
                                .getHeight() - frame.bottom;
                        applyKeyboardVisibility(collapsible,
                                hidden > 120 * density);
                    }
                });
        ViewCompat.setOnApplyWindowInsetsListener(root,
                new androidx.core.view.OnApplyWindowInsetsListener() {
                    @Override
                    public WindowInsetsCompat onApplyWindowInsets(
                            View view, WindowInsetsCompat insets) {
                        int imeBottom = insets.getInsets(
                                WindowInsetsCompat.Type.ime()).bottom;
                        // Umbral sobre la barra de navegación:
                        // isVisible(ime) no es fiable antes de
                        // API 30, el inset inferior sí.
                        boolean keyboardVisible =
                                imeBottom > 120 * density;
                        applyKeyboardVisibility(collapsible,
                                keyboardVisible);
                        return insets;
                    }
                });
    }

    private void applyKeyboardVisibility(View[] collapsible,
                                         boolean keyboardVisible) {
        int visibility = keyboardVisible
                ? View.GONE : View.VISIBLE;
        for (View zone : collapsible)
            if (zone != null
                    && zone.getVisibility() != visibility)
                zone.setVisibility(visibility);
        if (keyboardVisible && outputView != null)
            outputView.post(new Runnable() {
                @Override
                public void run() {
                    outputView.setSelection(
                            outputView.getText().length());
                }
            });
    }

    private void bindViews() {
        statusView = findViewById(R.id.terminalStatus);
        installedList = findViewById(R.id.terminalInstalledList);
        toolSpinner = findViewById(R.id.terminalToolSpinner);
        toolInfo = findViewById(R.id.terminalToolInfo);
        distroList = findViewById(R.id.terminalDistroList);
        installProgress = findViewById(R.id.terminalInstallProgress);
        installStatus = findViewById(R.id.terminalInstallStatus);
        cancelInstallButton = findViewById(R.id.terminalCancelInstall);
        modeSpinner = findViewById(R.id.terminalModeSpinner);
        modeInfo = findViewById(R.id.terminalModeInfo);
        outputView = findViewById(R.id.terminalOutput);
        stopButton = findViewById(R.id.terminalStop);
        distroChips = findViewById(R.id.terminalDistroChips);
        commandInput = findViewById(R.id.terminalCommandInput);
        sessionPrompt = findViewById(R.id.terminalSessionPrompt);
        sessionState = findViewById(R.id.terminalSessionState);
        consoleTitle = findViewById(R.id.terminalConsoleTitle);
        outputView.setOnSubmitListener(
                new TerminalView.OnSubmitListener() {
                    @Override
                    public boolean onSubmit(String line) {
                        return submitInput(line);
                    }

                    @Override
                    public void onInterrupt() {
                        AppLog.button("Terminal: Ctrl+C");
                        if (commandRunning)
                            stopCurrentProcess();
                        else
                            appendOutput("^C");
                    }

                    @Override
                    public void onClear() {
                        clearConsole();
                    }
                });

        findViewById(R.id.terminalBack).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Terminal: atrás");
                        finish();
                    }
                });
        stopButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                AppLog.button("Terminal: Detener");
                stopCurrentProcess();
            }
        });
        findViewById(R.id.terminalClear).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        clearConsole();
                    }
                });
        findViewById(R.id.terminalRunTool).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Terminal: Ejecutar herramienta "
                                + selectedTool().name);
                        runSelectedTool();
                    }
                });
        cancelInstallButton.setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button(
                                "Terminal: Cancelar instalación");
                        installCancelled.set(true);
                        installStatus.setText(
                                R.string.ui_terminal_cancelling);
                    }
                });
        findViewById(R.id.terminalPkgUpdate).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button(
                                "Terminal: Actualizar índices");
                        packageManagerAction(true);
                    }
                });
        findViewById(R.id.terminalPkgInstall).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button(
                                "Terminal: Instalar paquete");
                        packageManagerAction(false);
                    }
                });
    }

    // ------------------------------------------------------------------
    // Estado, instaladas, herramientas y distribuciones
    // ------------------------------------------------------------------

    /** Diseño 04: menú, copiar, pantalla completa y comandos rápidos. */
    private void setupDesign04() {
        findViewById(R.id.terminalMenu).setOnClickListener(v -> {
            String[] items = {"Detener proceso", "Limpiar consola",
                    "Actualizar índices", "Instalar paquete...",
                    "Tipo de shell"};
            new AlertDialog.Builder(this)
                    .setTitle("Terminal")
                    .setItems(items, (dialog, which) -> {
                        if (which == 0)
                            stopCurrentProcess();
                        else if (which == 1)
                            clearConsole();
                        else if (which == 2)
                            packageManagerAction(true);
                        else if (which == 3)
                            packageManagerAction(false);
                        else
                            modeSpinner.performClick();
                    })
                    .setNegativeButton(R.string.cancel, null)
                    .show();
        });
        findViewById(R.id.terminalCopy).setOnClickListener(v -> {
            ClipboardManager clipboard = (ClipboardManager)
                    getSystemService(Context.CLIPBOARD_SERVICE);
            if (clipboard != null) {
                clipboard.setPrimaryClip(ClipData.newPlainText(
                        "Terminal cSploit", outputView.getText()));
                Toast.makeText(this, "Salida copiada",
                        Toast.LENGTH_SHORT).show();
            }
        });
        findViewById(R.id.terminalFullscreen).setOnClickListener(v -> {
            consoleFullscreen = !consoleFullscreen;
            LinearLayout.LayoutParams params =
                    (LinearLayout.LayoutParams) outputView.getLayoutParams();
            params.height = dp(consoleFullscreen ? 520 : 300);
            outputView.setLayoutParams(params);
            int visibility = consoleFullscreen ? View.GONE : View.VISIBLE;
            findViewById(R.id.terminalSessionCard)
                    .setVisibility(visibility);
            findViewById(R.id.terminalDistroChipsScroll)
                    .setVisibility(visibility);
            findViewById(R.id.terminalDistributionsSection)
                    .setVisibility(visibility);
            findViewById(R.id.terminalAdvancedSection)
                    .setVisibility(visibility);
        });
        findViewById(R.id.terminalDistrosVerTodas)
                .setOnClickListener(v -> {
                    showAllDistros = !showAllDistros;
                    ((TextView) v).setText(showAllDistros
                            ? "Ver menos ‹" : "Ver todas ›");
                    refreshDistroList();
                });
        findViewById(R.id.terminalCommandSend)
                .setOnClickListener(v -> submitCommandBar());
        commandInput.setOnEditorActionListener((view, actionId, event) -> {
            submitCommandBar();
            return true;
        });
        findViewById(R.id.terminalKeyboard).setOnClickListener(v -> {
            outputView.requestFocusAndKeyboard();
            InputMethodManager imm = (InputMethodManager)
                    getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null)
                imm.showSoftInput(outputView,
                        InputMethodManager.SHOW_IMPLICIT);
        });
        LinearLayout quick = findViewById(R.id.terminalQuickChips);
        String[] commands = {"nmap", "ping", "whois", "ssh", "curl",
                "ls -la", "+"};
        for (String command : commands) {
            TextView chip = new TextView(this);
            chip.setText(command);
            chip.setTextColor(0xFFD7E8DA);
            chip.setTextSize(13);
            chip.setGravity(Gravity.CENTER);
            chip.setBackgroundResource(R.drawable.bg_design04_chip);
            chip.setPadding(dp(14), dp(7), dp(14), dp(7));
            chip.setClickable(true);
            chip.setFocusable(true);
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            params.setMarginEnd(dp(8));
            chip.setLayoutParams(params);
            chip.setOnClickListener(v -> {
                AppLog.button("Terminal comando rápido: " + command);
                if ("+".equals(command)) {
                    packageManagerAction(false);
                } else if ("ls -la".equals(command)) {
                    runCommand(command);
                } else {
                    commandInput.setText(command + " ");
                    commandInput.setSelection(
                            commandInput.getText().length());
                    commandInput.requestFocus();
                    InputMethodManager imm = (InputMethodManager)
                            getSystemService(Context.INPUT_METHOD_SERVICE);
                    if (imm != null)
                        imm.showSoftInput(commandInput,
                                InputMethodManager.SHOW_IMPLICIT);
                }
            });
            quick.addView(chip);
        }
    }

    private void submitCommandBar() {
        String command = commandInput.getText().toString().trim();
        if (command.isEmpty()) {
            outputView.requestFocusAndKeyboard();
            return;
        }
        commandInput.setText("");
        submitInput(command);
    }

    private void updateSessionCard() {
        if (sessionPrompt != null)
            sessionPrompt.setText(promptText().trim());
        if (sessionState != null)
            sessionState.setText(commandRunning
                    ? "● Ejecutando" : "● Activa");
        if (consoleTitle != null) {
            String shell = shellKind == ShellKind.DISTRO
                    && selectedDistro != null
                    ? selectedDistro.distro.family.manager
                    : shellKind == ShellKind.ROOT ? "root"
                    : shellKind == ShellKind.SHIZUKU ? "shizuku" : "sh";
            consoleTitle.setText(shell + " • 80×24");
        }
    }

    /** Chips horizontales de las 12 distribuciones. */
    private void refreshDistroChips() {
        if (distroChips == null)
            return;
        distroChips.removeAllViews();
        ToolCatalog.Tool tool = selectedTool();
        for (final DistroCatalog.Distro distro : DistroCatalog.all()) {
            boolean installedDistro = false;
            for (DistroManager.Installed entry : installed)
                if (entry.distro.id.equals(distro.id))
                    installedDistro = true;
            boolean recommended = distro.id.equals(tool.recommendedDistroId);
            TextView chip = new TextView(this);
            chip.setText((recommended ? "★ " : "")
                    + distro.name.replace(" Linux", "")
                            .replace(" ARM", "")
                    + (installedDistro ? " ✓" : ""));
            chip.setGravity(Gravity.CENTER);
            chip.setTextSize(13);
            chip.setTextColor(installedDistro || recommended
                    ? 0xFF021006 : 0xFFD7E8DA);
            chip.setBackgroundResource(installedDistro || recommended
                    ? R.drawable.bg_button_primary_ui
                    : R.drawable.bg_design04_chip);
            chip.setPadding(dp(14), dp(10), dp(14), dp(10));
            chip.setClickable(true);
            chip.setFocusable(true);
            LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            params.setMarginEnd(dp(8));
            chip.setLayoutParams(params);
            chip.setOnClickListener(v -> onDistroChosen(distro));
            distroChips.addView(chip);
        }
    }

    private void onDistroChosen(DistroCatalog.Distro distro) {
        AppLog.button("Terminal: distribución " + distro.name);
        for (DistroManager.Installed entry : installed) {
            if (entry.distro.id.equals(distro.id)) {
                selectedDistro = entry;
                shellKind = ShellKind.DISTRO;
                userPickedInsideMode = true;
                refreshModeSpinner();
                updateSessionCard();
                appendOutput("Distribución elegida: " + entry.label()
                        + ", ya instalada. No se descarga nada.");
                return;
            }
        }
        if (!distro.installable) {
            new AlertDialog.Builder(this)
                    .setTitle(distro.name)
                    .setMessage(distro.notInstallableReason)
                    .setPositiveButton(R.string.ui_close, null)
                    .show();
            return;
        }
        chooseVariant(distro);
    }

    private void showDistroDetail(DistroCatalog.Distro distro) {
        String message = distro.description + "\n\n" + distro.features
                + (distro.installable
                        ? "\n\nDescarga base aproximada: "
                                + distro.baseDownloadMb + " MiB · "
                                + distro.family.manager
                        : "\n\nNo instalable todavía: "
                                + distro.notInstallableReason)
                + (distro.warning == null ? ""
                        : "\n\nAviso: " + distro.warning);
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(distro.name)
                .setMessage(message)
                .setNegativeButton(R.string.cancel, null);
        if (distro.installable)
            builder.setPositiveButton("Instalar",
                    (dialog, which) -> onDistroChosen(distro));
        builder.show();
    }

    private void refreshAll() {
        installed = distroManager.listInstalled();
        if (selectedDistro != null) {
            DistroManager.Installed stillThere = distroManager.find(
                    selectedDistro.distro.id, selectedDistro.variant);
            selectedDistro = stillThere;
        }
        // El shell lo elige el usuario arriba; por defecto
        // Android. Una distribución solo entra si la elige.
        if (shellKind == ShellKind.DISTRO
                && selectedDistro == null)
            shellKind = ShellKind.ANDROID;
        refreshStatus();
        refreshInstalledList();
        refreshToolInfo();
        refreshDistroChips();
        refreshDistroList();
        refreshModeSpinner();
        updateSessionCard();
    }

    /** Mejor modo disponible: Root > Shizuku > normal. */
    private EntryMode.Privilege privilege() {
        PrivilegeProvider.Level level = PrivilegeProvider.getLevel();
        if (level == PrivilegeProvider.Level.ROOT)
            return EntryMode.Privilege.ROOT;
        if (level == PrivilegeProvider.Level.SHIZUKU)
            return EntryMode.Privilege.SHIZUKU;
        return EntryMode.Privilege.NORMAL;
    }

    private String privilegeLabel() {
        EntryMode.Privilege privilege = privilege();
        if (privilege == EntryMode.Privilege.ROOT)
            return "Root activo";
        if (privilege == EntryMode.Privilege.SHIZUKU)
            return "Shizuku (shell, sin red cruda)";
        return "Normal (sin privilegios)";
    }

    private void refreshStatus() {
        File proot = distroManager.findProot(this);
        StringBuilder builder = new StringBuilder();
        builder.append("Modo: ").append(privilegeLabel()).append(". ");
        builder.append(EntryMode.notice(privilege(),
                proot != null)).append(" ");
        builder.append(installed.isEmpty()
                ? "Sin distribuciones instaladas."
                : installed.size() + " distribución(es) instalada(s), "
                        + "cada una aislada en su carpeta.");
        statusView.setText(builder.toString());
    }

    private void refreshInstalledList() {
        installedList.removeAllViews();
        if (installed.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText(R.string.ui_terminal_none_installed);
            installedList.addView(empty);
            return;
        }
        for (final DistroManager.Installed entry : installed) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(0, dp(8), 0, dp(8));
            TextView title = new TextView(this);
            title.setText(entry.label() + " · "
                    + entry.distro.family.manager);
            title.setTextSize(14);
            row.addView(title);
            TextView detail = new TextView(this);
            long usage = distroManager.diskUsageBytes(entry.rootfsDir);
            StringBuilder text = new StringBuilder();
            text.append(entry.rootfsDir.getPath()).append("\n≈ ")
                    .append(formatMb(usage)).append(" en disco");
            if (entry.pendingPackages.length > 0)
                text.append("\nPaquetes del tamaño elegido pendientes "
                        + "de instalar dentro: ")
                        .append(join(entry.pendingPackages));
            detail.setText(text.toString());
            detail.setTextSize(12);
            row.addView(detail);
            LinearLayout buttons = new LinearLayout(this);
            buttons.setOrientation(LinearLayout.HORIZONTAL);
            Button use = new Button(this);
            use.setText(R.string.ui_terminal_use);
            use.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    AppLog.button("Terminal: Usar "
                            + entry.label());
                    selectedDistro = entry;
                    shellKind = ShellKind.DISTRO;
                    userPickedInsideMode = true;
                    refreshModeSpinner();
                    appendOutput("Distribución elegida: "
                            + entry.label());
                }
            });
            buttons.addView(use);
            if (entry.pendingPackages.length > 0) {
                Button pending = new Button(this);
                pending.setText(R.string.ui_terminal_install_pending);
                pending.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button("Terminal: Instalar "
                                + "pendientes en " + entry.label());
                        selectedDistro = entry;
                        shellKind = ShellKind.DISTRO;
                        refreshModeSpinner();
                        installPendingPackages(entry);
                    }
                });
                buttons.addView(pending);
            }
            Button delete = new Button(this);
            delete.setText(R.string.ui_terminal_delete);
            delete.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    AppLog.button("Terminal: Eliminar "
                            + entry.label());
                    confirmDelete(entry);
                }
            });
            buttons.addView(delete);
            row.addView(buttons);
            installedList.addView(row);
        }
    }

    private void confirmDelete(final DistroManager.Installed entry) {
        new AlertDialog.Builder(this)
                .setTitle(R.string.ui_terminal_delete)
                .setMessage(getString(R.string.ui_terminal_delete_msg,
                        entry.label()))
                .setPositiveButton(R.string.yes,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                executor.execute(new Runnable() {
                                    @Override
                                    public void run() {
                                        final boolean ok =
                                                distroManager.delete(entry);
                                        runOnUiThread(new Runnable() {
                                            @Override
                                            public void run() {
                                                appendOutput(ok
                                                        ? "Borrada "
                                                                + entry.label()
                                                        : "No se pudo "
                                                                + "borrar "
                                                                + entry.label());
                                                if (selectedDistro == entry)
                                                    selectedDistro = null;
                                                refreshAll();
                                            }
                                        });
                                    }
                                });
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void setupToolSpinner() {
        List<String> labels = new ArrayList<String>();
        for (ToolCatalog.Tool tool : ToolCatalog.all())
            labels.add(tool.name);
        toolSpinner.setAdapter(new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_dropdown_item, labels));
        toolSpinner.setOnItemSelectedListener(
                new AdapterView.OnItemSelectedListener() {
                    @Override
                    public void onItemSelected(AdapterView<?> parent,
                                               View view, int position,
                                               long id) {
                        refreshToolInfo();
                        refreshDistroList();
                    }

                    @Override
                    public void onNothingSelected(AdapterView<?> parent) {
                    }
                });
    }

    private ToolCatalog.Tool selectedTool() {
        int position = toolSpinner.getSelectedItemPosition();
        if (position < 0 || position >= ToolCatalog.all().size())
            return ToolCatalog.all().get(0);
        return ToolCatalog.all().get(position);
    }

    private boolean toolCompatibleWithPrivilege(ToolCatalog.Tool tool) {
        // Red cruda solo con root; Shizuku (shell) no lo da.
        return tool.privilege != ToolCatalog.Privilege.ROOT_RAW
                || EntryMode.rawNetworkCompatible(privilege());
    }

    private void refreshToolInfo() {
        ToolCatalog.Tool tool = selectedTool();
        DistroCatalog.Distro recommended =
                DistroCatalog.byId(tool.recommendedDistroId);
        StringBuilder builder = new StringBuilder();
        builder.append(tool.description).append("\n");
        builder.append("Distribución recomendada: ")
                .append(recommended != null ? recommended.name : "-")
                .append(" · Tamaño recomendado: ")
                .append(tool.recommendedVariant.label).append(" — ")
                .append(tool.variantReason).append("\n");
        builder.append("Dependencias: ").append(tool.dependencies)
                .append("\n");
        if (tool.privilege == ToolCatalog.Privilege.ROOT_RAW) {
            builder.append(PrivilegeProvider.isRootActive()
                    ? "Privilegio: root (red cruda), activo.\n"
                    : "No compatible en modo "
                            + (PrivilegeProvider.getLevel()
                                    == PrivilegeProvider.Level.SHIZUKU
                                    ? "Shizuku" : "Normal")
                            + ": necesita root (red cruda, "
                            + "CAP_NET_RAW/CAP_NET_ADMIN) y Android no "
                            + "lo permite sin root. Shizuku corre como "
                            + "shell y tampoco lo da.\n");
        } else {
            builder.append("Privilegio: usuario normal.\n");
        }
        if (tool.existingModule != null)
            builder.append("Ya en cSploit: ").append(tool.existingModule)
                    .append("\n");
        if (tool.warning != null)
            builder.append("Aviso: ").append(tool.warning).append("\n");
        DistroManager.Installed compatible =
                distroManager.compatibleInstalledFor(tool);
        if (compatible != null)
            builder.append("Se usará ").append(compatible.label())
                    .append(", ya instalada, por ser compatible. "
                            + "No se descarga nada"
                            + (distroManager.toolPresent(compatible, tool)
                                    ? "; la herramienta ya está dentro."
                                    : "; falta la herramienta y se "
                                            + "instalará solo su paquete."))
                    .append("\n");
        toolInfo.setText(builder.toString());
    }

    private void refreshDistroList() {
        distroList.removeAllViews();
        ToolCatalog.Tool tool = selectedTool();
        List<DistroCatalog.Distro> distros = DistroCatalog.all();
        int count = showAllDistros ? distros.size()
                : Math.min(4, distros.size());
        for (int i = 0; i < count; i++) {
            final DistroCatalog.Distro distro = distros.get(i);
            DistroManager.Installed installedEntry = null;
            for (DistroManager.Installed entry : installed)
                if (entry.distro.id.equals(distro.id))
                    installedEntry = entry;
            final boolean isInstalled = installedEntry != null;
            boolean recommended = distro.id.equals(tool.recommendedDistroId);

            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setBackgroundResource(R.drawable.bg_design04_card);
            row.setPadding(dp(12), dp(10), dp(12), dp(10));
            LinearLayout.LayoutParams rowParams = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            rowParams.topMargin = dp(8);
            row.setLayoutParams(rowParams);
            row.setClickable(true);
            row.setFocusable(true);
            row.setOnClickListener(v -> showDistroDetail(distro));

            TextView icon = new TextView(this);
            icon.setText(distro.name.substring(0, 1));
            icon.setGravity(Gravity.CENTER);
            icon.setTextColor(0xFF39FF6A);
            icon.setTextSize(20);
            icon.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            icon.setBackgroundResource(R.drawable.bg_design04_icon);
            row.addView(icon, new LinearLayout.LayoutParams(dp(48), dp(48)));

            LinearLayout texts = new LinearLayout(this);
            texts.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams textParams = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            textParams.setMarginStart(dp(12));
            texts.setLayoutParams(textParams);
            TextView title = new TextView(this);
            title.setText(distro.name
                    + (recommended ? "  ★ recomendada" : ""));
            title.setTextColor(0xFFFFFFFF);
            title.setTextSize(16);
            title.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
            texts.addView(title);
            TextView detail = new TextView(this);
            detail.setText(distro.family.manager + " · "
                    + (distro.installable
                            ? "≈ " + distro.baseDownloadMb + " MiB base"
                            : "no instalable todavía")
                    + (isInstalled
                            ? " · " + installedEntry.variant.label : ""));
            detail.setTextColor(0xFFB9D8C0);
            detail.setTextSize(13);
            texts.addView(detail);
            row.addView(texts);

            Button action = new Button(this);
            action.setText(isInstalled ? "Instalada ✓"
                    : distro.installable ? "Instalar" : "Ver motivo");
            action.setAllCaps(false);
            action.setTextSize(13);
            action.setTextColor(isInstalled ? 0xFF021006 : 0xFF39FF6A);
            action.setBackgroundResource(isInstalled
                    ? R.drawable.bg_button_primary_ui
                    : R.drawable.bg_button_outline_ui);
            action.setMinWidth(0);
            action.setPadding(dp(14), 0, dp(14), 0);
            action.setOnClickListener(v -> onDistroChosen(distro));
            row.addView(action, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, dp(42)));
            distroList.addView(row);
        }
    }

    // ------------------------------------------------------------------
    // Instalacion de distribuciones
    // ------------------------------------------------------------------

    private void chooseVariant(final DistroCatalog.Distro distro) {
        ToolCatalog.Tool tool = selectedTool();
        pendingTool = tool;
        pendingCommand = tool.exampleCommand;
        pendingAutoRun = false;
        chooseVariant(distro, tool);
    }

    private void chooseVariant(final DistroCatalog.Distro distro,
                               final ToolCatalog.Tool tool) {
        final DistroCatalog.Variant[] variants =
                DistroCatalog.Variant.values();
        String[] labels = new String[variants.length];
        int checked = 0;
        for (int i = 0; i < variants.length; i++) {
            StringBuilder label = new StringBuilder();
            label.append(variants[i].label).append(" — ≈ ")
                    .append(distro.approxDownloadMb(variants[i]))
                    .append(" MiB de descarga");
            if (variants[i] == DistroCatalog.Variant.MINIMA)
                label.append(". Solo el rootfs; al ejecutar una "
                        + "herramienta se instala solo lo necesario.");
            else if (variants[i] == DistroCatalog.Variant.MAXIMA)
                label.append(". Rootfs + conjunto de herramientas de "
                        + "red/seguridad.");
            else
                label.append(". Suite completa"
                        + (distro.ultraDirectUrl != null
                                || distro.ultraListingPattern != null
                                ? " (rootfs completo oficial)"
                                : " de herramientas") + ".");
            if (distro.id.equals(tool.recommendedDistroId)
                    && variants[i] == tool.recommendedVariant) {
                label.append(" ★ Recomendado para ").append(tool.name)
                        .append(": ").append(tool.variantReason);
                checked = i;
            }
            labels[i] = label.toString();
        }
        final int[] chosen = new int[]{checked};
        new AlertDialog.Builder(this)
                .setTitle(getString(R.string.ui_terminal_choose_size,
                        distro.name))
                .setSingleChoiceItems(labels, checked,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                chosen[0] = which;
                            }
                        })
                .setPositiveButton(R.string.ui_terminal_install,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                confirmInstall(distro,
                                        variants[chosen[0]], tool);
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void confirmInstall(final DistroCatalog.Distro distro,
                                final DistroCatalog.Variant variant,
                                final ToolCatalog.Tool tool) {
        DistroManager.Installed existing =
                distroManager.find(distro.id, variant);
        if (existing != null) {
            appendOutput("Se usará " + existing.label()
                    + ", ya instalada, por ser compatible. No se "
                    + "descarga nada.");
            selectedDistro = existing;
            shellKind = ShellKind.DISTRO;
            refreshModeSpinner();
            if (pendingTool != null)
                continuePendingTool(existing);
            return;
        }
        String message = "Se descargará el rootfs ARM64 oficial de "
                + distro.name + " (" + variant.label + ", ≈ "
                + distro.approxDownloadMb(variant)
                + " MiB; el tamaño real se comprueba al descargar) y "
                + "se extraerá en "
                + distroManager.rootfsDir(distro, variant).getPath()
                + ". Ocupa en disco unas 2-3 veces la descarga. "
                + "Mejor con Wi-Fi."
                + (distro.extraPackages(variant).length > 0
                        ? "\n\nLos paquetes del tamaño elegido se "
                                + "instalan dentro con "
                                + distro.family.manager
                                + " cuando se pueda entrar en la "
                                + "distribución (proot o root); si no, "
                                + "quedan pendientes y se dice."
                        : "");
        new AlertDialog.Builder(this)
                .setTitle(getString(R.string.ui_terminal_install_distro,
                        distro.name))
                .setMessage(message)
                .setPositiveButton(R.string.ui_terminal_install,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                installDistro(distro, variant,
                                        new Runnable() {
                                            @Override
                                            public void run() {
                                                continuePendingTool(
                                                        distroManager.find(
                                                                distro.id,
                                                                variant));
                                            }
                                        });
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void installDistro(final DistroCatalog.Distro distro,
                               final DistroCatalog.Variant variant) {
        installDistro(distro, variant, null);
    }

    private void installDistro(final DistroCatalog.Distro distro,
                               final DistroCatalog.Variant variant,
                               final Runnable afterInstall) {
        installCancelled.set(false);
        installProgress.setVisibility(View.VISIBLE);
        installProgress.setProgress(0);
        installStatus.setVisibility(View.VISIBLE);
        cancelInstallButton.setVisibility(View.VISIBLE);
        installStatus.setText(getString(
                R.string.ui_terminal_installing, distro.name));
        executor.execute(new Runnable() {
            @Override
            public void run() {
                File archive = new File(getCacheDir(),
                        distro.id + "-" + variant.id + ".rootfs");
                File partial = new File(distroManager.distrosDir(),
                        distro.id + "-" + variant.id + ".partial");
                File target = distroManager.rootfsDir(distro, variant);
                try {
                    String url = RootfsInstaller.resolveUrl(distro,
                            variant, installCancelled);
                    appendOutput("Descargando rootfs oficial: " + url);
                    RootfsInstaller.Result result =
                            RootfsInstaller.download(url, archive,
                                    new RootfsInstaller.Progress() {
                                        @Override
                                        public void onProgress(
                                                String phase, long done,
                                                long total) {
                                            updateInstallProgress(done,
                                                    total);
                                        }
                                    }, installCancelled);
                    appendOutput("Descarga verificada: "
                            + result.downloadedBytes + " bytes, "
                            + "SHA-256 " + result.sha256);
                    RootfsInstaller.deleteRecursively(partial);
                    RootfsInstaller.extract(archive, distro.archiveKind,
                            partial, distroManager.symlinkCreator(),
                            new RootfsInstaller.Progress() {
                                @Override
                                public void onProgress(String phase,
                                                       long done,
                                                       long total) {
                                    updateInstallStatus("Extrayendo… "
                                            + done + " archivos");
                                }
                            }, installCancelled, result);
                    appendOutput("Extraídos " + result.filesExtracted
                            + " archivos y " + result.symlinksCreated
                            + " enlaces; omitidos "
                            + result.skippedEntries + " (nodos de "
                            + "dispositivo o rutas fuera del rootfs, "
                            + "que sin root no se pueden crear).");
                    if (!new File(partial, "etc").isDirectory())
                        throw new java.io.IOException(
                                "El rootfs extraído no contiene etc/: "
                                        + "no se marca como instalado.");
                    RootfsInstaller.deleteRecursively(target);
                    if (!partial.renameTo(target))
                        throw new java.io.IOException(
                                "No se pudo mover el rootfs a su carpeta");
                    DistroManager.Installed entry =
                            distroManager.newInstalled(distro, variant,
                                    target,
                                    distro.extraPackages(variant),
                                    result.sourceUrl, result.sha256);
                    distroManager.writeMarker(entry);
                    ensureAdbShim(entry);
                    appendOutput(distro.name + " (" + variant.label
                            + ") instalada en " + target.getPath());
                    if (entry.pendingPackages.length > 0)
                        appendOutput("Paquetes pendientes de instalar "
                                + "dentro con " + distro.family.manager
                                + ": " + join(entry.pendingPackages)
                                + ". Se instalan al entrar en la "
                                + "distribución (proot o root).");
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            selectedDistro = distroManager.find(
                                    distro.id, variant);
                            if (selectedDistro != null)
                                shellKind = ShellKind.DISTRO;
                            refreshAll();
                            if (afterInstall != null)
                                afterInstall.run();
                        }
                    });
                } catch (Exception e) {
                    AppLog.error("Instalación de " + distro.name
                            + " (" + variant.label + ") falló", e);
                    RootfsInstaller.deleteRecursively(partial);
                    appendOutput("Instalación de " + distro.name
                            + " falló: " + e.getMessage());
                } finally {
                    archive.delete();
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            installProgress.setVisibility(View.GONE);
                            installStatus.setVisibility(View.GONE);
                            cancelInstallButton.setVisibility(View.GONE);
                        }
                    });
                }
            }
        });
    }

    private void updateInstallProgress(final long done, final long total) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (total > 0)
                    installProgress.setProgress(
                            (int) (done * 100 / total));
                installStatus.setText("Descargando… "
                        + formatMb(done)
                        + (total > 0 ? " de " + formatMb(total) : ""));
            }
        });
    }

    private void updateInstallStatus(final String text) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                installStatus.setText(text);
            }
        });
    }

    /**
     * Shim informativo en el rootfs: el adb real es el puente de la
     * terminal, no un binario dentro de la distribucion.
     */
    private void ensureAdbShim(DistroManager.Installed entry) {
        try {
            File binDir = new File(entry.rootfsDir, "usr/local/bin");
            if (!binDir.exists())
                binDir.mkdirs();
            File shim = new File(binDir, "adb");
            if (shim.exists())
                return;
            FileOutputStream out = new FileOutputStream(shim);
            try {
                out.write(("#!/bin/sh\n"
                        + "echo \"adb en cSploit es un puente de la "
                        + "Terminal (USB e inalámbrico autorizados), "
                        + "no un binario dentro de la distribución. "
                        + "Escribe el comando adb directamente en la "
                        + "Terminal de cSploit: adb devices, adb "
                        + "shell ..., adb push/pull.\"\n")
                        .getBytes("UTF-8"));
            } finally {
                out.close();
            }
            shim.setExecutable(true, false);
        } catch (Exception e) {
            // El shim es informativo; si no se puede, el puente
            // sigue atendiendo el comando adb en la terminal.
        }
    }

    // ------------------------------------------------------------------
    // Modo de ejecucion y consola
    // ------------------------------------------------------------------

    private void refreshModeSpinner() {
        List<String> labels = new ArrayList<String>();
        labels.add(getString(R.string.ui_terminal_mode_android));
        labels.add(getString(R.string.ui_terminal_mode_shizuku));
        labels.add(getString(R.string.ui_terminal_mode_root));
        for (DistroManager.Installed entry : installed)
            labels.add(getString(R.string.ui_terminal_mode_inside,
                    entry.label()));
        modeSpinner.setAdapter(new ArrayAdapter<String>(this,
                android.R.layout.simple_spinner_dropdown_item, labels));
        int selection = 0;
        if (shellKind == ShellKind.SHIZUKU)
            selection = 1;
        else if (shellKind == ShellKind.ROOT)
            selection = 2;
        else if (shellKind == ShellKind.DISTRO
                && selectedDistro != null) {
            for (int i = 0; i < installed.size(); i++)
                if (installed.get(i).rootfsDir.equals(
                        selectedDistro.rootfsDir))
                    selection = i + 3;
        }
        modeSpinner.setSelection(selection);
        modeSpinner.setOnItemSelectedListener(
                new AdapterView.OnItemSelectedListener() {
                    @Override
                    public void onItemSelected(AdapterView<?> parent,
                                               View view, int position,
                                               long id) {
                        ShellKind before = shellKind;
                        DistroManager.Installed beforeDistro =
                                selectedDistro;
                        if (position == 0) {
                            shellKind = ShellKind.ANDROID;
                        } else if (position == 1) {
                            shellKind = ShellKind.SHIZUKU;
                        } else if (position == 2) {
                            shellKind = ShellKind.ROOT;
                        } else {
                            shellKind = ShellKind.DISTRO;
                            selectedDistro =
                                    installed.get(position - 3);
                            userPickedInsideMode = true;
                        }
                        refreshModeInfo();
                        String mode = shellLabel();
                        if (!mode.equals(lastModeLogged)) {
                            lastModeLogged = mode;
                            AppLog.button("Terminal: shell " + mode);
                            if (before != shellKind
                                    || beforeDistro != selectedDistro)
                                appendOutput("Shell cambiado a: "
                                        + mode + ". Los próximos "
                                        + "comandos se ejecutan ahí.");
                        }
                        if (!commandRunning)
                            outputView.setPromptText(promptText());
                    }

                    @Override
                    public void onNothingSelected(AdapterView<?> parent) {
                    }
                });
        refreshModeInfo();
    }

    private String shellLabel() {
        switch (shellKind) {
            case SHIZUKU:
                return getString(R.string.ui_terminal_mode_shizuku);
            case ROOT:
                return getString(R.string.ui_terminal_mode_root);
            case DISTRO:
                return selectedDistro != null
                        ? selectedDistro.label()
                        : getString(R.string.ui_terminal_mode_android);
            case ANDROID:
            default:
                return getString(R.string.ui_terminal_mode_android);
        }
    }

    /**
     * Como se entra en la distribucion elegida, si se puede:
     * deteccion automatica del mejor modo, root con chroot primero.
     */
    private String entryMethod(DistroManager.Installed entry) {
        if (entry == null)
            return null;
        return EntryMode.label(EntryMode.method(privilege(),
                distroManager.findProot(this) != null));
    }

    private void refreshModeInfo() {
        updateSessionCard();
        if (shellKind == ShellKind.SHIZUKU) {
            modeInfo.setText(R.string.ui_terminal_mode_shizuku_info);
            return;
        }
        if (shellKind == ShellKind.ROOT) {
            modeInfo.setText(R.string.ui_terminal_mode_root_info);
            return;
        }
        if (shellKind != ShellKind.DISTRO
                || selectedDistro == null) {
            modeInfo.setText(R.string.ui_terminal_mode_android_info);
            return;
        }
        String method = entryMethod(selectedDistro);
        if (method != null) {
            modeInfo.setText(getString(
                    R.string.ui_terminal_mode_inside_info,
                    selectedDistro.label(), method,
                    selectedDistro.distro.family.manager));
        } else {
            modeInfo.setText(getString(
                    R.string.ui_terminal_mode_unavailable,
                    selectedDistro.label()));
        }
    }

    /**
     * Enter en la propia terminal. Devuelve true si la línea fue
     * un comando (historial); la entrada estándar de un proceso
     * en marcha devuelve false y nunca se anota su contenido
     * (puede ser una contraseña): solo que se envió.
     */
    private boolean submitInput(String line) {
        String command = line == null ? "" : line.trim();
        if (command.length() == 0) {
            if (!commandRunning) {
                outputView.showPrompt(promptText());
            } else if (currentStdin != null) {
                // Enter vacío también es entrada para el proceso.
                try {
                    currentStdin.write("\n".getBytes("UTF-8"));
                    currentStdin.flush();
                } catch (Exception ignored) {
                    // El proceso ya terminó; el prompt vuelve solo.
                }
            }
            return false;
        }
        if (commandRunning && currentStdin != null
                && !AdbBridge.isAdbCommand(command)
                && !TermuxRepo.isTermuxCommand(command)) {
            try {
                currentStdin.write((command + "\n").getBytes("UTF-8"));
                currentStdin.flush();
                AppLog.log("ENTRADA",
                        "Línea enviada a la entrada del proceso "
                                + "(contenido oculto, "
                                + command.length() + " caracteres)");
            } catch (Exception e) {
                AppLog.error("No se pudo enviar la entrada", e);
                appendOutput("No se pudo enviar la entrada: "
                        + e.getMessage());
            }
            return false;
        }
        runCommand(command, null, false);
        return true;
    }

    /** Prompt visible según el modo elegido. */
    private String promptText() {
        switch (shellKind) {
            case SHIZUKU:
                return "csploit@shizuku:~$ ";
            case ROOT:
                return "csploit@root:~# ";
            case DISTRO:
                if (selectedDistro != null)
                    return "csploit@" + selectedDistro.distro.id
                            + ":~"
                            + (privilege()
                            == EntryMode.Privilege.ROOT
                            ? "# " : "$ ");
                break;
            default:
                break;
        }
        return "csploit@android:~$ ";
    }

    private void clearConsole() {
        AppLog.button("Terminal: Limpiar");
        outputView.clearConsole(promptText());
        outputView.requestFocusAndKeyboard();
    }

    /**
     * Ejecuta un comando real: puente adb, dentro de la distribucion
     * (proot/chroot) o shell de Android, segun el modo elegido.
     */
    private void runCommand(String command) {
        runCommand(command, null, true);
    }

    private void runCommand(final String command,
                            final Runnable onDone) {
        runCommand(command, onDone, true);
    }

    /**
     * @param echo true si el comando viene de un botón (se imprime
     * en la consola); false si lo tecleó el usuario tras el
     * prompt, porque ya se ve.
     */
    private void runCommand(final String command,
                            final Runnable onDone, boolean echo) {
        if (commandRunning) {
            appendOutput("Ya hay un comando en marcha; deténlo con "
                    + "el botón Detener o envíale entrada.");
            return;
        }
        final ShellKind kind = shellKind;
        final DistroManager.Installed entry =
                kind == ShellKind.DISTRO ? selectedDistro : null;
        if (echo)
            appendOutput("$ " + command);
        // La línea tecleada ya se ve tras el prompt; al registro
        // va redactada por AppLog.
        AppLog.command(command + "  [shell: " + shellLabel()
                + ", " + privilegeLabel() + "]");
        commandRunning = true;
        stopButton.setEnabled(true);
        updateSessionCard();
        executor.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    // pkg/apt install <herramienta> según el modo:
                    // distribución = su gestor real; Android/
                    // Shizuku/Root = repositorio Termux (en esos
                    // shells no hay apt del sistema).
                    if (TermuxRepo.isPackageCommand(command)
                            && !command.trim().startsWith("termux run")) {
                        runPackageCommand(command, kind, entry);
                        return;
                    }
                    if (TermuxRepo.isTermuxCommand(command)) {
                        runTermuxCommand(command);
                        return;
                    }
                    if (kind == ShellKind.SHIZUKU
                            && !AdbBridge.isAdbCommand(command)) {
                        runShizukuCommand(command);
                        return;
                    }
                    if (AdbBridge.isAdbCommand(command)) {
                        File base = entry != null ? entry.rootfsDir
                                : getFilesDir();
                        adbBridge.execute(command, base,
                                new AdbBridge.Output() {
                                    @Override
                                    public void line(String text) {
                                        appendOutput(text);
                                    }
                                });
                        return;
                    }
                    List<String> argv = buildArgv(command, entry);
                    if (argv == null)
                        return;
                    runProcess(argv, entry);
                } catch (Exception e) {
                    AppLog.error("Comando de terminal falló: "
                            + command, e);
                    appendOutput("Error: " + e.getMessage());
                } finally {
                    commandRunning = false;
                    runOnUiThread(TerminalActivity.this::updateSessionCard);
                    currentProcess = null;
                    currentStdin = null;
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            stopButton.setEnabled(false);
                            outputView.showPrompt(promptText());
                            if (onDone != null)
                                onDone.run();
                        }
                    });
                }
            }
        });
    }

    /**
     * pkg/apt según el shell elegido. En una distribución se
     * traduce a su gestor real (apt/apk/pacman/dnf/zypper/xbps/
     * emerge) instalando cada herramienta pedida; en Android,
     * Shizuku o Root se usa el repositorio oficial de Termux
     * sobre el prefijo propio, porque esos shells no traen apt.
     */
    private void runPackageCommand(String command, ShellKind kind,
                                   DistroManager.Installed entry)
            throws Exception {
        String sub = TermuxRepo.packageSubcommand(command);
        if (kind == ShellKind.DISTRO && entry != null) {
            String translated = null;
            if ("install".equals(sub)) {
                java.util.List<String> packages =
                        TermuxRepo.installPackages(command);
                if (packages.isEmpty()) {
                    appendOutput("Uso: pkg/apt install "
                            + "<herramienta> [otra...]");
                    return;
                }
                appendOutput("Instalando en " + entry.label()
                        + " con " + entry.distro.family.manager
                        + ": " + packages);
                translated = DistroCatalog.installCommand(
                        entry.distro.family,
                        packages.toArray(new String[0]));
            } else if ("update".equals(sub)) {
                translated = DistroCatalog.updateIndexCommand(
                        entry.distro.family);
            } else if ("search".equals(sub)) {
                String[] parts = command.trim().split("\\s+");
                translated = DistroCatalog.searchCommand(
                        entry.distro.family,
                        parts.length > 2 ? parts[2] : "");
            } else if ("list".equals(sub)
                    || "list-installed".equals(sub)) {
                translated = "ls /usr/bin /usr/local/bin 2>/dev/null";
            }
            if (translated == null || translated.length() == 0) {
                appendOutput("Subcomando no soportado en "
                        + entry.label() + ": " + sub
                        + ". Usa install/update/search/list o el "
                        + "gestor " + entry.distro.family.manager
                        + " directamente.");
                return;
            }
            List<String> argv = buildArgv(translated, entry);
            if (argv != null)
                runProcess(argv, entry);
            return;
        }
        // Android/Shizuku/Root: normalizar apt/apt-get/pkg a
        // termux y ejecutar contra el repositorio oficial.
        String normalized = command.trim()
                .replaceFirst("^(apt-get|apt|pkg)\\b", "termux");
        if ("termux".equals(normalized))
            normalized = "termux help";
        appendOutput("Sin apt del sistema en este shell: se usa "
                + "el repositorio de Termux (prefijo propio).");
        runTermuxCommand(normalized);
    }

    /** Comando real en el proceso de Shizuku (uid shell/root). */
    private void runShizukuCommand(String command) {
        if (!PrivilegeProvider.isShizukuActive()) {
            appendOutput("Shizuku no está activo: actívalo en "
                    + "Ajustes (debajo de Modo seguro) y vuelve a "
                    + "elegir el shell de Shizuku. El comando NO "
                    + "se ejecutó en otro shell.");
            return;
        }
        String output = PrivilegeProvider.execTerminalShell(command);
        if (output == null) {
            appendOutput("Shizuku no respondió (servicio sin "
                    + "enlazar o permiso retirado). El comando NO "
                    + "se ejecutó en otro shell.");
            return;
        }
        for (String line : output.split("\n", -1))
            appendOutput(line);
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
    private void runTermuxCommand(String command)
            throws Exception {
        String trimmed = command.trim();
        String[] parts = trimmed.split("\\s+", 3);
        if (parts.length >= 2 && "run".equals(parts[1])) {
            if (parts.length < 3) {
                appendOutput("Uso: termux run <comando...>");
                return;
            }
            String inner = parts[2];
            File proot = distroManager.findProot(this);
            List<String> argv = new ArrayList<String>();
            if (proot != null) {
                argv.add(proot.getAbsolutePath());
                argv.add("-b");
                argv.add(termuxRepo.prefixDir().getAbsolutePath()
                        + ":" + TermuxRepo.TERMUX_PREFIX);
                argv.add("-b");
                argv.add("/dev");
                argv.add("-b");
                argv.add("/proc");
                argv.add("-b");
                argv.add("/sys");
                argv.add("-w");
                argv.add(getFilesDir().getAbsolutePath());
                argv.add("/system/bin/sh");
                argv.add("-c");
                argv.add("export PATH=" + TermuxRepo.TERMUX_PREFIX
                        + "/bin:$PATH; export LD_LIBRARY_PATH="
                        + TermuxRepo.TERMUX_PREFIX + "/lib; "
                        + "export PREFIX=" + TermuxRepo.TERMUX_PREFIX
                        + "; " + inner);
            } else {
                appendOutput("Aviso: el APK no incluye proot y sin "
                        + "root Android (W^X, targetSdk 34) puede "
                        + "impedir ejecutar binarios desde datos de "
                        + "la app; se intenta directo y el error, "
                        + "si lo hay, es el real.");
                argv.add("/system/bin/sh");
                argv.add("-c");
                argv.add("export PATH="
                        + termuxRepo.binDir().getAbsolutePath()
                        + ":$PATH; export LD_LIBRARY_PATH="
                        + termuxRepo.prefixDir().getAbsolutePath()
                        + "/lib; export PREFIX="
                        + termuxRepo.prefixDir().getAbsolutePath()
                        + "; " + inner);
            }
            runProcess(argv, null);
            return;
        }
        termuxRepo.execute(command, new TermuxRepo.Output() {
            @Override
            public void line(String text) {
                appendOutput(text);
            }
        });
    }

    private List<String> buildArgv(String command,
                                   DistroManager.Installed entry) {
        List<String> argv = new ArrayList<String>();
        if (entry == null) {
            if (shellKind == ShellKind.ROOT) {
                // Shell root real vía su; si no está concedido,
                // el error de su se muestra tal cual.
                argv.add("su");
                argv.add("-c");
                argv.add(command);
                return argv;
            }
            argv.add("/system/bin/sh");
            argv.add("-c");
            argv.add(command);
            return argv;
        }
        String shell = distroManager.shellInside(entry);
        if (shell == null) {
            appendOutput("El rootfs de " + entry.label()
                    + " no trae shell (/bin/sh): no se puede entrar.");
            return null;
        }
        if (EntryMode.method(privilege(),
                distroManager.findProot(this) != null)
                == EntryMode.Method.CHROOT) {
            prepareChrootFiles(entry);
            String rootfs = entry.rootfsDir.getAbsolutePath();
            String script = "mount -t proc proc " + rootfs
                    + "/proc 2>/dev/null; "
                    + "mount --bind /dev " + rootfs + "/dev 2>/dev/null; "
                    + "mount --bind /sys " + rootfs + "/sys 2>/dev/null; "
                    + "chroot " + rootfs + " " + shell + " -c '"
                    + command.replace("'", "'\\''") + "'; rc=$?; "
                    + "umount " + rootfs + "/proc 2>/dev/null; "
                    + "umount " + rootfs + "/dev 2>/dev/null; "
                    + "umount " + rootfs + "/sys 2>/dev/null; "
                    + "exit $rc";
            argv.add("su");
            argv.add("-c");
            argv.add(script);
            return argv;
        }
        File proot = distroManager.findProot(this);
        if (proot != null && EntryMode.method(privilege(), true)
                == EntryMode.Method.PROOT) {
            argv.add(proot.getAbsolutePath());
            argv.add("-r");
            argv.add(entry.rootfsDir.getAbsolutePath());
            argv.add("-b");
            argv.add("/dev");
            argv.add("-b");
            argv.add("/proc");
            argv.add("-b");
            argv.add("/sys");
            argv.add("-w");
            argv.add("/root");
            argv.add(shell);
            argv.add("-c");
            argv.add(command);
            return argv;
        }
        appendOutput("No se puede entrar en " + entry.label()
                + " todavía: el APK no incluye proot y no hay root "
                + "activo para chroot. El comando NO se ejecutó "
                + "dentro de la distribución; cambia al shell de "
                + "Android o activa root en Ajustes.");
        return null;
    }

    /** resolv.conf/hosts minimos para que el chroot tenga DNS. */
    private void prepareChrootFiles(DistroManager.Installed entry) {
        try {
            File resolv = new File(entry.rootfsDir, "etc/resolv.conf");
            if (!resolv.exists() || resolv.length() == 0)
                writeText(resolv, "nameserver 1.1.1.1\n"
                        + "nameserver 8.8.8.8\n");
            File hosts = new File(entry.rootfsDir, "etc/hosts");
            if (!hosts.exists() || hosts.length() == 0)
                writeText(hosts, "127.0.0.1 localhost\n");
        } catch (Exception e) {
            // Si no se puede, el error de DNS saldra en la salida.
        }
    }

    private void writeText(File file, String text) throws Exception {
        File parent = file.getParentFile();
        if (parent != null && !parent.exists())
            parent.mkdirs();
        FileOutputStream out = new FileOutputStream(file);
        try {
            out.write(text.getBytes("UTF-8"));
        } finally {
            out.close();
        }
    }

    private void runProcess(List<String> argv,
                            DistroManager.Installed entry)
            throws Exception {
        ProcessBuilder builder = new ProcessBuilder(argv);
        builder.redirectErrorStream(true);
        builder.directory(entry != null
                ? entry.rootfsDir : getFilesDir());
        builder.environment().put("TERM", "xterm");
        builder.environment().put("HOME",
                entry != null ? "/root" : getFilesDir().getPath());
        if (entry != null)
            builder.environment().put("PATH",
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:"
                            + "/usr/bin:/sbin:/bin");
        else
            builder.environment().put("PATH",
                    termuxRepo.binDir().getAbsolutePath()
                            + ":/system/bin:/system/xbin");
        File loader = distroManager.findProotLoader(this);
        if (loader != null)
            builder.environment().put("PROOT_LOADER",
                    loader.getAbsolutePath());
        Process process = builder.start();
        currentProcess = process;
        currentStdin = process.getOutputStream();
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(),
                        "UTF-8"));
        String line;
        while ((line = reader.readLine()) != null)
            appendOutput(line);
        int exit = process.waitFor();
        appendOutput("[proceso terminado, código " + exit + "]");
    }

    private void stopCurrentProcess() {
        Process process = currentProcess;
        if (process == null)
            return;
        appendOutput("Deteniendo proceso…");
        process.destroy();
        if (Build.VERSION.SDK_INT >= 26) {
            final Process target = process;
            new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        Thread.sleep(2000);
                    } catch (InterruptedException e) {
                        return;
                    }
                    // Sin efecto si ya termino.
                    target.destroyForcibly();
                }
            }).start();
        }
    }

    // ------------------------------------------------------------------
    // Herramientas y gestor de paquetes
    // ------------------------------------------------------------------

    private void runSelectedTool() {
        ToolCatalog.Tool tool = selectedTool();
        if (!toolCompatibleWithPrivilege(tool)) {
            appendOutput(tool.name + " no es compatible en modo "
                    + privilegeLabel() + ": necesita root (red cruda, "
                    + "CAP_NET_RAW/CAP_NET_ADMIN). Android no lo "
                    + "permite sin root y Shizuku (shell) tampoco lo "
                    + "da. Activa root en Ajustes o usa el módulo ya "
                    + "existente de cSploit si lo hay.");
            return;
        }
        DistroManager.Installed compatible =
                distroManager.compatibleInstalledFor(tool);
        if (compatible == null) {
            DistroCatalog.Distro recommended =
                    DistroCatalog.byId(tool.recommendedDistroId);
            appendOutput("Ninguna distribución instalada es "
                    + "compatible con " + tool.name + ". Recomendada: "
                    + (recommended != null ? recommended.name : "-")
                    + " en tamaño " + tool.recommendedVariant.label
                    + " (" + tool.variantReason + ") Elige cuál de "
                    + "las 12 distribuciones descargar; la "
                    + "recomendada va marcada con ★.");
            showDistroChooser(tool, tool.exampleCommand, false);
            return;
        }
        appendOutput("Se usará " + compatible.label()
                + ", ya instalada, por ser compatible. No se descarga "
                + "ninguna distribución.");
        selectedDistro = compatible;
        shellKind = ShellKind.DISTRO;
        refreshModeSpinner();
        if (entryMethod(compatible) == null) {
            appendOutput("Pero no se puede entrar en "
                    + compatible.label() + " todavía (sin proot en "
                    + "el APK y sin root activo), así que "
                    + tool.name + " no se ejecuta dentro. Activa "
                    + "root en Ajustes para entrar por chroot.");
            return;
        }
        if (distroManager.toolPresent(compatible, tool)) {
            appendOutput(tool.name + " ya está dentro de "
                    + compatible.label() + ". Comando de ejemplo "
                    + "preparado en la terminal: edítalo y pulsa "
                    + "Enter.");
            outputView.setInputText(tool.exampleCommand);
            return;
        }
        String pkg = tool.packageFor(compatible.distro);
        appendOutput("Falta " + tool.name + " dentro de "
                + compatible.label()
                + ": se instalará solo lo necesario (paquete "
                + pkg + ") con " + compatible.distro.family.manager
                + ".");
        String prepare = DistroCatalog.prepareCommand(compatible.distro);
        String install = DistroCatalog.installCommand(
                compatible.distro.family, new String[]{pkg});
        runCommand(prepare != null
                ? prepare + "; " + install : install);
        appendOutput("Cuando termine, ejecuta: "
                + tool.exampleCommand);
    }

    private void installPendingPackages(
            final DistroManager.Installed entry) {
        if (entryMethod(entry) == null) {
            appendOutput("No se puede entrar en " + entry.label()
                    + " todavía (sin proot en el APK y sin root "
                    + "activo): los paquetes siguen pendientes.");
            return;
        }
        String prepare = DistroCatalog.prepareCommand(entry.distro);
        String install = DistroCatalog.installCommand(
                entry.distro.family, entry.pendingPackages);
        appendOutput("Instalando paquetes del tamaño elegido en "
                + entry.label() + " con "
                + entry.distro.family.manager + ": "
                + join(entry.pendingPackages));
        // El marcador se limpia solo cuando el gestor termina y el
        // usuario confirma que fue bien: la salida real manda.
        runCommand(prepare != null
                ? prepare + "; " + install : install, new Runnable() {
            @Override
            public void run() {
                confirmPendingInstalled(entry);
            }
        });
    }

    private void confirmPendingInstalled(
            final DistroManager.Installed entry) {
        new AlertDialog.Builder(this)
                .setTitle(R.string.ui_terminal_install_pending)
                .setMessage(R.string.ui_terminal_pending_confirm)
                .setPositiveButton(R.string.yes,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                try {
                                    distroManager.clearPending(entry);
                                } catch (Exception e) {
                                    appendOutput("No se pudo "
                                            + "actualizar el marcador: "
                                            + e.getMessage());
                                }
                                refreshAll();
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void packageManagerAction(boolean updateOnly) {
        // Botones pkg: mismo camino que teclear apt/pkg, según
        // el shell elegido arriba.
        if (updateOnly) {
            runCommand("apt update");
            return;
        }
        final EditText input = new EditText(this);
        input.setHint(R.string.ui_terminal_pkg_hint);
        new AlertDialog.Builder(this)
                .setTitle(getString(R.string.ui_terminal_pkg_install_in,
                        shellLabel(),
                        shellKind == ShellKind.DISTRO
                                && selectedDistro != null
                                ? selectedDistro.distro.family.manager
                                : "pkg/apt (Termux)"))
                .setView(input)
                .setPositiveButton(R.string.ui_terminal_install,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                String text = input.getText()
                                        .toString().trim();
                                if (text.length() == 0)
                                    return;
                                runCommand("apt install " + text);
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    // ------------------------------------------------------------------
    // USB (permiso para el puente adb) y utilidades
    // ------------------------------------------------------------------

    private void registerUsbPermissionReceiver() {
        usbPermissionReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (!ACTION_USB_PERMISSION.equals(intent.getAction()))
                    return;
                boolean granted = intent.getBooleanExtra(
                        UsbManager.EXTRA_PERMISSION_GRANTED, false);
                appendOutput(granted
                        ? "Permiso USB concedido. Escribe: adb usb"
                        : "Permiso USB denegado.");
            }
        };
        ContextCompat.registerReceiver(this, usbPermissionReceiver,
                new IntentFilter(ACTION_USB_PERMISSION),
                ContextCompat.RECEIVER_NOT_EXPORTED);
    }

    private void requestUsbPermission(UsbDevice device) {
        UsbManager manager = (UsbManager) getSystemService(USB_SERVICE);
        if (manager == null)
            return;
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            flags |= PendingIntent.FLAG_MUTABLE;
        PendingIntent intent = PendingIntent.getBroadcast(this, 0,
                new Intent(ACTION_USB_PERMISSION), flags);
        manager.requestPermission(device, intent);
    }

    private void appendOutput(final String text) {
        // Resultado completo al registro persistente (redactado).
        AppLog.log("TERMINAL", text);
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                outputView.appendOutputLine(text);
            }
        });
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics()
                .density);
    }

    private String formatMb(long bytes) {
        return String.format(Locale.US, "%.1f MiB",
                bytes / 1048576.0);
    }

    private String join(String[] values) {
        StringBuilder builder = new StringBuilder();
        for (String value : values) {
            if (builder.length() > 0)
                builder.append(' ');
            builder.append(value);
        }
        return builder.toString();
    }
}
