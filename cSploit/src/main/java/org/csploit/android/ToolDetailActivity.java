package org.csploit.android;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import org.csploit.android.core.AppLog;
import org.csploit.android.core.ChildManager;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.gui.BrandHeader;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.net.Target;
import org.csploit.android.tools.Raw;

/**
 * Pantalla detallada diseño 03 para cada herramienta de
 * Herramientas que no abre directamente su módulo (herramientas
 * del core no listas, internas, sin core o módulos bloqueados
 * por root/objetivo): mismo diseño que el escáner de puertos,
 * proceso de comprobación en vivo con registro, tabla
 * Campo|Detalle, resultado detallado y botón con la acción real
 * que ejecuta o desbloquea (abrir módulo, Actualizaciones,
 * Ajustes, ejecutar comprobación en el daemon, abrir web).
 * Ninguna tarjeta queda muerta ni en un diálogo pelado.
 */
public class ToolDetailActivity extends AppCompatActivity {

    public static final String EXTRA_NAME = "ToolDetail.name";
    public static final String EXTRA_DESCRIPTION =
            "ToolDetail.description";
    public static final String EXTRA_ICON = "ToolDetail.icon";
    public static final String EXTRA_STATE = "ToolDetail.state";
    public static final String EXTRA_REASON = "ToolDetail.reason";
    public static final String EXTRA_NOTE = "ToolDetail.note";
    public static final String EXTRA_INSTALLED =
            "ToolDetail.installed";
    public static final String EXTRA_REQUIRES_ROOT =
            "ToolDetail.requiresRoot";
    public static final String EXTRA_COMPONENT =
            "ToolDetail.component";
    /** plugin | updates | settings | daemon | web | recheck */
    public static final String EXTRA_ACTION = "ToolDetail.action";
    public static final String EXTRA_ACTION_LABEL =
            "ToolDetail.actionLabel";
    public static final String EXTRA_PLUGIN_CLASS =
            "ToolDetail.pluginClass";
    public static final String EXTRA_DAEMON_COMMAND =
            "ToolDetail.daemonCommand";
    public static final String EXTRA_URL = "ToolDetail.url";
    /** Alternativa sin root: clase de plugin, o null. */
    public static final String EXTRA_ALT_PLUGIN_CLASS =
            "ToolDetail.altPluginClass";
    public static final String EXTRA_ALT_LABEL =
            "ToolDetail.altLabel";
    /** Versión instalada real del componente, o null. */
    public static final String EXTRA_VERSION =
            "ToolDetail.version";

    private LiveLog mLog;
    private TextView mStatus;
    private ProgressBar mProgress;
    private String mName = "";
    private boolean mBusy = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        if (getSharedPreferences("THEME", 0)
                .getBoolean("isDark", true))
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.tool_detail);

        Intent intent = getIntent();
        mName = text(intent, EXTRA_NAME, "Herramienta");
        setTitle(mName);
        BrandHeader.installActionBar(this, getTitle());

        ImageView icon = (ImageView) findViewById(R.id.toolIcon);
        int iconRes = intent.getIntExtra(EXTRA_ICON, 0);
        if (iconRes != 0)
            icon.setImageResource(iconRes);
        ((TextView) findViewById(R.id.toolName)).setText(mName);
        ((TextView) findViewById(R.id.toolDescription))
                .setText(text(intent, EXTRA_DESCRIPTION, ""));
        ((TextView) findViewById(R.id.toolStateChip))
                .setText(text(intent, EXTRA_STATE, ""));
        String version = intent.getStringExtra(EXTRA_VERSION);
        TextView versionView =
                (TextView) findViewById(R.id.toolVersion);
        // Sin versión registrada no se inventa ninguna: se
        // muestra el estado real en su lugar.
        versionView.setText(version == null || version.isEmpty()
                ? text(intent, EXTRA_STATE, "")
                : "v" + version);
        mStatus = (TextView) findViewById(R.id.toolStatus);
        mProgress = (ProgressBar) findViewById(R.id.toolProgress);
        mLog = new LiveLog(this);

        String action = text(intent, EXTRA_ACTION, "recheck");
        String actionLabel = text(intent, EXTRA_ACTION_LABEL,
                "Comprobar de nuevo");
        TextView primaryLabel =
                (TextView) findViewById(R.id.toolPrimaryLabel);
        primaryLabel.setText(actionLabel);
        findViewById(R.id.toolPrimaryButton)
                .setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        runPrimaryAction();
                    }
                });

        final String altClass =
                intent.getStringExtra(EXTRA_ALT_PLUGIN_CLASS);
        TextView secondaryLabel =
                (TextView) findViewById(R.id.toolSecondaryLabel);
        if (altClass != null) {
            secondaryLabel.setText(text(intent, EXTRA_ALT_LABEL,
                    "Alternativa sin root"));
            findViewById(R.id.toolSecondaryButton)
                    .setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            openPlugin(altClass);
                        }
                    });
        } else {
            secondaryLabel.setText("Comprobar de nuevo");
            findViewById(R.id.toolSecondaryButton)
                    .setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            runChecks(true);
                        }
                    });
        }
        runChecks(false);
    }

    private String text(Intent intent, String key, String fallback) {
        String value = intent.getStringExtra(key);
        return value == null || value.isEmpty() ? fallback : value;
    }

    /**
     * Proceso de comprobación en vivo: objetivo, componente,
     * privilegio y módulo, con cada resultado en el registro y
     * en la tabla. Datos reales leídos ahora, no de la tarjeta.
     */
    private void runChecks(final boolean again) {
        if (mBusy)
            return;
        mBusy = true;
        mProgress.setVisibility(View.VISIBLE);
        mProgress.setIndeterminate(false);
        mProgress.setProgress(10);
        mStatus.setText("Comprobando " + mName + "…");
        if (again && mLog != null)
            mLog.log("Nueva comprobación pedida por el usuario.");
        new Thread(new Runnable() {
            @Override
            public void run() {
                Intent intent = getIntent();
                Target target = System.getCurrentTarget();
                String targetText = target == null
                        ? "sin objetivo seleccionado"
                        : target.getCommandLineRepresentation()
                        + " (" + target.getType() + ")";
                boolean installed = intent.getBooleanExtra(
                        EXTRA_INSTALLED, false);
                String component = intent.getStringExtra(
                        EXTRA_COMPONENT);
                boolean requiresRoot = intent.getBooleanExtra(
                        EXTRA_REQUIRES_ROOT, false);
                boolean root = PrivilegeProvider.isRootActive();
                boolean shizuku =
                        PrivilegeProvider.isShizukuActive();
                String pluginClass = intent.getStringExtra(
                        EXTRA_PLUGIN_CLASS);
                Plugin plugin = pluginClass == null ? null
                        : findPlugin(pluginClass);

                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        mProgress.setProgress(55);
                    }
                });
                if (mLog != null) {
                    mLog.log("Objetivo: " + targetText);
                    mLog.log(component == null
                            ? "Componente del core: no aplica."
                            : "Componente «" + component + "»: "
                            + (installed ? "instalado."
                            : "no instalado (ve a "
                            + "Actualizaciones)."));
                    mLog.log("Privilegio: " + (root
                            ? "root/daemon activo."
                            : shizuku
                            ? "Shizuku (shell), sin red cruda."
                            : "normal, sin root.")
                            + (requiresRoot
                            ? " Esta herramienta requiere root."
                            : " No requiere root."));
                    if (pluginClass != null)
                        mLog.log("Módulo " + pluginClass + ": "
                                + (plugin == null
                                ? "no disponible para este "
                                + "objetivo."
                                : "disponible."));
                }
                final StringBuilder table = new StringBuilder();
                table.append("Objetivo      ").append(targetText);
                table.append("\nComponente    ")
                        .append(component == null ? "—"
                                : component + (installed
                                ? " · instalado"
                                : " · no instalado"));
                table.append("\nRoot/daemon   ")
                        .append(root ? "activo"
                                : "no activo")
                        .append(requiresRoot
                                ? " · requerido" : "");
                table.append("\nShizuku       ")
                        .append(shizuku ? "activo (shell)"
                                : "no activo");
                table.append("\nMódulo        ")
                        .append(pluginClass == null ? "—"
                                : pluginClass + (plugin == null
                                ? " · no disponible"
                                : " · disponible"));
                final String reason = text(intent, EXTRA_REASON,
                        "");
                final String note = text(intent, EXTRA_NOTE, "");
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        mBusy = false;
                        mProgress.setProgress(100);
                        mProgress.setVisibility(View.INVISIBLE);
                        String checkedAt = new java.text
                                .SimpleDateFormat("HH:mm",
                                        java.util.Locale.ROOT)
                                .format(new java.util.Date());
                        ((TextView) findViewById(
                                R.id.toolLastCheck)).setText(
                                "Última comprobación: hoy, "
                                        + checkedAt);
                        ((TextView) findViewById(
                                R.id.toolStatTarget)).setText(
                                targetText);
                        String state = text(getIntent(),
                                EXTRA_STATE, "");
                        ((TextView) findViewById(
                                R.id.toolFooterText)).setText(
                                state.contains("Lista")
                                        ? "Sistema listo · "
                                                + state.replace(
                                                        "● ", "")
                                        : "Acción necesaria · "
                                                + state.replace(
                                                        "● ", ""));
                        ((TextView) findViewById(
                                R.id.toolDetailTable))
                                .setText(table.toString());
                        ((TextView) findViewById(
                                R.id.toolStatState)).setText(
                                text(getIntent(), EXTRA_STATE,
                                        "—"));
                        ((TextView) findViewById(
                                R.id.toolStatPrivilege)).setText(
                                root ? "Root/daemon"
                                        : shizuku ? "Shizuku"
                                        : "Normal");
                        ((TextView) findViewById(
                                R.id.toolStatComponent)).setText(
                                component == null ? "—"
                                        : component + (installed
                                        ? " · instalado"
                                        : " · no instalado"));
                        StringBuilder status =
                                new StringBuilder(reason);
                        if (!note.isEmpty()) {
                            if (status.length() > 0)
                                status.append("\n\n");
                            status.append(note);
                        }
                        mStatus.setText(status.toString());
                        if (mLog != null)
                            mLog.log("Resultado: " + reason);
                    }
                });
            }
        }, "tool-detail-check").start();
    }

    private Plugin findPlugin(String className) {
        try {
            if (System.getPlugins() == null)
                return null;
            for (Plugin plugin : System.getPlugins()) {
                if (plugin.getClass().getSimpleName()
                        .equals(className))
                    return plugin;
            }
        } catch (Exception e) {
            AppLog.error("Buscando módulo " + className, e);
        }
        return null;
    }

    private void openPlugin(String className) {
        Plugin plugin = findPlugin(className);
        if (plugin == null) {
            String msg = "El módulo " + className + " no está "
                    + "disponible para este objetivo.";
            if (mLog != null)
                mLog.log(msg);
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            return;
        }
        if (!System.checkNetworking(this))
            return;
        System.setCurrentPlugin(plugin);
        if (mLog != null)
            mLog.log("Abriendo módulo " + className + "…");
        startActivity(new Intent(this, plugin.getClass()));
        overridePendingTransition(R.anim.fadeout, R.anim.fadein);
    }

    private void runPrimaryAction() {
        Intent intent = getIntent();
        String action = text(intent, EXTRA_ACTION, "recheck");
        if ("plugin".equals(action)) {
            openPlugin(intent.getStringExtra(EXTRA_PLUGIN_CLASS));
        } else if ("updates".equals(action)) {
            if (mLog != null)
                mLog.log("Abriendo Actualizaciones para instalar "
                        + "el componente…");
            startActivity(new Intent(this,
                    UpdatesSettingsActivity.class));
            overridePendingTransition(R.anim.fadeout,
                    R.anim.fadein);
        } else if ("settings".equals(action)) {
            if (mLog != null)
                mLog.log("Abriendo Ajustes para activar "
                        + "root/daemon…");
            startActivity(new Intent(this,
                    SettingsUiActivity.class));
            overridePendingTransition(R.anim.fadeout,
                    R.anim.fadein);
        } else if ("web".equals(action)) {
            String url = intent.getStringExtra(EXTRA_URL);
            if (mLog != null)
                mLog.log("Abriendo " + url + " en el navegador…");
            try {
                startActivity(new Intent(Intent.ACTION_VIEW,
                        Uri.parse(url)));
            } catch (ActivityNotFoundException e) {
                AppLog.error("Sin navegador para " + url, e);
                Toast.makeText(this,
                        R.string.no_activities_for_url,
                        Toast.LENGTH_LONG).show();
            }
        } else if ("daemon".equals(action)) {
            runDaemonCommand(intent.getStringExtra(
                    EXTRA_DAEMON_COMMAND));
        } else {
            runChecks(true);
        }
    }

    /**
     * Comando fijo del daemon (p. ej. «ruby -v») con salida en
     * vivo en el registro: proceso y resultado detallados.
     */
    private void runDaemonCommand(final String command) {
        if (mBusy || command == null)
            return;
        mBusy = true;
        mProgress.setVisibility(View.VISIBLE);
        mProgress.setIndeterminate(true);
        mStatus.setText("Ejecutando «" + command
                + "» en el daemon…");
        if (mLog != null)
            mLog.log("Daemon: " + command);
        AppLog.command(command + "  [daemon, " + mName + "]");
        try {
            System.getTools().ruby.async(command,
                    new Raw.RawReceiver() {
                        @Override
                        public void onNewLine(String line) {
                            if (mLog != null)
                                mLog.log(line);
                        }

                        @Override
                        public void onEnd(final int exitCode) {
                            runOnUiThread(new Runnable() {
                                @Override
                                public void run() {
                                    mBusy = false;
                                    mProgress.setVisibility(
                                            View.INVISIBLE);
                                    String result = exitCode == 0
                                            ? mName + " respondió "
                                            + "correctamente "
                                            + "(código 0). Salida "
                                            + "completa en el "
                                            + "registro."
                                            : "«" + command
                                            + "» terminó con "
                                            + "código " + exitCode
                                            + ". Revisa el registro.";
                                    mStatus.setText(result);
                                    AppLog.result(mName + ": "
                                            + result);
                                    if (mLog != null)
                                        mLog.log(result);
                                }
                            });
                        }

                        @Override
                        public void onDeath(final int signal) {
                            runOnUiThread(new Runnable() {
                                @Override
                                public void run() {
                                    mBusy = false;
                                    mProgress.setVisibility(
                                            View.INVISIBLE);
                                    String result = "El proceso de "
                                            + mName + " murió por "
                                            + "la señal " + signal
                                            + " en el daemon.";
                                    mStatus.setText(result);
                                    AppLog.error(result);
                                    if (mLog != null)
                                        mLog.log(result);
                                }
                            });
                        }
                    });
        } catch (ChildManager.ChildNotStartedException e) {
            mBusy = false;
            mProgress.setVisibility(View.INVISIBLE);
            String msg = "El daemon no pudo iniciar «" + command
                    + "». Comprueba que el core está instalado "
                    + "(Actualizaciones) y root/daemon activo "
                    + "(Ajustes).";
            AppLog.error(mName + ": " + msg, e);
            mStatus.setText(msg);
            if (mLog != null)
                mLog.log(msg);
        }
    }

    @Override
    public void onBackPressed() {
        super.onBackPressed();
        overridePendingTransition(R.anim.fadeout, R.anim.fadein);
    }
}
