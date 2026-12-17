package org.csploit.android;

import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;

import org.csploit.android.core.AppLog;
import org.csploit.android.core.ManagedReceiver;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.core.System;
import org.csploit.android.services.UpdateChecker;
import org.csploit.android.services.UpdateFlow;
import org.csploit.android.services.UpdateService;
import org.csploit.android.update.ComponentNames;
import org.csploit.android.update.ComponentRegistry;
import org.csploit.android.update.InstalledVersions;
import org.csploit.android.update.Update;
import org.csploit.android.update.UpdateHistory;
import org.csploit.android.update.UpdateManifest;

import java.io.File;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Pantalla 03 de la imagen de referencia: solo «Actualizaciones»,
 * menú/pantalla independiente (Ajustes es un apartado propio,
 * {@link SettingsUiActivity}, desde el que se accede aquí).
 *
 * Todo es real: el banner y los chips salen del último resultado
 * persistido del comprobador ({@link UpdateChecker}/
 * {@link UpdateHistory}) y de sus broadcasts, las tarjetas del
 * {@link ComponentRegistry} con la versión instalada leída de
 * disco ({@link InstalledVersions}) y «Actualizar» pide la
 * instalación por el único camino ({@link UpdateFlow}); sin clave
 * de firma o sin manifiesto firmado lo dice y no promete nada.
 * Los diálogos de aviso/auto-descarga son solo de MainFragment:
 * esta pantalla observa, no duplica el manejo.
 */
public class UpdatesSettingsActivity extends AppCompatActivity {

    /** Componentes principales primero, como en la imagen. */
    // Sin «data-cve»: la app aún no consume datos CVE
    // descargables, así que su tarjeta se retira (como el resto
    // de no consumibles, ocultos en refreshComponents) en vez
    // de mostrar «aún no lo consume la app».
    private static final String[] PRIORITY_IDS = new String[]{
            "apk", "core", "nmap", "ruby", "msf"};

    /**
     * Tarjetas de datos que sin manifiesto firmado serían tarjetas
     * muertas («aún no lo consume la app» / «sin manifiesto»): se
     * ocultan hasta que una comprobación traiga un manifiesto
     * firmado verificado, y entonces aparecen con su estado real.
     */
    private static final java.util.Set<String>
            HIDDEN_UNTIL_SIGNED_MANIFEST =
            new java.util.HashSet<String>(java.util.Arrays.asList(
                    "data-rapid7", "data-routerpwn", "data-ettercap",
                    "data-wifi-keygens"));

    private TextView mBannerTitle;
    private TextView mBannerSubtitle;
    private TextView mReviewButton;
    private LinearLayout mComponentsContainer;

    private final List<Holder> mHolderList = new ArrayList<Holder>();

    // Estado real recibido del comprobador en esta sesión.
    private String mCompatibleSummary;
    private String mIncompatibleSummary;
    private String mStatus;
    private Update mPendingUpdate;
    // Todos los compatibles instalables por id (no solo el
    // primero): el botón de cada tarjeta instala el suyo.
    private final Map<String, Update> mPendingUpdates =
            new HashMap<String, Update>();
    private boolean mChecking;
    private boolean mInstalling;
    // Componente que Dujani ya pidió actualizar pero cuyo Update
    // aún no estaba en memoria (pantalla reabierta): al llegar la
    // comprobación se descarga ese, sin exigir un segundo toque.
    // Sin este toque previo nunca se descarga nada al abrir.
    private String mInstallAfterCheckId;
    // true = pulsó Descargar (instalar si no está), false =
    // pulsó Actualizar (solo si hay versión más nueva).
    private boolean mInstallAfterCheckDownload;
    private boolean mInstallingDownload;
    private String mInstallingId;
    private int mInstallPercent;
    private String mInstallPhase;
    private boolean mHasResult;
    private final Set<String> mCompatibleIds = new HashSet<String>();
    private final Set<String> mIncompatibleIds = new HashSet<String>();
    private final Map<String, String> mDetailById =
            new HashMap<String, String>();
    private final Map<String, String> mReasonById =
            new HashMap<String, String>();
    private Map<String, String> mChangelogs =
            new HashMap<String, String>();
    // Versión disponible por id del último manifiesto firmado
    // verificado (también si ya está instalada/al día).
    private Map<String, String> mOfferedById =
            new HashMap<String, String>();

    private final UpdateReceiver mReceiver = new UpdateReceiver();

    private static class Holder {
        View card;
        ComponentRegistry.Info info;
        String installed;
        ImageView icon;
        TextView version;
        View chip;
        ImageView chipIcon;
        TextView chipText;
        TextView downloadButton;
        TextView updateButton;
        TextView changesButton;
        ProgressBar progress;
        TextView reason;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        setContentView(R.layout.updates_settings);
        // Barra inferior también en Actualizaciones: el botón
        // central escanea la red en Dispositivos.
        BottomNav.setup(this, findViewById(R.id.updatesRoot),
                BottomNav.SETTINGS, null);

        ActionBar actionBar = getSupportActionBar();
        if (actionBar != null) {
            actionBar.setTitle(R.string.ui_updates_settings);
            actionBar.setSubtitle(R.string.ui_keep_updated);
            actionBar.setDisplayHomeAsUpEnabled(true);
            actionBar.setDisplayShowHomeEnabled(true);
        }

        mBannerTitle = (TextView) findViewById(R.id.usBannerTitle);
        mBannerSubtitle = (TextView) findViewById(R.id.usBannerSubtitle);
        mReviewButton = (TextView) findViewById(R.id.usReviewButton);
        mComponentsContainer = (LinearLayout) findViewById(
                R.id.usComponentsContainer);
        mReviewButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                AppLog.button("Actualizaciones: Revisar ahora");
                startCheck();
            }
        });
        findViewById(R.id.usHistoryButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.button(
                                "Actualizaciones: Ver historial");
                        showHistory();
                    }
                });

        AppLog.navigation("Actualizaciones abierta");
        loadPersistedState();
        buildComponentCards();
        applyState();
        refreshBanner();
        refreshComponents();
        mReceiver.register(this);
        // Comprobar al abrir (solo comprobar, nunca descargar
        // sin pulsar): antes esta pantalla no comprobaba nada y
        // si no había resultado persistido las tarjetas quedaban
        // sin versión disponible y sin nada que descargar.
        long lastCheck = System.getSettings().getLong(
                "PREF_UPDATES_LAST_CHECK", 0);
        if (!mHasResult || java.lang.System.currentTimeMillis()
                - lastCheck > 2L * 60L * 1000L)
            startCheck();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Puede haber habido una comprobación/instalación con la
        // pantalla en segundo plano: se relee el estado persistido.
        loadPersistedState();
        applyState();
        refreshInstalledVersions();
        refreshBanner();
        refreshComponents();
    }

    @Override
    protected void onDestroy() {
        mReceiver.unregister();
        super.onDestroy();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        // Engranaje de la imagen: abre los ajustes completos reales.
        MenuItem item = menu.add(Menu.NONE, Menu.FIRST, Menu.NONE,
                R.string.ui_all_settings);
        item.setIcon(R.drawable.ic_hex_settings);
        item.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        if (item.getItemId() == Menu.FIRST) {
            startActivity(new Intent(this, SettingsActivity.class));
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    // ---------------------------------------------------------------
    // Comprobador de actualizaciones
    // ---------------------------------------------------------------

    private void startCheck() {
        if (mChecking || mInstalling)
            return;
        AppLog.log("ACTUALIZACIONES",
                "Comprobación de actualizaciones iniciada");
        mChecking = true;
        refreshBanner();
        new UpdateChecker(this, true).start();
    }

    private class UpdateReceiver extends ManagedReceiver {
        private final IntentFilter mFilter;

        UpdateReceiver() {
            mFilter = new IntentFilter();
            mFilter.addAction(UpdateChecker.UPDATE_CHECKING);
            mFilter.addAction(UpdateChecker.UPDATE_AVAILABLE);
            mFilter.addAction(UpdateChecker.UPDATE_NOT_AVAILABLE);
            mFilter.addAction(UpdateChecker.UPDATE_INCOMPATIBLE);
            mFilter.addAction(UpdateService.DONE);
            mFilter.addAction(UpdateService.ERROR);
            mFilter.addAction(UpdateService.PROGRESS);
        }

        @Override
        public IntentFilter getFilter() {
            return mFilter;
        }

        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            if (action == null)
                return;
            if (UpdateChecker.UPDATE_CHECKING.equals(action)) {
                mChecking = true;
                AppLog.log("ACTUALIZACIONES", "Comprobando…");
            } else if (UpdateChecker.UPDATE_AVAILABLE.equals(action)) {
                mChecking = false;
                mInstalling = false;
                // El comprobador persistió el resultado antes de
                // anunciar: se lee de ahí (única fuente).
                loadPersistedState();
                AppLog.result("Actualizaciones: disponibles"
                        + (mCompatibleSummary != null
                                ? "\n" + mCompatibleSummary : "")
                        + (mIncompatibleSummary != null
                                ? "\n" + mIncompatibleSummary : "")
                        + (mStatus != null
                                ? "\n" + mStatus : ""));
                Object extra = intent.getSerializableExtra(
                        UpdateService.UPDATE);
                mPendingUpdate = extra instanceof Update
                        ? (Update) extra : null;
                mPendingUpdates.clear();
                Object queue = intent.getSerializableExtra(
                        UpdateChecker.EXTRA_UPDATES);
                if (queue instanceof List) {
                    for (Object item : (List<?>) queue) {
                        if (!(item instanceof Update))
                            continue;
                        Update candidate = (Update) item;
                        String id = componentIdOf(candidate);
                        if (id != null)
                            mPendingUpdates.put(id, candidate);
                        if (id != null
                                && candidate.changelog != null)
                            mChangelogs.put(id,
                                    candidate.changelog);
                    }
                }
                if (mPendingUpdates.isEmpty()
                        && mPendingUpdate != null) {
                    String id = componentIdOf(mPendingUpdate);
                    if (id != null)
                        mPendingUpdates.put(id, mPendingUpdate);
                }
                if (mPendingUpdate != null
                        && mPendingUpdate.changelog != null) {
                    String id = componentIdOf(mPendingUpdate);
                    if (id != null)
                        mChangelogs.put(id, mPendingUpdate.changelog);
                }
                // Dujani ya pulsó Actualizar en esta tarjeta: con
                // el Update ya en memoria se descarga ahora, sin
                // exigirle un segundo toque. Sin ese toque previo
                // (mInstallAfterCheckId == null) no se descarga
                // nada al abrir/comprobar, solo se avisa.
                if (mInstallAfterCheckId != null) {
                    String wanted = mInstallAfterCheckId;
                    boolean download = mInstallAfterCheckDownload;
                    mInstallAfterCheckId = null;
                    Update pending = mPendingUpdates.get(wanted);
                    ComponentRegistry.Info info =
                            ComponentRegistry.get(wanted);
                    applyState();
                    refreshBanner();
                    refreshComponents();
                    if (pending != null && info != null) {
                        startInstall(info, pending, download);
                        return;
                    }
                    if (info != null)
                        showNoInstallDialog(info);
                }
            } else if (UpdateChecker.UPDATE_INCOMPATIBLE.equals(action)
                    || UpdateChecker.UPDATE_NOT_AVAILABLE
                            .equals(action)) {
                mChecking = false;
                mPendingUpdate = null;
                mPendingUpdates.clear();
                String wanted = mInstallAfterCheckId;
                mInstallAfterCheckId = null;
                // Primero el resultado recién persistido (estado
                // y motivo reales de ESTA comprobación), luego
                // el diálogo: antes se enseñaba el estado viejo.
                loadPersistedState();
                if (wanted != null) {
                    ComponentRegistry.Info info =
                            ComponentRegistry.get(wanted);
                    applyState();
                    refreshBanner();
                    refreshComponents();
                    if (info != null)
                        showNoInstallDialog(info);
                }
                AppLog.result("Actualizaciones: "
                        + (UpdateChecker.UPDATE_INCOMPATIBLE
                                .equals(action)
                                ? "hay no compatibles" : "sin novedades")
                        + (mIncompatibleSummary != null
                                ? "\n" + mIncompatibleSummary : "")
                        + (mStatus != null
                                ? "\n" + mStatus : ""));
            } else if (UpdateService.DONE.equals(action)) {
                // La activación (puntero + overlay + salud) ya la
                // hizo UpdateService vía UpdateFlow antes de DONE.
                // Se retira solo el instalado: el resto de
                // compatibles sigue instalable desde su tarjeta.
                mInstalling = false;
                mInstallingId = null;
                mInstallPercent = 100;
                Object done = intent.getSerializableExtra(
                        UpdateService.UPDATE);
                String doneId = done instanceof Update
                        ? componentIdOf((Update) done) : null;
                if (doneId != null) {
                    // Ya está instalado: fuera de compatibles y
                    // del detalle "actual -> nueva"; la tarjeta
                    // muestra la versión instalada real de disco.
                    mCompatibleIds.remove(doneId);
                    mDetailById.remove(doneId);
                    Toast.makeText(UpdatesSettingsActivity.this,
                            "Instalado: " + doneId + " "
                                    + ((Update) done).version,
                            Toast.LENGTH_LONG).show();
                }
                AppLog.result("Actualizaciones: instalado "
                        + (doneId != null ? doneId : "componente"));
                if (doneId != null)
                    mPendingUpdates.remove(doneId);
                if (mPendingUpdate != null
                        && doneId != null
                        && doneId.equals(
                                componentIdOf(mPendingUpdate)))
                    mPendingUpdate = null;
                refreshInstalledVersions();
            } else if (UpdateService.PROGRESS.equals(action)) {
                Object current = intent.getSerializableExtra(
                        UpdateService.UPDATE);
                mInstalling = true;
                mInstallingId = current instanceof Update
                        ? componentIdOf((Update) current) : null;
                mInstallPercent = intent.getIntExtra(
                        UpdateService.PERCENT, 0);
                mInstallPhase = intent.getStringExtra(
                        UpdateService.PHASE);
                // Solo banner y tarjeta en curso: refrescar
                // todas las tarjetas en cada porcentaje hacía
                // parpadear la pantalla.
                refreshBanner();
                for (Holder holder : mHolderList) {
                    if (holder.info.id.equals(mInstallingId)) {
                        (mInstallingDownload
                                ? holder.downloadButton
                                : holder.updateButton).setText(
                                (mInstallPhase != null
                                        ? mInstallPhase
                                        : "Descargando")
                                        + "… " + mInstallPercent
                                        + "%");
                        holder.progress.setVisibility(
                                View.VISIBLE);
                        holder.progress.setProgress(
                                mInstallPercent);
                    }
                }
                return;
            } else if (UpdateService.ERROR.equals(action)) {
                String detail = intent.getStringExtra(
                        UpdateService.MESSAGE_TEXT);
                AppLog.error("Actualizaciones: la instalación "
                        + "falló: " + detail);
                mInstalling = false;
                mInstallingId = null;
                Object failed = intent.getSerializableExtra(
                        UpdateService.UPDATE);
                final Update retry = failed instanceof Update
                        ? (Update) failed : null;
                if (!isFinishing()) {
                    new AlertDialog.Builder(
                            UpdatesSettingsActivity.this)
                            .setTitle("No se pudo actualizar")
                            .setMessage(detail != null ? detail
                                    : getString(
                                            R.string.error_occured))
                            .setPositiveButton(
                                    retry != null ? "Reintentar"
                                            : "Aceptar",
                                    retry != null
                                            ? new android.content.DialogInterface.OnClickListener() {
                                                @Override
                                                public void onClick(
                                                        android.content.DialogInterface dialog,
                                                        int which) {
                                                    String id =
                                                            componentIdOf(retry);
                                                    ComponentRegistry.Info info =
                                                            ComponentRegistry.get(id);
                                                    if (info != null)
                                                        startInstall(info,
                                                                retry,
                                                                mInstallingDownload);
                                                }
                                            } : null)
                            .setNegativeButton(
                                    retry != null ? "Cancelar" : null,
                                    null)
                            .show();
                }
            } else {
                return;
            }
            applyState();
            refreshBanner();
            refreshComponents();
        }
    }

    /** Último resultado real persistido por el comprobador. */
    private void loadPersistedState() {
        SharedPreferences prefs = System.getSettings();
        mCompatibleSummary = prefs.getString(
                UpdateHistory.PREF_LAST_COMPATIBLE, null);
        mIncompatibleSummary = prefs.getString(
                UpdateHistory.PREF_LAST_INCOMPATIBLE, null);
        mStatus = prefs.getString(UpdateHistory.PREF_LAST_STATUS,
                null);
        mChangelogs = UpdateHistory.changelogs(prefs);
        mOfferedById = UpdateHistory.offeredVersions(prefs);
        mHasResult = prefs.getLong(UpdateHistory.PREF_LAST_RESULT_AT,
                0) > 0;
    }

    /**
     * Deriva los conjuntos compatible/no compatible y el detalle por
     * componente de los resúmenes reales del comprobador, con el
     * formato "[COMPATIBLE] Nombre visible (id): actual -> nueva" /
     * "[NO COMPATIBLE] Nombre visible (id): actual -> nueva (motivo)".
     * También acepta el formato antiguo "[COMPATIBLE] id: ...".
     */
    private void applyState() {
        mCompatibleIds.clear();
        mIncompatibleIds.clear();
        mDetailById.clear();
        mReasonById.clear();
        parseSummary(mCompatibleSummary, true);
        parseSummary(mIncompatibleSummary, false);
        // El resumen persistido puede ser anterior a una
        // instalación: si la versión instalada real ya alcanza la
        // ofrecida, no se sigue ofreciendo Actualizar.
        Map<String, String> installedNow = readInstalledVersions();
        java.util.Iterator<String> it =
                mCompatibleIds.iterator();
        while (it.hasNext()) {
            String id = it.next();
            String offered = offeredVersion(mDetailById.get(id));
            String installed = installedNow.get(id);
            if (offered != null && installed != null
                    && org.csploit.android.update.VersionCompare
                            .compare(installed, offered) >= 0) {
                it.remove();
                mDetailById.remove(id);
            }
        }
        // Camino heredado sin manifiesto: el Update recibido es la
        // única actualización compatible conocida.
        if (mPendingUpdate != null && mCompatibleSummary == null) {
            String id = componentIdOf(mPendingUpdate);
            if (id != null) {
                mCompatibleIds.add(id);
                if (mPendingUpdate.prompt != null)
                    mDetailById.put(id, mPendingUpdate.prompt);
            }
        }
    }

    private void parseSummary(String summary, boolean compatible) {
        if (summary == null)
            return;
        for (String line : summary.split("\n")) {
            int bracket = line.indexOf("] ");
            int colon = bracket < 0 ? -1 : line.indexOf(':', bracket);
            if (bracket < 0 || colon < 0)
                continue;
            String head = line.substring(bracket + 2, colon).trim();
            String id = head;
            int openId = head.lastIndexOf(" (");
            if (openId >= 0 && head.endsWith(")"))
                id = head.substring(openId + 2, head.length() - 1)
                        .trim();
            if (id.length() == 0)
                continue;
            if (compatible)
                mCompatibleIds.add(id);
            else
                mIncompatibleIds.add(id);
            mDetailById.put(id, line.trim());
            if (!compatible) {
                // Motivo: paréntesis tras la flecha, no el (id) de
                // la cabecera ni el de nombres como «Aplicación (APK)».
                int arrow = line.indexOf(" -> ");
                int open = arrow < 0 ? -1 : line.indexOf('(', arrow);
                int close = line.lastIndexOf(')');
                if (open >= 0 && close > open)
                    mReasonById.put(id,
                            line.substring(open + 1, close).trim());
            }
        }
    }

    private static String componentIdOf(Update update) {
        return UpdateFlow.componentIdOf(update);
    }

    private String lastCheckText() {
        long lastCheck = System.getSettings().getLong(
                "PREF_UPDATES_LAST_CHECK", 0);
        String when = lastCheck > 0
                ? DateFormat.getDateTimeInstance(DateFormat.MEDIUM,
                        DateFormat.SHORT).format(new Date(lastCheck))
                : getString(R.string.ui_never);
        return getString(R.string.ui_last_check, when);
    }

    private void refreshBanner() {
        if (mBannerTitle == null)
            return;
        mBannerSubtitle.setText(lastCheckText());
        if (mInstalling)
            mBannerTitle.setText((mInstallPhase != null
                    ? mInstallPhase : "Descargando")
                    + (mInstallingId != null
                            ? " " + mInstallingId : "")
                    + "… " + mInstallPercent + "%");
        else if (mChecking)
            mBannerTitle.setText(R.string.ui_checking);
        else if (!mCompatibleIds.isEmpty())
            mBannerTitle.setText(getString(
                    R.string.ui_updates_available,
                    mCompatibleIds.size()));
        else if (!mIncompatibleIds.isEmpty())
            mBannerTitle.setText(R.string.ui_not_compatible);
        else if (mStatus != null)
            mBannerTitle.setText(UpdateManifest
                    .isPublicKeyConfigured()
                    ? R.string.ui_no_manifest
                    : R.string.ui_no_signing_key);
        else if (mHasResult)
            mBannerTitle.setText(R.string.ui_up_to_date);
        else
            // Aún no se ha comprobado: no se afirma que falte el
            // manifiesto ni que todo esté actualizado.
            mBannerTitle.setText(R.string.ui_not_checked_yet);
        boolean reviewEnabled = !mChecking && !mInstalling;
        mReviewButton.setEnabled(reviewEnabled);
        mReviewButton.setAlpha(reviewEnabled ? 1f : 0.5f);
    }

    private void showHistory() {
        StringBuilder message = new StringBuilder(lastCheckText());
        List<String[]> entries =
                UpdateHistory.entries(System.getSettings());
        if (entries.isEmpty()) {
            message.append("\n\n")
                    .append(getString(R.string.ui_history_empty));
        } else {
            DateFormat format = DateFormat.getDateTimeInstance(
                    DateFormat.MEDIUM, DateFormat.SHORT);
            for (String[] entry : entries) {
                message.append("\n\n")
                        .append(format.format(new Date(
                                Long.parseLong(entry[0]))))
                        .append(" · ").append(entry[1]);
                if (entry[2].length() > 0)
                    message.append("\n").append(entry[2]);
            }
        }
        showDialog(getString(R.string.ui_view_history),
                message.toString());
    }

    private void showDialog(String title, String message) {
        if (isFinishing())
            return;
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    // ---------------------------------------------------------------
    // Tarjetas de componentes
    // ---------------------------------------------------------------

    private Map<String, String> readInstalledVersions() {
        return InstalledVersions.readAll(getFilesDir(),
                new File(System.getRubyPath()),
                new File(System.getMsfPath()),
                System.getAppVersionName());
    }

    private void buildComponentCards() {
        Map<String, String> installed = readInstalledVersions();
        List<ComponentRegistry.Info> ordered =
                new ArrayList<ComponentRegistry.Info>();
        Set<String> priority = new HashSet<String>();
        for (String id : PRIORITY_IDS) {
            ComponentRegistry.Info info = ComponentRegistry.get(id);
            if (info != null) {
                ordered.add(info);
                priority.add(id);
            }
        }
        for (ComponentRegistry.Info info : ComponentRegistry.all())
            if (!priority.contains(info.id))
                ordered.add(info);

        LayoutInflater inflater = LayoutInflater.from(this);
        for (final ComponentRegistry.Info info : ordered) {
            View card = inflater.inflate(R.layout.component_card_ui,
                    mComponentsContainer, false);
            final Holder holder = new Holder();
            holder.card = card;
            holder.info = info;
            holder.installed = installed.get(info.id);
            holder.icon = (ImageView) card.findViewById(
                    R.id.usComponentIcon);
            holder.version = (TextView) card.findViewById(
                    R.id.usComponentVersion);
            holder.chip = card.findViewById(R.id.usComponentChip);
            holder.chipIcon = (ImageView) card.findViewById(
                    R.id.usComponentChipIcon);
            holder.chipText = (TextView) card.findViewById(
                    R.id.usComponentChipText);
            holder.downloadButton = (TextView) card.findViewById(
                    R.id.usComponentDownloadButton);
            holder.updateButton = (TextView) card.findViewById(
                    R.id.usComponentUpdateButton);
            holder.changesButton = (TextView) card.findViewById(
                    R.id.usComponentChangesButton);
            holder.reason = (TextView) card.findViewById(
                    R.id.usComponentReason);
            holder.progress = (ProgressBar) card.findViewById(
                    R.id.usComponentProgress);
            ((TextView) card.findViewById(R.id.usComponentName))
                    .setText(ComponentNames.displayName(this, info));
            styleComponentIcon(holder);
            holder.downloadButton.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            onInstallClicked(info, true);
                        }
                    });
            holder.updateButton.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            onInstallClicked(info, false);
                        }
                    });
            holder.changesButton.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            onChangesClicked(holder);
                        }
                    });
            mHolderList.add(holder);
            mComponentsContainer.addView(card);
        }
    }

    private void refreshInstalledVersions() {
        Map<String, String> installed = readInstalledVersions();
        for (Holder holder : mHolderList)
            holder.installed = installed.get(holder.info.id);
    }

    private void styleComponentIcon(Holder holder) {
        int icon;
        switch (holder.info.kind) {
            case APK:
            case CORE:
                icon = R.drawable.ic_csploit_logo;
                break;
            case DAEMON:
            case CLIENT:
                icon = R.drawable.ic_hex_shield;
                break;
            case HANDLER:
                icon = R.drawable.ic_hex_puzzle;
                break;
            case RUNTIME:
                icon = R.drawable.ic_hex_updates;
                break;
            case DATA_SOURCE:
            case LIBRARY:
                icon = R.drawable.ic_hex_database;
                break;
            case TOOL:
            default:
                icon = R.drawable.ic_hex_puzzle;
                break;
        }
        // Contorno hexagonal del propio icono, fondo transparente.
        holder.icon.setBackgroundResource(0);
        holder.icon.setImageResource(icon);
        holder.icon.setColorFilter(null);
    }

    /**
     * true si la última comprobación trajo un manifiesto firmado
     * verificado: clave configurada, resultado guardado y sin
     * estado de «sin manifiesto» (UpdateChecker solo deja el
     * estado a null en el camino firmado).
     */
    private boolean hasSignedManifest() {
        return UpdateManifest.isPublicKeyConfigured()
                && mHasResult && mStatus == null;
    }

    private void refreshComponents() {
        boolean signedManifest = hasSignedManifest();
        for (Holder holder : mHolderList) {
            // Sin manifiesto firmado no hay tarjetas muertas de
            // datos: Rapid7/RouterPwn/Ettercap/keygens aparecen
            // cuando el manifiesto firmado las ofrezca de verdad.
            // Sin tarjetas muertas: lo que la app aún no
            // consume no se muestra hasta que lo consuma.
            boolean hidden = !holder.info.consumable
                    || (!signedManifest
                    && HIDDEN_UNTIL_SIGNED_MANIFEST.contains(
                            holder.info.id));
            holder.card.setVisibility(hidden
                    ? View.GONE : View.VISIBLE);
            if (hidden)
                continue;
            boolean compatible =
                    mCompatibleIds.contains(holder.info.id);
            boolean incompatible = !compatible
                    && mIncompatibleIds.contains(holder.info.id);

            if (compatible || incompatible) {
                holder.chip.setVisibility(View.VISIBLE);
                holder.chip.setBackgroundResource(compatible
                        ? R.drawable.bg_chip_online_ui
                        : R.drawable.bg_chip_amber_ui);
                holder.chipIcon.setImageResource(compatible
                        ? R.drawable.ic_hex_check
                        : R.drawable.ic_hex_warning);
                int chipColor = ContextCompat.getColor(this, compatible
                        ? R.color.md_primary_dark : R.color.md_warning);
                holder.chipIcon.setColorFilter(null);
                holder.chipText.setTextColor(chipColor);
                holder.chipText.setText(compatible
                        ? R.string.ui_compatible
                        : R.string.ui_not_compatible);
            } else {
                holder.chip.setVisibility(View.GONE);
            }

            boolean installingThis = mInstalling
                    && holder.info.id.equals(mInstallingId);
            // Los tres botones juntos y SIEMPRE visibles en
            // cada tarjeta: Descargar, Actualizar y Ver
            // cambios. Nunca solo «Ver cambios» (antes
            // Actualizar se ocultaba si el componente no salía
            // compatible y la tarjeta quedaba muerta).
            holder.downloadButton.setVisibility(View.VISIBLE);
            holder.updateButton.setVisibility(View.VISIBLE);
            holder.changesButton.setVisibility(View.VISIBLE);
            // Durante la comprobación siguen pulsables: el
            // toque se encola y se instala al llegar el
            // manifiesto. Solo se bloquean instalando otro.
            boolean installEnabled = !mInstalling
                    || installingThis;
            holder.downloadButton.setEnabled(installEnabled);
            holder.downloadButton.setAlpha(
                    installEnabled ? 1f : 0.5f);
            holder.updateButton.setEnabled(installEnabled);
            holder.updateButton.setAlpha(installEnabled ? 1f : 0.5f);
            holder.changesButton.setEnabled(true);
            holder.changesButton.setAlpha(1f);
            holder.downloadButton.setText(R.string.ui_download);
            holder.updateButton.setText(R.string.ui_update);
            holder.changesButton.setText(R.string.ui_view_changes);
            if (installingThis) {
                (mInstallingDownload ? holder.downloadButton
                        : holder.updateButton).setText(
                        (mInstallPhase != null ? mInstallPhase
                                : "Descargando")
                                + "… " + mInstallPercent + "%");
                holder.progress.setVisibility(View.VISIBLE);
                holder.progress.setProgress(mInstallPercent);
            } else {
                holder.progress.setVisibility(View.GONE);
            }

            String reason = incompatible
                    ? mReasonById.get(holder.info.id) : null;
            if (reason == null && !holder.info.consumable)
                // Explícito en la tarjeta: activarlo no cambiaría
                // la ejecución todavía.
                reason = getString(R.string.ui_not_consumable);
            if (reason != null && reason.length() > 0) {
                holder.reason.setText(reason);
                holder.reason.setVisibility(View.VISIBLE);
            } else {
                holder.reason.setVisibility(View.GONE);
            }

            holder.version.setText(versionText(holder));
        }
    }

    private String versionText(Holder holder) {
        // Estado real desde disco (InstalledVersions) y versión
        // disponible del manifiesto firmado: nunca «Instalada:
        // Desconocido». Sin versión en disco es «No descargado»
        // (con la disponible si el manifiesto la trae); con
        // versión en disco, la real y la disponible.
        String offered = mOfferedById.get(holder.info.id);
        if (offered == null)
            offered = offeredVersion(
                    mDetailById.get(holder.info.id));
        if (holder.installed == null) {
            String text = getString(R.string.ui_not_downloaded);
            if (offered != null)
                text = text + " · " + getString(
                        R.string.ui_available_version, offered);
            return text;
        }
        String text = getString(R.string.ui_installed_version,
                holder.installed);
        if (offered != null)
            text = text + " · " + getString(
                    R.string.ui_available_version, offered);
        return text;
    }

    /** Versión ofrecida según la línea real del resumen, o null. */
    private static String offeredVersion(String detail) {
        if (detail == null)
            return null;
        int arrow = detail.indexOf(" -> ");
        if (arrow < 0)
            return null;
        String offered = detail.substring(arrow + 4).trim();
        int reason = offered.indexOf(" (");
        if (reason >= 0)
            offered = offered.substring(0, reason).trim();
        return offered.length() > 0 ? offered : null;
    }

    /**
     * Descargar (download=true): instala si no está instalado.
     * Actualizar (download=false): instala solo si hay versión
     * más nueva compatible. En el caso contrario cada botón lo
     * dice con el estado real, sin fingir una descarga.
     */
    private void onInstallClicked(ComponentRegistry.Info info,
                                  boolean download) {
        AppLog.button("Actualizaciones: "
                + (download ? "Descargar " : "Actualizar ")
                + ComponentNames.displayName(this, info)
                + " (" + info.id + ")");
        if (mInstalling)
            return;
        refreshInstalledVersions();
        String installed = installedFor(info);
        if (download && installed != null) {
            showDialog(ComponentNames.displayName(this, info),
                    versionTextFor(info) + "\n\n" + getString(
                            R.string.ui_already_installed_use_update,
                            installed));
            return;
        }
        if (!download && installed == null) {
            showDialog(ComponentNames.displayName(this, info),
                    versionTextFor(info) + "\n\n" + getString(
                            R.string.ui_not_downloaded_use_download));
            return;
        }
        if (mIncompatibleIds.contains(info.id)) {
            showNoInstallDialog(info);
            return;
        }
        if (!UpdateManifest.isPublicKeyConfigured()) {
            AppLog.result("Actualizaciones: instalación de "
                    + info.id + " bloqueada sin clave de firma");
            showDialog(getString(R.string.ui_install_blocked_title),
                    getString(R.string.ui_install_blocked_no_key));
            return;
        }
        Update pending = mPendingUpdates.get(info.id);
        if (pending != null && !mChecking) {
            startInstall(info, pending, download);
            return;
        }
        // Sin Update en memoria (pantalla reabierta, manifiesto
        // aún no cargado o comprobación en curso): se comprueba
        // de verdad y al llegar el resultado se descarga este
        // componente, porque Dujani ya lo pidió. Si el
        // manifiesto no carga o no lo ofrece, el diálogo dice
        // el motivo concreto de esa comprobación.
        mInstallAfterCheckId = info.id;
        mInstallAfterCheckDownload = download;
        Toast.makeText(this,
                "Comprobando y "
                        + (download ? "descargando "
                                : "actualizando ")
                        + ComponentNames.displayName(this, info)
                        + "…",
                Toast.LENGTH_SHORT).show();
        if (!mChecking)
            startCheck();
    }

    private String installedFor(ComponentRegistry.Info info) {
        for (Holder holder : mHolderList)
            if (holder.info.id.equals(info.id))
                return holder.installed;
        return null;
    }

    /**
     * Por qué no se instaló, con datos reales: no compatible y
     * su motivo, manifiesto que no cargó (con la causa), no
     * ofrecido en el manifiesto, o ya al día.
     */
    private void showNoInstallDialog(ComponentRegistry.Info info) {
        StringBuilder message =
                new StringBuilder(versionTextFor(info));
        String reason = mReasonById.get(info.id);
        if (mIncompatibleIds.contains(info.id)) {
            message.append("\n\n")
                    .append(getString(R.string.ui_not_compatible));
            if (reason != null)
                message.append("\n\n").append(reason);
        } else if (mStatus != null) {
            message.append("\n\n").append(getString(
                    R.string.ui_install_blocked_no_manifest))
                    .append("\n\n").append(mStatus);
        } else if (!mOfferedById.containsKey(info.id)
                && hasSignedManifest()) {
            message.append("\n\n")
                    .append(getString(R.string.ui_not_in_manifest));
        } else {
            message.append("\n\n").append(getString(
                    R.string.ui_up_to_date_component));
        }
        AppLog.result("Actualizaciones: no se instala " + info.id
                + ": " + message.toString().replace('\n', ' '));
        showDialog(ComponentNames.displayName(this, info),
                message.toString());
    }

    /** Descarga e instala de verdad, con progreso 0-100. */
    private void startInstall(ComponentRegistry.Info info,
                              Update pending, boolean download) {
        AppLog.log("ACTUALIZACIONES", "Descargando e "
                + "instalando " + info.id + " " + pending.version);
        mInstalling = true;
        mInstallingDownload = download;
        mInstallingId = info.id;
        mInstallPercent = 0;
        mInstallPhase = "Descargando";
        UpdateFlow.startDownload(this, pending);
        Toast.makeText(this,
                "Descargando "
                        + ComponentNames.displayName(this, info)
                        + " " + pending.version + "…",
                Toast.LENGTH_SHORT).show();
        refreshBanner();
        refreshComponents();
    }

    private String versionTextFor(ComponentRegistry.Info info) {
        for (Holder holder : mHolderList)
            if (holder.info.id.equals(info.id))
                return versionText(holder);
        return getString(R.string.ui_not_downloaded);
    }

    private void onChangesClicked(Holder holder) {
        AppLog.button("Actualizaciones: Cambios de "
                + ComponentNames.displayName(this, holder.info)
                + " (" + holder.info.id + ")");
        StringBuilder message = new StringBuilder(versionText(holder));
        String detail = mDetailById.get(holder.info.id);
        message.append("\n\n").append(detail != null ? detail
                : mStatus != null ? mStatus
                        : getString(R.string.ui_no_manifest));
        String changelog = mChangelogs.get(holder.info.id);
        message.append("\n\n").append(changelog != null
                ? changelog
                : getString(R.string.ui_no_changelog));
        if (!holder.info.consumable)
            message.append("\n\n")
                    .append(getString(R.string.ui_not_consumable));
        showDialog(ComponentNames.displayName(this, holder.info),
                message.toString());
    }

}
