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
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;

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
    private static final String[] PRIORITY_IDS = new String[]{
            "apk", "core", "nmap", "ruby", "msf", "data-cve"};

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
    private boolean mHasResult;
    private final Set<String> mCompatibleIds = new HashSet<String>();
    private final Set<String> mIncompatibleIds = new HashSet<String>();
    private final Map<String, String> mDetailById =
            new HashMap<String, String>();
    private final Map<String, String> mReasonById =
            new HashMap<String, String>();
    private Map<String, String> mChangelogs =
            new HashMap<String, String>();

    private final UpdateReceiver mReceiver = new UpdateReceiver();

    private static class Holder {
        ComponentRegistry.Info info;
        String installed;
        ImageView icon;
        TextView version;
        View chip;
        ImageView chipIcon;
        TextView chipText;
        TextView updateButton;
        TextView changesButton;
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
                startCheck();
            }
        });
        findViewById(R.id.usHistoryButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showHistory();
                    }
                });

        loadPersistedState();
        buildComponentCards();
        applyState();
        refreshBanner();
        refreshComponents();
        mReceiver.register(this);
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
            } else if (UpdateChecker.UPDATE_AVAILABLE.equals(action)) {
                mChecking = false;
                mInstalling = false;
                // El comprobador persistió el resultado antes de
                // anunciar: se lee de ahí (única fuente).
                loadPersistedState();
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
            } else if (UpdateChecker.UPDATE_INCOMPATIBLE.equals(action)
                    || UpdateChecker.UPDATE_NOT_AVAILABLE
                            .equals(action)) {
                mChecking = false;
                mPendingUpdate = null;
                mPendingUpdates.clear();
                loadPersistedState();
            } else if (UpdateService.DONE.equals(action)) {
                // La activación (puntero + overlay + salud) ya la
                // hizo UpdateService vía UpdateFlow antes de DONE.
                // Se retira solo el instalado: el resto de
                // compatibles sigue instalable desde su tarjeta.
                mInstalling = false;
                Object done = intent.getSerializableExtra(
                        UpdateService.UPDATE);
                String doneId = done instanceof Update
                        ? componentIdOf((Update) done) : null;
                if (doneId != null)
                    mPendingUpdates.remove(doneId);
                if (mPendingUpdate != null
                        && doneId != null
                        && doneId.equals(
                                componentIdOf(mPendingUpdate)))
                    mPendingUpdate = null;
                refreshInstalledVersions();
            } else if (UpdateService.ERROR.equals(action)) {
                // Sin diálogo propio: el aviso de error es solo de
                // MainFragment (un único manejo); el fallo queda en
                // el historial persistente.
                mInstalling = false;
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
        if (mChecking)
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
            holder.updateButton = (TextView) card.findViewById(
                    R.id.usComponentUpdateButton);
            holder.changesButton = (TextView) card.findViewById(
                    R.id.usComponentChangesButton);
            holder.reason = (TextView) card.findViewById(
                    R.id.usComponentReason);
            ((TextView) card.findViewById(R.id.usComponentName))
                    .setText(ComponentNames.displayName(this, info));
            styleComponentIcon(holder);
            holder.updateButton.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            onUpdateClicked(info);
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
                icon = R.drawable.ic_hex_logo;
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

    private void refreshComponents() {
        for (Holder holder : mHolderList) {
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

            holder.updateButton.setVisibility(compatible
                    ? View.VISIBLE : View.GONE);
            boolean updateEnabled = !mInstalling && !mChecking;
            holder.updateButton.setEnabled(updateEnabled);
            holder.updateButton.setAlpha(updateEnabled ? 1f : 0.5f);
            ViewGroup.MarginLayoutParams params =
                    (ViewGroup.MarginLayoutParams) holder.changesButton
                            .getLayoutParams();
            params.setMarginStart(compatible ? dp(10) : 0);
            holder.changesButton.setLayoutParams(params);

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
        String installed = holder.installed != null
                ? holder.installed : getString(R.string.ui_unknown);
        String offered = offeredVersion(
                mDetailById.get(holder.info.id));
        if (offered != null)
            installed = installed + " \u2192 " + offered;
        return getString(R.string.ui_installed_version, installed);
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

    private void onUpdateClicked(ComponentRegistry.Info info) {
        if (mInstalling || mChecking)
            return;
        if (!UpdateManifest.isPublicKeyConfigured()
                || mStatus != null) {
            // Sin firma verificable no se promete instalación:
            // se dice exactamente qué falta.
            String message = getString(UpdateManifest
                    .isPublicKeyConfigured()
                    ? R.string.ui_install_blocked_no_manifest
                    : R.string.ui_install_blocked_no_key);
            if (mStatus != null)
                message = message + "\n\n" + mStatus;
            showDialog(getString(R.string.ui_install_blocked_title),
                    message);
            return;
        }
        Update pending = mPendingUpdates.get(info.id);
        if (pending != null) {
            // Único camino de instalación (para RPC, historial y
            // activación con overlay/salud en UpdateService).
            // Cada tarjeta instala su componente, no solo el
            // primero de la cola.
            UpdateFlow.startDownload(this, pending);
            mInstalling = true;
            Toast.makeText(this,
                    getString(R.string.ui_update) + ": "
                            + ComponentNames.displayName(this, info),
                    Toast.LENGTH_SHORT).show();
            refreshBanner();
            refreshComponents();
        } else {
            // Compatible según el resumen persistido, pero sin
            // Update en esta sesión (p. ej. tras reabrir la
            // pantalla): se relanza forzado y se indica, sin
            // simular nada.
            Toast.makeText(this, R.string.ui_checking,
                    Toast.LENGTH_SHORT).show();
            startCheck();
        }
    }

    private void onChangesClicked(Holder holder) {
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

    private int dp(int value) {
        return Math.round(value
                * getResources().getDisplayMetrics().density);
    }
}
