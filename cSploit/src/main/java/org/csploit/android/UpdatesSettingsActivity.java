package org.csploit.android;

import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;

import com.google.android.material.materialswitch.MaterialSwitch;

import org.csploit.android.core.ManagedReceiver;
import org.csploit.android.core.System;
import org.csploit.android.services.UpdateChecker;
import org.csploit.android.services.UpdateService;
import org.csploit.android.update.ApkUpdate;
import org.csploit.android.update.ComponentInstaller;
import org.csploit.android.update.ComponentRegistry;
import org.csploit.android.update.ComponentUpdate;
import org.csploit.android.update.CoreUpdate;
import org.csploit.android.update.MsfUpdate;
import org.csploit.android.update.RubyUpdate;
import org.csploit.android.update.Update;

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
 * Pantalla 03 de la imagen de referencia: actualizaciones y ajustes.
 *
 * Todo es real: el banner y los chips salen de los broadcasts del
 * comprobador existente ({@link UpdateChecker}), las tarjetas del
 * {@link ComponentRegistry} con la versión instalada de cada
 * componente, «Actualizar» arranca {@link UpdateService} con el
 * {@link Update} recibido (como hace MainFragment) o relanza el
 * comprobador forzado si ese componente aún no tiene Update propio,
 * y los ajustes leen/escriben las preferencias reales de la app.
 */
public class UpdatesSettingsActivity extends AppCompatActivity {

    /** Componentes principales primero, como en la imagen. */
    private static final String[] PRIORITY_IDS = new String[]{
            "apk", "core", "nmap", "ruby", "msf", "data-cve"};

    private TextView mBannerTitle;
    private TextView mBannerSubtitle;
    private TextView mReviewButton;
    private LinearLayout mComponentsContainer;
    private MaterialSwitch mNotificationsSwitch;
    private TextView mThemeDesc;

    private final List<Holder> mHolderList = new ArrayList<Holder>();

    // Estado real recibido del comprobador en esta sesión.
    private String mCompatibleSummary;
    private String mIncompatibleSummary;
    private String mStatus;
    private Update mPendingUpdate;
    private boolean mChecking;
    private boolean mInstalling;
    private boolean mHasResult;
    private final Set<String> mCompatibleIds = new HashSet<String>();
    private final Set<String> mIncompatibleIds = new HashSet<String>();
    private final Map<String, String> mDetailById =
            new HashMap<String, String>();
    private final Map<String, String> mReasonById =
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
        mNotificationsSwitch = (MaterialSwitch) findViewById(
                R.id.usNotificationsSwitch);
        mThemeDesc = (TextView) findViewById(R.id.usThemeDesc);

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

        buildComponentCards();
        setupSettings();
        applyState();
        refreshBanner();
        refreshComponents();
        mReceiver.register(this);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshNotifications();
        refreshBanner();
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
        item.setIcon(R.drawable.ic_ui_settings);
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
                mHasResult = true;
                mCompatibleSummary = intent.getStringExtra(
                        UpdateChecker.EXTRA_COMPATIBLE_SUMMARY);
                mIncompatibleSummary = intent.getStringExtra(
                        UpdateChecker.EXTRA_INCOMPATIBLE_SUMMARY);
                mStatus = intent.getStringExtra(
                        UpdateChecker.EXTRA_STATUS);
                Object extra = intent.getSerializableExtra(
                        UpdateService.UPDATE);
                mPendingUpdate = extra instanceof Update
                        ? (Update) extra : null;
            } else if (UpdateChecker.UPDATE_INCOMPATIBLE.equals(action)) {
                mChecking = false;
                mHasResult = true;
                mCompatibleSummary = null;
                mPendingUpdate = null;
                mIncompatibleSummary = intent.getStringExtra(
                        UpdateChecker.EXTRA_INCOMPATIBLE_SUMMARY);
                mStatus = intent.getStringExtra(
                        UpdateChecker.EXTRA_STATUS);
            } else if (UpdateChecker.UPDATE_NOT_AVAILABLE.equals(action)) {
                mChecking = false;
                mHasResult = true;
                mCompatibleSummary = null;
                mIncompatibleSummary = null;
                mPendingUpdate = null;
                mStatus = intent.getStringExtra(
                        UpdateChecker.EXTRA_STATUS);
            } else if (UpdateService.DONE.equals(action)) {
                // La activación del componente la hace MainFragment en
                // su receptor (flujo existente) y relanza el
                // comprobador; aquí solo se refresca lo visible.
                mInstalling = false;
                mPendingUpdate = null;
                mCompatibleSummary = null;
                mIncompatibleSummary = null;
                mStatus = null;
                mHasResult = true;
                refreshInstalledVersions();
            } else if (UpdateService.ERROR.equals(action)) {
                mInstalling = false;
                int message = intent.getIntExtra(UpdateService.MESSAGE,
                        R.string.error_occured);
                Toast.makeText(UpdatesSettingsActivity.this, message,
                        Toast.LENGTH_LONG).show();
            } else {
                return;
            }
            applyState();
            refreshBanner();
            refreshComponents();
        }
    }

    /**
     * Deriva los conjuntos compatible/no compatible y el detalle por
     * componente de los resúmenes reales del comprobador, con el
     * formato "[COMPATIBLE] id: actual -> nueva" /
     * "[NO COMPATIBLE] id: actual -> nueva (motivo)".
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
            String id = line.substring(bracket + 2, colon).trim();
            if (id.length() == 0)
                continue;
            if (compatible)
                mCompatibleIds.add(id);
            else
                mIncompatibleIds.add(id);
            mDetailById.put(id, line.trim());
            if (!compatible) {
                int open = line.lastIndexOf('(');
                int close = line.lastIndexOf(')');
                if (open >= 0 && close > open)
                    mReasonById.put(id,
                            line.substring(open + 1, close).trim());
            }
        }
    }

    private static String componentIdOf(Update update) {
        if (update instanceof ComponentUpdate)
            return ((ComponentUpdate) update).componentId;
        if (update instanceof ApkUpdate)
            return "apk";
        if (update instanceof CoreUpdate)
            return "core";
        if (update instanceof RubyUpdate)
            return "ruby";
        if (update instanceof MsfUpdate)
            return "msf";
        return null;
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
            mBannerTitle.setText(R.string.ui_no_manifest);
        else if (mHasResult)
            mBannerTitle.setText(R.string.ui_up_to_date);
        else
            mBannerTitle.setText(R.string.ui_no_manifest);
        boolean reviewEnabled = !mChecking && !mInstalling;
        mReviewButton.setEnabled(reviewEnabled);
        mReviewButton.setAlpha(reviewEnabled ? 1f : 0.5f);
    }

    private void showHistory() {
        StringBuilder message = new StringBuilder(lastCheckText());
        if (mCompatibleSummary != null)
            message.append("\n\n")
                    .append(getString(R.string.compatible_update_list))
                    .append("\n").append(mCompatibleSummary);
        if (mIncompatibleSummary != null)
            message.append("\n\n")
                    .append(getString(R.string.incompatible_update_info))
                    .append("\n").append(mIncompatibleSummary);
        if (mCompatibleSummary == null && mIncompatibleSummary == null)
            message.append("\n\n").append(mStatus != null
                    ? mStatus : getString(R.string.ui_no_manifest));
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

    private void buildComponentCards() {
        ComponentInstaller installer = new ComponentInstaller(
                new File(getFilesDir(), "components"));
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
            holder.installed = installedVersionFor(info, installer);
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
                    .setText(info.displayName);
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

    private String installedVersionFor(ComponentRegistry.Info info,
                                       ComponentInstaller installer) {
        String version;
        if ("apk".equals(info.id))
            version = System.getAppVersionName();
        else if ("core".equals(info.id))
            version = System.getCoreVersion();
        else if ("ruby".equals(info.id))
            version = System.getLocalRubyVersion();
        else if ("msf".equals(info.id))
            version = System.getLocalMsfVersion();
        else
            version = installer.installedVersion(info.id);
        return version != null && version.trim().length() > 0
                ? version.trim() : null;
    }

    private void refreshInstalledVersions() {
        ComponentInstaller installer = new ComponentInstaller(
                new File(getFilesDir(), "components"));
        for (Holder holder : mHolderList)
            holder.installed = installedVersionFor(holder.info,
                    installer);
    }

    private void styleComponentIcon(Holder holder) {
        int background;
        int icon;
        int tint;
        switch (holder.info.kind) {
            case APK:
            case CORE:
                background = R.drawable.bg_icon_green_ui;
                icon = R.drawable.ic_ui_logo;
                tint = ContextCompat.getColor(this,
                        R.color.md_primary_dark);
                break;
            case DAEMON:
                background = R.drawable.bg_icon_blue_ui;
                icon = R.drawable.ic_ui_shield;
                tint = ContextCompat.getColor(this,
                        R.color.md_secondary_dark);
                break;
            case HANDLER:
                background = R.drawable.bg_icon_orange_ui;
                icon = R.drawable.ic_ui_puzzle;
                tint = ContextCompat.getColor(this, R.color.md_warning);
                break;
            case RUNTIME:
                background = R.drawable.bg_icon_purple_ui;
                icon = R.drawable.ic_ui_refresh;
                tint = 0xFFC084FC;
                break;
            case DATA_SOURCE:
                background = R.drawable.bg_icon_purple_ui;
                icon = R.drawable.ic_ui_database;
                tint = 0xFFC084FC;
                break;
            case LIBRARY:
                background = R.drawable.bg_icon_blue_ui;
                icon = R.drawable.ic_ui_database;
                tint = ContextCompat.getColor(this,
                        R.color.md_secondary_dark);
                break;
            case TOOL:
            default:
                background = R.drawable.bg_icon_blue_ui;
                icon = R.drawable.ic_ui_puzzle;
                tint = ContextCompat.getColor(this,
                        R.color.md_secondary_dark);
                break;
        }
        holder.icon.setBackgroundResource(background);
        holder.icon.setImageResource(icon);
        holder.icon.setColorFilter(tint);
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
                        ? R.drawable.ic_ui_check
                        : R.drawable.ic_ui_warning);
                int chipColor = ContextCompat.getColor(this, compatible
                        ? R.color.md_primary_dark : R.color.md_warning);
                holder.chipIcon.setColorFilter(chipColor);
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
        if (mPendingUpdate != null
                && info.id.equals(componentIdOf(mPendingUpdate))) {
            // Instalación existente: UpdateService con el Update del
            // broadcast, igual que MainFragment.
            Intent intent = new Intent(this, UpdateService.class);
            intent.setAction(UpdateService.START);
            intent.putExtra(UpdateService.UPDATE, mPendingUpdate);
            startService(intent);
            mInstalling = true;
            Toast.makeText(this,
                    getString(R.string.ui_update) + ": "
                            + info.displayName,
                    Toast.LENGTH_SHORT).show();
            refreshBanner();
            refreshComponents();
        } else {
            // Compatible según el resumen, pero el comprobador solo
            // entrega un Update por pasada (se instala de uno en
            // uno): se relanza forzado y se indica, sin simular nada.
            Toast.makeText(this, R.string.ui_checking,
                    Toast.LENGTH_SHORT).show();
            startCheck();
        }
    }

    private void onChangesClicked(Holder holder) {
        String detail = mDetailById.get(holder.info.id);
        StringBuilder message = new StringBuilder(versionText(holder));
        message.append("\n\n").append(detail != null ? detail
                : mStatus != null ? mStatus
                        : getString(R.string.ui_no_manifest));
        showDialog(holder.info.displayName, message.toString());
    }

    private int dp(int value) {
        return Math.round(value
                * getResources().getDisplayMetrics().density);
    }

    // ---------------------------------------------------------------
    // Ajustes
    // ---------------------------------------------------------------

    private void setupSettings() {
        SharedPreferences settings = System.getSettings();

        styleSwitch(mNotificationsSwitch);
        refreshNotifications();
        findViewById(R.id.usNotificationsRow).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        openNotificationSettings();
                    }
                });

        boolean dark = getSharedPreferences("THEME", 0)
                .getBoolean("isDark", true);
        mThemeDesc.setText(dark ? R.string.ui_theme_dark_desc
                : R.string.ui_theme_light_desc);
        findViewById(R.id.usThemeRow).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        boolean nowDark = getSharedPreferences(
                                "THEME", 0).getBoolean("isDark", true);
                        getSharedPreferences("THEME", 0).edit()
                                .putBoolean("isDark", !nowDark).apply();
                        // Mantiene en sincronía el interruptor de
                        // tema de la pantalla de ajustes completa.
                        System.getSettings().edit()
                                .putBoolean("PREF_DARK_THEME", !nowDark)
                                .apply();
                        recreate();
                    }
                });

        setupSwitch(R.id.usAutoScanSwitch, "PREF_AUTO_PORTSCAN",
                settings.getBoolean("PREF_AUTO_PORTSCAN", true));
        setupSwitch(R.id.usCheckUpdatesSwitch, "PREF_CHECK_UPDATES",
                settings.getBoolean("PREF_CHECK_UPDATES", true));
        setupSwitch(R.id.usSafeModeSwitch, "PREF_SAFE_MODE",
                settings.getBoolean("PREF_SAFE_MODE", false));

        findViewById(R.id.usAllSettingsRow).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        startActivity(new Intent(
                                UpdatesSettingsActivity.this,
                                SettingsActivity.class));
                    }
                });
    }

    private void setupSwitch(int id, final String key, boolean checked) {
        MaterialSwitch switchView = (MaterialSwitch) findViewById(id);
        styleSwitch(switchView);
        switchView.setChecked(checked);
        switchView.setOnCheckedChangeListener(
                new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(
                            CompoundButton buttonView, boolean isChecked) {
                        System.getSettings().edit()
                                .putBoolean(key, isChecked).apply();
                    }
                });
    }

    /** Interruptor Material verde como el de la imagen. */
    private void styleSwitch(MaterialSwitch switchView) {
        boolean dark = getSharedPreferences("THEME", 0)
                .getBoolean("isDark", true);
        int[][] states = new int[][]{
                new int[]{android.R.attr.state_checked},
                new int[]{-android.R.attr.state_checked}};
        switchView.setThumbTintList(new ColorStateList(states,
                new int[]{Color.WHITE, Color.WHITE}));
        switchView.setTrackTintList(new ColorStateList(states,
                new int[]{
                        ContextCompat.getColor(this,
                                R.color.md_primary_dark),
                        ContextCompat.getColor(this, dark
                                ? R.color.md_surface_variant_dark
                                : R.color.md_outline_light)}));
    }

    private void refreshNotifications() {
        if (mNotificationsSwitch != null)
            mNotificationsSwitch.setChecked(NotificationManagerCompat
                    .from(this).areNotificationsEnabled());
    }

    private void openNotificationSettings() {
        try {
            Intent intent = new Intent(
                    Settings.ACTION_APP_NOTIFICATION_SETTINGS);
            intent.putExtra(Settings.EXTRA_APP_PACKAGE,
                    getPackageName());
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            Intent intent = new Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
            intent.setData(Uri.parse("package:" + getPackageName()));
            startActivity(intent);
        }
    }
}
