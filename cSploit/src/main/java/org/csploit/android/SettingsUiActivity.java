/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android;

import android.content.ActivityNotFoundException;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.os.LocaleListCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;

import com.google.android.material.materialswitch.MaterialSwitch;

import org.csploit.android.core.AppLog;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.ActivityLog;
import org.csploit.android.core.System;
import org.csploit.android.helpers.ThreadHelper;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.BrandHeader;
import org.csploit.android.gui.dialogs.AboutDialog;
import org.csploit.android.services.Services;

import java.io.File;
import java.util.Locale;

/**
 * Pantalla AJUSTES del diseno aprobado (imagen de referencia, pantalla 2).
 * Cada fila esta cableada a la preferencia o funcion real correspondiente;
 * no hay valores de ejemplo: tema, notificaciones, escaneo automatico,
 * guardado de resultados, modo seguro, actualizaciones, idioma y version
 * se leen y escriben de verdad.
 */
public class SettingsUiActivity extends AppCompatActivity {

    /** Idioma elegido para la app (tag BCP-47; vacío = sistema). */
    public static final String PREF_APP_LOCALE = "PREF_APP_LOCALE";

    /**
     * Locales con traducción en la app (values-* existentes).
     * El primero es «predeterminado del sistema» (sin tag).
     */
    private static final String[] LANGUAGE_TAGS = new String[]{
            "", "en", "es", "ar", "cs", "de", "el", "fi", "fr", "hr",
            "it", "nl", "no", "pl", "pt", "ru", "tr", "zh-CN"};

    private MaterialSwitch mSwitchNotifications;
    private TextView mTxtLanguageValue;
    private TextView mTxtSavedReportsValue;
    private TextView mChipShizukuState;
    private TextView mChipRootState;
    private TextView mChipPrivilegeLevel;
    private Button mBtnShizukuAction;
    private Button mBtnRootAction;
    private View mBtnShizukuDiagnostic;
    private boolean mIsDark = true;
    private PrivilegeProvider.RootState mPrevRootState = null;
    private PrivilegeProvider.ShizukuState mPrevShizukuState = null;

    private final PrivilegeProvider.Listener mPrivilegeListener =
            new PrivilegeProvider.Listener() {
                @Override
                public void onPrivilegeChanged() {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            refreshPrivilegeUi();
                        }
                    });
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        final SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
        final boolean isDark = themePrefs.getBoolean("isDark", true);
        mIsDark = isDark;
        if (isDark)
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        setContentView(R.layout.settings_ui);
        // Nombre de marca: c fosforescente, Sploit blanco,
        // punto de la i fosforescente.
        BrandHeader.applyBrand(
                (android.widget.TextView) findViewById(
                        R.id.txtBrandName));
        if (getSupportActionBar() != null)
            getSupportActionBar().hide();

        BottomNav.setup(this, findViewById(R.id.settingsRoot),
                BottomNav.SETTINGS, null);

        final SharedPreferences settings = System.getSettings();

        // Tema oscuro: misma preferencia que el resto de la app
        // (THEME/isDark), sincronizada con PREF_DARK_THEME de la pantalla
        // clasica. Al cambiar se recrea la actividad con el tema nuevo.
        MaterialSwitch switchDarkTheme = findViewById(R.id.switchDarkTheme);
        styleSwitch(switchDarkTheme, isDark);
        switchDarkTheme.setChecked(isDark);
        switchDarkTheme.setOnCheckedChangeListener(
                new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton buttonView,
                                                 boolean isChecked) {
                        themePrefs.edit().putBoolean("isDark", isChecked).apply();
                        settings.edit()
                                .putBoolean("PREF_DARK_THEME", isChecked)
                                .apply();
                        recreate();
                    }
                });
        bindRowToggle(R.id.rowDarkTheme, switchDarkTheme);
        TextView txtThemeValue = findViewById(R.id.txtThemeValue);
        txtThemeValue.setText(isDark
                ? R.string.ui_theme_dark_value
                : R.string.ui_theme_light_value);

        // Notificaciones: el interruptor solo refleja el estado real del
        // sistema; tocar la fila (o la campana de la cabecera) abre los
        // ajustes de notificaciones de Android para esta app.
        mSwitchNotifications = findViewById(R.id.switchNotifications);
        styleSwitch(mSwitchNotifications, isDark);
        View.OnClickListener openNotifications = new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openNotificationSettings();
            }
        };
        findViewById(R.id.rowNotifications)
                .setOnClickListener(openNotifications);
        findViewById(R.id.btnNotificationsHeader)
                .setOnClickListener(openNotifications);

        // Escaneo automatico de puertos al encontrar un objetivo.
        // Como la pantalla clasica, avisa a NetworkRadar en el
        // momento (efecto inmediato, sin reiniciar el core); al
        // activarlo se escanean tambien los objetivos ya conocidos.
        bindPreferenceSwitch(R.id.rowAutoScan, R.id.switchAutoScan,
                settings, "PREF_AUTO_PORTSCAN", true, isDark,
                new PreferenceChangeListener() {
                    @Override
                    public void onPreferenceChanged(boolean isChecked) {
                        Services.getNetworkRadar().onAutoScanChanged();
                        if (isChecked)
                            System.scanThemAll();
                    }
                });

        // Guardar resultados: con la preferencia activa, el informe
        // exportado se guarda en el almacenamiento interno. El valor por
        // defecto (apagado) es el mismo que lee el consumidor en
        // ActionFragment, para que el interruptor refleje el comportamiento
        // real antes de tocarlo.
        bindPreferenceSwitch(R.id.rowSaveResults, R.id.switchSaveResults,
                settings, "PREF_SAVE_RESULTS", false, isDark, null,
                R.id.txtSaveResultsState);

        // Informes guardados al exportar desde Herramientas con
        // Guardar resultados activo: visor con lista/abrir/
        // compartir/borrar.
        mTxtSavedReportsValue = findViewById(R.id.txtSavedReportsValue);
        findViewById(R.id.rowSavedReports).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.navigation(
                                "Ajustes → Informes guardados");
                        startActivity(new Intent(SettingsUiActivity.this,
                                SavedReportsActivity.class));
                    }
                });

        // Registro persistente completo: ver/compartir/exportar/
        // borrar (arranque, botones, comandos, resultados, errores).
        findViewById(R.id.rowAppLog).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.navigation("Ajustes → Registro");
                        startActivity(new Intent(SettingsUiActivity.this,
                                LogActivity.class));
                    }
                });

        // Modo seguro: pide confirmacion antes de ejecutar un modulo.
        bindPreferenceSwitch(R.id.rowSafeMode, R.id.switchSafeMode,
                settings, "PREF_SAFE_MODE", false, isDark, null,
                R.id.txtSafeModeState);

        // Debajo de Modo seguro: Shizuku y Root con boton de
        // activacion y chip de estado real (PrivilegeProvider).
        setupPrivilegeRows();

        // GENERAL: actualizaciones compatibles.
        findViewById(R.id.rowUpdates).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AppLog.navigation(
                                "Ajustes → Actualizaciones");
                        startActivity(new Intent(SettingsUiActivity.this,
                                UpdatesSettingsActivity.class));
                    }
                });

        // GENERAL: idioma de la app. Selector real con los locales
        // existentes: se persiste y se aplica con
        // AppCompatDelegate.setApplicationLocales (todas las
        // actividades son AppCompatActivity).
        mTxtLanguageValue = findViewById(R.id.txtLanguageValue);
        findViewById(R.id.rowLanguage).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        showLanguageSelector(settings);
                    }
                });

        // GENERAL: acerca de, con la version real instalada.
        String version = System.getAppVersionName();
        if (version == null)
            version = "";
        TextView txtAboutVersion = findViewById(R.id.txtAboutVersion);
        txtAboutVersion.setText(getString(R.string.ui_version_real, version));
        findViewById(R.id.rowAbout).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        new AboutDialog(SettingsUiActivity.this).show();
                    }
                });

        // Tarjeta de marca: chip con la version real.
        TextView txtVersionChip = findViewById(R.id.txtVersionChip);
        if (version.isEmpty()) {
            txtVersionChip.setVisibility(View.GONE);
        } else {
            txtVersionChip.setText("v" + version);
        }

        // Resto de preferencias reales en la pantalla clasica.
        findViewById(R.id.rowAllSettings).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        startActivity(new Intent(SettingsUiActivity.this,
                                SettingsActivity.class));
                    }
                });

        refreshRealState();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // El usuario puede haber cambiado notificaciones o idioma en los
        // ajustes del sistema: se vuelve a leer el estado real.
        refreshRealState();
        // Shizuku pudo arrancarse/concederse fuera de la app.
        PrivilegeProvider.refresh();
        refreshPrivilegeUi();
    }

    @Override
    protected void onDestroy() {
        PrivilegeProvider.removeListener(mPrivilegeListener);
        super.onDestroy();
    }

    // ------------------------------------------------------------------
    // Shizuku y Root (debajo de Modo seguro)
    // ------------------------------------------------------------------

    private void setupPrivilegeRows() {
        PrivilegeProvider.init(this);
        mChipShizukuState = findViewById(R.id.chipShizukuState);
        mChipRootState = findViewById(R.id.chipRootState);
        mChipPrivilegeLevel = findViewById(R.id.chipPrivilegeLevel);
        mBtnShizukuAction = findViewById(R.id.btnShizukuAction);
        mBtnRootAction = findViewById(R.id.btnRootAction);
        mBtnShizukuDiagnostic = findViewById(R.id.btnShizukuDiagnostic);

        mBtnShizukuAction.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onShizukuAction();
            }
        });
        mBtnRootAction.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                onRootAction();
            }
        });
        mBtnShizukuDiagnostic.setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        runShizukuDiagnostic();
                    }
                });

        PrivilegeProvider.addListener(mPrivilegeListener);
        PrivilegeProvider.refresh();
        refreshPrivilegeUi();
    }

    private void onShizukuAction() {
        if (PrivilegeProvider.isShizukuActive()) {
            PrivilegeProvider.deactivateShizuku();
            refreshPrivilegeUi();
            return;
        }
        PrivilegeProvider.ShizukuState state =
                PrivilegeProvider.getShizukuState();
        if (state == PrivilegeProvider.ShizukuState.NOT_INSTALLED) {
            showPrivilegeMessage(R.string.ui_shizuku,
                    R.string.ui_shizuku_not_installed_msg);
            return;
        }
        if (state == PrivilegeProvider.ShizukuState.NOT_RUNNING) {
            // Abrir la app de Shizuku para que lo arranque; si ya no
            // esta instalada, error claro en vez de fingir.
            if (!PrivilegeProvider.openShizukuApp(this))
                showPrivilegeMessage(R.string.ui_shizuku,
                        R.string.ui_shizuku_not_installed_msg);
            return;
        }
        if (state == PrivilegeProvider.ShizukuState.DENIED) {
            showPrivilegeMessage(R.string.ui_shizuku,
                    R.string.ui_shizuku_denied_msg);
            return;
        }
        // Sin permiso: pedirlo con el listener de Shizuku; el
        // resultado real llega por PrivilegeProvider.
        if (!PrivilegeProvider.activateShizuku())
            refreshPrivilegeUi();
    }

    private void onRootAction() {
        if (PrivilegeProvider.isRootActive()) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.ui_root)
                    .setMessage(R.string.ui_root_deactivate_confirm)
                    .setPositiveButton(R.string.ui_deactivate,
                            new DialogInterface.OnClickListener() {
                                @Override
                                public void onClick(DialogInterface dialog,
                                                    int which) {
                                    PrivilegeProvider.deactivateRoot();
                                }
                            })
                    .setNegativeButton(R.string.cancel, null)
                    .show();
            return;
        }
        // Solicita su y arranca/comprueba el daemon existente.
        PrivilegeProvider.activateRoot();
        refreshPrivilegeUi();
    }

    private void showPrivilegeMessage(int titleId, int messageId) {
        new AlertDialog.Builder(this)
                .setTitle(titleId)
                .setMessage(messageId)
                .setPositiveButton(R.string.ui_close, null)
                .show();
    }

    /** Diagnostico real via UserService de Shizuku (lista blanca). */
    private void runShizukuDiagnostic() {
        mBtnShizukuDiagnostic.setEnabled(false);
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                StringBuilder report = new StringBuilder();
                appendDiagnostic(report, "id",
                        PrivilegeProvider.execShell(new String[]{"id"}));
                appendDiagnostic(report, "ip route",
                        PrivilegeProvider.execShell(
                                new String[]{"ip", "route"}));
                appendDiagnostic(report, "ip neigh",
                        PrivilegeProvider.execShell(
                                new String[]{"ip", "neigh"}));
                final String text = report.toString().trim();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed())
                            return;
                        mBtnShizukuDiagnostic.setEnabled(true);
                        new AlertDialog.Builder(SettingsUiActivity.this)
                                .setTitle(R.string
                                        .ui_shizuku_diagnostic_title)
                                .setMessage(text.isEmpty()
                                        ? getString(R.string
                                                .ui_shizuku_diagnostic_failed)
                                        : text)
                                .setPositiveButton(R.string.ui_close, null)
                                .show();
                    }
                });
            }
        });
    }

    private static void appendDiagnostic(StringBuilder report,
                                         String label, String output) {
        if (output == null || output.trim().isEmpty())
            return;
        if (report.length() > 0)
            report.append("\n\n");
        report.append("$ ").append(label).append("\n")
                .append(output.trim());
    }

    /** Chips y botones segun el estado real comprobado. */
    private void refreshPrivilegeUi() {
        if (mChipRootState == null)
            return;

        PrivilegeProvider.RootState root =
                PrivilegeProvider.getRootState();
        int rootText;
        boolean rootActive = root == PrivilegeProvider.RootState.ACTIVE;
        boolean rootWarn = root == PrivilegeProvider.RootState.DENIED
                || root == PrivilegeProvider.RootState.UNAVAILABLE;
        switch (root) {
            case ACTIVE:
                rootText = R.string.ui_state_active;
                break;
            case CHECKING:
                rootText = R.string.ui_state_checking;
                break;
            case DENIED:
                rootText = R.string.ui_state_denied;
                break;
            case UNAVAILABLE:
                rootText = R.string.ui_state_unavailable;
                break;
            case DISABLED:
                rootText = R.string.ui_state_disabled;
                break;
            default:
                rootText = R.string.ui_state_not_checked;
                break;
        }
        styleChip(mChipRootState, getString(rootText), rootActive, rootWarn);
        mBtnRootAction.setText(rootActive
                ? R.string.ui_deactivate : R.string.ui_activate);
        mBtnRootAction.setEnabled(
                root != PrivilegeProvider.RootState.CHECKING);

        PrivilegeProvider.ShizukuState shizuku =
                PrivilegeProvider.getShizukuState();
        boolean shizukuActive =
                shizuku == PrivilegeProvider.ShizukuState.ACTIVE;
        boolean shizukuWarn =
                shizuku == PrivilegeProvider.ShizukuState.DENIED
                        || shizuku == PrivilegeProvider.ShizukuState
                                .NOT_INSTALLED
                        || shizuku == PrivilegeProvider.ShizukuState
                                .UNAVAILABLE_PRE_V11;
        String shizukuText;
        switch (shizuku) {
            case ACTIVE: {
                int uid = PrivilegeProvider.getShizukuUid();
                shizukuText = uid >= 0
                        ? getString(R.string.ui_shizuku_uid, uid)
                        : getString(R.string.ui_state_active);
                break;
            }
            case CHECKING:
                shizukuText = getString(R.string.ui_state_checking);
                break;
            case DENIED:
                shizukuText = getString(R.string.ui_state_denied);
                break;
            case NO_PERMISSION:
                shizukuText = getString(R.string.ui_state_no_permission);
                break;
            case NOT_RUNNING:
                shizukuText = getString(R.string.ui_state_not_running);
                break;
            case NOT_INSTALLED:
                shizukuText = getString(R.string.ui_state_not_installed);
                break;
            case DISABLED:
                shizukuText = getString(R.string.ui_state_disabled);
                break;
            case UNAVAILABLE_PRE_V11:
                shizukuText = getString(R.string.ui_state_pre_v11);
                break;
            default:
                shizukuText = getString(R.string.ui_state_not_checked);
                break;
        }
        styleChip(mChipShizukuState, shizukuText, shizukuActive,
                shizukuWarn);
        mBtnShizukuAction.setText(shizukuActive
                ? R.string.ui_deactivate
                : shizuku == PrivilegeProvider.ShizukuState.NOT_RUNNING
                        ? R.string.ui_open_shizuku
                        : R.string.ui_activate);
        mBtnShizukuAction.setEnabled(
                shizuku != PrivilegeProvider.ShizukuState.CHECKING);
        mBtnShizukuDiagnostic.setVisibility(shizukuActive
                ? View.VISIBLE : View.GONE);

        // Aviso claro una sola vez al terminar una activacion fallida.
        if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
                && root == PrivilegeProvider.RootState.DENIED)
            showPrivilegeMessage(R.string.ui_root,
                    R.string.ui_root_denied_msg);
        else if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
                && root == PrivilegeProvider.RootState.UNAVAILABLE)
            showPrivilegeMessage(R.string.ui_root,
                    R.string.ui_root_unavailable_msg);
        if (mPrevShizukuState == PrivilegeProvider.ShizukuState.CHECKING
                && shizuku == PrivilegeProvider.ShizukuState.DENIED)
            showPrivilegeMessage(R.string.ui_shizuku,
                    R.string.ui_shizuku_denied_msg);
        if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
                && root == PrivilegeProvider.RootState.ACTIVE)
            ActivityLog.record(ActivityLog.Type.ROOT, null, 0);
        if (mPrevShizukuState == PrivilegeProvider.ShizukuState.CHECKING
                && shizuku == PrivilegeProvider.ShizukuState.ACTIVE)
            ActivityLog.record(ActivityLog.Type.SHIZUKU, null, 0);
        mPrevRootState = root;
        mPrevShizukuState = shizuku;

        PrivilegeProvider.Level level = PrivilegeProvider.getLevel();
        int levelText = level == PrivilegeProvider.Level.ROOT
                ? R.string.ui_level_root
                : level == PrivilegeProvider.Level.SHIZUKU
                        ? R.string.ui_level_shizuku
                        : R.string.ui_level_normal;
        styleChip(mChipPrivilegeLevel, getString(levelText),
                level != PrivilegeProvider.Level.NORMAL, false);
    }

    private void styleChip(TextView chip, String text, boolean active,
                           boolean warn) {
        chip.setText(text);
        if (active) {
            chip.setBackgroundResource(R.drawable.bg_chip_online_ui);
            chip.setTextColor(ContextCompat.getColor(this, mIsDark
                    ? R.color.md_on_primary_container_dark
                    : R.color.md_on_primary_container_light));
        } else if (warn) {
            chip.setBackgroundResource(R.drawable.bg_chip_amber_ui);
            chip.setTextColor(ContextCompat.getColor(this, mIsDark
                    ? R.color.md_warning : R.color.md_warning_light));
        } else {
            chip.setBackgroundResource(R.drawable.bg_chip_ui);
            chip.setTextColor(ContextCompat.getColor(this, mIsDark
                    ? R.color.md_on_surface_variant_dark
                    : R.color.md_on_surface_variant_light));
        }
    }

    private void refreshRealState() {
        if (mSwitchNotifications != null) {
            mSwitchNotifications.setChecked(NotificationManagerCompat
                    .from(this).areNotificationsEnabled());
        }
        if (mTxtLanguageValue != null) {
            String tag = "";
            try {
                tag = System.getSettings()
                        .getString(PREF_APP_LOCALE, "");
            } catch (Exception e) {
                tag = "";
            }
            if (tag == null || tag.isEmpty()) {
                String system = Locale.getDefault().getDisplayLanguage();
                mTxtLanguageValue.setText(getString(
                        R.string.ui_language_system)
                        + (system == null || system.isEmpty()
                        ? "" : " · " + capitalize(system)));
            } else {
                mTxtLanguageValue.setText(capitalize(
                        Locale.forLanguageTag(tag)
                                .getDisplayLanguage(
                                        Locale.forLanguageTag(tag))));
            }
        }
        if (mTxtSavedReportsValue != null) {
            int count = countSavedReports();
            mTxtSavedReportsValue.setText(count > 0
                    ? getString(R.string.ui_saved_reports_count, count)
                    : getString(R.string.ui_saved_reports_desc));
        }
    }

    private int countSavedReports() {
        File dir = new File(getFilesDir(), "reports");
        File[] files = dir.listFiles();
        int count = 0;
        if (files != null)
            for (File file : files)
                if (file.isFile() && file.getName().endsWith(".txt"))
                    count++;
        return count;
    }

    private static String capitalize(String text) {
        if (text == null || text.isEmpty())
            return text == null ? "" : text;
        return text.substring(0, 1).toUpperCase(Locale.getDefault())
                + text.substring(1);
    }

    /**
     * Selector de idioma de la app con los locales existentes.
     * Persiste la elección y la aplica al momento; AppCompat
     * recrea las actividades con el idioma nuevo.
     */
    private void showLanguageSelector(
            final SharedPreferences settings) {
        String current = settings.getString(PREF_APP_LOCALE, "");
        if (current == null)
            current = "";
        CharSequence[] names = new CharSequence[LANGUAGE_TAGS.length];
        int selected = 0;
        for (int i = 0; i < LANGUAGE_TAGS.length; i++) {
            String tag = LANGUAGE_TAGS[i];
            if (tag.isEmpty()) {
                names[i] = getString(R.string.ui_language_system);
            } else {
                Locale locale = Locale.forLanguageTag(tag);
                names[i] = capitalize(
                        locale.getDisplayLanguage(locale));
            }
            if (tag.equals(current))
                selected = i;
        }
        new AlertDialog.Builder(this)
                .setTitle(R.string.ui_language)
                .setSingleChoiceItems(names, selected,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog,
                                                int which) {
                                dialog.dismiss();
                                applyLanguage(settings,
                                        LANGUAGE_TAGS[which]);
                            }
                        })
                .setNegativeButton(R.string.cancel, null)
                .show();
    }

    private void applyLanguage(SharedPreferences settings,
                               String tag) {
        settings.edit().putString(PREF_APP_LOCALE, tag).apply();
        AppCompatDelegate.setApplicationLocales(tag.isEmpty()
                ? LocaleListCompat.getEmptyLocaleList()
                : LocaleListCompat.forLanguageTags(tag));
        refreshRealState();
    }

    private interface PreferenceChangeListener {
        void onPreferenceChanged(boolean isChecked);
    }

    /** Interruptor ligado a una preferencia real de System.getSettings(). */
    private void bindPreferenceSwitch(int rowId, int switchId,
                                      final SharedPreferences settings,
                                      final String key, boolean defValue,
                                      boolean isDark) {
        bindPreferenceSwitch(rowId, switchId, settings, key, defValue,
                isDark, null);
    }

    private void bindPreferenceSwitch(int rowId, int switchId,
                                      final SharedPreferences settings,
                                      final String key, boolean defValue,
                                      boolean isDark,
                                      final PreferenceChangeListener listener) {
        bindPreferenceSwitch(rowId, switchId, settings, key,
                defValue, isDark, listener, 0);
    }

    private void bindPreferenceSwitch(int rowId, int switchId,
                                      final SharedPreferences settings,
                                      final String key, boolean defValue,
                                      boolean isDark,
                                      final PreferenceChangeListener listener,
                                      int stateViewId) {
        MaterialSwitch materialSwitch = findViewById(switchId);
        styleSwitch(materialSwitch, isDark);
        materialSwitch.setVisibility(View.VISIBLE);
        final TextView stateView = stateViewId != 0
                ? (TextView) findViewById(stateViewId) : null;
        boolean initial = settings.getBoolean(key, defValue);
        materialSwitch.setChecked(initial);
        updateSwitchStateLabel(stateView, initial);
        materialSwitch.setOnCheckedChangeListener(
                new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton buttonView,
                                                 boolean isChecked) {
                        settings.edit().putBoolean(key, isChecked).apply();
                        updateSwitchStateLabel(stateView, isChecked);
                        if (listener != null)
                            listener.onPreferenceChanged(isChecked);
                    }
                });
        bindRowToggle(rowId, materialSwitch);
    }

    /** Estado claro junto al interruptor: Activado/Desactivado. */
    private void updateSwitchStateLabel(TextView stateView,
                                        boolean enabled) {
        if (stateView == null)
            return;
        stateView.setVisibility(View.VISIBLE);
        stateView.setText(enabled
                ? R.string.ui_state_enabled
                : R.string.ui_state_disabled);
        stateView.setTextColor(ContextCompat.getColor(this, enabled
                ? R.color.md_primary_dark
                : R.color.md_on_surface_variant_dark));
    }

    /** Tocar cualquier parte de la fila alterna su interruptor. */
    private void bindRowToggle(int rowId, final MaterialSwitch materialSwitch) {
        findViewById(rowId).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                materialSwitch.setChecked(!materialSwitch.isChecked());
            }
        });
    }

    /** Interruptor verde de la imagen: pista verde y pulgar blanco. */
    private void styleSwitch(MaterialSwitch materialSwitch, boolean isDark) {
        int[][] states = new int[][]{
                new int[]{android.R.attr.state_checked},
                new int[]{}
        };
        // Pulgar siempre visible: oscuro sobre la pista verde
        // encendida y blanco sobre la pista gris oscura apagada
        // (blanco sobre verde claro / gris claro se perdia, y en
        // Guardar resultados y Modo seguro no se veia el pulgar).
        int trackUnchecked = isDark ? 0xFF3D545C
                : ContextCompat.getColor(this,
                        R.color.md_on_surface_variant_light);
        materialSwitch.setTrackTintList(new ColorStateList(states, new int[]{
                ContextCompat.getColor(this, R.color.md_primary_dark),
                trackUnchecked
        }));
        materialSwitch.setThumbTintList(new ColorStateList(states, new int[]{
                ContextCompat.getColor(this, R.color.md_on_primary_dark),
                Color.WHITE
        }));
        materialSwitch.setVisibility(android.view.View.VISIBLE);
    }

    private void openNotificationSettings() {
        try {
            Intent intent;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                intent = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS);
                intent.putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
            } else {
                intent = new Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
                intent.setData(Uri.parse("package:" + getPackageName()));
            }
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            startActivity(new Intent(Settings.ACTION_SETTINGS));
        }
    }
}
