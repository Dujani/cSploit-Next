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
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;

import com.google.android.material.materialswitch.MaterialSwitch;

import org.csploit.android.core.System;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.dialogs.AboutDialog;

import java.util.Locale;

/**
 * Pantalla AJUSTES del diseno aprobado (imagen de referencia, pantalla 2).
 * Cada fila esta cableada a la preferencia o funcion real correspondiente;
 * no hay valores de ejemplo: tema, notificaciones, escaneo automatico,
 * guardado de resultados, modo seguro, actualizaciones, idioma y version
 * se leen y escriben de verdad.
 */
public class SettingsUiActivity extends AppCompatActivity {

    private MaterialSwitch mSwitchNotifications;
    private TextView mTxtLanguageValue;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        final SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
        final boolean isDark = themePrefs.getBoolean("isDark", true);
        if (isDark)
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        setContentView(R.layout.settings_ui);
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

        // Escaneo automatico de puertos al encontrar un objetivo
        // (lo consume NetworkRadar con el mismo valor por defecto).
        bindPreferenceSwitch(R.id.rowAutoScan, R.id.switchAutoScan,
                settings, "PREF_AUTO_PORTSCAN", true, isDark);

        // Guardar resultados: con la preferencia activa, el informe
        // exportado se guarda en el almacenamiento interno. El valor por
        // defecto (apagado) es el mismo que lee el consumidor en
        // ActionFragment, para que el interruptor refleje el comportamiento
        // real antes de tocarlo.
        bindPreferenceSwitch(R.id.rowSaveResults, R.id.switchSaveResults,
                settings, "PREF_SAVE_RESULTS", false, isDark);

        // Modo seguro: pide confirmacion antes de ejecutar un modulo.
        bindPreferenceSwitch(R.id.rowSafeMode, R.id.switchSafeMode,
                settings, "PREF_SAFE_MODE", false, isDark);

        // GENERAL: actualizaciones compatibles.
        findViewById(R.id.rowUpdates).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        startActivity(new Intent(SettingsUiActivity.this,
                                UpdatesSettingsActivity.class));
                    }
                });

        // GENERAL: idioma real del dispositivo; la fila abre los ajustes
        // de idioma del sistema.
        mTxtLanguageValue = findViewById(R.id.txtLanguageValue);
        findViewById(R.id.rowLanguage).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        openLanguageSettings();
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
    }

    private void refreshRealState() {
        if (mSwitchNotifications != null) {
            mSwitchNotifications.setChecked(NotificationManagerCompat
                    .from(this).areNotificationsEnabled());
        }
        if (mTxtLanguageValue != null) {
            String language = Locale.getDefault().getDisplayLanguage();
            if (language != null && !language.isEmpty()) {
                language = language.substring(0, 1)
                        .toUpperCase(Locale.getDefault())
                        + language.substring(1);
            }
            mTxtLanguageValue.setText(language);
        }
    }

    /** Interruptor ligado a una preferencia real de System.getSettings(). */
    private void bindPreferenceSwitch(int rowId, int switchId,
                                      final SharedPreferences settings,
                                      final String key, boolean defValue,
                                      boolean isDark) {
        MaterialSwitch materialSwitch = findViewById(switchId);
        styleSwitch(materialSwitch, isDark);
        materialSwitch.setChecked(settings.getBoolean(key, defValue));
        materialSwitch.setOnCheckedChangeListener(
                new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton buttonView,
                                                 boolean isChecked) {
                        settings.edit().putBoolean(key, isChecked).apply();
                    }
                });
        bindRowToggle(rowId, materialSwitch);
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
        int trackUnchecked = ContextCompat.getColor(this, isDark
                ? R.color.md_surface_variant_dark
                : R.color.md_outline_light);
        materialSwitch.setTrackTintList(new ColorStateList(states, new int[]{
                ContextCompat.getColor(this, R.color.md_primary_dark),
                trackUnchecked
        }));
        materialSwitch.setThumbTintList(new ColorStateList(states, new int[]{
                Color.WHITE,
                ContextCompat.getColor(this, R.color.md_on_surface_variant_dark)
        }));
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

    private void openLanguageSettings() {
        try {
            startActivity(new Intent(Settings.ACTION_LOCALE_SETTINGS));
        } catch (ActivityNotFoundException e) {
            startActivity(new Intent(Settings.ACTION_SETTINGS));
        }
    }
}
