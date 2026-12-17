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
package org.csploit.android

import android.content.ActivityNotFoundException
import android.content.DialogInterface
import android.content.Intent
import android.content.SharedPreferences
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.CompoundButton
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.core.os.LocaleListCompat
import com.google.android.material.materialswitch.MaterialSwitch
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.AppLog
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.BrandHeader
import org.csploit.android.gui.dialogs.AboutDialog
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.services.Services
import java.io.File
import java.util.Locale

/**
 * Pantalla AJUSTES del diseno aprobado (imagen de referencia, pantalla 2).
 * Cada fila esta cableada a la preferencia o funcion real correspondiente;
 * no hay valores de ejemplo: tema, notificaciones, escaneo automatico,
 * guardado de resultados, modo seguro, actualizaciones, idioma y version
 * se leen y escriben de verdad.
 */
class SettingsUiActivity : AppCompatActivity() {

    private var mSwitchNotifications: MaterialSwitch? = null
    private var mTxtLanguageValue: TextView? = null
    private var mTxtSavedReportsValue: TextView? = null
    private var mChipShizukuState: TextView? = null
    private var mChipRootState: TextView? = null
    private var mChipPrivilegeLevel: TextView? = null
    private var mBtnShizukuAction: Button? = null
    private var mBtnRootAction: Button? = null
    private var mBtnShizukuDiagnostic: View? = null
    private var mIsDark: Boolean = true
    private var mPrevRootState: PrivilegeProvider.RootState? = null
    private var mPrevShizukuState: PrivilegeProvider.ShizukuState? = null

    private val mPrivilegeListener: PrivilegeProvider.Listener =
        object : PrivilegeProvider.Listener {
            override fun onPrivilegeChanged() {
                runOnUiThread(object : Runnable {
                    override fun run() {
                        refreshPrivilegeUi()
                    }
                })
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs: SharedPreferences = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        mIsDark = isDark
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        setContentView(R.layout.settings_ui)
        // Nombre de marca: c fosforescente, Sploit blanco,
        // punto de la i fosforescente.
        BrandHeader.applyBrand(
            findViewById<TextView>(
                R.id.txtBrandName
            )
        )
        if (supportActionBar != null)
            supportActionBar!!.hide()

        BottomNav.setup(
            this, findViewById(R.id.settingsRoot),
            BottomNav.SETTINGS, null
        )

        val settings: SharedPreferences = System.getSettings()

        // Tema oscuro: misma preferencia que el resto de la app
        // (THEME/isDark), sincronizada con PREF_DARK_THEME de la pantalla
        // clasica. Al cambiar se recrea la actividad con el tema nuevo.
        val switchDarkTheme: MaterialSwitch =
            findViewById(R.id.switchDarkTheme)
        styleSwitch(switchDarkTheme, isDark)
        switchDarkTheme.isChecked = isDark
        switchDarkTheme.setOnCheckedChangeListener(
            object : CompoundButton.OnCheckedChangeListener {
                override fun onCheckedChanged(
                    buttonView: CompoundButton,
                    isChecked: Boolean
                ) {
                    themePrefs.edit().putBoolean("isDark", isChecked).apply()
                    settings.edit()
                        .putBoolean("PREF_DARK_THEME", isChecked)
                        .apply()
                    recreate()
                }
            }
        )
        bindRowToggle(R.id.rowDarkTheme, switchDarkTheme)
        val txtThemeValue: TextView = findViewById(R.id.txtThemeValue)
        txtThemeValue.setText(
            if (isDark)
                R.string.ui_theme_dark_value
            else
                R.string.ui_theme_light_value
        )

        // Notificaciones: el interruptor solo refleja el estado real del
        // sistema; tocar la fila (o la campana de la cabecera) abre los
        // ajustes de notificaciones de Android para esta app.
        mSwitchNotifications = findViewById(R.id.switchNotifications)
        styleSwitch(mSwitchNotifications!!, isDark)
        val openNotifications: View.OnClickListener =
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    openNotificationSettings()
                }
            }
        findViewById<View>(R.id.rowNotifications)
            .setOnClickListener(openNotifications)
        findViewById<View>(R.id.btnNotificationsHeader)
            .setOnClickListener(openNotifications)

        // Escaneo automatico de puertos al encontrar un objetivo.
        // Como la pantalla clasica, avisa a NetworkRadar en el
        // momento (efecto inmediato, sin reiniciar el core); al
        // activarlo se escanean tambien los objetivos ya conocidos.
        bindPreferenceSwitch(
            R.id.rowAutoScan, R.id.switchAutoScan,
            settings, "PREF_AUTO_PORTSCAN", true, isDark,
            object : PreferenceChangeListener {
                override fun onPreferenceChanged(isChecked: Boolean) {
                    Services.getNetworkRadar().onAutoScanChanged()
                    if (isChecked)
                        System.scanThemAll()
                }
            }
        )

        // Guardar resultados: con la preferencia activa, el informe
        // exportado se guarda en el almacenamiento interno. El valor por
        // defecto (apagado) es el mismo que lee el consumidor en
        // ActionFragment, para que el interruptor refleje el comportamiento
        // real antes de tocarlo.
        bindPreferenceSwitch(
            R.id.rowSaveResults, R.id.switchSaveResults,
            settings, "PREF_SAVE_RESULTS", false, isDark, null,
            R.id.txtSaveResultsState
        )

        // Informes guardados al exportar desde Herramientas con
        // Guardar resultados activo: visor con lista/abrir/
        // compartir/borrar.
        mTxtSavedReportsValue = findViewById(R.id.txtSavedReportsValue)
        findViewById<View>(R.id.rowSavedReports).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    AppLog.navigation(
                        "Ajustes → Informes guardados"
                    )
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            SavedReportsActivity::class.java
                        )
                    )
                }
            }
        )

        // Registro persistente completo: ver/compartir/exportar/
        // borrar (arranque, botones, comandos, resultados, errores).
        findViewById<View>(R.id.rowAppLog).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    AppLog.navigation("Ajustes → Registro")
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            LogActivity::class.java
                        )
                    )
                }
            }
        )

        // Modo seguro: pide confirmacion antes de ejecutar un modulo.
        bindPreferenceSwitch(
            R.id.rowSafeMode, R.id.switchSafeMode,
            settings, "PREF_SAFE_MODE", false, isDark, null,
            R.id.txtSafeModeState
        )

        // Debajo de Modo seguro: Shizuku y Root con boton de
        // activacion y chip de estado real (PrivilegeProvider).
        setupPrivilegeRows()

        // GENERAL: actualizaciones compatibles.
        findViewById<View>(R.id.rowUpdates).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    AppLog.navigation(
                        "Ajustes → Actualizaciones"
                    )
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            UpdatesSettingsActivity::class.java
                        )
                    )
                }
            }
        )

        // GENERAL: idioma de la app. Selector real con los locales
        // existentes: se persiste y se aplica con
        // AppCompatDelegate.setApplicationLocales (todas las
        // actividades son AppCompatActivity).
        mTxtLanguageValue = findViewById(R.id.txtLanguageValue)
        findViewById<View>(R.id.rowLanguage).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    showLanguageSelector(settings)
                }
            }
        )

        // GENERAL: acerca de, con la version real instalada.
        var version: String? = System.getAppVersionName()
        if (version == null)
            version = ""
        val txtAboutVersion: TextView = findViewById(R.id.txtAboutVersion)
        txtAboutVersion.text = getString(R.string.ui_version_real, version)
        findViewById<View>(R.id.rowAbout).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    AboutDialog(this@SettingsUiActivity).show()
                }
            }
        )

        // Tarjeta de marca: chip con la version real.
        val txtVersionChip: TextView = findViewById(R.id.txtVersionChip)
        if (version.isEmpty()) {
            txtVersionChip.visibility = View.GONE
        } else {
            txtVersionChip.text = "v" + version
        }

        // Resto de preferencias reales en la pantalla clasica.
        findViewById<View>(R.id.rowAllSettings).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            SettingsActivity::class.java
                        )
                    )
                }
            }
        )

        refreshRealState()
    }

    override fun onResume() {
        super.onResume()
        // El usuario puede haber cambiado notificaciones o idioma en los
        // ajustes del sistema: se vuelve a leer el estado real.
        refreshRealState()
        // Shizuku pudo arrancarse/concederse fuera de la app.
        PrivilegeProvider.refresh()
        refreshPrivilegeUi()
    }

    override fun onDestroy() {
        PrivilegeProvider.removeListener(mPrivilegeListener)
        super.onDestroy()
    }

    // ------------------------------------------------------------------
    // Shizuku y Root (debajo de Modo seguro)
    // ------------------------------------------------------------------

    private fun setupPrivilegeRows() {
        PrivilegeProvider.init(this)
        mChipShizukuState = findViewById(R.id.chipShizukuState)
        mChipRootState = findViewById(R.id.chipRootState)
        mChipPrivilegeLevel = findViewById(R.id.chipPrivilegeLevel)
        mBtnShizukuAction = findViewById(R.id.btnShizukuAction)
        mBtnRootAction = findViewById(R.id.btnRootAction)
        mBtnShizukuDiagnostic = findViewById(R.id.btnShizukuDiagnostic)

        mBtnShizukuAction!!.setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    onShizukuAction()
                }
            }
        )
        mBtnRootAction!!.setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    onRootAction()
                }
            }
        )
        mBtnShizukuDiagnostic!!.setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    runShizukuDiagnostic()
                }
            }
        )

        PrivilegeProvider.addListener(mPrivilegeListener)
        PrivilegeProvider.refresh()
        refreshPrivilegeUi()
    }

    private fun onShizukuAction() {
        if (PrivilegeProvider.isShizukuActive()) {
            PrivilegeProvider.deactivateShizuku()
            refreshPrivilegeUi()
            return
        }
        val state: PrivilegeProvider.ShizukuState =
            PrivilegeProvider.getShizukuState()
        if (state == PrivilegeProvider.ShizukuState.NOT_INSTALLED) {
            showPrivilegeMessage(
                R.string.ui_shizuku,
                R.string.ui_shizuku_not_installed_msg
            )
            return
        }
        if (state == PrivilegeProvider.ShizukuState.NOT_RUNNING) {
            // Abrir la app de Shizuku para que lo arranque; si ya no
            // esta instalada, error claro en vez de fingir.
            if (!PrivilegeProvider.openShizukuApp(this))
                showPrivilegeMessage(
                    R.string.ui_shizuku,
                    R.string.ui_shizuku_not_installed_msg
                )
            return
        }
        if (state == PrivilegeProvider.ShizukuState.DENIED) {
            showPrivilegeMessage(
                R.string.ui_shizuku,
                R.string.ui_shizuku_denied_msg
            )
            return
        }
        // Sin permiso: pedirlo con el listener de Shizuku; el
        // resultado real llega por PrivilegeProvider.
        if (!PrivilegeProvider.activateShizuku())
            refreshPrivilegeUi()
    }

    private fun onRootAction() {
        if (PrivilegeProvider.isRootActive()) {
            AlertDialog.Builder(this)
                .setTitle(R.string.ui_root)
                .setMessage(R.string.ui_root_deactivate_confirm)
                .setPositiveButton(
                    R.string.ui_deactivate,
                    object : DialogInterface.OnClickListener {
                        override fun onClick(
                            dialog: DialogInterface,
                            which: Int
                        ) {
                            PrivilegeProvider.deactivateRoot()
                        }
                    }
                )
                .setNegativeButton(R.string.cancel, null)
                .show()
            return
        }
        // Solicita su y arranca/comprueba el daemon existente.
        PrivilegeProvider.activateRoot()
        refreshPrivilegeUi()
    }

    private fun showPrivilegeMessage(titleId: Int, messageId: Int) {
        AlertDialog.Builder(this)
            .setTitle(titleId)
            .setMessage(messageId)
            .setPositiveButton(R.string.ui_close, null)
            .show()
    }

    /** Diagnostico real via UserService de Shizuku (lista blanca). */
    private fun runShizukuDiagnostic() {
        mBtnShizukuDiagnostic!!.isEnabled = false
        ThreadHelper.getSharedExecutor().execute(object : Runnable {
            override fun run() {
                val report = StringBuilder()
                appendDiagnostic(
                    report, "id",
                    PrivilegeProvider.execShell(arrayOf("id"))
                )
                appendDiagnostic(
                    report, "ip route",
                    PrivilegeProvider.execShell(
                        arrayOf("ip", "route")
                    )
                )
                appendDiagnostic(
                    report, "ip neigh",
                    PrivilegeProvider.execShell(
                        arrayOf("ip", "neigh")
                    )
                )
                val text = report.toString().trim()
                runOnUiThread(object : Runnable {
                    override fun run() {
                        if (isFinishing || isDestroyed)
                            return
                        mBtnShizukuDiagnostic!!.isEnabled = true
                        AlertDialog.Builder(this@SettingsUiActivity)
                            .setTitle(
                                R.string
                                    .ui_shizuku_diagnostic_title
                            )
                            .setMessage(
                                if (text.isEmpty())
                                    getString(
                                        R.string
                                            .ui_shizuku_diagnostic_failed
                                    )
                                else
                                    text
                            )
                            .setPositiveButton(R.string.ui_close, null)
                            .show()
                    }
                })
            }
        })
    }

    /** Chips y botones segun el estado real comprobado. */
    private fun refreshPrivilegeUi() {
        if (mChipRootState == null)
            return

        val root: PrivilegeProvider.RootState =
            PrivilegeProvider.getRootState()
        val rootText: Int
        val rootActive = root == PrivilegeProvider.RootState.ACTIVE
        val rootWarn = root == PrivilegeProvider.RootState.DENIED
                || root == PrivilegeProvider.RootState.UNAVAILABLE
        rootText = when (root) {
            PrivilegeProvider.RootState.ACTIVE ->
                R.string.ui_state_active
            PrivilegeProvider.RootState.CHECKING ->
                R.string.ui_state_checking
            PrivilegeProvider.RootState.DENIED ->
                R.string.ui_state_denied
            PrivilegeProvider.RootState.UNAVAILABLE ->
                R.string.ui_state_unavailable
            PrivilegeProvider.RootState.DISABLED ->
                R.string.ui_state_disabled
            else ->
                R.string.ui_state_not_checked
        }
        styleChip(mChipRootState!!, getString(rootText), rootActive, rootWarn)
        mBtnRootAction!!.setText(
            if (rootActive)
                R.string.ui_deactivate else R.string.ui_activate
        )
        mBtnRootAction!!.isEnabled =
            root != PrivilegeProvider.RootState.CHECKING

        val shizuku: PrivilegeProvider.ShizukuState =
            PrivilegeProvider.getShizukuState()
        val shizukuActive =
            shizuku == PrivilegeProvider.ShizukuState.ACTIVE
        val shizukuWarn =
            shizuku == PrivilegeProvider.ShizukuState.DENIED
                    || shizuku == PrivilegeProvider.ShizukuState
                .NOT_INSTALLED
                    || shizuku == PrivilegeProvider.ShizukuState
                .UNAVAILABLE_PRE_V11
        val shizukuText: String
        shizukuText = when (shizuku) {
            PrivilegeProvider.ShizukuState.ACTIVE -> {
                val uid = PrivilegeProvider.getShizukuUid()
                if (uid >= 0)
                    getString(R.string.ui_shizuku_uid, uid)
                else
                    getString(R.string.ui_state_active)
            }
            PrivilegeProvider.ShizukuState.CHECKING ->
                getString(R.string.ui_state_checking)
            PrivilegeProvider.ShizukuState.DENIED ->
                getString(R.string.ui_state_denied)
            PrivilegeProvider.ShizukuState.NO_PERMISSION ->
                getString(R.string.ui_state_no_permission)
            PrivilegeProvider.ShizukuState.NOT_RUNNING ->
                getString(R.string.ui_state_not_running)
            PrivilegeProvider.ShizukuState.NOT_INSTALLED ->
                getString(R.string.ui_state_not_installed)
            PrivilegeProvider.ShizukuState.DISABLED ->
                getString(R.string.ui_state_disabled)
            PrivilegeProvider.ShizukuState.UNAVAILABLE_PRE_V11 ->
                getString(R.string.ui_state_pre_v11)
            else ->
                getString(R.string.ui_state_not_checked)
        }
        styleChip(
            mChipShizukuState!!, shizukuText, shizukuActive,
            shizukuWarn
        )
        mBtnShizukuAction!!.setText(
            if (shizukuActive)
                R.string.ui_deactivate
            else if (shizuku == PrivilegeProvider.ShizukuState.NOT_RUNNING)
                R.string.ui_open_shizuku
            else
                R.string.ui_activate
        )
        mBtnShizukuAction!!.isEnabled =
            shizuku != PrivilegeProvider.ShizukuState.CHECKING
        mBtnShizukuDiagnostic!!.visibility = if (shizukuActive)
            View.VISIBLE else View.GONE

        // Aviso claro una sola vez al terminar una activacion fallida.
        if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
            && root == PrivilegeProvider.RootState.DENIED
        )
            showPrivilegeMessage(
                R.string.ui_root,
                R.string.ui_root_denied_msg
            )
        else if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
            && root == PrivilegeProvider.RootState.UNAVAILABLE
        )
            showPrivilegeMessage(
                R.string.ui_root,
                R.string.ui_root_unavailable_msg
            )
        if (mPrevShizukuState == PrivilegeProvider.ShizukuState.CHECKING
            && shizuku == PrivilegeProvider.ShizukuState.DENIED
        )
            showPrivilegeMessage(
                R.string.ui_shizuku,
                R.string.ui_shizuku_denied_msg
            )
        if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
            && root == PrivilegeProvider.RootState.ACTIVE
        )
            ActivityLog.record(ActivityLog.Type.ROOT, null, 0)
        if (mPrevShizukuState == PrivilegeProvider.ShizukuState.CHECKING
            && shizuku == PrivilegeProvider.ShizukuState.ACTIVE
        )
            ActivityLog.record(ActivityLog.Type.SHIZUKU, null, 0)
        mPrevRootState = root
        mPrevShizukuState = shizuku

        val level: PrivilegeProvider.Level = PrivilegeProvider.getLevel()
        val levelText = if (level == PrivilegeProvider.Level.ROOT)
            R.string.ui_level_root
        else if (level == PrivilegeProvider.Level.SHIZUKU)
            R.string.ui_level_shizuku
        else
            R.string.ui_level_normal
        styleChip(
            mChipPrivilegeLevel!!, getString(levelText),
            level != PrivilegeProvider.Level.NORMAL, false
        )
    }

    private fun styleChip(
        chip: TextView, text: String, active: Boolean,
        warn: Boolean
    ) {
        chip.text = text
        if (active) {
            chip.setBackgroundResource(R.drawable.bg_chip_online_ui)
            chip.setTextColor(
                ContextCompat.getColor(
                    this, if (mIsDark)
                        R.color.md_on_primary_container_dark
                    else
                        R.color.md_on_primary_container_light
                )
            )
        } else if (warn) {
            chip.setBackgroundResource(R.drawable.bg_chip_amber_ui)
            chip.setTextColor(
                ContextCompat.getColor(
                    this, if (mIsDark)
                        R.color.md_warning else R.color.md_warning_light
                )
            )
        } else {
            chip.setBackgroundResource(R.drawable.bg_chip_ui)
            chip.setTextColor(
                ContextCompat.getColor(
                    this, if (mIsDark)
                        R.color.md_on_surface_variant_dark
                    else
                        R.color.md_on_surface_variant_light
                )
            )
        }
    }

    private fun refreshRealState() {
        if (mSwitchNotifications != null) {
            mSwitchNotifications!!.isChecked = NotificationManagerCompat
                .from(this).areNotificationsEnabled()
        }
        if (mTxtLanguageValue != null) {
            var tag: String?
            try {
                tag = System.getSettings()
                    .getString(PREF_APP_LOCALE, "")
            } catch (e: Exception) {
                tag = ""
            }
            if (tag == null || tag.isEmpty()) {
                val system: String? =
                    Locale.getDefault().getDisplayLanguage()
                mTxtLanguageValue!!.text = getString(
                    R.string.ui_language_system
                ) + (if (system == null || system.isEmpty())
                    "" else " · " + capitalize(system))
            } else {
                mTxtLanguageValue!!.text = capitalize(
                    Locale.forLanguageTag(tag)
                        .getDisplayLanguage(
                            Locale.forLanguageTag(tag)
                        )
                )
            }
        }
        if (mTxtSavedReportsValue != null) {
            val count = countSavedReports()
            mTxtSavedReportsValue!!.text = if (count > 0)
                getString(R.string.ui_saved_reports_count, count)
            else
                getString(R.string.ui_saved_reports_desc)
        }
    }

    private fun countSavedReports(): Int {
        val dir = File(filesDir, "reports")
        val files: Array<File>? = dir.listFiles()
        var count = 0
        if (files != null)
            for (file in files)
                if (file.isFile && file.name.endsWith(".txt"))
                    count++
        return count
    }

    /**
     * Selector de idioma de la app con los locales existentes.
     * Persiste la elección y la aplica al momento; AppCompat
     * recrea las actividades con el idioma nuevo.
     */
    private fun showLanguageSelector(
        settings: SharedPreferences
    ) {
        var current: String? = settings.getString(PREF_APP_LOCALE, "")
        if (current == null)
            current = ""
        val names = Array<CharSequence>(LANGUAGE_TAGS.size) { "" }
        var selected = 0
        for (i in LANGUAGE_TAGS.indices) {
            val tag = LANGUAGE_TAGS[i]
            if (tag.isEmpty()) {
                names[i] = getString(R.string.ui_language_system)
            } else {
                val locale = Locale.forLanguageTag(tag)
                names[i] = capitalize(
                    locale.getDisplayLanguage(locale)
                )
            }
            if (tag == current)
                selected = i
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.ui_language)
            .setSingleChoiceItems(
                names, selected,
                object : DialogInterface.OnClickListener {
                    override fun onClick(
                        dialog: DialogInterface,
                        which: Int
                    ) {
                        dialog.dismiss()
                        applyLanguage(
                            settings,
                            LANGUAGE_TAGS[which]
                        )
                    }
                }
            )
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun applyLanguage(
        settings: SharedPreferences,
        tag: String
    ) {
        settings.edit().putString(PREF_APP_LOCALE, tag).apply()
        AppCompatDelegate.setApplicationLocales(
            if (tag.isEmpty())
                LocaleListCompat.getEmptyLocaleList()
            else
                LocaleListCompat.forLanguageTags(tag)
        )
        refreshRealState()
    }

    private interface PreferenceChangeListener {
        fun onPreferenceChanged(isChecked: Boolean)
    }

    /** Interruptor ligado a una preferencia real de System.getSettings(). */
    private fun bindPreferenceSwitch(
        rowId: Int, switchId: Int,
        settings: SharedPreferences,
        key: String, defValue: Boolean,
        isDark: Boolean
    ) {
        bindPreferenceSwitch(
            rowId, switchId, settings, key, defValue,
            isDark, null
        )
    }

    private fun bindPreferenceSwitch(
        rowId: Int, switchId: Int,
        settings: SharedPreferences,
        key: String, defValue: Boolean,
        isDark: Boolean,
        listener: PreferenceChangeListener?
    ) {
        bindPreferenceSwitch(
            rowId, switchId, settings, key,
            defValue, isDark, listener, 0
        )
    }

    private fun bindPreferenceSwitch(
        rowId: Int, switchId: Int,
        settings: SharedPreferences,
        key: String, defValue: Boolean,
        isDark: Boolean,
        listener: PreferenceChangeListener?,
        stateViewId: Int
    ) {
        val materialSwitch: MaterialSwitch = findViewById(switchId)
        styleSwitch(materialSwitch, isDark)
        materialSwitch.visibility = View.VISIBLE
        val stateView: TextView? = if (stateViewId != 0)
            findViewById(stateViewId) else null
        val initial = settings.getBoolean(key, defValue)
        materialSwitch.isChecked = initial
        updateSwitchStateLabel(stateView, initial)
        materialSwitch.setOnCheckedChangeListener(
            object : CompoundButton.OnCheckedChangeListener {
                override fun onCheckedChanged(
                    buttonView: CompoundButton,
                    isChecked: Boolean
                ) {
                    settings.edit().putBoolean(key, isChecked).apply()
                    updateSwitchStateLabel(stateView, isChecked)
                    listener?.onPreferenceChanged(isChecked)
                }
            }
        )
        bindRowToggle(rowId, materialSwitch)
    }

    /** Estado claro junto al interruptor: Activado/Desactivado. */
    private fun updateSwitchStateLabel(
        stateView: TextView?,
        enabled: Boolean
    ) {
        if (stateView == null)
            return
        stateView.visibility = View.VISIBLE
        stateView.setText(
            if (enabled)
                R.string.ui_state_enabled
            else
                R.string.ui_state_disabled
        )
        stateView.setTextColor(
            ContextCompat.getColor(
                this, if (enabled)
                    R.color.md_primary_dark
                else
                    R.color.md_on_surface_variant_dark
            )
        )
    }

    /** Tocar cualquier parte de la fila alterna su interruptor. */
    private fun bindRowToggle(rowId: Int, materialSwitch: MaterialSwitch) {
        findViewById<View>(rowId).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    materialSwitch.isChecked = !materialSwitch.isChecked
                }
            }
        )
    }

    /** Interruptor verde de la imagen: pista verde y pulgar blanco. */
    private fun styleSwitch(materialSwitch: MaterialSwitch, isDark: Boolean) {
        val states = arrayOf(
            intArrayOf(android.R.attr.state_checked),
            intArrayOf()
        )
        // Pulgar siempre visible: oscuro sobre la pista verde
        // encendida y blanco sobre la pista gris oscura apagada
        // (blanco sobre verde claro / gris claro se perdia, y en
        // Guardar resultados y Modo seguro no se veia el pulgar).
        val trackUnchecked = if (isDark) 0xFF3D545C.toInt()
        else ContextCompat.getColor(
            this,
            R.color.md_on_surface_variant_light
        )
        materialSwitch.trackTintList = ColorStateList(
            states, intArrayOf(
                ContextCompat.getColor(this, R.color.md_primary_dark),
                trackUnchecked
            )
        )
        materialSwitch.thumbTintList = ColorStateList(
            states, intArrayOf(
                ContextCompat.getColor(this, R.color.md_on_primary_dark),
                Color.WHITE
            )
        )
        materialSwitch.visibility = View.VISIBLE
    }

    private fun openNotificationSettings() {
        try {
            val intent: Intent
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                intent.putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
            } else {
                intent = Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS
                )
                intent.data = Uri.parse("package:" + packageName)
            }
            startActivity(intent)
        } catch (e: ActivityNotFoundException) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    companion object {
        /** Idioma elegido para la app (tag BCP-47; vacío = sistema). */
        const val PREF_APP_LOCALE: String = "PREF_APP_LOCALE"

        /**
         * Locales con traducción en la app (values-* existentes).
         * El primero es «predeterminado del sistema» (sin tag).
         */
        private val LANGUAGE_TAGS: Array<String> = arrayOf(
            "", "en", "es", "ar", "cs", "de", "el", "fi", "fr", "hr",
            "it", "nl", "no", "pl", "pt", "ru", "tr", "zh-CN"
        )

        private fun appendDiagnostic(
            report: StringBuilder,
            label: String, output: String?
        ) {
            if (output == null || output.trim().isEmpty())
                return
            if (report.isNotEmpty())
                report.append("\n\n")
            report.append("$ ").append(label).append("\n")
                .append(output.trim())
        }

        private fun capitalize(text: String?): String {
            if (text == null || text.isEmpty())
                return text ?: ""
            return text.substring(0, 1).uppercase(Locale.getDefault()) +
                    text.substring(1)
        }
    }
}
