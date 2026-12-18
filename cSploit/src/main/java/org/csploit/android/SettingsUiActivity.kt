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
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.NotificationManagerCompat
import androidx.core.os.LocaleListCompat
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.AppLog
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.ui.compose.CSploitBrandHeader
import org.csploit.android.ui.compose.CSploitCircleButton
import org.csploit.android.ui.compose.CSploitScreenHeader
import org.csploit.android.ui.compose.CSploitSectionHeader
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.CfgCard
import org.csploit.android.ui.compose.CfgChip
import org.csploit.android.ui.compose.CfgChipKind
import org.csploit.android.ui.compose.CfgDialog
import org.csploit.android.ui.compose.CfgDialogHost
import org.csploit.android.ui.compose.CfgDialogState
import org.csploit.android.ui.compose.CfgDivider
import org.csploit.android.ui.compose.CfgNavRow
import org.csploit.android.ui.compose.CfgPhosphor
import org.csploit.android.ui.compose.CfgPrimaryButton
import org.csploit.android.ui.compose.CfgScreen
import org.csploit.android.ui.compose.CfgSwitchRow
import org.csploit.android.ui.compose.CSploitCard
import org.csploit.android.ui.compose.CSploitChip
import org.csploit.android.ui.compose.ChipKind
import org.csploit.android.ui.compose.CSploitDesign
import org.csploit.android.ui.compose.CSploitTokens
import org.csploit.android.ui.compose.CardOrientation
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import org.csploit.android.services.Services
import java.io.File
import java.text.DateFormat
import java.util.Locale

/**
 * Pantalla AJUSTES del diseno aprobado (imagen de referencia,
 * pantalla 2), migrada a Compose puro (setContent). Cada fila esta
 * cableada a la preferencia o funcion real correspondiente; no hay
 * valores de ejemplo: tema, notificaciones, escaneo automatico,
 * guardado de resultados, modo seguro, Shizuku/Root,
 * actualizaciones, idioma y version se leen y escriben de verdad.
 */
class SettingsUiActivity : AppCompatActivity() {

    private val dialogs = CfgDialogState()
    private var refreshTick by mutableIntStateOf(0)
    private var mIsDark: Boolean = true
    private var mPrevRootState: PrivilegeProvider.RootState? = null
    private var mPrevShizukuState: PrivilegeProvider.ShizukuState? = null
    private var diagnosticRunning by mutableIntStateOf(0)

    private val mPrivilegeListener: PrivilegeProvider.Listener =
        object : PrivilegeProvider.Listener {
            override fun onPrivilegeChanged() {
                runOnUiThread {
                    onPrivilegeStateChanged()
                    refreshTick++
                }
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs: SharedPreferences = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        mIsDark = isDark
        setTheme(if (isDark) R.style.DarkTheme else R.style.AppTheme)
        super.onCreate(savedInstanceState)
        supportActionBar?.hide()

        PrivilegeProvider.init(this)
        PrivilegeProvider.addListener(mPrivilegeListener)
        PrivilegeProvider.refresh()
        onPrivilegeStateChanged()

        setContent {
            CSploitTheme(dark = isDark) {
                SettingsScreen(isDark)
                CfgDialogHost(dialogs)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // El usuario puede haber cambiado notificaciones o idioma en
        // los ajustes del sistema: se vuelve a leer el estado real.
        // Shizuku pudo arrancarse/concederse fuera de la app.
        PrivilegeProvider.refresh()
        onPrivilegeStateChanged()
        refreshTick++
    }

    override fun onDestroy() {
        PrivilegeProvider.removeListener(mPrivilegeListener)
        super.onDestroy()
    }

    // ------------------------------------------------------------------
    // Pantalla
    // ------------------------------------------------------------------

    @Composable
    private fun SettingsScreen(isDark: Boolean) {
        @Suppress("UNUSED_EXPRESSION")
        refreshTick
        val settings: SharedPreferences = System.getSettings()
        val themePrefs = getSharedPreferences("THEME", 0)
        var version: String? = System.getAppVersionName()
        if (version == null)
            version = ""

        CfgScreen(navSelected = BottomNav.SETTINGS) {
            CSploitBrandHeader()

            // Cabecera del rediseño: la marca va sola arriba;
            // título grande con subtítulo y campana tonal.
            Spacer(modifier = Modifier.height(18.dp))
            CSploitScreenHeader(
                eyebrow = null,
                title = stringResource(R.string.ui_settings_short),
                subtitle = stringResource(
                    R.string.ui_settings_subtitle
                )
            ) {
                CSploitCircleButton(
                    iconRes = R.drawable.ic_ui_bell,
                    contentDescriptionRes = R.string.ui_notifications,
                    onClick = { openNotificationSettings() }
                )
            }
            Spacer(modifier = Modifier.height(24.dp))
            CSploitSectionHeader(
                title = stringResource(
                    R.string.ui_section_appearance_alerts
                )
            )
            Spacer(modifier = Modifier.height(14.dp))
            CfgCard {
                // Tema oscuro: misma preferencia que el resto de la
                // app (THEME/isDark), sincronizada con
                // PREF_DARK_THEME de la pantalla clasica. Al cambiar
                // se recrea la actividad con el tema nuevo.
                CfgSwitchRow(
                    iconRes = R.drawable.ic_ui_moon,
                    title = stringResource(R.string.ui_theme),
                    description = stringResource(
                        if (isDark) R.string.ui_theme_dark_value
                        else R.string.ui_theme_light_value
                    ),
                    checked = isDark
                ) { isChecked ->
                    themePrefs.edit().putBoolean("isDark", isChecked)
                        .apply()
                    settings.edit()
                        .putBoolean("PREF_DARK_THEME", isChecked)
                        .apply()
                    recreate()
                }
                CfgDivider()
                // Notificaciones: el interruptor solo refleja el
                // estado real del sistema; tocar la fila (o la
                // campana) abre los ajustes de Android.
                CfgSwitchRow(
                    iconRes = R.drawable.ic_ui_bell,
                    title = stringResource(R.string.ui_notifications),
                    description = stringResource(
                        R.string.ui_notifications_desc
                    ),
                    checked = NotificationManagerCompat.from(this)
                        .areNotificationsEnabled()
                ) { openNotificationSettings() }
            }
            // Temas > Diseños: selector funcional de los 13
            // diseños; se aplica completo y persiste.
            Spacer(modifier = Modifier.height(
                CSploitTokens.SectionGap
            ))
            CSploitSectionHeader(
                title = stringResource(R.string.ui_themes_designs)
            )
            Spacer(modifier = Modifier.height(14.dp))
            DesignSelector()
            Spacer(modifier = Modifier.height(
                CSploitTokens.SectionGap
            ))
            CSploitSectionHeader(
                title = stringResource(R.string.ui_section_scan_data)
            )
            Spacer(modifier = Modifier.height(14.dp))
            CfgCard {
                // Escaneo automatico: avisa a NetworkRadar en el
                // momento; al activarlo escanea los ya conocidos.
                PreferenceSwitchRow(
                    R.drawable.ic_ui_refresh,
                    R.string.ui_auto_scan,
                    R.string.ui_auto_scan_desc,
                    settings, "PREF_AUTO_PORTSCAN", true
                ) { isChecked ->
                    Services.getNetworkRadar().onAutoScanChanged()
                    if (isChecked)
                        System.scanThemAll()
                }
                CfgDivider()
                PreferenceSwitchRow(
                    R.drawable.ic_ui_save,
                    R.string.ui_save_results,
                    R.string.ui_save_results_desc,
                    settings, "PREF_SAVE_RESULTS", false,
                    showState = true
                )
                CfgDivider()
                PreferenceSwitchRow(
                    R.drawable.ic_ui_shield,
                    R.string.ui_safe_mode,
                    R.string.ui_safe_mode_desc,
                    settings, "PREF_SAFE_MODE", false,
                    showState = true
                )
            }
            Spacer(modifier = Modifier.height(
                CSploitTokens.SectionGap
            ))
            CSploitSectionHeader(
                title = stringResource(R.string.ui_section_privileges)
            )
            Spacer(modifier = Modifier.height(14.dp))
            CfgCard {
                // Shizuku y Root con boton
                // de activacion y chip de estado real.
                PrivilegeRow(shizuku = true)
                CfgDivider()
                PrivilegeRow(shizuku = false)
                CfgDivider()
                // Nivel de privilegio en uso.
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp)
                ) {
                    Text(
                        stringResource(R.string.ui_privilege_level),
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 16.sp,
                        modifier = Modifier.weight(1f)
                    )
                    val level = PrivilegeProvider.getLevel()
                    CfgChip(
                        text = stringResource(
                            when (level) {
                                PrivilegeProvider.Level.ROOT ->
                                    R.string.ui_level_root
                                PrivilegeProvider.Level.SHIZUKU ->
                                    R.string.ui_level_shizuku
                                else -> R.string.ui_level_normal
                            }
                        ),
                        kind = if (level != PrivilegeProvider.Level.NORMAL)
                            CfgChipKind.Online else CfgChipKind.Neutral
                    )
                }
            }

            Spacer(modifier = Modifier.height(
                CSploitTokens.SectionGap
            ))
            CSploitSectionHeader(
                title = stringResource(R.string.ui_general)
            )
            Spacer(modifier = Modifier.height(14.dp))
            CfgCard {
                CfgNavRow(
                    R.drawable.ic_ui_refresh,
                    stringResource(R.string.ui_updates),
                    stringResource(R.string.ui_updates_desc)
                ) {
                    AppLog.navigation("Ajustes → Actualizaciones")
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            UpdatesSettingsActivity::class.java
                        )
                    )
                }
                CfgDivider()
                CfgNavRow(
                    R.drawable.ic_ui_globe,
                    stringResource(R.string.ui_language),
                    languageValue(settings)
                ) { showLanguageSelector(settings) }
                CfgDivider()
                val count = countSavedReports()
                CfgNavRow(
                    R.drawable.ic_ui_save,
                    stringResource(R.string.ui_saved_reports),
                    if (count > 0)
                        stringResource(R.string.ui_saved_reports_count, count)
                    else
                        stringResource(R.string.ui_saved_reports_desc)
                ) {
                    AppLog.navigation("Ajustes → Informes guardados")
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            SavedReportsActivity::class.java
                        )
                    )
                }
                CfgDivider()
                CfgNavRow(
                    R.drawable.ic_ui_terminal,
                    stringResource(R.string.ui_app_log),
                    stringResource(R.string.ui_app_log_desc)
                ) {
                    AppLog.navigation("Ajustes → Registro")
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            LogActivity::class.java
                        )
                    )
                }
                CfgDivider()
                CfgNavRow(
                    R.drawable.ic_ui_info,
                    stringResource(R.string.ui_about_csploit),
                    stringResource(R.string.ui_version_real, version)
                ) { showAbout(version) }
            }

            // Tarjeta de marca: icono y nombre aprobados
            // completos y solos; descripción y versión real
            // debajo, nada junto a la marca.
            Spacer(modifier = Modifier.height(24.dp))
            CfgCard {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(18.dp)
                ) {
                    CSploitBrandHeader()
                    Spacer(modifier = Modifier.height(14.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            stringResource(R.string.ui_audit_tool),
                            color = MaterialTheme.colorScheme
                                .onSurfaceVariant,
                            fontSize = 13.sp,
                            modifier = Modifier.weight(1f)
                        )
                        if (version.isNotEmpty()) {
                            CfgChip(
                                text = "v" + version,
                                kind = CfgChipKind.Online,
                                modifier = Modifier.padding(start = 10.dp)
                            )
                        }
                    }
                }
            }

            // Resto de preferencias reales en la pantalla clasica.
            Spacer(modifier = Modifier.height(16.dp))
            CfgCard {
                CfgNavRow(
                    R.drawable.ic_hex_settings,
                    stringResource(R.string.ui_all_settings),
                    ""
                ) {
                    startActivity(
                        Intent(
                            this@SettingsUiActivity,
                            SettingsActivity::class.java
                        )
                    )
                }
            }
        }
    }

    /**
     * Selector Temas > Diseños: vista previa fiel en miniatura
     * de cada imagen (1 riel cian→violeta, 2 muelle azul/cian/
     * violeta, 3 muelle magenta→naranja), estado seleccionado
     * con borde degradado y chip; al tocar se guarda y se
     * aplica en vivo a toda la app (CSploitDesign).
     */
    @Composable
    private fun DesignSelector() {
        val current = CSploitDesign.current
        val options = listOf(
            Triple(
                CSploitDesign.OPTION_1,
                R.string.ui_design_option_1,
                R.string.ui_design_option_1_desc
            ),
            Triple(
                CSploitDesign.OPTION_2,
                R.string.ui_design_option_2,
                R.string.ui_design_option_2_desc
            ),
            Triple(
                CSploitDesign.OPTION_3,
                R.string.ui_design_option_3,
                R.string.ui_design_option_3_desc
            ),
            Triple(
                CSploitDesign.OPTION_4,
                R.string.ui_design_option_4,
                R.string.ui_design_option_4_desc
            ),
            Triple(
                CSploitDesign.OPTION_5,
                R.string.ui_design_option_5,
                R.string.ui_design_option_5_desc
            ),
            Triple(
                CSploitDesign.OPTION_6,
                R.string.ui_design_option_6,
                R.string.ui_design_option_6_desc
            ),
            Triple(
                CSploitDesign.OPTION_7,
                R.string.ui_design_option_7,
                R.string.ui_design_option_7_desc
            ),
            Triple(
                CSploitDesign.OPTION_8,
                R.string.ui_design_option_8,
                R.string.ui_design_option_8_desc
            ),
            Triple(
                CSploitDesign.OPTION_9,
                R.string.ui_design_option_9,
                R.string.ui_design_option_9_desc
            ),
            Triple(
                CSploitDesign.OPTION_10,
                R.string.ui_design_option_10,
                R.string.ui_design_option_10_desc
            ),
            Triple(
                CSploitDesign.OPTION_11,
                R.string.ui_design_option_11,
                R.string.ui_design_option_11_desc
            ),
            Triple(
                CSploitDesign.OPTION_12,
                R.string.ui_design_option_12,
                R.string.ui_design_option_12_desc
            ),
            Triple(
                CSploitDesign.OPTION_13,
                R.string.ui_design_option_13,
                R.string.ui_design_option_13_desc
            ),
            Triple(
                CSploitDesign.OPTION_14,
                R.string.ui_design_option_14,
                R.string.ui_design_option_14_desc
            ),
            Triple(
                CSploitDesign.OPTION_15,
                R.string.ui_design_option_15,
                R.string.ui_design_option_15_desc
            ),
            Triple(
                CSploitDesign.OPTION_16,
                R.string.ui_design_option_16,
                R.string.ui_design_option_16_desc
            ),
            Triple(
                CSploitDesign.OPTION_17,
                R.string.ui_design_option_17,
                R.string.ui_design_option_17_desc
            ),
            Triple(
                CSploitDesign.OPTION_18,
                R.string.ui_design_option_18,
                R.string.ui_design_option_18_desc
            ),
            Triple(
                CSploitDesign.OPTION_19,
                R.string.ui_design_option_19,
                R.string.ui_design_option_19_desc
            ),
            Triple(
                CSploitDesign.OPTION_20,
                R.string.ui_design_option_20,
                R.string.ui_design_option_20_desc
            ),
            Triple(
                CSploitDesign.OPTION_21,
                R.string.ui_design_option_21,
                R.string.ui_design_option_21_desc
            ),
            Triple(
                CSploitDesign.OPTION_22,
                R.string.ui_design_option_22,
                R.string.ui_design_option_22_desc
            ),
            Triple(
                CSploitDesign.OPTION_23,
                R.string.ui_design_option_23,
                R.string.ui_design_option_23_desc
            )
        )
        // Columnas y orientación del selector según el
        // diseño activo (LayoutSpec.settings); el 3
        // conserva una columna horizontal.
        val settingsLayout = CSploitDesign.layout.settings
        Column(
            verticalArrangement = Arrangement.spacedBy(
                CSploitTokens.ItemGap
            )
        ) {
            options.chunked(settingsLayout.columns)
                .forEach { rowOptions ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(IntrinsicSize.Max),
                    horizontalArrangement = Arrangement.spacedBy(
                        CSploitTokens.ItemGap
                    )
                ) {
                    rowOptions.forEach { (design, titleRes, descRes) ->
                val selected = design == current
                val (accentA, accentB, bg) = when (design) {
                    CSploitDesign.OPTION_1 -> Triple(
                        Color(0xFF22D3EE), Color(0xFF8B5CF6),
                        Color(0xFF050A1E)
                    )
                    CSploitDesign.OPTION_2 -> Triple(
                        Color(0xFF38BDF8), Color(0xFF8B5CF6),
                        Color(0xFF040818)
                    )
                    CSploitDesign.OPTION_4 -> Triple(
                        Color(0xFF3ED1DE), Color(0xFF2DD4A7),
                        Color(0xFF05090D)
                    )
                    CSploitDesign.OPTION_5 -> Triple(
                        Color(0xFF49C0F0), Color(0xFF3B82F6),
                        Color(0xFF04070A)
                    )
                    CSploitDesign.OPTION_6 -> Triple(
                        Color(0xFF64CBF3), Color(0xFF7C5CFF),
                        Color(0xFF06090C)
                    )
                    CSploitDesign.OPTION_7 -> Triple(
                        Color(0xFF48B1D1), Color(0xFF2563EB),
                        Color(0xFF040A12)
                    )
                    CSploitDesign.OPTION_8 -> Triple(
                        Color(0xFF49A5D4), Color(0xFF22D3EE),
                        Color(0xFF050A10)
                    )
                    CSploitDesign.OPTION_9 -> Triple(
                        Color(0xFF4CC5F0), Color(0xFF6366F1),
                        Color(0xFF040B18)
                    )
                    CSploitDesign.OPTION_10 -> Triple(
                        Color(0xFF53BCEE), Color(0xFF8B5CF6),
                        Color(0xFF060B10)
                    )
                    CSploitDesign.OPTION_11 -> Triple(
                        Color(0xFF57B8EE), Color(0xFF3B82F6),
                        Color(0xFF050A16)
                    )
                    CSploitDesign.OPTION_12 -> Triple(
                        Color(0xFF45ACE5), Color(0xFF2563EB),
                        Color(0xFF040810)
                    )
                    CSploitDesign.OPTION_13 -> Triple(
                        Color(0xFF70BEC0), Color(0xFFFF5C8A),
                        Color(0xFF040A10)
                    )
                    CSploitDesign.OPTION_14 -> Triple(
                        Color(0xFF41D494), Color(0xFF1ED8FF),
                        Color(0xFF050D09)
                    )
                    CSploitDesign.OPTION_15 -> Triple(
                        Color(0xFFB84BAD), Color(0xFFA45BFF),
                        Color(0xFF0C060B)
                    )
                    CSploitDesign.OPTION_16 -> Triple(
                        Color(0xFF7D74BA), Color(0xFF3D8BFF),
                        Color(0xFF07070B)
                    )
                    CSploitDesign.OPTION_17 -> Triple(
                        Color(0xFF8D8582), Color(0xFF1ED8FF),
                        Color(0xFF090909)
                    )
                    CSploitDesign.OPTION_18 -> Triple(
                        Color(0xFF6576C4), Color(0xFFA45BFF),
                        Color(0xFF06070C)
                    )
                    CSploitDesign.OPTION_19 -> Triple(
                        Color(0xFF7CDF84), Color(0xFF22E06B),
                        Color(0xFF050D06)
                    )
                    CSploitDesign.OPTION_20 -> Triple(
                        Color(0xFFD8543C), Color(0xFFFF9F1A),
                        Color(0xFF0D0605)
                    )
                    CSploitDesign.OPTION_21 -> Triple(
                        Color(0xFF4771C7), Color(0xFF1ED8FF),
                        Color(0xFF06080C)
                    )
                    CSploitDesign.OPTION_22 -> Triple(
                        Color(0xFF8CEB8B), Color(0xFFF5D90A),
                        Color(0xFF050D05)
                    )
                    CSploitDesign.OPTION_23 -> Triple(
                        Color(0xFFDD4358), Color(0xFFFF9F1A),
                        Color(0xFF0D0506)
                    )
                    else -> Triple(
                        Color(0xFFFF2D78), Color(0xFFFF8A1E),
                        Color(0xFF060612)
                    )
                }
                CSploitCard(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    gradient = selected,
                    onClick = {
                        CSploitDesign.save(
                            this@SettingsUiActivity, design
                        )
                        AppLog.navigation(
                            "Ajustes → Diseño " + design
                        )
                        refreshTick++
                    },
                    contentPadding = 14.dp
                ) {
                    @Composable
                    fun designThumbnail(
                        modifier: Modifier = Modifier
                    ) {
                        Box(
                            modifier = modifier
                                .width(
                                    if (settingsLayout.columns > 1)
                                        64.dp else 72.dp
                                )
                                .height(
                                    if (settingsLayout.columns > 1)
                                        92.dp else 104.dp
                                )
                                .shadow(
                                    8.dp, RoundedCornerShape(14.dp),
                                    clip = false
                                )
                                .clip(RoundedCornerShape(14.dp))
                                .background(bg)
                                .border(
                                    if (selected) 2.dp else 1.dp,
                                    Brush.linearGradient(
                                        listOf(accentA, accentB)
                                    ),
                                    RoundedCornerShape(14.dp)
                                )
                                .padding(7.dp)
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(30.dp)
                                        .clip(RoundedCornerShape(8.dp))
                                        .background(
                                            Brush.linearGradient(
                                                listOf(accentA, accentB)
                                            )
                                        )
                                )
                                Spacer(Modifier.height(6.dp))
                                Row(
                                    horizontalArrangement =
                                        androidx.compose.foundation
                                            .layout.Arrangement
                                            .spacedBy(5.dp)
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .weight(1f)
                                            .height(20.dp)
                                            .clip(
                                                RoundedCornerShape(6.dp)
                                            )
                                            .background(
                                                accentA.copy(
                                                    alpha = 0.35f
                                                )
                                            )
                                    )
                                    Box(
                                        modifier = Modifier
                                            .weight(1f)
                                            .height(20.dp)
                                            .clip(
                                                RoundedCornerShape(6.dp)
                                            )
                                            .background(
                                                accentB.copy(
                                                    alpha = 0.35f
                                                )
                                            )
                                    )
                                }
                                Spacer(Modifier.height(6.dp))
                                if (design in setOf(
                                        CSploitDesign.OPTION_1,
                                        CSploitDesign.OPTION_4,
                                        CSploitDesign.OPTION_8,
                                        CSploitDesign.OPTION_12
                                    )
                                ) {
                                    // Riel lateral izquierdo.
                                    Box(
                                        modifier = Modifier
                                            .width(16.dp)
                                            .height(30.dp)
                                            .clip(
                                                RoundedCornerShape(7.dp)
                                            )
                                            .background(
                                                Brush.verticalGradient(
                                                    listOf(
                                                        accentA, accentB
                                                    )
                                                )
                                            )
                                    )
                                } else {
                                    // Muelle inferior + centro.
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(16.dp)
                                            .clip(
                                                RoundedCornerShape(8.dp)
                                            )
                                            .background(
                                                Brush.horizontalGradient(
                                                    listOf(
                                                        accentA, accentB
                                                    )
                                                )
                                            )
                                    )
                                }
                            }
                        }
                    }

                    @Composable
                    fun designTexts(
                        modifier: Modifier = Modifier
                    ) {
                        Column(modifier = modifier) {
                            Text(
                                stringResource(titleRes),
                                color = MaterialTheme.colorScheme
                                    .onSurface,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                stringResource(descRes),
                                color = MaterialTheme.colorScheme
                                    .onSurfaceVariant,
                                fontSize = 13.sp,
                                modifier = Modifier.padding(top = 3.dp)
                            )
                            if (selected) {
                                Spacer(Modifier.height(8.dp))
                                CSploitChip(
                                    text = "● " + stringResource(
                                        R.string.ui_design_active
                                    ),
                                    kind = ChipKind.ONLINE
                                )
                            }
                        }
                    }

                    @Composable
                    fun designCheck() {
                        Image(
                            painter = painterResource(
                                if (selected)
                                    R.drawable.ic_hex_check
                                else R.drawable.ic_ui_chevron
                            ),
                            contentDescription = stringResource(
                                titleRes
                            ),
                            modifier = Modifier.size(26.dp),
                            contentScale = ContentScale.Fit
                        )
                    }

                    when (settingsLayout.orientation) {
                        CardOrientation.VERTICAL -> Column(
                            horizontalAlignment =
                                Alignment.CenterHorizontally,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            designThumbnail()
                            Spacer(Modifier.height(10.dp))
                            designTexts(Modifier.fillMaxWidth())
                            Spacer(Modifier.height(8.dp))
                            designCheck()
                        }
                        CardOrientation.HORIZONTAL_ICON_RIGHT ->
                            Row(
                                verticalAlignment =
                                    Alignment.CenterVertically
                            ) {
                                designTexts(
                                    Modifier
                                        .weight(1f)
                                        .padding(end = 14.dp)
                                )
                                Column(
                                    horizontalAlignment =
                                        Alignment.CenterHorizontally
                                ) {
                                    designThumbnail()
                                    Spacer(Modifier.height(8.dp))
                                    designCheck()
                                }
                            }
                        CardOrientation.HORIZONTAL_ICON_LEFT ->
                            Row(
                                verticalAlignment =
                                    Alignment.CenterVertically
                            ) {
                                designThumbnail()
                                designTexts(
                                    Modifier
                                        .weight(1f)
                                        .padding(start = 14.dp)
                                )
                                designCheck()
                            }
                    }
                }
                    }
                    repeat(
                        settingsLayout.columns - rowOptions.size
                    ) {
                        Spacer(Modifier.weight(1f))
                    }
                }
                }
        }
    }

    @Composable
    private fun PreferenceSwitchRow(
        iconRes: Int,
        titleRes: Int,
        descRes: Int,
        settings: SharedPreferences,
        key: String,
        defValue: Boolean,
        showState: Boolean = false,
        onChanged: ((Boolean) -> Unit)? = null
    ) {
        val checked = settings.getBoolean(key, defValue)
        CfgSwitchRow(
            iconRes = iconRes,
            title = stringResource(titleRes),
            description = stringResource(descRes),
            checked = checked,
            stateLabel = if (showState)
                stringResource(
                    if (checked) R.string.ui_state_enabled
                    else R.string.ui_state_disabled
                ) else null
        ) { isChecked ->
            settings.edit().putBoolean(key, isChecked).apply()
            refreshTick++
            onChanged?.invoke(isChecked)
        }
    }

    // ------------------------------------------------------------------
    // Shizuku y Root (debajo de Modo seguro)
    // ------------------------------------------------------------------

    @Composable
    private fun PrivilegeRow(shizuku: Boolean) {
        val root = PrivilegeProvider.getRootState()
        val shizukuState = PrivilegeProvider.getShizukuState()
        val active: Boolean
        val warn: Boolean
        val chipText: String
        val buttonText: String
        val buttonEnabled: Boolean
        if (shizuku) {
            active = shizukuState == PrivilegeProvider.ShizukuState.ACTIVE
            warn = shizukuState == PrivilegeProvider.ShizukuState.DENIED ||
                shizukuState ==
                PrivilegeProvider.ShizukuState.NOT_INSTALLED ||
                shizukuState ==
                PrivilegeProvider.ShizukuState.UNAVAILABLE_PRE_V11
            chipText = when (shizukuState) {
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
                else -> getString(R.string.ui_state_not_checked)
            }
            buttonText = getString(
                when {
                    active -> R.string.ui_deactivate
                    shizukuState ==
                        PrivilegeProvider.ShizukuState.NOT_RUNNING ->
                        R.string.ui_open_shizuku
                    else -> R.string.ui_activate
                }
            )
            buttonEnabled =
                shizukuState != PrivilegeProvider.ShizukuState.CHECKING
        } else {
            active = root == PrivilegeProvider.RootState.ACTIVE
            warn = root == PrivilegeProvider.RootState.DENIED ||
                root == PrivilegeProvider.RootState.UNAVAILABLE
            chipText = getString(
                when (root) {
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
                    else -> R.string.ui_state_not_checked
                }
            )
            buttonText = getString(
                if (active) R.string.ui_deactivate
                else R.string.ui_activate
            )
            buttonEnabled = root != PrivilegeProvider.RootState.CHECKING
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp)
        ) {
            Image(
                painter = painterResource(
                    if (shizuku) R.drawable.ic_hex_shizuku
                    else R.drawable.ic_hex_root
                ),
                contentDescription = null,
                modifier = Modifier.size(40.dp).padding(2.dp),
                contentScale = ContentScale.Fit
            )
            Column(
                modifier = Modifier
                    .weight(1f)
                    .padding(start = 14.dp)
            ) {
                Text(
                    stringResource(
                        if (shizuku) R.string.ui_shizuku
                        else R.string.ui_root
                    ),
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 16.sp
                )
                Text(
                    stringResource(
                        if (shizuku) R.string.ui_shizuku_desc
                        else R.string.ui_root_desc
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp,
                    modifier = Modifier.padding(top = 2.dp)
                )
                CfgChip(
                    text = chipText,
                    kind = when {
                        active -> CfgChipKind.Online
                        warn -> CfgChipKind.Amber
                        else -> CfgChipKind.Neutral
                    },
                    modifier = Modifier.padding(top = 6.dp)
                )
                if (shizuku && active) {
                    Text(
                        stringResource(R.string.ui_shizuku_diagnostic),
                        color = MaterialTheme.colorScheme.primary,
                        fontSize = 13.sp,
                        modifier = Modifier
                            .padding(top = 6.dp)
                            .alpha(if (diagnosticRunning > 0) 0.5f else 1f)
                            .clickable(enabled = diagnosticRunning == 0) {
                                runShizukuDiagnostic()
                            }
                    )
                }
            }
            Spacer(modifier = Modifier.width(10.dp))
            CfgPrimaryButton(
                text = buttonText,
                enabled = buttonEnabled
            ) {
                if (shizuku) onShizukuAction() else onRootAction()
            }
        }
    }

    /**
     * Aviso claro una sola vez al terminar una activacion fallida
     * y registro de la activacion conseguida (antes en
     * refreshPrivilegeUi).
     */
    private fun onPrivilegeStateChanged() {
        val root = PrivilegeProvider.getRootState()
        val shizuku = PrivilegeProvider.getShizukuState()
        if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
            && root == PrivilegeProvider.RootState.DENIED
        )
            showPrivilegeMessage(
                R.string.ui_root, R.string.ui_root_denied_msg
            )
        else if (mPrevRootState == PrivilegeProvider.RootState.CHECKING
            && root == PrivilegeProvider.RootState.UNAVAILABLE
        )
            showPrivilegeMessage(
                R.string.ui_root, R.string.ui_root_unavailable_msg
            )
        if (mPrevShizukuState == PrivilegeProvider.ShizukuState.CHECKING
            && shizuku == PrivilegeProvider.ShizukuState.DENIED
        )
            showPrivilegeMessage(
                R.string.ui_shizuku, R.string.ui_shizuku_denied_msg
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
    }

    private fun onShizukuAction() {
        if (PrivilegeProvider.isShizukuActive()) {
            PrivilegeProvider.deactivateShizuku()
            onPrivilegeStateChanged()
            refreshTick++
            return
        }
        when (PrivilegeProvider.getShizukuState()) {
            PrivilegeProvider.ShizukuState.NOT_INSTALLED ->
                showPrivilegeMessage(
                    R.string.ui_shizuku,
                    R.string.ui_shizuku_not_installed_msg
                )
            PrivilegeProvider.ShizukuState.NOT_RUNNING -> {
                // Abrir la app de Shizuku para que lo arranque; si
                // ya no esta instalada, error claro en vez de fingir.
                if (!PrivilegeProvider.openShizukuApp(this))
                    showPrivilegeMessage(
                        R.string.ui_shizuku,
                        R.string.ui_shizuku_not_installed_msg
                    )
            }
            PrivilegeProvider.ShizukuState.DENIED ->
                showPrivilegeMessage(
                    R.string.ui_shizuku, R.string.ui_shizuku_denied_msg
                )
            else -> {
                // Sin permiso: pedirlo; el resultado real llega
                // por PrivilegeProvider.
                PrivilegeProvider.activateShizuku()
                onPrivilegeStateChanged()
                refreshTick++
            }
        }
    }

    private fun onRootAction() {
        if (PrivilegeProvider.isRootActive()) {
            dialogs.show(
                CfgDialog.Message(
                    title = getString(R.string.ui_root),
                    message = getString(
                        R.string.ui_root_deactivate_confirm
                    ),
                    positiveLabel = getString(R.string.ui_deactivate),
                    onPositive = { PrivilegeProvider.deactivateRoot() },
                    negativeLabel = getString(R.string.cancel)
                )
            )
            return
        }
        // Solicita su y arranca/comprueba el daemon existente.
        PrivilegeProvider.activateRoot()
        onPrivilegeStateChanged()
        refreshTick++
    }

    private fun showPrivilegeMessage(titleId: Int, messageId: Int) {
        dialogs.show(
            CfgDialog.Message(
                title = getString(titleId),
                message = getString(messageId),
                positiveLabel = getString(R.string.ui_close)
            )
        )
    }

    /** Diagnostico real via UserService de Shizuku (lista blanca). */
    private fun runShizukuDiagnostic() {
        diagnosticRunning++
        ThreadHelper.getSharedExecutor().execute {
            val report = StringBuilder()
            appendDiagnostic(
                report, "id",
                PrivilegeProvider.execShell(arrayOf("id"))
            )
            appendDiagnostic(
                report, "ip route",
                PrivilegeProvider.execShell(arrayOf("ip", "route"))
            )
            appendDiagnostic(
                report, "ip neigh",
                PrivilegeProvider.execShell(arrayOf("ip", "neigh"))
            )
            val text = report.toString().trim()
            runOnUiThread {
                if (isFinishing || isDestroyed)
                    return@runOnUiThread
                diagnosticRunning--
                dialogs.show(
                    CfgDialog.Message(
                        title = getString(
                            R.string.ui_shizuku_diagnostic_title
                        ),
                        message = if (text.isEmpty())
                            getString(
                                R.string.ui_shizuku_diagnostic_failed
                            )
                        else text,
                        positiveLabel = getString(R.string.ui_close)
                    )
                )
            }
        }
    }

    // ------------------------------------------------------------------
    // Idioma, informes, acerca de, notificaciones
    // ------------------------------------------------------------------

    private fun languageValue(settings: SharedPreferences): String {
        var tag: String?
        try {
            tag = settings.getString(PREF_APP_LOCALE, "")
        } catch (e: Exception) {
            tag = ""
        }
        return if (tag.isNullOrEmpty()) {
            val system: String? = Locale.getDefault().getDisplayLanguage()
            getString(R.string.ui_language_system) +
                (if (system.isNullOrEmpty())
                    "" else " · " + capitalize(system))
        } else {
            capitalize(
                Locale.forLanguageTag(tag)
                    .getDisplayLanguage(Locale.forLanguageTag(tag))
            )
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
     * Persiste la eleccion y la aplica al momento; AppCompat
     * recrea las actividades con el idioma nuevo.
     */
    private fun showLanguageSelector(settings: SharedPreferences) {
        var current: String? = settings.getString(PREF_APP_LOCALE, "")
        if (current == null)
            current = ""
        val names = ArrayList<String>()
        var selected = 0
        for (i in LANGUAGE_TAGS.indices) {
            val tag = LANGUAGE_TAGS[i]
            if (tag.isEmpty()) {
                names.add(getString(R.string.ui_language_system))
            } else {
                val locale = Locale.forLanguageTag(tag)
                names.add(capitalize(locale.getDisplayLanguage(locale)))
            }
            if (tag == current)
                selected = i
        }
        dialogs.show(
            CfgDialog.SingleChoice(
                title = getString(R.string.ui_language),
                items = names,
                selected = selected,
                cancelLabel = getString(R.string.cancel)
            ) { which -> applyLanguage(settings, LANGUAGE_TAGS[which]) }
        )
    }

    private fun applyLanguage(settings: SharedPreferences, tag: String) {
        settings.edit().putString(PREF_APP_LOCALE, tag).apply()
        AppCompatDelegate.setApplicationLocales(
            if (tag.isEmpty())
                LocaleListCompat.getEmptyLocaleList()
            else
                LocaleListCompat.forLanguageTags(tag)
        )
        refreshTick++
    }

    /** Acerca de con version y build reales (antes AboutDialog XML). */
    private fun showAbout(version: String) {
        val df = DateFormat.getDateTimeInstance()
        dialogs.show(
            CfgDialog.Message(
                title = getString(R.string.about_csploit_v_) + version,
                message = "Built by " + BuildConfig.BUILD_NAME +
                    " on " + df.format(BuildConfig.BUILD_TIME),
                positiveLabel = "Ok"
            )
        )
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
        /** Idioma elegido para la app (tag BCP-47; vacio = sistema). */
        const val PREF_APP_LOCALE: String = "PREF_APP_LOCALE"

        /**
         * Locales con traduccion en la app (values-* existentes).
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
