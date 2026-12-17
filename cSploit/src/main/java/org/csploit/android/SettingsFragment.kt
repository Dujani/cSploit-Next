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

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringArrayResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.core.ChildManager
import org.csploit.android.core.ExecChecker
import org.csploit.android.core.InternalBroadcasts
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.gui.DirectoryPicker
import org.csploit.android.net.GitHubParser
import org.csploit.android.services.Services
import org.csploit.android.services.UpdateChecker
import org.csploit.android.tools.Raw
import org.csploit.android.ui.compose.CfgBrandTopBar
import org.csploit.android.ui.compose.CfgCard
import org.csploit.android.ui.compose.CfgDialog
import org.csploit.android.ui.compose.CfgDialogHost
import org.csploit.android.ui.compose.CfgDialogState
import org.csploit.android.ui.compose.CfgDivider
import org.csploit.android.ui.compose.CfgNavRow
import org.csploit.android.ui.compose.CfgScreen
import org.csploit.android.ui.compose.CfgSwitchRow
import java.io.File

/**
 * Pantalla clasica de ajustes migrada a Compose puro: ya no es un
 * Fragment con la pantalla de preferencias XML, sino el
 * controlador + composable que [SettingsActivity] aloja con
 * setContent. Conserva las mismas claves, valores por defecto,
 * iconos, dependencias, validaciones y efectos reales que la
 * version Preference (tema, manifiesto firmado, puertos, wipe de
 * MSF, selector de carpeta y avisos a System/NetworkRadar).
 * Las constantes publicas se conservan tal cual para MITM y
 * MainFragment.
 */
class SettingsFragment(private val activity: AppCompatActivity) {

    private val prefs: SharedPreferences = System.getSettings()
    private val dialogs = CfgDialogState()
    private var refreshTick by mutableIntStateOf(0)
    private var mMsfSize: Int = 0
    private var wipeEnabled by mutableStateOf(false)
    private var mReceiver: BroadcastReceiver? = null

    init {
        // URL del manifiesto de release firmado: migra el default
        // erroneo persistido por versiones anteriores (404) a la
        // URL real, igual que hacia PrefsFrag.
        val stored = prefs.getString("PREF_RELEASE_MANIFEST_URL", null)
        val resolved = UpdateChecker.resolveManifestUrl(stored)
        if (resolved != stored)
            prefs.edit()
                .putString("PREF_RELEASE_MANIFEST_URL", resolved)
                .apply()
        // MSF habilitado por defecto: medir tamano y escuchar el
        // fin del wipe desde el principio, como antes.
        if (prefs.getBoolean("MSF_ENABLED", true))
            onMsfEnabled()
    }

    fun dispose() {
        val receiver = mReceiver
        if (receiver != null) {
            try {
                activity.unregisterReceiver(receiver)
            } catch (e: Exception) {
                // Ya desregistrado.
            }
            mReceiver = null
        }
    }

    fun onBackPressed() {
        activity.finish()
        activity.overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    // ------------------------------------------------------------------
    // Escritura + validacion (antes OnSharedPreferenceChangeListener)
    // ------------------------------------------------------------------

    private fun setBoolean(key: String, value: Boolean) {
        if (key == "PREF_DARK_THEME") {
            activity.getSharedPreferences("THEME", 0).edit()
                .putBoolean("isDark", value).apply()
            Toast.makeText(
                activity, activity.getString(R.string.please_restart),
                Toast.LENGTH_LONG
            ).show()
        }
        prefs.edit().putBoolean(key, value).apply()
        onSettingWritten(key)
        refreshTick++
    }

    private fun setString(key: String, value: String) {
        if (key == "PREF_RELEASE_MANIFEST_URL") {
            val url = value.trim()
            if (url.isNotEmpty() && !GitHubParser.isAllowedDownloadUrl(url)) {
                Toast.makeText(
                    activity,
                    R.string.pref_release_manifest_url_invalid,
                    Toast.LENGTH_LONG
                ).show()
                return
            }
            prefs.edit().putString(key, url).apply()
        } else {
            prefs.edit().putString(key, value).apply()
        }
        onSettingWritten(key)
        refreshTick++
    }

    /**
     * Misma validacion/correccion que el listener anterior. La de
     * puertos ahora lee el valor de la clave cambiada (antes leia
     * siempre el del proxy y lo aplicaba a cualquier puerto).
     */
    private fun onSettingWritten(key: String) {
        var message: String? = null
        when {
            key == "PREF_SNIFFER_SAMPLE_TIME" -> {
                var sampleTime: Double
                try {
                    sampleTime = java.lang.Double.parseDouble(
                        prefs.getString(key, "1.0") ?: "1.0"
                    )
                    if (sampleTime < 0.4 || sampleTime > 1.0) {
                        message = activity.getString(
                            R.string.pref_err_sample_time
                        )
                        sampleTime = 1.0
                    }
                } catch (t: Throwable) {
                    message = activity.getString(
                        R.string.pref_err_invalid_number
                    )
                    sampleTime = 1.0
                }
                prefs.edit().putString(
                    key, java.lang.Double.toString(sampleTime)
                ).apply()
            }
            key.endsWith("_PORT") -> {
                var port: Int
                try {
                    port = Integer.parseInt(
                        prefs.getString(key, "0") ?: "0"
                    )
                    if (port < 1024 || port > 65536) {
                        message = activity.getString(
                            R.string.pref_err_port_range
                        )
                        port = 0
                    } else if (!System.isPortAvailable(port)) {
                        message = activity.getString(
                            R.string.pref_err_busy_port
                        )
                        port = 0
                    }
                } catch (t: Throwable) {
                    message = activity.getString(
                        R.string.pref_err_invalid_number
                    )
                    port = 0
                }
                when (key) {
                    "PREF_HTTP_PROXY_PORT" -> System.HTTP_PROXY_PORT = port
                    "PREF_HTTP_SERVER_PORT" -> System.HTTP_SERVER_PORT = port
                    "PREF_HTTPS_REDIRECTOR_PORT" ->
                        System.HTTPS_REDIR_PORT = port
                    "MSF_RPC_PORT" -> System.MSF_RPC_PORT = port
                }
                if (port == 0) {
                    port = getDefaultPortForKey(key)
                    prefs.edit()
                        .putString(key, Integer.toString(port)).apply()
                }
            }
            key == "PREF_HTTP_MAX_BUFFER_SIZE" -> {
                var maxBufferSize: Int
                try {
                    maxBufferSize = Integer.parseInt(
                        prefs.getString(key, "10485760") ?: "10485760"
                    )
                    if (maxBufferSize < 1024 || maxBufferSize > 104857600) {
                        message = activity.getString(
                            R.string.pref_err_buffer_size
                        )
                        maxBufferSize = 10485760
                    }
                } catch (t: Throwable) {
                    message = activity.getString(
                        R.string.pref_err_invalid_number
                    )
                    maxBufferSize = 10485760
                }
                prefs.edit().putString(
                    key, Integer.toString(maxBufferSize)
                ).apply()
            }
            key == "PREF_PASSWORD_FILENAME" -> {
                var passFileName: String?
                try {
                    passFileName = prefs.getString(key, null)
                    if (!java.util.regex.Pattern.matches(
                            "[^/?*:;{}\\]+]", passFileName ?: ""
                        )
                    ) {
                        message = activity.getString(
                            R.string.invalid_filename
                        )
                        passFileName = "csploit-password-sniff.log"
                    }
                } catch (t: Throwable) {
                    message = activity.getString(R.string.invalid_filename)
                    passFileName = "csploit-password-sniff.log"
                }
                prefs.edit().putString(key, passFileName).apply()
            }
            key == "MSF_ENABLED" -> {
                if (prefs.getBoolean(key, true))
                    onMsfEnabled()
            }
            key == "PREF_AUTO_PORTSCAN" ->
                Services.getNetworkRadar().onAutoScanChanged()
        }
        if (message != null)
            Toast.makeText(activity, message, Toast.LENGTH_SHORT).show()
        System.onSettingChanged(key)
    }

    private fun getDefaultPortForKey(key: String): Int {
        return when (key) {
            "PREF_HTTP_PROXY_PORT" -> 8080
            "PREF_HTTP_SERVER_PORT" -> 8081
            "PREF_HTTPS_REDIRECTOR_PORT" -> 8082
            "MSF_RPC_PORT" -> 55553
            else -> 0
        }
    }

    // ------------------------------------------------------------------
    // MSF: tamano, wipe y carpetas
    // ------------------------------------------------------------------

    private fun onMsfEnabled() {
        // mReceiver como "ya hecho", igual que antes.
        if (mReceiver != null)
            return
        onMsfPathChanged()
        mReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == SETTINGS_WIPE_DONE)
                    onMsfPathChanged()
            }
        }
        val filter = IntentFilter()
        filter.addAction(SETTINGS_WIPE_DONE)
        InternalBroadcasts.register(activity, mReceiver, filter)
    }

    private fun onMsfPathChanged() {
        measureMsfSize()
        var haveMsf = false
        var dir = File(System.getRubyPath())
        if (!dir.isDirectory)
            dir = File(System.getMsfPath())
        if (dir.isDirectory) {
            val content: Array<File>? = dir.listFiles()
            haveMsf = content != null && content.size > 2
        }
        wipeEnabled = haveMsf
        refreshTick++
    }

    private fun measureMsfSize() {
        try {
            System.getTools().raw.async(
                String.format(
                    "du -xsm '%s' '%s'",
                    System.getRubyPath(), System.getMsfPath()
                ),
                object : Raw.RawReceiver() {
                    private var size: Int = 0

                    override fun onNewLine(line: String?) {
                        if (line.isNullOrEmpty())
                            return
                        try {
                            var start = 0
                            while (start < line.length
                                && Character.isSpaceChar(line[start])
                            )
                                start++
                            var end = start + 1
                            while (end < line.length
                                && Character.isDigit(line[end])
                            )
                                end++
                            size += Integer.parseInt(
                                line.substring(start, end)
                            )
                        } catch (e: Exception) {
                            System.errorLogging(e)
                        }
                    }

                    override fun onEnd(exitCode: Int) {
                        if (exitCode == 0)
                            mMsfSize = size
                    }
                }
            )
        } catch (e: ChildManager.ChildNotStartedException) {
            Logger.error(e.message)
        }
    }

    private fun wipePrompt() {
        var message = activity.getString(R.string.pref_msfwipe_message)
        if (mMsfSize > 0) {
            message += "\n" + String.format(
                activity.getString(R.string.pref_msfwipe_size), mMsfSize
            )
        }
        dialogs.show(
            CfgDialog.Message(
                title = activity.getString(R.string.warning),
                message = message,
                positiveLabel = activity.getString(android.R.string.ok),
                onPositive = {
                    InternalBroadcasts.send(
                        activity, Intent(SETTINGS_WIPE_START)
                    )
                },
                negativeLabel = activity.getString(android.R.string.cancel)
            )
        )
    }

    private fun wipePromptOlder(oldDir: File) {
        dialogs.show(
            CfgDialog.Message(
                title = activity.getString(R.string.warning),
                message = activity.getString(
                    R.string.delete_previous_location
                ),
                positiveLabel = activity.getString(android.R.string.ok),
                onPositive = {
                    val i = Intent(SETTINGS_WIPE_START)
                    i.putExtra(SETTINGS_WIPE_DIR, oldDir.absolutePath)
                    InternalBroadcasts.send(activity, i)
                },
                negativeLabel = activity.getString(android.R.string.cancel)
            )
        )
    }

    private fun startDirectoryPicker(key: String) {
        val i = Intent(activity, DirectoryPicker::class.java)
        i.putExtra(DirectoryPicker.AFFECTED_PREF, key)
        @Suppress("DEPRECATION")
        activity.startActivityForResult(i, DirectoryPicker.PICK_DIRECTORY)
    }

    /** RUBY_DIR/MSF_DIR: restaurar defecto o elegir carpeta. */
    private fun directoryPrefClicked(key: String) {
        val currentValue: String
        val defaultValue: String
        when (key) {
            "RUBY_DIR" -> {
                currentValue = System.getRubyPath() ?: ""
                defaultValue = System.getDefaultRubyPath() ?: ""
            }
            "MSF_DIR" -> {
                currentValue = System.getMsfPath() ?: ""
                defaultValue = System.getDefaultMsfPath() ?: ""
            }
            else -> {
                startDirectoryPicker(key)
                return
            }
        }
        if (currentValue != defaultValue) {
            dialogs.show(
                CfgDialog.Items(
                    title = activity.getString(R.string.choose_an_option),
                    items = listOf(
                        activity.getString(R.string.restore_default_path),
                        activity.getString(R.string.choose_a_custom_path)
                    )
                ) { choice ->
                    if (choice == 0) {
                        val f = File(defaultValue)
                        if (!f.exists())
                            f.mkdirs()
                        val i = Intent()
                        i.putExtra(DirectoryPicker.AFFECTED_PREF, key)
                        i.putExtra(
                            DirectoryPicker.CHOSEN_DIRECTORY, defaultValue
                        )
                        onDirectoryResult(
                            DirectoryPicker.PICK_DIRECTORY,
                            AppCompatActivity.RESULT_OK, i
                        )
                    } else {
                        startDirectoryPicker(key)
                    }
                }
            )
        } else {
            startDirectoryPicker(key)
        }
    }

    /** Resultado del selector de carpeta (antes onActivityResult). */
    fun onDirectoryResult(requestCode: Int, resultCode: Int, intent: Intent?) {
        if (requestCode != DirectoryPicker.PICK_DIRECTORY
            || resultCode == AppCompatActivity.RESULT_CANCELED
            || intent == null
        )
            return
        val extras = intent.extras
        if (extras == null) {
            Logger.debug("null extra: " + intent)
            return
        }
        val path = extras.get(DirectoryPicker.CHOSEN_DIRECTORY) as String?
        val key = extras.get(DirectoryPicker.AFFECTED_PREF) as String?
        if (path == null || key == null) {
            Logger.debug("null path or key: " + intent)
            return
        }
        val folder = File(path)
        var checker: ExecChecker? = null
        var oldPath: String? = null
        if (key == "RUBY_DIR") {
            oldPath = System.getRubyPath()
            checker = ExecChecker.ruby()
        } else if (key == "MSF_DIR") {
            oldPath = System.getMsfPath()
            checker = ExecChecker.msf()
        }
        when {
            !folder.exists() -> Toast.makeText(
                activity,
                activity.getString(R.string.pref_folder) + " " + path +
                    " " + activity.getString(R.string.pref_err_exists),
                Toast.LENGTH_SHORT
            ).show()
            !folder.canWrite() -> Toast.makeText(
                activity,
                activity.getString(R.string.pref_folder) + " " + path +
                    " " + activity.getString(R.string.pref_err_writable),
                Toast.LENGTH_SHORT
            ).show()
            checker != null && !checker.canExecuteInDir(path) ->
                Toast.makeText(
                    activity,
                    activity.getString(R.string.pref_folder) + " " + path +
                        " " +
                        activity.getString(R.string.pref_err_executable),
                    Toast.LENGTH_LONG
                ).show()
            else -> {
                prefs.edit().putString(key, path).apply()
                refreshTick++
                if (oldPath != null && oldPath != path) {
                    val current = File(oldPath)
                    if (current.exists() && current.isDirectory
                        && (current.listFiles()?.size ?: 0) > 2
                    ) {
                        wipePromptOlder(current)
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Pantalla Compose
    // ------------------------------------------------------------------

    private data class SwitchDef(
        val key: String, val icon: Int, val title: Int,
        val desc: Int, val default: Boolean,
        val dependency: String? = null
    )

    private data class TextDef(
        val key: String, val icon: Int, val title: Int,
        val desc: Int, val default: String,
        val keyboard: KeyboardType = KeyboardType.Text,
        val dependency: String? = null
    )

    @Composable
    fun Content() {
        // Releer preferencias reales en cada cambio.
        @Suppress("UNUSED_EXPRESSION")
        refreshTick
        CfgScreen {
            CfgBrandTopBar(onBack = { onBackPressed() })
            Text(
                stringResource(R.string.menu_settings),
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(top = 6.dp, bottom = 14.dp)
            )

            Category(R.string.pref_general) {
                SwitchRow(
                    SwitchDef(
                        "PREF_WAKE_LOCK", R.drawable.ic_hex_signal,
                        R.string.pref_wake_lock,
                        R.string.pref_wake_lock_desc, true
                    )
                )
                CfgDivider()
                CfgNavRow(
                    R.drawable.ic_hex_save,
                    stringResource(R.string.pref_save_path),
                    prefs.getString("PREF_SAVE_PATH", null)
                        ?: stringResource(R.string.pref_save_path_desc)
                ) { startDirectoryPicker("PREF_SAVE_PATH") }
                CfgDivider()
                SwitchRow(
                    SwitchDef(
                        "PREF_DEBUG_ERROR_LOGGING", R.drawable.ic_hex_bug,
                        R.string.pref_debug_error_logging,
                        R.string.pref_debug_error_logging_desc, false
                    )
                )
                CfgDivider()
                SwitchRow(
                    SwitchDef(
                        "PREF_ENABLE_PROFILER", R.drawable.ic_hex_radar,
                        R.string.pref_enable_profiler,
                        R.string.pref_enable_profiler_desc, false
                    )
                )
                CfgDivider()
                SwitchRow(
                    SwitchDef(
                        "PREF_DARK_THEME", R.drawable.ic_hex_moon,
                        R.string.pref_theme, R.string.pref_choose_theme,
                        true
                    )
                )
                CfgDivider()
                SwitchRow(
                    SwitchDef(
                        "PREF_AUTO_PORTSCAN",
                        R.drawable.ic_hex_port_scanner,
                        R.string.pref_auto_portscan,
                        R.string.pref_auto_portscan_desc, true
                    )
                )
            }

            Category(R.string.pref_updates) {
                SwitchRow(
                    SwitchDef(
                        "PREF_CHECK_UPDATES", R.drawable.ic_hex_updates,
                        R.string.pref_check_updates,
                        R.string.pref_check_updates_desc, true
                    )
                )
                val updates = listOf(
                    SwitchDef(
                        "PREF_UPDATES_APP", R.drawable.ic_hex_logo,
                        R.string.pref_updates_app,
                        R.string.pref_updates_app_desc, true,
                        "PREF_CHECK_UPDATES"
                    ),
                    SwitchDef(
                        "PREF_UPDATES_CORE", R.drawable.ic_hex_shield,
                        R.string.pref_updates_core,
                        R.string.pref_updates_core_desc, true,
                        "PREF_CHECK_UPDATES"
                    ),
                    SwitchDef(
                        "PREF_UPDATES_RUBY", R.drawable.ic_hex_database,
                        R.string.pref_updates_ruby,
                        R.string.pref_updates_ruby_desc, true,
                        "PREF_CHECK_UPDATES"
                    ),
                    SwitchDef(
                        "PREF_UPDATES_GEMS", R.drawable.ic_hex_puzzle,
                        R.string.pref_updates_gems,
                        R.string.pref_updates_gems_desc, true,
                        "PREF_CHECK_UPDATES"
                    ),
                    SwitchDef(
                        "PREF_UPDATES_NOTIFY_INCOMPATIBLE",
                        R.drawable.ic_hex_warning,
                        R.string.pref_updates_notify_incompatible,
                        R.string.pref_updates_notify_incompatible_desc,
                        true, "PREF_CHECK_UPDATES"
                    ),
                    SwitchDef(
                        "PREF_UPDATES_MSF",
                        R.drawable.ic_hex_exploit_msf,
                        R.string.pref_updates_msf,
                        R.string.pref_updates_msf_desc, true,
                        "PREF_CHECK_UPDATES"
                    )
                )
                for (def in updates) {
                    CfgDivider()
                    SwitchRow(def)
                }
                CfgDivider()
                TextRow(
                    TextDef(
                        "PREF_RELEASE_MANIFEST_URL",
                        R.drawable.ic_hex_globe,
                        R.string.pref_release_manifest_url,
                        R.string.pref_release_manifest_url_desc,
                        UpdateChecker.resolveManifestUrl(null),
                        KeyboardType.Uri, "PREF_CHECK_UPDATES"
                    )
                )
            }

            Category(R.string.pref_modules) {
                TextRow(
                    TextDef(
                        "PREF_SNIFFER_SAMPLE_TIME",
                        R.drawable.ic_hex_mitm_sniffer,
                        R.string.pref_sniffer_sample_time,
                        R.string.pref_sniffer_sample_time_desc, "1.0",
                        KeyboardType.Decimal
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "PREF_HTTP_PROXY_PORT", R.drawable.ic_hex_globe,
                        R.string.pref_http_proxy_port,
                        R.string.pref_http_proxy_port_desc, "8080",
                        KeyboardType.Number
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "PREF_HTTP_SERVER_PORT", R.drawable.ic_hex_service,
                        R.string.pref_http_server_port,
                        R.string.pref_http_server_port_desc, "8081",
                        KeyboardType.Number
                    )
                )
                CfgDivider()
                SwitchRow(
                    SwitchDef(
                        "PREF_HTTPS_REDIRECT",
                        R.drawable.ic_hex_mitm_redirect,
                        R.string.pref_https_redirect,
                        R.string.pref_https_redirect_desc, true
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "PREF_HTTPS_REDIRECTOR_PORT",
                        R.drawable.ic_hex_lock,
                        R.string.pref_https_redirector_port,
                        R.string.pref_https_redirector_port_desc, "8082",
                        KeyboardType.Number
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "PREF_HTTP_MAX_BUFFER_SIZE",
                        R.drawable.ic_hex_database,
                        R.string.pref_http_max_buffer_size,
                        R.string.pref_http_max_buffer_size_desc,
                        "10485760", KeyboardType.Number
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "PREF_PASSWORD_FILENAME", R.drawable.ic_hex_key,
                        R.string.pref_password_filename,
                        R.string.pref_password_filename_desc,
                        "csploit-password-sniff.log"
                    )
                )
            }

            Category(R.string.pref_performance) {
                val entries = stringArrayResource(
                    R.array.pref_performance_exploit
                )
                val values = stringArrayResource(
                    R.array.pref_performance_exploit_values
                )
                val current = prefs.getString("SEARCH_EXDB", "BOTH")
                val selected = values.indexOf(current ?: "BOTH")
                CfgNavRow(
                    R.drawable.ic_hex_exploit_finder,
                    stringResource(R.string.pref_performance_exploit_desc),
                    if (selected >= 0) entries[selected]
                    else stringResource(R.string.choose_method)
                ) {
                    dialogs.show(
                        CfgDialog.SingleChoice(
                            title = activity.getString(
                                R.string.pref_performance_exploit_desc
                            ),
                            items = entries.toList(),
                            selected = selected,
                            cancelLabel = activity.getString(
                                android.R.string.cancel
                            )
                        ) { choice ->
                            setString("SEARCH_EXDB", values[choice])
                        }
                    )
                }
                CfgDivider()
                SwitchRow(
                    SwitchDef(
                        "WIDE_SCAN", R.drawable.ic_hex_radar,
                        R.string.pref_performance_widescan,
                        R.string.pref_performance_widescan_desc, false
                    )
                )
            }

            Category(R.string.pref_msf) {
                SwitchRow(
                    SwitchDef(
                        "MSF_ENABLED", R.drawable.ic_hex_exploit_msf,
                        R.string.pref_msf_enable,
                        R.string.pref_msf_enable_desc, true
                    )
                )
                CfgDivider()
                SwitchRow(
                    SwitchDef(
                        "MSF_NOTIFICATIONS", R.drawable.ic_hex_bell,
                        R.string.pref_msf_notifications,
                        R.string.pref_msf_notifications_desc, true
                    )
                )
                CfgDivider()
                CfgNavRow(
                    R.drawable.ic_hex_save,
                    stringResource(R.string.pref_msfdir),
                    (System.getMsfPath() ?: "")
                ) { directoryPrefClicked("MSF_DIR") }
                CfgDivider()
                CfgNavRow(
                    R.drawable.ic_hex_database,
                    stringResource(R.string.pref_rubydir),
                    (System.getRubyPath() ?: "")
                ) { directoryPrefClicked("RUBY_DIR") }
                CfgDivider()
                TextRow(
                    TextDef(
                        "MSF_RPC_USER", R.drawable.ic_hex_info,
                        R.string.pref_rpc_user,
                        R.string.pref_rpc_user_desc, "msf"
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "MSF_RPC_PSWD", R.drawable.ic_hex_lock,
                        R.string.pref_rpc_pswd,
                        R.string.pref_rpc_pswd_desc, "",
                        KeyboardType.Password
                    ),
                    maskValue = true
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "MSF_RPC_HOST", R.drawable.ic_hex_computer,
                        R.string.pref_rpc_host,
                        R.string.pref_rpc_host_desc, "127.0.0.1"
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "MSF_RPC_PORT", R.drawable.ic_hex_service,
                        R.string.pref_rpc_port,
                        R.string.pref_rpc_port_desc, "55553",
                        KeyboardType.Number
                    )
                )
                CfgDivider()
                TextRow(
                    TextDef(
                        "MSF_MANIFEST_URL", R.drawable.ic_hex_globe,
                        R.string.pref_msf_manifest,
                        R.string.pref_msf_manifest_desc, "NONE",
                        KeyboardType.Uri
                    )
                )
                CfgDivider()
                CfgNavRow(
                    R.drawable.ic_hex_warning,
                    stringResource(R.string.pref_msf_delete),
                    stringResource(R.string.pref_msf_delete_desc),
                    enabled = wipeEnabled
                ) { wipePrompt() }
            }
            Spacer(modifier = Modifier.height(8.dp))
        }
        CfgDialogHost(dialogs)
    }

    @Composable
    private fun Category(titleRes: Int, content: @Composable () -> Unit) {
        Text(
            stringResource(titleRes),
            color = MaterialTheme.colorScheme.primary,
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(top = 18.dp, bottom = 10.dp)
        )
        CfgCard { Column { content() } }
    }

    @Composable
    private fun SwitchRow(def: SwitchDef) {
        val enabled = def.dependency == null ||
            prefs.getBoolean(def.dependency, true)
        CfgSwitchRow(
            iconRes = def.icon,
            title = stringResource(def.title),
            description = stringResource(def.desc),
            checked = prefs.getBoolean(def.key, def.default),
            enabled = enabled
        ) { value -> setBoolean(def.key, value) }
    }

    @Composable
    private fun TextRow(def: TextDef, maskValue: Boolean = false) {
        val enabled = def.dependency == null ||
            prefs.getBoolean(def.dependency, true)
        val value = prefs.getString(def.key, def.default) ?: def.default
        val shown = when {
            maskValue && value.isNotEmpty() -> "••••••••"
            value.isEmpty() -> stringResource(def.desc)
            else -> value
        }
        CfgNavRow(
            iconRes = def.icon,
            title = stringResource(def.title),
            value = shown,
            enabled = enabled
        ) {
            dialogs.show(
                CfgDialog.Input(
                    title = activity.getString(def.title),
                    initial = value,
                    keyboardType = def.keyboard,
                    positiveLabel = activity.getString(android.R.string.ok),
                    negativeLabel = activity.getString(
                        android.R.string.cancel
                    )
                ) { newValue -> setString(def.key, newValue) }
            )
        }
    }

    companion object {
        const val SETTINGS_DONE: Int = 1285
        const val SETTINGS_WIPE_START: String = "SettingsActivity.WIPE_START"
        const val SETTINGS_WIPE_DIR: String =
            "SettingsActivity.data.WIPE_DIR"
        const val SETTINGS_WIPE_DONE: String = "SettingsActivity.WIPE_DONE"
        const val SETTINGS_MSF_CHANGED: String =
            "SettingsActivity.MSF_CHANGED"
    }
}
