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
import android.os.Bundle
import android.view.MenuItem
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.preference.EditTextPreference
import androidx.preference.Preference
import androidx.preference.PreferenceFragmentCompat
import androidx.preference.TwoStatePreference
import org.csploit.android.core.ChildManager
import org.csploit.android.core.ExecChecker
import org.csploit.android.core.InternalBroadcasts
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.gui.DirectoryPicker
import org.csploit.android.gui.dialogs.ChoiceDialog
import org.csploit.android.gui.dialogs.ConfirmDialog
import org.csploit.android.net.GitHubParser
import org.csploit.android.services.Services
import org.csploit.android.services.UpdateChecker
import org.csploit.android.tools.Raw
import java.io.File

class SettingsFragment : Fragment() {

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs: SharedPreferences =
            requireActivity().getSharedPreferences("THEME", 0)
        if (themePrefs.getBoolean("isDark", true))
            requireActivity().setTheme(R.style.PrefsThemeDark)
        else
            requireActivity().setTheme(R.style.PrefsTheme)
        super.onCreate(savedInstanceState)
        requireActivity().supportFragmentManager.beginTransaction()
            .replace(android.R.id.content, PrefsFrag())
            .commit()
    }

    class PrefsFrag : PreferenceFragmentCompat(),
        SharedPreferences.OnSharedPreferenceChangeListener {

        private var mSavePath: Preference? = null
        private var mWipeMSF: Preference? = null
        private var mRubyDir: Preference? = null
        private var mMsfDir: Preference? = null
        private var mSnifferSampleTime: EditTextPreference? = null
        private var mProxyPort: EditTextPreference? = null
        private var mServerPort: EditTextPreference? = null
        private var mRedirectorPort: EditTextPreference? = null
        private var mMsfPort: EditTextPreference? = null
        private var mHttpBufferSize: EditTextPreference? = null
        private var mPasswordFilename: EditTextPreference? = null
        private var mThemeChooser: TwoStatePreference? = null
        private var mMsfEnabled: TwoStatePreference? = null
        private var mMsfSize: Int = 0
        private var mReceiver: BroadcastReceiver? = null

        override fun onViewCreated(v: View, savedInstanceState: Bundle?) {
            super.onViewCreated(v, savedInstanceState)
            val themePrefs: SharedPreferences =
                requireActivity().getSharedPreferences("THEME", 0)
            val isDark: Boolean = themePrefs.getBoolean("isDark", true)
            if (isDark) {
                requireActivity().setTheme(R.style.PrefsThemeDark)
                v.setBackgroundColor(
                    ContextCompat.getColor(
                        requireActivity(),
                        R.color.background_window_dark
                    )
                )
            } else {
                requireActivity().setTheme(R.style.PrefsTheme)
                v.setBackgroundColor(
                    ContextCompat.getColor(
                        requireActivity(), R.color.background_window
                    )
                )
            }
        }

        override fun onCreate(savedInstanceState: Bundle?) {
            val themePrefs: SharedPreferences =
                requireActivity().baseContext.getSharedPreferences("THEME", 0)
            if (themePrefs.getBoolean("isDark", true))
                requireContext().setTheme(R.style.PrefsThemeDark)
            else
                requireActivity().setTheme(R.style.PrefsTheme)
            super.onCreate(savedInstanceState)

            mSavePath = preferenceScreen.findPreference("PREF_SAVE_PATH")
            mWipeMSF = preferenceScreen.findPreference("PREF_MSF_WIPE")
            mRubyDir = preferenceScreen.findPreference("RUBY_DIR")
            mMsfDir = preferenceScreen.findPreference("MSF_DIR")
            mMsfPort = preferenceScreen.findPreference("MSF_RPC_PORT")
            mSnifferSampleTime =
                preferenceScreen.findPreference("PREF_SNIFFER_SAMPLE_TIME")
            mProxyPort =
                preferenceScreen.findPreference("PREF_HTTP_PROXY_PORT")
            mServerPort =
                preferenceScreen.findPreference("PREF_HTTP_SERVER_PORT")
            mRedirectorPort =
                preferenceScreen.findPreference("PREF_HTTPS_REDIRECTOR_PORT")
            mHttpBufferSize =
                preferenceScreen.findPreference("PREF_HTTP_MAX_BUFFER_SIZE")
            mPasswordFilename =
                preferenceScreen.findPreference("PREF_PASSWORD_FILENAME")
            mThemeChooser =
                preferenceScreen.findPreference("PREF_DARK_THEME")
            mMsfEnabled = preferenceScreen.findPreference("MSF_ENABLED")

            // URL del manifiesto de release firmado: interfaz real
            // para PREF_RELEASE_MANIFEST_URL (antes se leía sin
            // poder cambiarla). Solo https de GitHub permitido, la
            // misma allowlist que usa el comprobador; vacío =
            // URL por defecto.
            val manifestUrl: EditTextPreference? =
                preferenceScreen.findPreference(
                    "PREF_RELEASE_MANIFEST_URL"
                )
            if (manifestUrl != null) {
                // Migra el default erróneo persistido por
                // versiones anteriores (404) a la URL real.
                val resolved: String = UpdateChecker.resolveManifestUrl(
                    manifestUrl.text
                )
                if (resolved != manifestUrl.text)
                    manifestUrl.text = resolved
                manifestUrl.onPreferenceChangeListener =
                    object : Preference.OnPreferenceChangeListener {
                        override fun onPreferenceChange(
                            preference: Preference,
                            newValue: Any?
                        ): Boolean {
                            val url =
                                if (newValue == null) ""
                                else newValue.toString().trim()
                            if (url.isEmpty()
                                || GitHubParser
                                    .isAllowedDownloadUrl(
                                        url
                                    )
                            )
                                return true
                            Toast.makeText(
                                activity,
                                R.string
                                    .pref_release_manifest_url_invalid,
                                Toast.LENGTH_LONG
                            ).show()
                            return false
                        }
                    }
            }

            mThemeChooser!!.onPreferenceChangeListener =
                object : Preference.OnPreferenceChangeListener {

                    override fun onPreferenceChange(
                        preference: Preference,
                        newValue: Any?
                    ): Boolean {
                        val themePrefs: SharedPreferences =
                            requireActivity().baseContext
                                .getSharedPreferences("THEME", 0)
                        themePrefs.edit()
                            .putBoolean("isDark", newValue as Boolean)
                            .apply()
                        Toast.makeText(
                            requireActivity().baseContext,
                            getString(R.string.please_restart),
                            Toast.LENGTH_LONG
                        ).show()
                        return true
                    }
                }

            mSavePath!!.onPreferenceClickListener =
                object : Preference.OnPreferenceClickListener {
                    override fun onPreferenceClick(
                        preference: Preference
                    ): Boolean {
                        startDirectoryPicker(preference)
                        return true
                    }
                }

            if (mMsfEnabled!!.isEnabled)
                onMsfEnabled()
        }

        override fun onCreatePreferences(bundle: Bundle?, s: String?) {
            addPreferencesFromResource(R.xml.preferences)
        }

        private fun wipe_prompt() {
            var message = getString(R.string.pref_msfwipe_message)
            if (mMsfSize > 0) {
                message += "\n" + String.format(
                    getString(R.string.pref_msfwipe_size), mMsfSize
                )
            }
            ConfirmDialog(
                getString(R.string.warning),
                message,
                requireActivity(),
                object : ConfirmDialog.ConfirmDialogListener {
                    override fun onConfirm() {
                        InternalBroadcasts.send(
                            activity,
                            Intent(SettingsFragment.SETTINGS_WIPE_START)
                        )
                    }

                    override fun onCancel() {

                    }
                }
            ).show()
        }

        private fun wipe_prompt_older(oldDir: File) {
            ConfirmDialog(
                getString(R.string.warning),
                getString(R.string.delete_previous_location),
                requireActivity(),
                object : ConfirmDialog.ConfirmDialogListener {
                    override fun onConfirm() {
                        val i =
                            Intent(SettingsFragment.SETTINGS_WIPE_START)
                        i.putExtra(
                            SettingsFragment.SETTINGS_WIPE_DIR,
                            oldDir.absolutePath
                        )
                        InternalBroadcasts.send(activity, i)
                    }

                    override fun onCancel() {

                    }
                }
            ).show()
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
                            if (line!!.isEmpty())
                                return
                            try {
                                var start: Int
                                var end: Int
                                start = 0
                                while (start < line.length
                                    && Character.isSpaceChar(line[start])
                                )
                                    start++
                                end = start + 1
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

        @Deprecated("Deprecated in Java")
        override fun onActivityResult(
            requestCode: Int,
            resultCode: Int,
            intent: Intent?
        ) {
            if (requestCode == DirectoryPicker.PICK_DIRECTORY
                && resultCode != AppCompatActivity.RESULT_CANCELED
            ) {
                val extras: Bundle? = intent!!.extras
                val path: String?
                val key: String?
                val folder: File
                var oldPath: String? = null

                if (extras == null) {
                    Logger.debug("null extra: " + intent)
                    return
                }

                path = extras.get(DirectoryPicker.CHOSEN_DIRECTORY) as String?
                key = extras.get(DirectoryPicker.AFFECTED_PREF) as String?

                if (path == null || key == null) {
                    Logger.debug("null path or key: " + intent)
                    return
                }

                folder = File(path)
                var checker: ExecChecker? = null

                if (key == "RUBY_DIR") {
                    oldPath = System.getRubyPath()
                    checker = ExecChecker.ruby()
                } else if (key == "MSF_DIR") {
                    oldPath = System.getMsfPath()
                    checker = ExecChecker.msf()
                }

                if (!folder.exists())
                    Toast.makeText(
                        activity,
                        getString(R.string.pref_folder) + " " + path + " "
                                + getString(R.string.pref_err_exists),
                        Toast.LENGTH_SHORT
                    ).show()
                else if (!folder.canWrite())
                    Toast.makeText(
                        activity,
                        getString(R.string.pref_folder) + " " + path + " "
                                + getString(R.string.pref_err_writable),
                        Toast.LENGTH_SHORT
                    ).show()
                else if (checker != null && !checker.canExecuteInDir(path))
                    Toast.makeText(
                        activity,
                        getString(R.string.pref_folder) + " " + path + " "
                                + getString(R.string.pref_err_executable),
                        Toast.LENGTH_LONG
                    ).show()
                else {
                    preferenceManager.sharedPreferences!!.edit()
                        .putString(key, path).apply()
                    if (oldPath != null && oldPath != path) {
                        val current = File(oldPath)

                        if (current.exists() && current.isDirectory
                            && current.listFiles()!!.size > 2
                        ) {
                            wipe_prompt_older(current)
                        }
                    }
                }
            }
        }

        private fun startDirectoryPicker(preference: Preference) {
            val i = Intent(activity, DirectoryPicker::class.java)
            i.putExtra(DirectoryPicker.AFFECTED_PREF, preference.key)
            @Suppress("DEPRECATION")
            startActivityForResult(i, DirectoryPicker.PICK_DIRECTORY)
        }

        override fun onResume() {
            super.onResume()
            preferenceScreen.sharedPreferences!!
                .registerOnSharedPreferenceChangeListener(this)
        }

        override fun onPause() {
            super.onPause()
            preferenceScreen.sharedPreferences!!
                .unregisterOnSharedPreferenceChangeListener(this)
        }

        override fun onSharedPreferenceChanged(
            sharedPreferences: SharedPreferences,
            key: String?
        ) {
            var message: String? = null

            if (key == "PREF_SNIFFER_SAMPLE_TIME") {
                var sampleTime: Double

                try {
                    sampleTime =
                        java.lang.Double.parseDouble(mSnifferSampleTime!!.text)
                    if (sampleTime < 0.4 || sampleTime > 1.0) {
                        message = getString(R.string.pref_err_sample_time)
                        sampleTime = 1.0
                    }
                } catch (t: Throwable) {
                    message = getString(R.string.pref_err_invalid_number)
                    sampleTime = 1.0
                }

                mSnifferSampleTime!!.text =
                    java.lang.Double.toString(sampleTime)
            } else if (key!!.endsWith("_PORT")) {
                var port: Int

                try {
                    port = Integer.parseInt(mProxyPort!!.text)
                    if (port < 1024 || port > 65536) {
                        message = getString(R.string.pref_err_port_range)
                        port = 0
                    } else if (!System.isPortAvailable(port)) {
                        message = getString(R.string.pref_err_busy_port)
                        port = 0
                    }
                } catch (t: Throwable) {
                    message = getString(R.string.pref_err_invalid_number)
                    port = 0
                }

                if (key == "PREF_HTTP_PROXY_PORT") {
                    System.HTTP_PROXY_PORT = port
                } else if (key == "PREF_HTTP_SERVER_PORT") {
                    System.HTTP_SERVER_PORT = port
                } else if (key == "PREF_HTTPS_REDIRECTOR_PORT") {
                    System.HTTPS_REDIR_PORT = port
                } else if (key == "MSF_RPC_PORT") {
                    System.MSF_RPC_PORT = port
                }

                if (port == 0) {
                    // reset to default value
                    port = getDefaultPortForKey(key)

                    val editor: SharedPreferences.Editor =
                        sharedPreferences.edit()
                    editor.putString(key, Integer.toString(port))
                    editor.apply()
                }
            } else if (key == "PREF_HTTP_MAX_BUFFER_SIZE") {
                var maxBufferSize: Int

                try {
                    maxBufferSize =
                        Integer.parseInt(mHttpBufferSize!!.text)
                    if (maxBufferSize < 1024 || maxBufferSize > 104857600) {
                        message = getString(R.string.pref_err_buffer_size)
                        maxBufferSize = 10485760
                    }
                } catch (t: Throwable) {
                    message = getString(R.string.pref_err_invalid_number)
                    maxBufferSize = 10485760
                }

                mHttpBufferSize!!.text = Integer.toString(maxBufferSize)
            } else if (key == "PREF_PASSWORD_FILENAME") {
                var passFileName: String?

                try {
                    passFileName = mPasswordFilename!!.text
                    if (!java.util.regex.Pattern.matches(
                            "[^/?*:;{}\\]+]", passFileName ?: ""
                        )
                    ) {
                        message = getString(R.string.invalid_filename)
                        passFileName = "csploit-password-sniff.log"
                    }
                } catch (t: Throwable) {
                    message = getString(R.string.invalid_filename)
                    passFileName = "csploit-password-sniff.log"
                }

                mPasswordFilename!!.text = passFileName
            } else if (key == "MSF_ENABLED") {
                if (mMsfEnabled!!.isChecked)
                    onMsfEnabled()
            } else if (key == "PREF_AUTO_PORTSCAN") {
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

        private fun onMsfEnabled() {
            // use mReceiver as "already did that"
            if (mReceiver != null)
                return

            // start measureMsfSize ASAP
            onMsfPathChanged()

            val directoryPickerWithDefaultPath =
                object : Preference.OnPreferenceClickListener {
                    override fun onPreferenceClick(
                        preference: Preference
                    ): Boolean {

                        val currentValue: String?
                        val defaultValue: String
                        val key: String = preference.key

                        when (key) {
                            "RUBY_DIR" -> {
                                currentValue = System.getRubyPath()
                                defaultValue = System.getDefaultRubyPath()
                            }
                            "MSF_DIR" -> {
                                currentValue = System.getMsfPath()
                                defaultValue = System.getDefaultMsfPath()
                            }
                            else -> return true
                        }

                        if (currentValue != defaultValue) {
                            val fPref: Preference = preference
                            ChoiceDialog(
                                requireActivity(),
                                getString(R.string.choose_an_option),
                                arrayOf(
                                    getString(R.string.restore_default_path),
                                    getString(R.string.choose_a_custom_path)
                                ),
                                object : ChoiceDialog.ChoiceDialogListener {
                                    override fun onChoice(choice: Int) {
                                        if (choice == 0) {
                                            // create default directory if it does not exists
                                            val f = File(defaultValue)
                                            if (!f.exists())
                                                f.mkdirs()
                                            // simulate directory picker
                                            val i = Intent()
                                            i.putExtra(
                                                DirectoryPicker.AFFECTED_PREF,
                                                key
                                            )
                                            i.putExtra(
                                                DirectoryPicker.CHOSEN_DIRECTORY,
                                                defaultValue
                                            )
                                            onActivityResult(
                                                DirectoryPicker.PICK_DIRECTORY,
                                                AppCompatActivity.RESULT_OK,
                                                i
                                            )
                                        } else {
                                            startDirectoryPicker(fPref)
                                        }
                                    }
                                }
                            ).show()
                        } else {
                            startDirectoryPicker(preference)
                        }
                        return true
                    }
                }

            mRubyDir!!.setDefaultValue(System.getDefaultRubyPath())
            mRubyDir!!.onPreferenceClickListener =
                directoryPickerWithDefaultPath

            mMsfDir!!.setDefaultValue(System.getDefaultMsfPath())
            mMsfDir!!.onPreferenceClickListener =
                directoryPickerWithDefaultPath

            mWipeMSF!!.onPreferenceClickListener =
                object : Preference.OnPreferenceClickListener {
                    override fun onPreferenceClick(
                        preference: Preference
                    ): Boolean {
                        wipe_prompt()
                        return true
                    }
                }

            mReceiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    if (intent.action == SettingsFragment.SETTINGS_WIPE_DONE) {
                        onMsfPathChanged()
                    }
                }
            }
            val filter = IntentFilter()
            filter.addAction(SettingsFragment.SETTINGS_WIPE_DONE)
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

            mWipeMSF!!.isEnabled = haveMsf
        }

        @Deprecated("Deprecated in Java")
        override fun onOptionsItemSelected(item: MenuItem): Boolean {
            return when (item.itemId) {
                android.R.id.home -> {
                    requireActivity().onBackPressed()
                    true
                }
                else -> super.onOptionsItemSelected(item)
            }
        }

        override fun onDestroy() {
            val receiver = mReceiver
            if (receiver != null) {
                requireActivity().unregisterReceiver(receiver)
                mReceiver = null
            }
            super.onDestroy()
        }
    }

    fun onBackPressed() {
        requireActivity().finish()
        requireActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein)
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
