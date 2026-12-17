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
package org.csploit.android.plugins

import android.content.Intent
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import android.view.View
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Plugin
import org.csploit.android.core.System
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.gui.dialogs.FinishDialog
import org.csploit.android.gui.dialogs.InputDialog
import org.csploit.android.gui.dialogs.InputDialog.InputDialogListener
import org.csploit.android.net.Target
import org.csploit.android.tools.Hydra
import java.text.Collator
import java.util.ArrayList
import java.util.Arrays
import java.util.Collections
import java.util.Locale

open class LoginCracker : Plugin(
    R.string.login_cracker, R.string.login_cracker_desc,
    arrayOf(Target.Type.ENDPOINT, Target.Type.REMOTE),
    Plugin.NO_LAYOUT, R.drawable.ic_hex_login_cracker
) {

    override fun hasComposeContent(): Boolean = true

    private val mPortSpinner = ComposeSpinnerState<String>()
    private val mProtocolSpinner = ComposeSpinnerState<String>()
    private var mProtocolAdapter: ProtocolAdapter? = null
    private val mCharsetSpinner =
        ComposeSpinnerState<String>(CHARSETS.toList())
    private val mUserSpinner =
        ComposeSpinnerState<String>(USERNAMES.toList())
    private val mMinSpinner =
        ComposeSpinnerState<String>(LENGTHS.toList())
    private val mMaxSpinner =
        ComposeSpinnerState<String>(LENGTHS.toList())
    private val mStartButton =
        ComposeImageState(R.drawable.ic_hex_play)
    private val mStatusText = ComposeTextState()
    private val mActivity = ComposeProgressState().apply {
        visibility = View.INVISIBLE
        isIndeterminate = true
    }
    private val mProgressBar = ComposeProgressState()
    private var mWordlistPicker: Intent? = null
    private var mUserWordlist: String? = null
    private var mPassWordlist: String? = null
    private var mRunning: Boolean = false
    private var mAccountFound: Boolean = false
    private var mReceiver: AttemptReceiver? = null
    private var mCustomCharset: String? = null

    private fun setStoppedState(user: String?, pass: String?) {
        if (mProcess != null) {
            mProcess!!.kill()
            mProcess = null
        }
        mRunning = false
        mAccountFound = true

        this@LoginCracker.runOnUiThread(object : Runnable {
            override fun run() {
                mActivity.visibility = View.INVISIBLE
                mProgressBar.progress = 0
                mStartButton.setImageResource(R.drawable.ic_hex_play)
                mStatusText.setTextColor(Color.GREEN)
                mStatusText.setText(
                    "USERNAME = " + user + " - PASSWORD = "
                        + pass
                )
            }
        })
    }

    private fun setStoppedState() {
        if (mProcess != null) {
            mProcess!!.kill()
            mProcess = null
        }
        mRunning = false

        this@LoginCracker.runOnUiThread(object : Runnable {
            override fun run() {
                mActivity.visibility = View.INVISIBLE
                mProgressBar.progress = 0
                mStartButton.setImageResource(R.drawable.ic_hex_play)
                if (!mAccountFound) {
                    mStatusText.setTextColor(Color.DKGRAY)
                    mStatusText.setText(getString(R.string.stopped_dots))
                }
            }
        })
    }

    private fun setStartedState() {
        val min = Integer.parseInt(mMinSpinner.selectedItem as String)
        var max = Integer
            .parseInt(mMaxSpinner.selectedItem as String)

        if (min > max)
            max = min + 1

        mAccountFound = false

        try {
            mStartButton.setImageResource(R.drawable.ic_hex_stop)
            mProcess =
                System.getTools().hydra
                    .crack(
                        System.getCurrentTarget()!!,
                        Integer.parseInt(
                            mPortSpinner.selectedItem as String
                        ),
                        mProtocolSpinner.selectedItem as String,
                        if (mCustomCharset == null) CHARSETS_MAPPING[mCharsetSpinner.selectedItemPosition] else mCustomCharset,
                        min, max, mUserSpinner.selectedItem,
                        mUserWordlist, mPassWordlist, mReceiver
                    )

            mActivity.visibility = View.VISIBLE
            mStatusText.setTextColor(Color.DKGRAY)
            mStatusText.setText(getString(R.string.starting_dots))
            mRunning = true
        } catch (e: ChildManager.ChildNotStartedException) {
            setStoppedState()
        }
    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        super.onCreate(savedInstanceState)

        if (!System.getCurrentTarget()!!.hasOpenPorts())
            FinishDialog(
                getString(R.string.warning),
                getString(R.string.no_open_ports), this
            ).show()

        val ports = ArrayList<String>()

        for (port in System.getCurrentTarget()!!.getOpenPorts())
            ports.add(Integer.toString(port.getNumber()))

        mProtocolAdapter = ProtocolAdapter()

        mPortSpinner.setItems(ports)
        mPortSpinner.onItemSelected = { position ->
            val port = mPortSpinner.items.getOrNull(position)
            val protocolIndex =
                mProtocolAdapter!!.getIndexByPort(port)
            if (protocolIndex != -1)
                mProtocolSpinner.setSelection(protocolIndex)
        }

        mProtocolSpinner.setItems(
            mProtocolAdapter!!.protocols()
        )
        mProtocolSpinner.onItemSelected = { position ->
            val portIndex = mProtocolAdapter!!
                .getPortIndexByProtocol(position)
            if (portIndex != -1)
                mPortSpinner.setSelection(portIndex)
        }

        mCharsetSpinner.setItems(CHARSETS.toList())
        mCharsetSpinner.onItemSelected = { position ->
            if (CHARSETS_MAPPING[position] == null) {
                InputDialog(
                    getString(R.string.custom_charset),
                    getString(R.string.enter_chars_wanted),
                    this@LoginCracker, object : InputDialogListener {
                        override fun onInputEntered(input: String) {
                            val trimmed = input.trim()
                            if (trimmed.isNotEmpty())
                                mCustomCharset = "aA1" + trimmed
                            else {
                                mCustomCharset = null
                                mCharsetSpinner.setSelection(0)
                            }
                        }
                    }
                ).show()
            } else
                mCustomCharset = null
        }

        mUserSpinner.setItems(USERNAMES.toList())
        mUserSpinner.onItemSelected = { position ->
            val user = mUserSpinner.items.getOrNull(position)
            if (user != null && user == "-- ADD --") {
                InputDialog(
                    getString(R.string.add_username),
                    getString(R.string.enter_username),
                    this@LoginCracker, object : InputDialogListener {
                        override fun onInputEntered(input: String) {
                            USERNAMES = Arrays.copyOf(
                                USERNAMES,
                                USERNAMES.size + 1
                            )
                            USERNAMES[USERNAMES.size - 1] =
                                "-- ADD --"
                            USERNAMES[USERNAMES.size - 2] = input
                            mUserSpinner.setItems(
                                USERNAMES.toList()
                            )
                            mUserSpinner.setSelection(
                                USERNAMES.size - 2
                            )
                        }
                    }
                ).show()
            }
        }

        mMaxSpinner.setItems(LENGTHS.toList())
        mMinSpinner.setItems(LENGTHS.toList())
        mStatusText.setText(R.string.stopped)
        mProgressBar.max = 100
        mReceiver = AttemptReceiver()
        // El Spinner clasico avisaba la seleccion inicial al
        // dibujarse y sincronizaba protocolo con el puerto.
        if (ports.isNotEmpty())
            mPortSpinner.onItemSelected?.invoke(0)

        mWordlistPicker = Intent()
        mWordlistPicker!!.addCategory(Intent.CATEGORY_OPENABLE)
        mWordlistPicker!!.setType("text/*")
        mWordlistPicker!!.setAction(Intent.ACTION_GET_CONTENT)

        if (Build.VERSION.SDK_INT >= 11)
            mWordlistPicker!!.putExtra(Intent.EXTRA_LOCAL_ONLY, true)
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Menu construido por codigo (sin XML), mismos ids y
        // titulos que el menu clasico de listas de palabras.
        menu.add(
            Menu.NONE, R.id.user_wordlist, Menu.NONE,
            R.string.login_user_wordlist
        ).setShowAsAction(MenuItem.SHOW_AS_ACTION_IF_ROOM)
        menu.add(
            Menu.NONE, R.id.pass_wordlist, Menu.NONE,
            R.string.login_pass_wordlist
        ).setShowAsAction(MenuItem.SHOW_AS_ACTION_IF_ROOM)
        return super.onCreateOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        val itemId = item.getItemId()

        when (itemId) {
            R.id.user_wordlist -> {
                startActivityForResult(
                    Intent.createChooser(
                        mWordlistPicker,
                        getString(R.string.select_wordlist)
                    ), SELECT_USER_WORDLIST
                )

                return true
            }

            R.id.pass_wordlist -> {
                startActivityForResult(
                    Intent.createChooser(
                        mWordlistPicker,
                        getString(R.string.select_wordlist)
                    ), SELECT_PASS_WORDLIST
                )

                return true
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }

    @Deprecated("Deprecated in Java")
    protected override fun onActivityResult(request: Int, result: Int, intent: Intent?) {
        super.onActivityResult(request, result, intent)

        if (request == SELECT_USER_WORDLIST && result == RESULT_OK) {
            try {
                var fileName: String? = null

                if (intent != null && intent.getData() != null)
                    fileName = intent.getData()!!.getPath()

                if (fileName == null) {
                    ErrorDialog(
                        getString(R.string.error),
                        getString(R.string.error_filepath),
                        this@LoginCracker
                    ).show()
                } else {
                    mUserWordlist = fileName
                }
            } catch (e: Exception) {
                System.errorLogging(e)
            }
        } else if (request == SELECT_PASS_WORDLIST && result == RESULT_OK) {
            try {
                var fileName: String? = null

                if (intent != null && intent.getData() != null)
                    fileName = intent.getData()!!.getPath()

                if (fileName == null) {
                    ErrorDialog(
                        getString(R.string.error),
                        getString(R.string.error_filepath),
                        this@LoginCracker
                    ).show()
                } else {
                    mPassWordlist = fileName
                }
            } catch (e: Exception) {
                System.errorLogging(e)
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        setStoppedState()
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    /**
     * Protocolos Hydra ordenados: primero los de puertos
     * abiertos reales, despues el resto alfabetico. Alimenta
     * el desplegable Compose (antes adaptador Spinner).
     */
    open inner class ProtocolAdapter {

        private var mOpenPorts: MutableList<Target.Port>? = null
        private var mProtocols: ArrayList<String>? = null

        init {
            mOpenPorts = ArrayList(
                System.getCurrentTarget()!!.getOpenPorts()
            )
            mProtocols = ArrayList<String>(
                Arrays.asList(*PROTOCOLS)
            )
            Collections.sort(mProtocols!!, Collator.getInstance())
            val openProtocols: MutableList<String> =
                ArrayList<String>()
            val iterator = mProtocols!!.iterator()
            while (iterator.hasNext()) {
                val sProtocol = iterator.next()
                if (hasProtocolOpenPort(sProtocol)) {
                    iterator.remove()
                    openProtocols.add(sProtocol)
                }
            }
            Collections.sort(openProtocols, Collator.getInstance())
            mProtocols!!.addAll(0, openProtocols)
        }

        open fun protocols(): List<String> =
            ArrayList(mProtocols!!)

        /** true si el protocolo tiene puerto abierto real. */
        open fun hasProtocolOpenPort(
            sProtocol: String?
        ): Boolean {
            for (port in mOpenPorts!!) {
                val protocol = System.getProtocolByPort(
                    "" + port.getNumber()
                )
                if (protocol != null
                    && (protocol == sProtocol || sProtocol!!
                        .lowercase(Locale.getDefault())
                        .contains(protocol))
                ) {
                    return true
                }
            }
            return false
        }

        open fun getIndexByPort(port: String?): Int {
            val portProtocol: String? =
                System.getProtocolByPort(port)
            var protocol: String
            if (portProtocol != null) {
                for (i in 0 until mProtocols!!.size) {
                    protocol = mProtocols!!.get(i)
                    if (protocol == portProtocol
                        || protocol.lowercase(Locale.getDefault())
                            .contains(portProtocol)
                    ) {
                        return i
                    }
                }
            }
            return -1
        }

        open fun getPortIndexByProtocol(position: Int): Int {
            val protocol = mProtocols!!.get(position)
            var portProtocol: String?
            for (i in 0 until mOpenPorts!!.size) {
                portProtocol = System.getProtocolByPort(
                    "" + mOpenPorts!!.get(i).getNumber()
                )
                if (portProtocol != null) {
                    if (portProtocol == protocol
                        || protocol.lowercase(Locale.getDefault())
                            .contains(portProtocol)
                    )
                        return i
                }
            }
            return -1
        }
    }

    private inner class AttemptReceiver : Hydra.AttemptReceiver() {
        private var mStarted: Long = 0
        private var mEndTime: Long = 0
        private var mLastAttempt: Long = 0
        private var mLastLeft: Long = 0
        private var mNow: Long = 0

        private fun formatTimeLeft(millis: Long): String {
            val seconds = ((millis / 1000) % 60).toInt()
            val minutes = ((millis / 60000) % 60).toInt()
            val hours = ((millis / 3600000) % 24).toInt()
            var time = ""

            if (hours > 0)
                time += hours.toString() + "h"

            if (minutes > 0)
                time += " " + minutes + "m"

            if (seconds > 0)
                time += " " + seconds + "s"

            return time.trim()
        }

        private fun reset() {
            mLastAttempt = 0
            mStarted = 0
            mEndTime = 0
            mLastLeft = 0
            mNow = 0
        }

        override fun onStart(cmd: String?) {
            reset()

            mStarted = java.lang.System.currentTimeMillis()

            super.onStart(cmd)
        }

        override fun onAttemptStatus(progress: Long, total: Long) {
            var status = ""

            mNow = java.lang.System.currentTimeMillis()

            if (mLastAttempt == 0L)
                mLastAttempt = mNow
            else {
                val timeElapsed = (mNow - mStarted)
                val timeNeeded: Double = ((timeElapsed / progress) * total).toDouble()

                mEndTime = (mStarted + timeNeeded.toLong())
                mLastAttempt = mNow
                mLastLeft = mEndTime - mNow

                status += "\t[ " + formatTimeLeft(mLastLeft) + " " +
                    getString(R.string.left) + " ]"
            }

            val text = status
            val percentage = ((progress / total) * 100).toInt()

            this@LoginCracker.runOnUiThread(object : Runnable {
                override fun run() {
                    mStatusText.setTextColor(Color.DKGRAY)
                    mStatusText.setText(text)
                    mProgressBar.progress = percentage
                }
            })
        }

        override fun onAccountFound(login: String?, password: String?) {
            reset()

            this@LoginCracker.runOnUiThread(object : Runnable {
                override fun run() {
                    setStoppedState(login, password)
                }
            })
        }

        override fun onWarning(message: String?) {
            reset()

            val error = message

            this@LoginCracker.runOnUiThread(object : Runnable {
                override fun run() {
                    mStatusText.setTextColor(Color.YELLOW)
                    mStatusText.setText(error)
                }
            })
        }

        override fun onError(message: String?) {
            reset()

            val error = message

            this@LoginCracker.runOnUiThread(object : Runnable {
                override fun run() {
                    setStoppedState()
                    mStatusText.setTextColor(Color.RED)
                    mStatusText.setText(error)
                }
            })
        }

        override fun onEnd(code: Int) {
            if (mRunning) {
                reset()

                this@LoginCracker.runOnUiThread(object : Runnable {
                    override fun run() {
                        setStoppedState()
                    }
                })
            }
            super.onEnd(code)
        }
    }


    /** Pantalla Compose pura (formulario clasico, sin XML). */
    @Composable
    override fun ComposeContent() {
        PluginScreen(this, scroll = false, bottomNav = false) {
            Box(Modifier.fillMaxSize()) {
                Column(Modifier.fillMaxSize()) {
                    Row(Modifier.fillMaxWidth()) {
                        LoginLabel(
                            R.string.service,
                            Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(10.dp))
                        LoginLabel(
                            R.string.port,
                            Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(5.dp))
                    Row(Modifier.fillMaxWidth()) {
                        PluginDropdown(
                            state = mProtocolSpinner,
                            modifier = Modifier.weight(1f),
                            itemColor = { protocol ->
                                if (mProtocolAdapter
                                        ?.hasProtocolOpenPort(
                                            protocol
                                        ) == true
                                ) PluginColors.Phosphor
                                else null
                            }
                        )
                        Spacer(Modifier.width(10.dp))
                        PluginDropdown(
                            state = mPortSpinner,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                    Row(Modifier.fillMaxWidth()) {
                        LoginLabel(
                            R.string.Charset,
                            Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(10.dp))
                        LoginLabel(
                            R.string.username,
                            Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(5.dp))
                    Row(Modifier.fillMaxWidth()) {
                        PluginDropdown(
                            state = mCharsetSpinner,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(10.dp))
                        PluginDropdown(
                            state = mUserSpinner,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(14.dp))
                    Row(Modifier.fillMaxWidth()) {
                        LoginLabel(
                            R.string.min_length,
                            Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(10.dp))
                        LoginLabel(
                            R.string.max_length,
                            Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(5.dp))
                    Row(Modifier.fillMaxWidth()) {
                        PluginDropdown(
                            state = mMinSpinner,
                            modifier = Modifier.weight(1f)
                        )
                        Spacer(Modifier.width(10.dp))
                        PluginDropdown(
                            state = mMaxSpinner,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.weight(1f))
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .padding(end = 76.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        StateText(
                            mStatusText,
                            color = MaterialTheme
                                .colorScheme.onSurfaceVariant,
                            fontSize = 16.sp,
                            modifier = Modifier.weight(1f)
                        )
                        if (mActivity.visibility != View.GONE &&
                            mActivity.visibility != View.INVISIBLE
                        ) {
                            PluginProgress(
                                mActivity,
                                modifier = Modifier.width(28.dp)
                            )
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    PluginProgress(
                        mProgressBar,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(end = 76.dp)
                    )
                    Spacer(Modifier.height(14.dp))
                }
                Image(
                    painter = painterResource(
                        mStartButton.imageRes
                            ?: R.drawable.ic_hex_play
                    ),
                    contentDescription = stringResource(
                        R.string.ui_scan
                    ),
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(6.dp)
                        .size(56.dp)
                        .clickable {
                            if (mRunning) setStoppedState()
                            else setStartedState()
                        }
                        .semantics {
                            contentDescription = "Iniciar o detener"
                        }
                        .padding(2.dp),
                    colorFilter = ColorFilter.tint(
                        PluginColors.Phosphor
                    )
                )
            }
        }
    }

    @Composable
    private fun LoginLabel(textRes: Int, modifier: Modifier) {
        Text(
            text = stringResource(textRes).uppercase(),
            color = MaterialTheme.colorScheme.primary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            modifier = modifier
                .background(
                    androidx.compose.ui.graphics.Color.Transparent
                )
        )
    }

    companion object {
        private const val SELECT_USER_WORDLIST: Int = 1012
        private const val SELECT_PASS_WORDLIST: Int = 1013
        private val PROTOCOLS: Array<String> = arrayOf(
            "ftp",
            "http-head", "icq", "imap", "imap-ntlm", "ldap", "oracle-listener",
            "mssql", "mysql", "pcanywhere", "nntp", "pcnfs", "pop3",
            "pop3-ntlm", "rexec", "rlogin", "rsh", "smb", "smbnt", "socks5",
            "ssh", "telnet", "cisco", "cisco-enable", "vnc", "snmp", "cvs",
            "smtp-auth", "smtp-auth-ntlm", "teamspeak", "sip", "vmauthd"
        )
        private val CHARSETS: Array<String> = arrayOf(
            "a-z", "A-Z",
            "a-z0-9", "A-Z0-9", "a-zA-Z0-9", "a-zA-Z0-9 + custom"
        )
        private val CHARSETS_MAPPING: Array<String?> = arrayOf(
            "a", "A",
            "a1", "A1", "aA1", null
        )
        private val LENGTHS: Array<String> = arrayOf(
            "1", "2", "3", "4",
            "5", "6"
        )
        private var USERNAMES: Array<String> = arrayOf(
            "admin", "saroot",
            "root", "administrator", "Administrator", "Admin", "admin",
            "system", "webadmin", "daemon ", "bin ", "sys ", "adm ", "lp ",
            "uucp ", "nuucp ", "smmsp ", "listen ", "gdm ", "sshd ",
            "webservd ", "oracle", "httpd", "nginx", "-- ADD --"
        )
    }
}
