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

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.View.OnClickListener
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.AdapterView.OnItemSelectedListener
import android.widget.ArrayAdapter
import android.widget.BaseAdapter
import android.widget.ImageButton
import android.widget.ProgressBar
import android.widget.Spinner
import android.widget.SpinnerAdapter
import android.widget.TextView
import androidx.core.content.ContextCompat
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
    R.layout.plugin_login_cracker, R.drawable.ic_hex_login_cracker
) {

    private var mPortSpinner: Spinner? = null
    private var mProtocolSpinner: Spinner? = null
    private var mProtocolAdapter: ProtocolAdapter? = null
    private var mCharsetSpinner: Spinner? = null
    private var mUserSpinner: Spinner? = null
    private var mMinSpinner: Spinner? = null
    private var mMaxSpinner: Spinner? = null
    private var mStartButton: ImageButton? = null
    private var mStatusText: TextView? = null
    private var mActivity: ProgressBar? = null
    private var mProgressBar: ProgressBar? = null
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
                mActivity!!.setVisibility(View.INVISIBLE)
                mProgressBar!!.setProgress(0)
                mStartButton!!.setImageDrawable(
                    ContextCompat.getDrawable(
                        getBaseContext(), R.drawable.ic_hex_play
                    )
                )
                mStatusText!!.setTextColor(Color.GREEN)
                mStatusText!!.setText(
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
                mActivity!!.setVisibility(View.INVISIBLE)
                mProgressBar!!.setProgress(0)
                mStartButton!!.setImageDrawable(
                    ContextCompat.getDrawable(
                        getBaseContext(), R.drawable.ic_hex_play
                    )
                )
                if (!mAccountFound) {
                    mStatusText!!.setTextColor(Color.DKGRAY)
                    mStatusText!!.setText(getString(R.string.stopped_dots))
                }
            }
        })
    }

    private fun setStartedState() {
        val min = Integer.parseInt(mMinSpinner!!.getSelectedItem() as String)
        var max = Integer
            .parseInt(mMaxSpinner!!.getSelectedItem() as String)

        if (min > max)
            max = min + 1

        mAccountFound = false

        try {
            mStartButton!!.setImageDrawable(
                ContextCompat.getDrawable(
                    getBaseContext(), R.drawable.ic_hex_stop
                )
            )
            mProcess =
                System.getTools().hydra
                    .crack(
                        System.getCurrentTarget()!!,
                        Integer.parseInt(
                            mPortSpinner!!
                                .getSelectedItem() as String
                        ),
                        mProtocolSpinner!!.getSelectedItem() as String,
                        if (mCustomCharset == null) CHARSETS_MAPPING[mCharsetSpinner!!
                            .getSelectedItemPosition()] else mCustomCharset,
                        min, max, mUserSpinner!!.getSelectedItem() as String?,
                        mUserWordlist, mPassWordlist, mReceiver
                    )

            mActivity!!.setVisibility(View.VISIBLE)
            mStatusText!!.setTextColor(Color.DKGRAY)
            mStatusText!!.setText(getString(R.string.starting_dots))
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

        mPortSpinner = findViewById<Spinner>(R.id.portSpinner)
        mPortSpinner!!.setAdapter(
            ArrayAdapter<String>(
                this,
                android.R.layout.simple_spinner_item, ports
            )
        )
        mPortSpinner!!.setOnItemSelectedListener(object : OnItemSelectedListener {
            override fun onItemSelected(
                adapter: AdapterView<*>?, view: View?,
                position: Int, id: Long
            ) {
                val port = adapter!!.getItemAtPosition(position) as String?
                val protocolIndex = mProtocolAdapter!!.getIndexByPort(port)

                if (protocolIndex != -1)
                    mProtocolSpinner!!.setSelection(protocolIndex)
            }

            override fun onNothingSelected(arg0: AdapterView<*>?) {
            }
        })

        mProtocolSpinner = findViewById<Spinner>(R.id.protocolSpinner)
        mProtocolSpinner!!.setAdapter(ProtocolAdapter())
        mProtocolSpinner!!
            .setOnItemSelectedListener(object : OnItemSelectedListener {
                override fun onItemSelected(
                    adapter: AdapterView<*>?,
                    view: View?, position: Int, id: Long
                ) {
                    val portIndex = mProtocolAdapter!!
                        .getPortIndexByProtocol(position)
                    if (portIndex != -1)
                        mPortSpinner!!.setSelection(portIndex)
                }

                override fun onNothingSelected(arg0: AdapterView<*>?) {
                }
            })

        mCharsetSpinner = findViewById<Spinner>(R.id.charsetSpinner)
        mCharsetSpinner!!.setAdapter(
            ArrayAdapter<String>(
                this,
                android.R.layout.simple_spinner_item, CHARSETS
            )
        )
        mCharsetSpinner!!.setOnItemSelectedListener(object : OnItemSelectedListener {
            override fun onItemSelected(
                adapter: AdapterView<*>?, view: View?,
                position: Int, id: Long
            ) {
                if (CHARSETS_MAPPING[position] == null) {
                    InputDialog(
                        getString(R.string.custom_charset),
                        getString(R.string.enter_chars_wanted),
                        this@LoginCracker, object : InputDialogListener {
                            override fun onInputEntered(input: String) {
                                var input = input.trim()
                                if (!input.isEmpty())
                                    mCustomCharset = "aA1" + input
                                else {
                                    mCustomCharset = null
                                    mCharsetSpinner!!.setSelection(0)
                                }
                            }
                        }
                    ).show()
                } else
                    mCustomCharset = null
            }

            override fun onNothingSelected(arg0: AdapterView<*>?) {
            }
        })

        mUserSpinner = findViewById<Spinner>(R.id.userSpinner)
        mUserSpinner!!.setAdapter(
            ArrayAdapter<String>(
                this,
                android.R.layout.simple_spinner_item, USERNAMES
            )
        )
        mUserSpinner!!.setOnItemSelectedListener(object : OnItemSelectedListener {
            override fun onItemSelected(
                adapter: AdapterView<*>?, view: View?,
                position: Int, id: Long
            ) {
                val user = adapter!!.getItemAtPosition(position) as String?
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
                                USERNAMES[USERNAMES.size - 1] = "-- ADD --"
                                USERNAMES[USERNAMES.size - 2] = input

                                mUserSpinner!!
                                    .setAdapter(
                                        ArrayAdapter<String>(
                                            this@LoginCracker,
                                            android.R.layout.simple_spinner_item,
                                            USERNAMES
                                        )
                                    )
                                mUserSpinner!!
                                    .setSelection(USERNAMES.size - 2)
                            }
                        }
                    ).show()
                }
            }

            override fun onNothingSelected(arg0: AdapterView<*>?) {
            }
        })

        mMaxSpinner = findViewById<Spinner>(R.id.maxSpinner)
        mMaxSpinner!!.setAdapter(
            ArrayAdapter<String>(
                this,
                android.R.layout.simple_spinner_item, LENGTHS
            )
        )
        mMinSpinner = findViewById<Spinner>(R.id.minSpinner)
        mMinSpinner!!.setAdapter(
            ArrayAdapter<String>(
                this,
                android.R.layout.simple_spinner_item, LENGTHS
            )
        )

        mStartButton = findViewById<ImageButton>(R.id.startFAB)
        mStatusText = findViewById<TextView>(R.id.statusText)
        mProgressBar = findViewById<ProgressBar>(R.id.progressBar)
        mActivity = findViewById<ProgressBar>(R.id.activity)

        mProgressBar!!.setMax(100)

        mReceiver = AttemptReceiver()

        mStartButton!!.setOnClickListener(object : OnClickListener {
            override fun onClick(v: View) {
                if (mRunning) {
                    setStoppedState()
                } else {
                    setStartedState()
                }
            }
        })

        mWordlistPicker = Intent()
        mWordlistPicker!!.addCategory(Intent.CATEGORY_OPENABLE)
        mWordlistPicker!!.setType("text/*")
        mWordlistPicker!!.setAction(Intent.ACTION_GET_CONTENT)

        if (Build.VERSION.SDK_INT >= 11)
            mWordlistPicker!!.putExtra(Intent.EXTRA_LOCAL_ONLY, true)
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        val inflater: MenuInflater = getMenuInflater()
        inflater.inflate(R.menu.login_cracker, menu)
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

    open inner class ProtocolAdapter() : BaseAdapter(), SpinnerAdapter {

        private var mOpenPorts: MutableList<Target.Port>? = null
        private var mProtocols: ArrayList<String>? = null

        private inner class Holder {
            @JvmField
            var textView: TextView? = null

            @JvmField
            var protocol: String? = null
        }

        init {
            mOpenPorts = ArrayList(System.getCurrentTarget()!!.getOpenPorts())
            mProtocols = ArrayList<String>(Arrays.asList(*PROTOCOLS))

            // first sort alphabetically
            Collections.sort(mProtocols!!, Collator.getInstance())

            // remove open ports protocols from the list
            val openProtocols: MutableList<String> = ArrayList<String>()
            val iterator = mProtocols!!.iterator()

            while (iterator.hasNext()) {
                val sProtocol = iterator.next()

                if (hasProtocolOpenPort(sProtocol)) {
                    iterator.remove()
                    openProtocols.add(sProtocol)
                }
            }

            Collections.sort(openProtocols, Collator.getInstance())

            // add open ports protocol on top of the list
            mProtocols!!.addAll(0, openProtocols)
        }

        private fun hasProtocolOpenPort(sProtocol: String?): Boolean {
            for (port in mOpenPorts!!) {
                val protocol = System.getProtocolByPort("" + port.getNumber())
                if (protocol != null
                    && (protocol == sProtocol || sProtocol!!
                        .lowercase(Locale.getDefault()).contains(protocol))
                ) {
                    return true
                }
            }

            return false
        }

        open fun getIndexByPort(port: String?): Int {
            val portProtocol: String? = System.getProtocolByPort(port)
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
                    ""
                        + mOpenPorts!!.get(i).getNumber()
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

        override fun getCount(): Int {
            return mProtocols!!.size
        }

        override fun getItem(position: Int): Any {
            return mProtocols!!.get(position)
        }

        override fun getItemId(position: Int): Long {
            return position.toLong()
        }

        override fun getView(
            position: Int,
            convertView: View?,
            parent: ViewGroup?
        ): View {
            var spinView = convertView
            val holder: Holder

            if (spinView == null) {
                val inflater = this@LoginCracker
                    .getSystemService(Context.LAYOUT_INFLATER_SERVICE) as LayoutInflater

                holder = Holder()

                spinView = inflater.inflate(
                    android.R.layout.simple_spinner_item, parent, false
                )

                holder.textView = if (spinView != null) spinView
                    .findViewById<TextView>(android.R.id.text1) else null

                holder.protocol = mProtocols!!.get(position)

                if (holder.textView != null)
                    holder.textView!!.setText(holder.protocol)

                if (spinView != null)
                    spinView.setTag(holder)
            } else {
                holder = spinView.getTag() as Holder
            }

            if (hasProtocolOpenPort(holder.protocol) && holder.textView != null) {
                holder.textView!!.setTextColor(Color.GREEN)
                holder.textView!!.setTypeface(null, Typeface.BOLD)
            }

            return spinView!!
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
                    mStatusText!!.setTextColor(Color.DKGRAY)
                    mStatusText!!.setText(text)
                    mProgressBar!!.setProgress(percentage)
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
                    mStatusText!!.setTextColor(Color.YELLOW)
                    mStatusText!!.setText(error)
                }
            })
        }

        override fun onError(message: String?) {
            reset()

            val error = message

            this@LoginCracker.runOnUiThread(object : Runnable {
                override fun run() {
                    setStoppedState()
                    mStatusText!!.setTextColor(Color.RED)
                    mStatusText!!.setText(error)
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
