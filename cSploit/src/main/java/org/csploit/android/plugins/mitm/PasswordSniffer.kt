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
package org.csploit.android.plugins.mitm

import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Bundle
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.View.OnClickListener
import android.view.ViewGroup
import android.widget.BaseExpandableListAdapter
import android.widget.ExpandableListView
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import android.widget.ToggleButton
import androidx.appcompat.app.AppCompatActivity
import org.csploit.android.R
import org.csploit.android.core.ChildManager
import org.csploit.android.core.System
import org.csploit.android.gui.BrandHeader
import org.csploit.android.gui.FileEdit
import org.csploit.android.gui.dialogs.FatalDialog
import org.csploit.android.tools.Ettercap.OnAccountListener
import java.io.BufferedWriter
import java.io.File
import java.io.FileWriter
import java.io.IOException
import java.util.ArrayList
import java.util.HashMap

open class PasswordSniffer : AppCompatActivity() {

    private var mSniffToggleButton: ToggleButton? = null
    private var mSniffProgress: ProgressBar? = null
    private var mListView: ExpandableListView? = null
    private var mAdapter: ListViewAdapter? = null
    private var mRunning: Boolean = false
    private var mFileOutput: String? = null
    private var mFileWriter: FileWriter? = null
    private var mBufferedWriter: BufferedWriter? = null
    private var mSpoofSession: SpoofSession? = null
    private var mMenu: Menu? = null

    open inner class ListViewAdapter(context: Context) : BaseExpandableListAdapter() {

        private var mGroups: HashMap<String, ArrayList<String>>
        private var mContext: Context? = null

        init {
            mGroups = HashMap<String, ArrayList<String>>()
            mContext = context
        }

        open fun children(name: String?): Boolean {
            return mGroups.containsKey(name)
        }

        open fun addGroup(name: String) {
            mGroups.put(name, ArrayList<String>())
            notifyDataSetChanged()
        }

        open fun hasChild(group: String?, line: String?): Boolean {
            val children = mGroups.get(group)

            if (children != null) {
                for (child in children) {
                    if (child == line)
                        return true
                }
            }

            return false
        }

        @Synchronized
        open fun addChild(group: String, child: String) {
            if (mGroups.get(group) == null)
                addGroup(group)

            mGroups.get(group)!!.add(child)

            val keys = mGroups.keys.toTypedArray()
            val groups = keys.size

            for (i in 0 until groups) {
                if (keys[i].toString() == group) {
                    mListView!!.expandGroup(i)
                    break
                }
            }

            notifyDataSetChanged()
        }

        private fun getGroupAt(position: Int): ArrayList<String> {
            return mGroups.get(mGroups.keys.toTypedArray()[position])!!
        }

        override fun getChild(groupPosition: Int, childPosition: Int): Any {
            return getGroupAt(groupPosition).get(childPosition)
        }

        override fun getChildId(groupPosition: Int, childPosition: Int): Long {
            return ((groupPosition * 10) + childPosition).toLong()
        }

        override fun getChildrenCount(groupPosition: Int): Int {
            return getGroupAt(groupPosition).size
        }

        override fun getGroup(groupPosition: Int): Any {
            return mGroups.keys.toTypedArray()[groupPosition]
        }

        override fun getGroupCount(): Int {
            return mGroups.size
        }

        override fun getGroupId(groupPosition: Int): Long {
            return groupPosition.toLong()
        }

        override fun getGroupView(
            groupPosition: Int,
            isExpanded: Boolean,
            convertView: View?,
            parent: ViewGroup?
        ): View {
            var row = convertView as TextView?
            if (row == null)
                row = TextView(mContext)

            row.setText(getGroup(groupPosition).toString())
            row.setTextSize(20f)
            row.setTypeface(Typeface.DEFAULT_BOLD)
            row.setPadding(50, 0, 0, 0)

            return row
        }

        override fun getChildView(
            groupPosition: Int,
            childPosition: Int,
            isLastChild: Boolean,
            convertView: View?,
            parent: ViewGroup?
        ): View {
            var row = convertView as TextView?
            if (row == null)
                row = TextView(mContext)

            row.setText(getChild(groupPosition, childPosition).toString())
            row.setPadding(30, 0, 0, 0)

            return row
        }

        override fun hasStableIds(): Boolean {
            return true
        }

        override fun isChildSelectable(groupPosition: Int, childPosition: Int): Boolean {
            return true
        }
    }

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        setTitle(System.getCurrentTarget().toString() + " > MITM > Password Sniffer")
        setContentView(R.layout.plugin_mitm_password_sniffer)
        BrandHeader.installActionBar(this, getTitle())

        // Fase 2: contraseñas olfateadas al directorio privado (600),
        // no al almacenamiento compartido. Solo el nombre base de la
        // preferencia, sin rutas.
        val passwordFilename = File(
            System.getSettings()
                .getString(
                    "PREF_PASSWORD_FILENAME",
                    "csploit-password-sniff.log"
                )
        ).getName()
        mFileOutput = File(
            System.getSensitivePath(),
            passwordFilename
        ).getAbsolutePath()
        mSniffToggleButton = findViewById<ToggleButton>(R.id.sniffToggleButton)
        mSniffProgress = findViewById<ProgressBar>(R.id.sniffActivity)
        mListView = findViewById<ExpandableListView>(R.id.listView)
        mAdapter = ListViewAdapter(this)
        mSpoofSession = SpoofSession(false, false, null, null)

        mListView!!.setAdapter(mAdapter)

        mSniffToggleButton!!.setOnClickListener(object : OnClickListener {
            override fun onClick(v: View?) {
                if (mRunning) {
                    setStoppedState()
                } else {
                    setStartedState()
                }
            }
        })
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        val inflater: MenuInflater = getMenuInflater()
        inflater.inflate(R.menu.password_sniffer, menu)

        mMenu = menu

        return super.onCreateOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.getItemId()) {
            R.id.action_fields -> {
                if (mSniffToggleButton!!.isEnabled() == false)
                    Toast.makeText(
                        this,
                        "The changes won't take effect until you stop the current traffic sniffing",
                        Toast.LENGTH_SHORT
                    ).show()

                val _fields = Intent(this@PasswordSniffer, FileEdit::class.java)
                _fields.putExtra(FileEdit.KEY_FILEPATH, "/tools/ettercap/share/etter.fields")
                startActivityForResult(_fields, 0)

                return true
            }

            android.R.id.home -> {
                onBackPressed()

                return true
            }

            else -> return super.onOptionsItemSelected(item)
        }
    }

    private fun setStoppedState() {
        mSpoofSession!!.stop()

        try {
            if (mBufferedWriter != null)
                mBufferedWriter!!.close()
        } catch (e: IOException) {
            System.errorLogging(e)
        }

        mSniffProgress!!.setVisibility(View.INVISIBLE)
        mRunning = false
        mSniffToggleButton!!.setChecked(false)
    }

    private fun setStartedState() {
        try {
            // open file in appending mode, owner-only (600)
            val outFile = java.io.File(mFileOutput)
            if (!outFile.exists())
                outFile.createNewFile()
            org.csploit.android.core.PrivateFiles.setOwnerOnly(outFile)
            mFileWriter = FileWriter(mFileOutput, true)
            mBufferedWriter = BufferedWriter(mFileWriter)
        } catch (e: IOException) {
            FatalDialog("Error", e.toString(), this@PasswordSniffer).show()
        }

        try {
            mSpoofSession!!.start(object : OnAccountListener() {
                override fun onAccount(
                    protocol: String?,
                    address: String?,
                    username: String?,
                    password: String?
                ) {
                    val line = username + ": " + password
                    this@PasswordSniffer.runOnUiThread(object : Runnable {
                        override fun run() {
                            if (mAdapter!!.hasChild(protocol, line) == false) {
                                try {
                                    mBufferedWriter!!.write(line + "\n")
                                } catch (e: IOException) {
                                    System.errorLogging(e)
                                }

                                mAdapter!!.addChild(protocol!!, line)
                            }
                        }
                    })
                }

                override fun onReady() {
                }

                override fun onEnd(exitValue: Int) {
                    this@PasswordSniffer.runOnUiThread(object : Runnable {
                        override fun run() {
                            if (exitValue != 0) {
                                Toast.makeText(
                                    this@PasswordSniffer,
                                    "ettercap returned #" + exitValue,
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                            setStoppedState()
                        }
                    })
                }

                override fun onDeath(signal: Int) {
                    this@PasswordSniffer.runOnUiThread(object : Runnable {
                        override fun run() {
                            Toast.makeText(
                                this@PasswordSniffer,
                                "ettercap killed by signal #" + signal,
                                Toast.LENGTH_LONG
                            ).show()
                            setStoppedState()
                        }
                    })
                }
            })

            Toast.makeText(
                this@PasswordSniffer, "Logging to " + mFileOutput,
                Toast.LENGTH_LONG
            ).show()

            mSniffProgress!!.setVisibility(View.VISIBLE)
            mRunning = true
        } catch (e: ChildManager.ChildNotStartedException) {
            System.errorLogging(e)
            mSniffToggleButton!!.setChecked(false)
            Toast.makeText(
                this@PasswordSniffer,
                getString(R.string.child_not_started),
                Toast.LENGTH_LONG
            ).show()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        setStoppedState()
        super.onBackPressed()
        overridePendingTransition(R.anim.fadeout, R.anim.fadein)
    }

    companion object {
        private const val OPTIONS_FIELDS: Int = 0
        private const val OPTIONS_FILTERS: Int = 0
    }
}
