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

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.ComposeBrandTopBar
import org.csploit.android.ui.compose.ComposeMenuAction
import org.csploit.android.R
import org.csploit.android.core.ChildManager
import org.csploit.android.core.System
import org.csploit.android.gui.FileEdit
import org.csploit.android.gui.dialogs.FatalDialog
import org.csploit.android.tools.Ettercap.OnAccountListener
import java.io.BufferedWriter
import java.io.File
import java.io.FileWriter
import java.io.IOException
import java.util.ArrayList
import java.util.HashMap

/**
 * Password sniffer (ettercap), migrado a Compose puro con
 * [CSploitTheme]: botón Start/Stop con indicador y lista
 * expandible por protocolo con las cuentas reales capturadas.
 */
open class PasswordSniffer : AppCompatActivity() {

    private var progressVisible by mutableStateOf(false)
    private var toggleChecked by mutableStateOf(false)
    private var toggleEnabled by mutableStateOf(true)
    private var mRunning: Boolean = false
    private var mFileOutput: String? = null
    private var mFileWriter: FileWriter? = null
    private var mBufferedWriter: BufferedWriter? = null
    private var mSpoofSession: SpoofSession? = null

    /**
     * Grupos protocolo -> cuentas, en orden de llegada. Al
     * añadir una cuenta su grupo queda expandido, como hacía
     * el ExpandableListView original.
     */
    open inner class ListViewAdapter {
        val groups = mutableStateMapOf<String, SnapshotStateList<String>>()
        val groupOrder = mutableStateListOf<String>()
        val expanded = mutableStateMapOf<String, Boolean>()
        var tick by mutableIntStateOf(0)

        open fun children(name: String?): Boolean {
            return groups.containsKey(name)
        }

        open fun addGroup(name: String) {
            if (!groups.containsKey(name)) {
                groups[name] = mutableStateListOf()
                groupOrder.add(name)
            }
            tick++
        }

        open fun hasChild(group: String?, line: String?): Boolean {
            val children = groups[group]
            return children != null && children.contains(line)
        }

        @Synchronized
        open fun addChild(group: String, child: String) {
            if (groups[group] == null)
                addGroup(group)
            groups[group]!!.add(child)
            expanded[group] = true
            tick++
        }
    }

    private var mAdapter: ListViewAdapter? = null

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        setTitle(System.getCurrentTarget().toString() + " > MITM > Password Sniffer")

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
        mAdapter = ListViewAdapter()
        mSpoofSession = SpoofSession(false, false, null, null)

        setContent {
            CSploitTheme(dark = isDark) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    Column(modifier = Modifier.fillMaxSize()) {
                        ComposeBrandTopBar(
                            onBack = { onBackPressed() },
                            actions = { passwordMenuActions() }
                        )
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .padding(16.dp)
                        ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Button(
                                onClick = {
                                    toggleChecked = !toggleChecked
                                    if (mRunning) {
                                        setStoppedState()
                                    } else {
                                        setStartedState()
                                    }
                                },
                                enabled = toggleEnabled
                            ) {
                                Text(
                                    if (toggleChecked) "STOP" else "START"
                                )
                            }
                            Spacer(modifier = Modifier.weight(1f))
                            if (progressVisible)
                                CircularProgressIndicator()
                        }
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 8.dp)
                        )
                        val adapter = mAdapter!!
                        // Leer el tick redibuja al llegar cuentas.
                        @Suppress("UNUSED_EXPRESSION")
                        adapter.tick
                        LazyColumn(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .padding(horizontal = 8.dp)
                        ) {
                            items(adapter.groupOrder) { group ->
                                val isExpanded =
                                    adapter.expanded[group] == true
                                Text(
                                    (if (isExpanded) "▾ " else "▸ ") +
                                        group,
                                    fontSize = 20.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme
                                        .onSurface,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            adapter.expanded[group] =
                                                !isExpanded
                                            adapter.tick++
                                        }
                                        .padding(
                                            start = 16.dp,
                                            top = 8.dp,
                                            bottom = 8.dp
                                        )
                                )
                                if (isExpanded) {
                                    for (child in
                                        adapter.groups[group] ?: emptyList())
                                        Text(
                                            child,
                                            color = MaterialTheme
                                                .colorScheme.onSurface,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(
                                                    start = 30.dp,
                                                    top = 4.dp,
                                                    bottom = 4.dp
                                                )
                                        )
                                }
                            }
                        }
                        }
                    }
                }
            }
        }
        supportActionBar?.hide()
    }

    /** Menú Compose: editar campos (etter.fields). */
    private fun passwordMenuActions(): List<ComposeMenuAction> {
        return listOf(
            ComposeMenuAction(
                title = getString(
                    R.string.mitm_password_sniff_menu_fields
                ),
                onClick = { onFieldsMenuAction() }
            )
        )
    }

    private fun onFieldsMenuAction() {
        if (!toggleEnabled)
            Toast.makeText(
                this,
                "The changes won't take effect until you stop the current traffic sniffing",
                Toast.LENGTH_SHORT
            ).show()

        val _fields = Intent(this@PasswordSniffer, FileEdit::class.java)
        _fields.putExtra(FileEdit.KEY_FILEPATH, "/tools/ettercap/share/etter.fields")
        @Suppress("DEPRECATION")
        startActivityForResult(_fields, 0)
    }

    private fun setStoppedState() {
        mSpoofSession!!.stop()

        try {
            if (mBufferedWriter != null)
                mBufferedWriter!!.close()
        } catch (e: IOException) {
            System.errorLogging(e)
        }

        progressVisible = false
        mRunning = false
        toggleChecked = false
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

            progressVisible = true
            mRunning = true
        } catch (e: ChildManager.ChildNotStartedException) {
            System.errorLogging(e)
            toggleChecked = false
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
