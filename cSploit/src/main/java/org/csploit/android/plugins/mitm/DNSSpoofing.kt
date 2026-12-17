/*
 * This file is part of the cSploit.
 *
 * Copyleft
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.plugins.mitm

import android.os.Bundle
import android.view.MenuItem
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.R
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.gui.BrandHeader
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.tools.Ettercap
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.FileReader
import java.io.FileWriter
import java.io.IOException
import java.nio.charset.Charset

/**
 * DNS spoofing (ettercap), migrado a Compose puro con
 * [CSploitTheme]: botón Start/Stop con indicador de actividad,
 * lista DNS editable (etter.dns real) y botón Save.
 */
open class DNSSpoofing : AppCompatActivity() {

    private var dnsText by mutableStateOf("")
    private var progressVisible by mutableStateOf(false)
    private var toggleChecked by mutableStateOf(false)
    private var mRunning: Boolean = false
    private var mFileWriter: FileWriter? = null
    private var mBufferedWriter: BufferedWriter? = null
    private var mSpoofSession: SpoofSession? = null

    public override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val themePrefs = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)

        setTitle(System.getCurrentTarget().toString() + " > MITM > DNS spoofing")

        mSpoofSession = SpoofSession(false, false, null, null)

        readDNSlist()

        setContent {
            CSploitTheme(dark = isDark) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(16.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Button(onClick = {
                                toggleChecked = !toggleChecked
                                if (mRunning) {
                                    setStoppedState()
                                } else {
                                    setStartedState()
                                }
                            }) {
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
                        OutlinedTextField(
                            value = dnsText,
                            onValueChange = { dnsText = it },
                            textStyle = MaterialTheme.typography
                                .bodyMedium.copy(
                                    fontFamily = FontFamily.Monospace
                                ),
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                        )
                        Button(
                            onClick = { saveDNSlist() },
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp)
                        ) {
                            Text("Save")
                        }
                    }
                }
            }
        }
        BrandHeader.installActionBar(this, getTitle())
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.getItemId()) {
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

        progressVisible = false
        mRunning = false
        toggleChecked = false
    }

    open fun readDNSlist() {
        var _line: String? = ""

        try {
            val inputReader = BufferedReader(
                FileReader(
                    System.getContext()!!.getFilesDir().getAbsolutePath()
                        + "/tools/ettercap/share/etter.dns"
                )
            )
            while (true) {
                _line = inputReader.readLine()
                if (_line == null)
                    break
                dnsText += _line + "\n"
            }

            inputReader.close()
        } catch (e: Exception) {
            Logger.error("readDNSList() error: " + e.getLocalizedMessage())
        }
    }

    open fun saveDNSlist() {
        try {
            Logger.info(
                "saveDNSList() saving dnss to: "
                    + System.getContext()!!.getFilesDir().getAbsolutePath()
                    + "/tools/ettercap/share/etter.dns"
            )
            val f = File(
                System.getContext()!!.getFilesDir().getAbsolutePath()
                    + "/tools/ettercap/share/etter.dns"
            )
            val fos = FileOutputStream(f)
            fos.write(
                dnsText.toByteArray(Charset.defaultCharset())
            )
            fos.close()

            Toast.makeText(this, "Saved", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Logger.error("readDNSList() error: " + e.getLocalizedMessage())
            Toast.makeText(this, "Error: " + e.getLocalizedMessage(), Toast.LENGTH_SHORT).show()
        }
    }

    private fun setStartedState() {
        try {
            mSpoofSession!!.start(object : Ettercap.OnDNSSpoofedReceiver() {
                override fun onSpoofed(line: String?) {
                    Logger.info("DNSSpoofing.onevent() line: " + line)

                    if (line!!.contains("spoofed to"))
                        Toast.makeText(this@DNSSpoofing, line, Toast.LENGTH_LONG).show()
                }

                override fun onStderr(line: String?) {
                    if (line!!.contains("spoofed to"))
                        Toast.makeText(this@DNSSpoofing, line, Toast.LENGTH_LONG).show()
                }

                override fun onReady() {
                }

                override fun onEnd(exitValue: Int) {
                    this@DNSSpoofing.runOnUiThread(object : Runnable {
                        override fun run() {
                            if (exitValue != 0) {
                                Toast.makeText(
                                    this@DNSSpoofing,
                                    "ettercap returned #" + exitValue,
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                            setStoppedState()
                        }
                    })
                }

                override fun onError(error: String?) {
                    this@DNSSpoofing.runOnUiThread(object : Runnable {
                        override fun run() {
                            if (!this@DNSSpoofing.isFinishing()) {
                                ErrorDialog(
                                    getString(R.string.error), error,
                                    this@DNSSpoofing
                                ).show()
                                setStoppedState()
                            }
                        }
                    })
                }

                override fun onDeath(signal: Int) {
                    this@DNSSpoofing.runOnUiThread(object : Runnable {
                        override fun run() {
                            Toast.makeText(
                                this@DNSSpoofing,
                                "ettercap killed by signal #" + signal,
                                Toast.LENGTH_LONG
                            ).show()
                            setStoppedState()
                        }
                    })
                }
            })

            progressVisible = true
            mRunning = true
        } catch (e: ChildManager.ChildNotStartedException) {
            System.errorLogging(e)
            toggleChecked = false
            Toast.makeText(
                this@DNSSpoofing,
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
}
