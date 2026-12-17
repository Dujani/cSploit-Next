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
import android.view.View
import android.widget.Button
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import android.widget.ToggleButton
import androidx.appcompat.app.AppCompatActivity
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

open class DNSSpoofing : AppCompatActivity() {

    private var mSniffToggleButton: ToggleButton? = null
    private var mSniffProgress: ProgressBar? = null
    private var mTextDnsList: TextView? = null
    private var mCmdSave: Button? = null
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
        setContentView(R.layout.plugin_mitm_dns_spoofing)
        BrandHeader.installActionBar(this, getTitle())

        mTextDnsList = findViewById<TextView>(R.id.textViewDNSList)
        mCmdSave = findViewById<Button>(R.id.cmd_save)
        mSniffToggleButton = findViewById<ToggleButton>(R.id.sniffToggleButton)
        mSniffProgress = findViewById<ProgressBar>(R.id.sniffActivity)
        mTextDnsList!!.setHorizontallyScrolling(true)

        mSpoofSession = SpoofSession(false, false, null, null)

        readDNSlist()

        mSniffToggleButton!!.setOnClickListener(object : View.OnClickListener {
            override fun onClick(v: View?) {
                if (mRunning) {
                    setStoppedState()
                } else {
                    setStartedState()
                }
            }
        })
        mCmdSave!!.setOnClickListener(object : View.OnClickListener {
            override fun onClick(v: View?) {
                saveDNSlist()
            }
        })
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

        mSniffProgress!!.setVisibility(View.INVISIBLE)
        mRunning = false
        mSniffToggleButton!!.setChecked(false)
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
                mTextDnsList!!.append(_line + "\n")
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
                mTextDnsList!!.getText().toString()
                    .toByteArray(Charset.defaultCharset())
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

            mSniffProgress!!.setVisibility(View.VISIBLE)
            mRunning = true
        } catch (e: ChildManager.ChildNotStartedException) {
            System.errorLogging(e)
            mSniffToggleButton!!.setChecked(false)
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
