package org.csploit.android.gui

import android.content.Context
import android.os.Build
import android.os.Bundle
import android.widget.ImageButton
import androidx.appcompat.app.AppCompatActivity
import android.text.Html
import android.view.KeyEvent
import android.view.Menu
import android.view.MenuItem
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

import org.csploit.android.R
import org.csploit.android.core.System
import org.csploit.android.gui.dialogs.FatalDialog
import org.csploit.android.net.metasploit.ShellSession

/**
 * this Activity allow user to run commands on pwned shells
 */
open class Console : AppCompatActivity() {

    private lateinit var mInput: EditText
    private lateinit var mOutput: TextView
    private lateinit var mScrollView: ScrollView
    private lateinit var runButton: ImageButton
    private lateinit var mSession: ShellSession
    private lateinit var mReceiver: ConsoleReceiver

    private inner class ConsoleReceiver :
        ShellSession.RpcShellReceiver() {

        override fun onNewLine(line: String?) {
            this@Console.runOnUiThread {
                mOutput.append("\n" + line)
            }
        }

        override fun onEnd(exitCode: Int) {
            if (exitCode != 0)
                Toast.makeText(
                    this@Console, "command returned " + exitCode,
                    Toast.LENGTH_SHORT
                ).show()
            try {
                Thread.sleep(200)
                this@Console.runOnUiThread {
                    mOutput.append(
                        Html.fromHtml(
                            "\n<font color=\"green\">Enter Command:&gt;</font>  "
                        )
                    )
                    mScrollView.fullScroll(ScrollView.FOCUS_DOWN)
                    mScrollView.scrollBy(0, -mInput.lineHeight)
                    mInput.setText("")
                    mInput.requestFocus()
                }
            } catch (e: InterruptedException) {
                e.printStackTrace()
            }
        }

        override fun onRpcClosed() {
            FatalDialog(
                "Connection lost", "RPC connection closed",
                this@Console
            ).show()
        }

        override fun onTimedOut() {
            FatalDialog(
                "Command timed out",
                "your submitted command generated an infinite loop or some connection error occurred.",
                this@Console
            ).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (getSharedPreferences("THEME", 0).getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        setContentView(R.layout.console_layout)
        BrandHeader.installActionBar(this, title)

        mInput = findViewById(R.id.input)
        mOutput = findViewById(R.id.output)
        mScrollView = findViewById(R.id.outputscroll)
        runButton = findViewById(R.id.myFAB)

        // make TextView scrollable
        // mOutput.setMovementMethod(ScrollingMovementMethod.getInstance());
        // mOutput.setHorizontallyScrolling(true);

        // make TextView selectable ( require HONEYCOMB or newer )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.HONEYCOMB)
            mOutput.setTextIsSelectable(true)

        mReceiver = ConsoleReceiver()
        mSession = System.getCurrentSession() as ShellSession
        mOutput.append(
            Html.fromHtml(
                "<font color=\"green\">Enter Command:&gt;</font>\n\n"
            )
        )
        mInput.setImeActionLabel(
            resources.getString(R.string.run),
            KeyEvent.KEYCODE_ENTER
        )
        runButton.setOnClickListener {
            mOutput.append(
                Html.fromHtml(
                    "<font color=\"red\">" +
                            mInput.text.toString() + "</font>\n"
                )
            )
            mSession.addCommand(mInput.text.toString(), mReceiver)
        }
        mInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE ||
                actionId == EditorInfo.IME_ACTION_NEXT
            ) {
                mOutput.append(
                    Html.fromHtml(
                        "<font color=\"red\">" +
                                mInput.text.toString() + "</font>\n"
                    )
                )
                mSession.addCommand(mInput.text.toString(), mReceiver)
                true
            } else {
                false
            }
        }
        mInput.setOnKeyListener { _, _, event ->
            if (event.action == KeyEvent.ACTION_DOWN &&
                event.keyCode == KeyEvent.KEYCODE_ENTER
            ) {
                mOutput.append(
                    Html.fromHtml(
                        "<font color=\"red\">" +
                                mInput.text.toString() + "</font>\n"
                    )
                )
                mSession.addCommand(mInput.text.toString(), mReceiver)
                true
            } else {
                false
            }
        }
        mInput.requestFocus()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        super.onBackPressed()
        overridePendingTransition(
            R.anim.slide_in_left,
            R.anim.slide_out_left
        )
        System.setCurrentSession(null)
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        val inflater = menuInflater
        inflater.inflate(R.menu.console, menu)
        return super.onCreateOptionsMenu(menu)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.clear -> {
                mOutput.text = ""
                true
            }
            android.R.id.copy -> {
                if (Build.VERSION.SDK_INT <
                    Build.VERSION_CODES.HONEYCOMB
                ) {
                    @Suppress("DEPRECATION")
                    val clipboard = getSystemService(
                        Context.CLIPBOARD_SERVICE
                    ) as android.text.ClipboardManager
                    @Suppress("DEPRECATION")
                    clipboard.text = mOutput.text.toString()
                } else {
                    val clipboard = getSystemService(
                        Context.CLIPBOARD_SERVICE
                    ) as android.content.ClipboardManager
                    val clip = android.content.ClipData.newPlainText(
                        "Copied Text", mOutput.text.toString()
                    )
                    clipboard.setPrimaryClip(clip)
                }
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }
}
