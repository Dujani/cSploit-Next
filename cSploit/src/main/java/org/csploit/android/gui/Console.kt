package org.csploit.android.gui

import android.content.Context
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R
import org.csploit.android.core.System
import org.csploit.android.gui.dialogs.FatalDialog
import org.csploit.android.net.metasploit.ShellSession
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.ComposeBrandTopBar
import org.csploit.android.ui.compose.ComposeMenuAction

/**
 * Consola de comandos sobre sesiones shell obtenidas
 * (Metasploit), migrada a Compose puro con [CSploitTheme]:
 * salida monoespaciada seleccionable con autoscroll, entrada
 * con acción IME «Ejecutar» y botón de envío. Los colores del
 * prompt (verde) y del comando enviado (rojo) se conservan.
 */
open class Console : AppCompatActivity() {

    private var output by mutableStateOf(AnnotatedString(""))
    private var inputText by mutableStateOf("")
    private lateinit var mSession: ShellSession
    private lateinit var mReceiver: ConsoleReceiver

    private inner class ConsoleReceiver :
        ShellSession.RpcShellReceiver() {

        override fun onNewLine(line: String?) {
            this@Console.runOnUiThread {
                appendPlain("\n" + line)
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
                    appendPrompt(suffix = "  ")
                    inputText = ""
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

    private fun appendPlain(text: String) {
        output = buildAnnotatedString {
            append(output)
            append(text)
        }
    }

    private fun appendPrompt(suffix: String) {
        output = buildAnnotatedString {
            append(output)
            append("\n")
            withStyle(SpanStyle(color = Color.Green)) {
                append("Enter Command:>")
            }
            append(suffix)
        }
    }

    private fun submit() {
        val command = inputText
        output = buildAnnotatedString {
            append(output)
            withStyle(SpanStyle(color = Color.Red)) {
                append(command)
            }
            append("\n")
        }
        mSession.addCommand(command, mReceiver)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        if (dark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)

        mReceiver = ConsoleReceiver()
        mSession = System.getCurrentSession() as ShellSession
        output = buildAnnotatedString {
            withStyle(SpanStyle(color = Color.Green)) {
                append("Enter Command:>")
            }
            append("\n\n")
        }

        setContent {
            CSploitTheme(dark = dark) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    val scroll = rememberScrollState()
                    LaunchedEffect(output) {
                        scroll.animateScrollTo(scroll.maxValue)
                    }
                    val focus = FocusRequester()
                    LaunchedEffect(Unit) { focus.requestFocus() }
                    Column(modifier = Modifier.fillMaxSize()) {
                        ComposeBrandTopBar(
                            onBack = { onBackPressed() },
                            actions = { consoleMenuActions() }
                        )
                        SelectionContainer(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .background(
                                    MaterialTheme.colorScheme.surface
                                )
                                .verticalScroll(scroll)
                                .padding(4.dp)
                        ) {
                            Text(
                                output,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 15.sp,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedTextField(
                                value = inputText,
                                onValueChange = { inputText = it },
                                placeholder = {
                                    Text(stringResource(R.string.command))
                                },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(
                                    capitalization =
                                        KeyboardCapitalization.None,
                                    autoCorrectEnabled = false,
                                    imeAction = ImeAction.Done
                                ),
                                keyboardActions = KeyboardActions(
                                    onDone = { submit() }
                                ),
                                textStyle = MaterialTheme.typography
                                    .bodyLarge.copy(
                                        fontFamily = FontFamily.Monospace
                                    ),
                                modifier = Modifier
                                    .weight(1f)
                                    .focusRequester(focus)
                            )
                            IconButton(onClick = { submit() }) {
                                Icon(
                                    painter = painterResource(
                                        R.drawable.ic_hex_check
                                    ),
                                    contentDescription =
                                        stringResource(R.string.ui_scan),
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(40.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
        supportActionBar?.hide()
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

    /** Menú Compose: limpiar y copiar la salida real. */
    private fun consoleMenuActions(): List<ComposeMenuAction> {
        return listOf(
            ComposeMenuAction(
                title = getString(R.string.clear),
                onClick = { output = AnnotatedString("") }
            ),
            ComposeMenuAction(
                title = getString(android.R.string.copy),
                onClick = { onCopyMenuAction() }
            )
        )
    }

    private fun onCopyMenuAction() {
        val clipboard = getSystemService(
            Context.CLIPBOARD_SERVICE
        ) as android.content.ClipboardManager
        val clip = android.content.ClipData.newPlainText(
            "Copied Text", output.text
        )
        clipboard.setPrimaryClip(clip)
    }
}
