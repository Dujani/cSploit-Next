package org.csploit.android.gui

import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.csploit.android.R
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.ComposeBrandTopBar
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.FileReader

/**
 * Editor de ficheros de texto (p. ej. etter.fields), migrado
 * a Compose puro con [CSploitTheme]: área de texto multilínea
 * con desplazamiento horizontal y botón Guardar a ancho
 * completo abajo, como el layout original.
 */
open class FileEdit : AppCompatActivity() {
    private var fileText by mutableStateOf("")
    private var mPath: String? = null

    protected override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        if (dark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        title = ""

        if (intent != null && intent.extras != null &&
            intent.extras!!.getString(KEY_FILEPATH) != null
        ) {
            mPath = filesDir.absolutePath +
                    intent.extras!!.getString(KEY_FILEPATH)
            fileText = loadFile(mPath)
        }

        setContent {
            CSploitTheme(dark = dark) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    Column(modifier = Modifier.fillMaxSize()) {
                        ComposeBrandTopBar(onBack = { onBackPressed() })
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .padding(8.dp)
                        ) {
                        OutlinedTextField(
                            value = fileText,
                            onValueChange = { fileText = it },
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
                            onClick = {
                                if (mPath != null)
                                    saveFile(fileText, mPath)
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp)
                        ) {
                            Text(stringResource(R.string.save))
                        }
                        }
                    }
                }
            }
        }
        supportActionBar?.hide()
    }

    open fun loadFile(_path: String?): String {
        val builder = StringBuilder()

        var inputReader: BufferedReader? = null

        if (_path == null) {
            Toast.makeText(
                this, "Error: No file path provided",
                Toast.LENGTH_LONG
            ).show()
            return ""
        }

        try {
            inputReader = BufferedReader(FileReader(_path))

            var _line: String?
            while (inputReader.readLine().also { _line = it } != null) {
                builder.append(_line).append("\n")
            }
        } catch (e: Exception) {
            Toast.makeText(
                this,
                "Error loading \"" + _path + "\"\n\n" +
                        e.localizedMessage,
                Toast.LENGTH_LONG
            ).show()
        } finally {
            try {
                inputReader?.close()
            } catch (e: Exception) {
            }
        }

        return builder.toString()
    }

    open fun saveFile(_file_text: String, _path: String?): Boolean {
        var fos: FileOutputStream? = null
        try {
            val f = File(_path)
            fos = FileOutputStream(f)
            fos.write(_file_text.toByteArray())

            Toast.makeText(
                this, getString(R.string.saved),
                Toast.LENGTH_SHORT
            ).show()

            return true
        } catch (e: Exception) {
            Toast.makeText(
                this,
                "Error saving \"" + _path + "\"\n\n" +
                        e.localizedMessage,
                Toast.LENGTH_LONG
            ).show()
        } finally {
            try {
                fos?.close()
            } catch (e: Exception) {

            }
        }

        return false
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        super.onBackPressed()
        overridePendingTransition(
            R.anim.slide_in_left,
            R.anim.slide_out_left
        )
    }

    companion object {
        const val KEY_FILEPATH: String = "FilePath"
    }
}
