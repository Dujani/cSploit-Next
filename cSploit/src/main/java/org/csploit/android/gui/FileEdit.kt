package org.csploit.android.gui

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import android.widget.Button
import android.widget.EditText
import android.widget.Toast

import org.csploit.android.R

import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.FileReader

open class FileEdit : AppCompatActivity() {
    private var mCmdSave: Button? = null
    private var mFileEditText: EditText? = null
    private var mPath: String? = null

    protected override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (getSharedPreferences("THEME", 0).getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        setContentView(R.layout.file_edit)
        title = ""
        BrandHeader.installActionBar(this, null)

        mCmdSave = findViewById(R.id.cmdSave)
        mFileEditText = findViewById(R.id.fileText)
        mFileEditText!!.setHorizontallyScrolling(true)

        if (intent != null && intent.extras != null &&
            intent.extras!!.getString(KEY_FILEPATH) != null
        ) {
            mPath = filesDir.absolutePath +
                    intent.extras!!.getString(KEY_FILEPATH)
            mFileEditText!!.setText(loadFile(mPath))
        }

        mCmdSave!!.setOnClickListener {
            if (mPath != null)
                saveFile(mFileEditText!!.text.toString(), mPath)
        }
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
