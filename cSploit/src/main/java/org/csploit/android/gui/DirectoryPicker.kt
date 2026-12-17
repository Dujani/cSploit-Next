package org.csploit.android.gui

import android.content.Intent
import android.os.Bundle
import android.os.Environment
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.R
import org.csploit.android.ui.compose.CSploitTheme
import java.io.File
import java.util.ArrayList
import java.util.Collections

/**
 * Selector de directorio (de Brad Greco, vía dSploit),
 * migrado a Compose puro con [CSploitTheme]: lista de
 * tarjetas con los nombres reales y botón «Elegir 'carpeta'»
 * abajo. La navegación entra en subcarpetas relanzando la
 * actividad, como antes.
 */
open class DirectoryPicker : ComponentActivity() {
    private var dir: File? = null
    private var showHidden = false
    private var onlyDirs = true
    private var mAffectedPref: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        if (dark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)

        var preferredStartDir: String? = null

        val extras = intent.extras
        dir = Environment.getExternalStorageDirectory()

        if (extras != null) {
            preferredStartDir = extras.getString(START_DIR)
            showHidden = extras.getBoolean(SHOW_HIDDEN, false)
            onlyDirs = extras.getBoolean(ONLY_DIRS, true)
            mAffectedPref = extras.getString(AFFECTED_PREF)

            if (preferredStartDir != null) {
                val startDir = File(preferredStartDir)
                if (startDir.isDirectory) {
                    dir = startDir
                }
            }
        }

        title = dir!!.absolutePath
        var name = dir!!.name
        if (name.length == 0)
            name = "/"
        val chooseLabel = getString(R.string.choose_dir) + "'" + name + "'"

        val canRead = dir!!.canRead()
        if (!canRead) {
            val context = applicationContext
            val msg = getString(R.string.could_not_read_folder)
            if (context != null)
                Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
        }
        val files = if (canRead)
            filter(dir!!.listFiles(), onlyDirs, showHidden)
        else
            ArrayList<File>()

        setContent {
            CSploitTheme(dark = dark) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(8.dp)
                    ) {
                        LazyColumn(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            verticalArrangement =
                                Arrangement.spacedBy(8.dp)
                        ) {
                            items(files) { file ->
                                Text(
                                    file.name,
                                    fontSize = 18.sp,
                                    color = MaterialTheme.colorScheme
                                        .onSurface,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(
                                            MaterialTheme.colorScheme
                                                .surfaceVariant
                                        )
                                        .clickable {
                                            if (file.isDirectory)
                                                openSubdir(file)
                                        }
                                        .padding(16.dp)
                                )
                            }
                        }
                        Button(
                            onClick = { returnDir(dir!!.absolutePath) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 8.dp)
                        ) {
                            Text(chooseLabel.uppercase())
                        }
                    }
                }
            }
        }
    }

    private fun openSubdir(file: File) {
        val intent = Intent(
            this@DirectoryPicker,
            DirectoryPicker::class.java
        )
        intent.putExtra(START_DIR, file.absolutePath)
        intent.putExtra(SHOW_HIDDEN, showHidden)
        intent.putExtra(ONLY_DIRS, onlyDirs)
        intent.putExtra(AFFECTED_PREF, mAffectedPref)
        @Suppress("DEPRECATION")
        startActivityForResult(intent, PICK_DIRECTORY)
    }

    @Deprecated("Deprecated in Java")
    protected override fun onActivityResult(
        requestCode: Int, resultCode: Int, data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == PICK_DIRECTORY && resultCode == RESULT_OK) {
            val extras = data!!.extras
            val path = (if (extras != null)
                extras.get(CHOSEN_DIRECTORY) else null) as String?
            returnDir(path)
        }
    }

    private fun returnDir(path: String?) {
        val result = Intent()
        result.putExtra(CHOSEN_DIRECTORY, path)
        result.putExtra(AFFECTED_PREF, mAffectedPref)
        setResult(RESULT_OK, result)
        finish()
    }

    open fun filter(
        file_list: Array<File>?, onlyDirs: Boolean,
        showHidden: Boolean
    ): ArrayList<File> {
        val files = ArrayList<File>()

        if (file_list != null) {
            for (file in file_list) {
                if (onlyDirs && !file.isDirectory)
                    continue
                if (!showHidden && file.isHidden)
                    continue
                files.add(file)
            }
            Collections.sort(files)
        }

        return files
    }

    open fun names(files: ArrayList<File>): Array<String> {
        val names = Array(files.size) { "" }
        var i = 0
        for (file in files) {
            names[i] = file.name
            i++
        }
        return names
    }

    companion object {
        const val START_DIR: String = "startDir"
        const val ONLY_DIRS: String = "onlyDirs"
        const val SHOW_HIDDEN: String = "showHidden"
        const val CHOSEN_DIRECTORY: String = "chosenDir"
        const val AFFECTED_PREF: String = "prefKey"
        const val PICK_DIRECTORY: Int = 1212
    }
}
