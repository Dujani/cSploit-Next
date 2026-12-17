/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * TAKEN FROM Brad Greco Directory Picker http://www.bgreco.net/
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
package org.csploit.android.gui

import android.app.ListActivity
import android.content.Intent
import android.os.Bundle
import android.os.Environment
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.Toast

import org.csploit.android.R

import java.io.File
import java.util.ArrayList
import java.util.Collections

open class DirectoryPicker : ListActivity() {
    private var dir: File? = null
    private var showHidden = false
    private var onlyDirs = true
    private var mAffectedPref: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (getSharedPreferences("THEME", 0).getBoolean("isDark", true))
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

        setContentView(R.layout.dirpicker_chooser_list)
        title = dir!!.absolutePath
        val btnChoose = findViewById<Button>(R.id.btnChoose)
        var name = dir!!.name
        if (name.length == 0)
            name = "/"
        btnChoose.text = getString(R.string.choose_dir) + "'" + name + "'"
        btnChoose.setOnClickListener {
            returnDir(dir!!.absolutePath)
        }

        val lv = listView
        lv.isTextFilterEnabled = true

        if (!dir!!.canRead()) {
            val context = applicationContext
            val msg = getString(R.string.could_not_read_folder)
            if (context != null)
                Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
            return
        }

        val files = filter(dir!!.listFiles(), onlyDirs, showHidden)
        val names = names(files)
        listAdapter = ArrayAdapter(
            this, R.layout.dirpicker_list_item, names
        )

        lv.setOnItemClickListener { _, _, position, _ ->
            if (!files[position].isDirectory)
                return@setOnItemClickListener
            val path = files[position].absolutePath
            val intent = Intent(
                this@DirectoryPicker,
                DirectoryPicker::class.java
            )
            intent.putExtra(START_DIR, path)
            intent.putExtra(SHOW_HIDDEN, showHidden)
            intent.putExtra(ONLY_DIRS, onlyDirs)
            intent.putExtra(AFFECTED_PREF, mAffectedPref)
            startActivityForResult(intent, PICK_DIRECTORY)
        }
    }

    @Deprecated("Deprecated in Java")
    protected override fun onActivityResult(
        requestCode: Int, resultCode: Int, data: Intent?
    ) {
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
