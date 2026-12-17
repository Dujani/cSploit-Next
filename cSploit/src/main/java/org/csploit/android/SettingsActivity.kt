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
package org.csploit.android

import android.annotation.SuppressLint
import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import org.csploit.android.ui.compose.CSploitTheme

/**
 * Ajustes clasicos en Compose puro (setContent, sin layout XML ni
 * fragmento alojado): el contenido y la logica reales viven en
 * [SettingsFragment], con el tema elegido (THEME/isDark) y la
 * cabecera de marca aprobada dentro del composable.
 */
class SettingsActivity : AppCompatActivity() {

    @JvmField
    var f: SettingsFragment? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        setTheme(if (dark) R.style.DarkTheme else R.style.AppTheme)
        super.onCreate(savedInstanceState)
        supportActionBar?.hide()

        val fragment = SettingsFragment(this)
        f = fragment
        setContent {
            CSploitTheme(dark = dark) {
                fragment.Content()
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(
        requestCode: Int,
        resultCode: Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)
        f?.onDirectoryResult(requestCode, resultCode, data)
    }

    override fun onDestroy() {
        f?.dispose()
        super.onDestroy()
    }

    @SuppressLint("MissingSuperCall") // el controlador decide y cierra
    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        val fragment = f
        if (fragment != null)
            fragment.onBackPressed()
        else
            finish()
    }
}
