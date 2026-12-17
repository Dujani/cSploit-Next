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
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.ui.platform.ComposeView
import org.csploit.android.ui.compose.FragmentHost
import org.csploit.android.ui.compose.fragmentHostRoot
import org.csploit.android.ui.compose.CSploitTheme

/**
 * Actividad en Compose puro: setContent con el tema diseño 03 y
 * el fragmento (cuya vista ya es Compose) alojado en el
 * contenedor síncrono de FragmentHost, con el mismo id
 * (R.id.mainframe), tema y comportamiento de siempre. El
 * contenedor se cuelga de la raíz en onCreate, antes de que
 * Compose componga: si el sistema restaura el fragmento (muerte
 * del proceso), el FragmentManager necesita encontrar su id ya
 * en la jerarquía; al componer, FragmentHost lo adopta.
 */
class WifiScannerActivity : AppCompatActivity() {

    @JvmField
    var f: WifiScannerFragment? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        setTheme(if (dark) R.style.DarkTheme else R.style.AppTheme)

        val (root, fragmentContainer) =
            fragmentHostRoot(this, R.id.mainframe)
        setContentView(root)
        // La pantalla Red ya incluye su cabecera (logo + título); ocultar la
        // ActionBar del tema para no duplicarla.
        supportActionBar?.hide()

        val composeView = ComposeView(this).apply {
            layoutParams = android.widget.FrameLayout.LayoutParams(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                android.view.ViewGroup.LayoutParams.MATCH_PARENT
            )
            setContent {
                CSploitTheme(dark = dark) {
                    FragmentHost(fragmentContainer)
                }
            }
        }
        root.addView(composeView)

        f = supportFragmentManager
            .findFragmentById(R.id.mainframe) as? WifiScannerFragment
        if (savedInstanceState == null && f == null) {
            f = WifiScannerFragment()
            supportFragmentManager.beginTransaction()
                .add(R.id.mainframe, f!!).commit()
        }
    }

    @SuppressLint("MissingSuperCall") // el fragmento decide; super cerraría la actividad
    override fun onBackPressed() {
        val fragment = f ?: supportFragmentManager
            .findFragmentById(R.id.mainframe) as? WifiScannerFragment
        if (fragment != null) {
            f = fragment
            fragment.onBackPressed()
        } else {
            finish()
        }
    }
}
