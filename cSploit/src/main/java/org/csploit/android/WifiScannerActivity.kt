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
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.viewinterop.AndroidView
import androidx.fragment.app.FragmentContainerView
import org.csploit.android.ui.compose.CSploitTheme

/**
 * Actividad migrada a Kotlin + Compose. El contenido sigue siendo
 * [WifiScannerFragment] (Java) alojado en un
 * [FragmentContainerView] dentro de un [AndroidView], con el
 * mismo id (R.id.mainframe), tema, ActionBar oculta y
 * comportamiento que la versión Java con R.layout.main.
 *
 * El contenedor se crea y se cuelga de la raíz de forma síncrona
 * en onCreate, antes de que Compose componga al adjuntarse la
 * ventana: si el sistema restaura el fragmento (muerte del
 * proceso), el FragmentManager crea su vista en onStart y
 * necesita encontrar R.id.mainframe ya en la jerarquía. Al
 * componer, AndroidView adopta ese mismo contenedor.
 */
class WifiScannerActivity : AppCompatActivity() {

    @JvmField
    var f: WifiScannerFragment? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = getSharedPreferences("THEME", 0)
            .getBoolean("isDark", true)
        setTheme(if (dark) R.style.DarkTheme else R.style.AppTheme)

        val fragmentContainer = FragmentContainerView(this).apply {
            id = R.id.mainframe
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }
        val root = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            addView(fragmentContainer)
        }
        setContentView(root)
        // La pantalla Red ya incluye su cabecera (logo + título); ocultar la
        // ActionBar del tema para no duplicarla.
        supportActionBar?.hide()

        val composeView = ComposeView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setContent {
                CSploitTheme(dark = dark) {
                    AndroidView(
                        factory = {
                            (fragmentContainer.parent as? ViewGroup)
                                ?.removeView(fragmentContainer)
                            fragmentContainer
                        },
                        modifier = Modifier.fillMaxSize()
                    )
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
