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

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.ui.platform.ComposeView
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.FragmentHost
import org.csploit.android.ui.compose.fragmentHostRoot

class MainActivity : AppCompatActivity() {

    @JvmField
    var f: MainFragment? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Tema antes de super: AppCompat y sus diálogos exigen tema
        // AppCompat/Material aplicado desde el inicio.
        val earlyThemePrefs: SharedPreferences = getSharedPreferences("THEME", 0)
        setTheme(
            if (earlyThemePrefs.getBoolean("isDark", true))
                R.style.DarkTheme else R.style.AppTheme
        )
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mChannel = NotificationChannel(
                getString(R.string.csploitChannelId),
                getString(R.string.cSploitChannelDescription),
                NotificationManager.IMPORTANCE_DEFAULT
            )
            val mNotificationManager =
                getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager?
            if (mNotificationManager != null) {
                mNotificationManager.createNotificationChannel(mChannel)
                // Canal de descargas silencioso: progreso sin pitido
                // ni aviso emergente en cada porcentaje.
                val updates = NotificationChannel(
                    "csploit_updates_silent", "Descargas cSploit",
                    NotificationManager.IMPORTANCE_LOW
                )
                updates.setSound(null, null)
                updates.enableVibration(false)
                mNotificationManager.createNotificationChannel(updates)
            }
        }
        val themePrefs: SharedPreferences = getSharedPreferences("THEME", 0)
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        // Compose puro: setContent con el tema diseño 03; el
        // fragmento (cuya vista ya es Compose) se aloja en el
        // contenedor síncrono de FragmentHost para que la
        // restauración tras muerte del proceso encuentre su id.
        val dark = themePrefs.getBoolean("isDark", true)
        val (root, fragmentContainer) =
            fragmentHostRoot(this, R.id.mainframe)
        setContentView(root)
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
            .findFragmentById(R.id.mainframe) as? MainFragment
        if (savedInstanceState == null && f == null) {
            f = MainFragment()
            supportFragmentManager.beginTransaction()
                .add(R.id.mainframe, f!!).commit()
        }
        verifyPerms()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        // MainFragment consume el extra en onResume y arranca el
        // escaneo de red con su panel.
        setIntent(intent)
    }

    fun verifyPerms() {
        // El permiso WiFi (NEARBY_WIFI_DEVICES en Android 13+ o ubicación
        // precisa antes) se pide en la pantalla Red, con explicación.
        // Al arrancar solo se piden notificaciones, y denegarlas no cierra
        // la app: la app funciona sin ellas.
        val wanted: MutableList<String> = ArrayList()
        if (Build.VERSION.SDK_INT >= 33
            && ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            )
            != PackageManager.PERMISSION_GRANTED
        ) {
            wanted.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (Build.VERSION.SDK_INT <= 28
            && ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.WRITE_EXTERNAL_STORAGE
            )
            != PackageManager.PERMISSION_GRANTED
        ) {
            wanted.add(Manifest.permission.WRITE_EXTERNAL_STORAGE)
        }
        if (wanted.isNotEmpty()) {
            try {
                ActivityCompat.requestPermissions(
                    this,
                    wanted.toTypedArray(),
                    MY_PERMISSIONS_WANTED
                )
            } catch (ignored: Throwable) {
                // Sin permiso de notificaciones la app funciona igual.
            }
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        when (requestCode) {
            MY_PERMISSIONS_WANTED -> {
                // Revisar todos los resultados, no solo el primero, y no
                // cerrar nunca la app por un permiso denegado.
                var allGranted = grantResults.isNotEmpty()
                for (result in grantResults) {
                    if (result != PackageManager.PERMISSION_GRANTED)
                        allGranted = false
                }
                if (!allGranted && grantResults.isNotEmpty()) {
                    Toast.makeText(
                        this, R.string.notifications_denied,
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
        }
    }

    companion object {
        /** Botón central: abrir Dispositivos escaneando la red. */
        @JvmField
        val EXTRA_START_NETWORK_SCAN: String =
            BuildConfig.APPLICATION_ID + ".extra.START_NETWORK_SCAN"

        const val MY_PERMISSIONS_WANTED: Int = 1
    }
}
