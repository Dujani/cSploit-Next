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

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.preference.PreferenceManager
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.multidex.MultiDex
import org.csploit.android.core.AppLog
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.plugins.ExploitFinder
import org.csploit.android.plugins.Inspector
import org.csploit.android.plugins.LoginCracker
import org.csploit.android.plugins.PacketForger
import org.csploit.android.plugins.PortScanner
import org.csploit.android.plugins.RouterPwn
import org.csploit.android.plugins.Sessions
import org.csploit.android.plugins.Traceroute
import org.csploit.android.plugins.mitm.MITM
import org.csploit.android.services.Services
import java.net.NoRouteToHostException

// Sin ACRA: se retiro el sender HTTP con credenciales fijas y no se
// inicializa ningun reporte remoto de crashes. La dependencia se conserva
// en build.gradle (otro frente) pero no se usa en tiempo de ejecucion.
class CSploitApplication : Application() {

    override fun onCreate() {
        // Registro persistente primero: arranque con hora y handler
        // de crashes antes que cualquier otro subsistema.
        try {
            AppLog.init(this)
        } catch (ignored: Throwable) {
        }

        val themePrefs: SharedPreferences = getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)

        super.onCreate()

        // Idioma de la app elegido en Ajustes (selector real con los
        // locales existentes): se aplica antes de crear actividades.
        // Vacio = idioma del sistema.
        try {
            val localeTag: String? = PreferenceManager
                .getDefaultSharedPreferences(this)
                .getString(SettingsUiActivity.PREF_APP_LOCALE, "")
            if (localeTag != null && localeTag.isNotEmpty())
                AppCompatDelegate.setApplicationLocales(
                    LocaleListCompat.forLanguageTags(localeTag)
                )
        } catch (e: Exception) {
            // Sin idioma guardado usable: se sigue con el del sistema.
        }

        try {
            Services.init(this)
        } catch (ignored: Throwable) {
        }

        // Proveedor de privilegios (Root/Shizuku): listeners del binder
        // de Shizuku listos antes de cualquier pantalla.
        try {
            PrivilegeProvider.init(this)
        } catch (ignored: Throwable) {
        }

        // initialize the system
        try {
            System.init(this)
        } catch (e: Throwable) {
            AppLog.error("System.init falló en el arranque", e)
            if (e !is NoRouteToHostException && e is Exception)
                System.errorLogging(e)
        }

        // load system modules even if the initialization failed
        try {
            System.registerPlugin(RouterPwn())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(Traceroute())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(PortScanner())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(Inspector())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(ExploitFinder())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(LoginCracker())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(Sessions())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(MITM())
        } catch (ignored: Throwable) {
        }
        try {
            System.registerPlugin(PacketForger())
        } catch (ignored: Throwable) {
        }
    }

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(base)
        MultiDex.install(this)
    }
}
