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
package org.csploit.android;

import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.os.LocaleListCompat;
import androidx.multidex.MultiDex;
import android.preference.PreferenceManager;

import org.csploit.android.core.AppLog;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.plugins.ExploitFinder;
import org.csploit.android.plugins.Inspector;
import org.csploit.android.plugins.LoginCracker;
import org.csploit.android.plugins.PacketForger;
import org.csploit.android.plugins.PortScanner;
import org.csploit.android.plugins.RouterPwn;
import org.csploit.android.plugins.Sessions;
import org.csploit.android.plugins.Traceroute;
import org.csploit.android.plugins.mitm.MITM;
import org.csploit.android.services.Services;

import java.net.NoRouteToHostException;



// Sin ACRA: se retiro el sender HTTP con credenciales fijas y no se
// inicializa ningun reporte remoto de crashes. La dependencia se conserva
// en build.gradle (otro frente) pero no se usa en tiempo de ejecucion.
public class CSploitApplication extends Application {

  @Override
  public void onCreate() {
    // Registro persistente primero: arranque con hora y handler
    // de crashes antes que cualquier otro subsistema.
    try { AppLog.init(this); } catch (Throwable ignored) {}

    SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
    Boolean isDark = themePrefs.getBoolean("isDark", true);
    if (isDark)
      setTheme(R.style.DarkTheme);
    else
      setTheme(R.style.AppTheme);

    super.onCreate();

    // Idioma de la app elegido en Ajustes (selector real con los
    // locales existentes): se aplica antes de crear actividades.
    // Vacio = idioma del sistema.
    try {
      String localeTag = PreferenceManager
              .getDefaultSharedPreferences(this)
              .getString(SettingsUiActivity.PREF_APP_LOCALE, "");
      if (localeTag != null && !localeTag.isEmpty())
        AppCompatDelegate.setApplicationLocales(
                LocaleListCompat.forLanguageTags(localeTag));
    } catch (Exception e) {
      // Sin idioma guardado usable: se sigue con el del sistema.
    }

    try { Services.init(this); } catch (Throwable ignored) {}

    // Proveedor de privilegios (Root/Shizuku): listeners del binder
    // de Shizuku listos antes de cualquier pantalla.
    try { PrivilegeProvider.init(this); } catch (Throwable ignored) {}

    // initialize the system
    try {
      System.init(this);
    } catch (Throwable e) {
      AppLog.error("System.init falló en el arranque", e);
      if (!(e instanceof NoRouteToHostException) && e instanceof Exception)
        System.errorLogging((Exception) e);
    }


    // load system modules even if the initialization failed
    try { System.registerPlugin(new RouterPwn()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new Traceroute()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new PortScanner()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new Inspector()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new ExploitFinder()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new LoginCracker()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new Sessions()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new MITM()); } catch (Throwable ignored) {}
    try { System.registerPlugin(new PacketForger()); } catch (Throwable ignored) {}
  }

  @Override
  protected void attachBaseContext(Context base) {
    super.attachBaseContext(base);
    MultiDex.install(this);
  }
}
