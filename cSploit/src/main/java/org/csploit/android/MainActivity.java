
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

import android.Manifest;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.appcompat.app.AppCompatActivity;
import android.widget.Toast;

public class MainActivity extends AppCompatActivity {

  /** Botón central: abrir Dispositivos escaneando la red. */
  public static final String EXTRA_START_NETWORK_SCAN =
          BuildConfig.APPLICATION_ID + ".extra.START_NETWORK_SCAN";

  MainFragment f;
  final static int MY_PERMISSIONS_WANTED = 1;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    // Tema antes de super: AppCompat y sus diálogos exigen tema
    // AppCompat/Material aplicado desde el inicio.
    SharedPreferences earlyThemePrefs = getSharedPreferences("THEME", 0);
    setTheme(earlyThemePrefs.getBoolean("isDark", true)
            ? R.style.DarkTheme : R.style.AppTheme);
    super.onCreate(savedInstanceState);
    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
      NotificationChannel mChannel = new NotificationChannel(getString(R.string.csploitChannelId),
              getString(R.string.cSploitChannelDescription), NotificationManager.IMPORTANCE_DEFAULT);
      NotificationManager mNotificationManager =
              (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
      if (mNotificationManager != null) {
          mNotificationManager.createNotificationChannel(mChannel);
          // Canal de descargas silencioso: progreso sin pitido
          // ni aviso emergente en cada porcentaje.
          NotificationChannel updates = new NotificationChannel(
                  "csploit_updates_silent", "Descargas cSploit",
                  NotificationManager.IMPORTANCE_LOW);
          updates.setSound(null, null);
          updates.enableVibration(false);
          mNotificationManager.createNotificationChannel(updates);
      }
    }
    SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
    if (themePrefs.getBoolean("isDark", true))
      setTheme(R.style.DarkTheme);
    else
      setTheme(R.style.AppTheme);
    setContentView(R.layout.main);
    if (findViewById(R.id.mainframe) != null) {
      if (savedInstanceState != null) {
        return;
      }
      f = new MainFragment();
      getSupportFragmentManager().beginTransaction()
              .add(R.id.mainframe, f).commit();
    }
    verifyPerms();
  }

  @Override
  protected void onNewIntent(Intent intent) {
    super.onNewIntent(intent);
    // MainFragment consume el extra en onResume y arranca el
    // escaneo de red con su panel.
    setIntent(intent);
  }

  public void verifyPerms() {
        // El permiso WiFi (NEARBY_WIFI_DEVICES en Android 13+ o ubicación
        // precisa antes) se pide en la pantalla Red, con explicación.
        // Al arrancar solo se piden notificaciones, y denegarlas no cierra
        // la app: la app funciona sin ellas.
        java.util.List<String> wanted = new java.util.ArrayList<>();
        if (Build.VERSION.SDK_INT >= 33
                && ContextCompat.checkSelfPermission(this,
                        Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
            wanted.add(Manifest.permission.POST_NOTIFICATIONS);
        }
        if (Build.VERSION.SDK_INT <= 28
                && ContextCompat.checkSelfPermission(this,
                        Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    != PackageManager.PERMISSION_GRANTED) {
            wanted.add(Manifest.permission.WRITE_EXTERNAL_STORAGE);
        }
        if (!wanted.isEmpty()) {
            try {
                ActivityCompat.requestPermissions(this,
                        wanted.toArray(new String[0]),
                        MY_PERMISSIONS_WANTED);
            } catch (Throwable ignored) {
                // Sin permiso de notificaciones la app funciona igual.
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode,
                                           String permissions[], int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        switch (requestCode) {
            case MY_PERMISSIONS_WANTED: {
                // Revisar todos los resultados, no solo el primero, y no
                // cerrar nunca la app por un permiso denegado.
                boolean allGranted = grantResults.length > 0;
                for (int result : grantResults) {
                    if (result != PackageManager.PERMISSION_GRANTED)
                        allGranted = false;
                }
                if (!allGranted && grantResults.length > 0) {
                    Toast.makeText(this, R.string.notifications_denied,
                            Toast.LENGTH_LONG).show();
                }
            }
        }
    }
}