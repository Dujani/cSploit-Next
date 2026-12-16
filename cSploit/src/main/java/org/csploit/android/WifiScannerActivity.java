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

import android.annotation.SuppressLint;

import android.content.SharedPreferences;
import android.os.Bundle;
import androidx.appcompat.app.AppCompatActivity;

public class WifiScannerActivity extends AppCompatActivity {

  WifiScannerFragment f;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
    if (themePrefs.getBoolean("isDark", true))
      setTheme(R.style.DarkTheme);
    else
      setTheme(R.style.AppTheme);
    setContentView(R.layout.main);
    // La pantalla Red ya incluye su cabecera (logo + título); ocultar la
    // ActionBar del tema para no duplicarla.
    if (getSupportActionBar() != null)
      getSupportActionBar().hide();
    if (findViewById(R.id.mainframe) != null) {
      if (savedInstanceState != null) {
        return;
      }
      f = new WifiScannerFragment();
      getSupportFragmentManager().beginTransaction()
              .add(R.id.mainframe, f).commit();
    }
  }

  @SuppressLint("MissingSuperCall") // el fragmento decide; super cerraría la actividad
  public void onBackPressed() {
    if (f != null)
      f.onBackPressed();
    else
      finish();
  }
}