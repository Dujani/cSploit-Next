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
package org.csploit.android.wifi;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.annotation.SuppressLint;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiManager;
import android.os.Build;

import androidx.core.content.ContextCompat;

import java.util.Collections;
import java.util.Comparator;
import java.util.List;

public class NetworkManager
{
  private static boolean granted(Context context, String permission){
    return ContextCompat.checkSelfPermission(context, permission)
        == PackageManager.PERMISSION_GRANTED;
  }

  /**
   * Permiso válido para escanear WiFi según la versión:
   * Android 13+ NEARBY_WIFI_DEVICES (o ubicación precisa heredada),
   * Android 10-12 ubicación precisa, antes precisa o aproximada.
   */
  public static boolean hasWifiScanPermission(Context context){
    if(context == null)
      return false;
    if(Build.VERSION.SDK_INT >= 33)
      return granted(context, Manifest.permission.NEARBY_WIFI_DEVICES)
          || granted(context, Manifest.permission.ACCESS_FINE_LOCATION);
    if(Build.VERSION.SDK_INT >= 29)
      return granted(context, Manifest.permission.ACCESS_FINE_LOCATION);
    return granted(context, Manifest.permission.ACCESS_FINE_LOCATION)
        || granted(context, Manifest.permission.ACCESS_COARSE_LOCATION);
  }

  /** Permiso a solicitar para escanear en esta versión de Android. */
  public static String wifiScanPermission(){
    return Build.VERSION.SDK_INT >= 33
        ? Manifest.permission.NEARBY_WIFI_DEVICES
        : Manifest.permission.ACCESS_FINE_LOCATION;
  }

  /**
   * Redes configuradas con el permiso WiFi concedido; sin permiso devuelve
   * lista vacía en vez de lanzar SecurityException. Desde Android 10 el
   * sistema solo devuelve las redes creadas por la propia app.
   */
  @SuppressLint("MissingPermission") // permiso comprobado en hasWifiScanPermission
  public static List<WifiConfiguration> configuredNetworks(Context context, WifiManager wifiManager){
    if(context == null || wifiManager == null || !hasWifiScanPermission(context)){
      return Collections.emptyList();
    }
    List<WifiConfiguration> configurations = wifiManager.getConfiguredNetworks();
    return configurations != null ? configurations : Collections.<WifiConfiguration>emptyList();
  }

  /**
   * Espera antes del reintento automatico numero {@code attempt}
   * (0-based) cuando Android rechaza un escaneo por su limite por
   * uid: 15 s, 30 s y despues 60 s. Es solo el espaciado del
   * reintento en segundo plano; la app sigue usable con los
   * resultados cacheados y el usuario puede pedir otro escaneo en
   * cualquier momento, sin limite propio.
   */
  public static long scanRetryDelayMillis(int attempt) {
    if (attempt <= 0)
      return 15000L;
    if (attempt == 1)
      return 30000L;
    return 60000L;
  }

  /** Resultados de escaneo con la misma comprobación de permiso. */
  @SuppressLint("MissingPermission") // permiso comprobado en hasWifiScanPermission
  public static List<ScanResult> scanResults(Context context, WifiManager wifiManager){
    if(context == null || wifiManager == null || !hasWifiScanPermission(context)){
      return Collections.emptyList();
    }
    List<ScanResult> results = wifiManager.getScanResults();
    return results != null ? results : Collections.<ScanResult>emptyList();
  }

  public static int getMaxPriority(Context context, WifiManager wifiManager){
    List<WifiConfiguration> configurations = configuredNetworks(context, wifiManager);
    int pri = 0;
    for(WifiConfiguration config : configurations){
      if(config.priority > pri){
        pri = config.priority;
      }
    }
    return pri;
  }

  public static void sortByPriority(List<WifiConfiguration> configurations){
    java.util.Collections.sort(configurations,
      new Comparator<WifiConfiguration>(){
        public int compare(WifiConfiguration object1, WifiConfiguration object2){
          return object1.priority - object2.priority;
        }
      }
    );
  }

  public static int shiftPriorityAndSave(Context context, final WifiManager wifiMgr){
    final List<WifiConfiguration> configurations = configuredNetworks(context, wifiMgr);
    sortByPriority(configurations);
    final int size = configurations.size();
    for(int i = 0; i < size; i++){
      final WifiConfiguration config = configurations.get(i);
      config.priority = i;
      wifiMgr.updateNetwork(config);
    }
    wifiMgr.saveConfiguration();
    return size;
  }

  public static WifiConfiguration getWifiConfiguration(Context context, WifiManager wifiMgr, WifiConfiguration configToFind){
    return getWifiConfiguration(context, wifiMgr, configToFind.SSID, configToFind.BSSID);
  }

  public static WifiConfiguration getWifiConfiguration(Context context, WifiManager wifiMgr, ScanResult result) {
    return getWifiConfiguration(context, wifiMgr, result.SSID, null);
  }

  /**
   * retrieve a stored wifi configuration that matches arguments
   * @param wifiMgr a WiFiManager instance
   * @param ssid the network SSID to search
   * @param bssid an optional BSSID, it can be null
   * @return the found WifiConfiguration on success, null otherwise
   */
  public static WifiConfiguration getWifiConfiguration(Context context, WifiManager wifiMgr, String ssid, String bssid) {
    if(wifiMgr == null || ssid == null || ssid.isEmpty()) {
      return null;
    }

    List<WifiConfiguration> configurations = configuredNetworks(context, wifiMgr);

    for(WifiConfiguration config : configurations) {
      if(ssid.equals(config.SSID) && ( bssid == null || config.BSSID == null || bssid.equals(config.BSSID))) {
        return config;
      }
    }
    return null;
  }
}
