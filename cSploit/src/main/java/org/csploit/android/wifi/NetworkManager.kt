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
package org.csploit.android.wifi

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiConfiguration
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import java.util.Collections

class NetworkManager {

    companion object {

        private fun granted(context: Context, permission: String): Boolean {
            return ContextCompat.checkSelfPermission(context, permission) ==
                PackageManager.PERMISSION_GRANTED
        }

        /**
         * Permiso válido para escanear WiFi según la versión:
         * Android 13+ NEARBY_WIFI_DEVICES (o ubicación precisa heredada),
         * Android 10-12 ubicación precisa, antes precisa o aproximada.
         */
        @JvmStatic
        fun hasWifiScanPermission(context: Context?): Boolean {
            if (context == null)
                return false
            if (Build.VERSION.SDK_INT >= 33)
                return granted(context, Manifest.permission.NEARBY_WIFI_DEVICES) ||
                    granted(context, Manifest.permission.ACCESS_FINE_LOCATION)
            if (Build.VERSION.SDK_INT >= 29)
                return granted(context, Manifest.permission.ACCESS_FINE_LOCATION)
            return granted(context, Manifest.permission.ACCESS_FINE_LOCATION) ||
                granted(context, Manifest.permission.ACCESS_COARSE_LOCATION)
        }

        /** Permiso a solicitar para escanear en esta versión de Android. */
        @JvmStatic
        fun wifiScanPermission(): String {
            return if (Build.VERSION.SDK_INT >= 33)
                Manifest.permission.NEARBY_WIFI_DEVICES
            else
                Manifest.permission.ACCESS_FINE_LOCATION
        }

        /**
         * Redes configuradas con el permiso WiFi concedido; sin permiso devuelve
         * lista vacía en vez de lanzar SecurityException. Desde Android 10 el
         * sistema solo devuelve las redes creadas por la propia app.
         */
        @SuppressLint("MissingPermission") // permiso comprobado en hasWifiScanPermission
        @JvmStatic
        fun configuredNetworks(context: Context?, wifiManager: WifiManager?): List<WifiConfiguration> {
            if (context == null || wifiManager == null || !hasWifiScanPermission(context)) {
                return Collections.emptyList()
            }
            val configurations: List<WifiConfiguration>? = wifiManager.configuredNetworks
            return configurations ?: Collections.emptyList()
        }

        /**
         * Espera antes del reintento automatico numero `attempt`
         * (0-based) cuando Android rechaza un escaneo por su limite por
         * uid: 15 s, 30 s y despues 60 s. Es solo el espaciado del
         * reintento en segundo plano; la app sigue usable con los
         * resultados cacheados y el usuario puede pedir otro escaneo en
         * cualquier momento, sin limite propio.
         */
        @JvmStatic
        fun scanRetryDelayMillis(attempt: Int): Long {
            if (attempt <= 0)
                return 15000L
            if (attempt == 1)
                return 30000L
            return 60000L
        }

        /** Resultados de escaneo con la misma comprobación de permiso. */
        @SuppressLint("MissingPermission") // permiso comprobado en hasWifiScanPermission
        @JvmStatic
        fun scanResults(context: Context?, wifiManager: WifiManager?): List<ScanResult> {
            if (context == null || wifiManager == null || !hasWifiScanPermission(context)) {
                return Collections.emptyList()
            }
            val results: List<ScanResult>? = wifiManager.scanResults
            return results ?: Collections.emptyList()
        }

        @JvmStatic
        fun getMaxPriority(context: Context?, wifiManager: WifiManager?): Int {
            val configurations: List<WifiConfiguration> = configuredNetworks(context, wifiManager)
            var pri: Int = 0
            for (config in configurations) {
                if (config.priority > pri) {
                    pri = config.priority
                }
            }
            return pri
        }

        @JvmStatic
        fun sortByPriority(configurations: List<WifiConfiguration>) {
            @Suppress("UNCHECKED_CAST")
            Collections.sort(
                configurations as MutableList<WifiConfiguration>,
                Comparator { object1: WifiConfiguration, object2: WifiConfiguration ->
                    object1.priority - object2.priority
                }
            )
        }

        @JvmStatic
        fun shiftPriorityAndSave(context: Context?, wifiMgr: WifiManager): Int {
            val configurations: List<WifiConfiguration> = configuredNetworks(context, wifiMgr)
            sortByPriority(configurations)
            val size: Int = configurations.size
            for (i in 0 until size) {
                val config: WifiConfiguration = configurations[i]
                config.priority = i
                wifiMgr.updateNetwork(config)
            }
            wifiMgr.saveConfiguration()
            return size
        }

        @JvmStatic
        fun getWifiConfiguration(
            context: Context?,
            wifiMgr: WifiManager,
            configToFind: WifiConfiguration
        ): WifiConfiguration? {
            return getWifiConfiguration(context, wifiMgr, configToFind.SSID, configToFind.BSSID)
        }

        @JvmStatic
        fun getWifiConfiguration(
            context: Context?,
            wifiMgr: WifiManager,
            result: ScanResult
        ): WifiConfiguration? {
            return getWifiConfiguration(context, wifiMgr, result.SSID, null)
        }

        /**
         * retrieve a stored wifi configuration that matches arguments
         * @param wifiMgr a WiFiManager instance
         * @param ssid the network SSID to search
         * @param bssid an optional BSSID, it can be null
         * @return the found WifiConfiguration on success, null otherwise
         */
        @JvmStatic
        fun getWifiConfiguration(
            context: Context?,
            wifiMgr: WifiManager?,
            ssid: String?,
            bssid: String?
        ): WifiConfiguration? {
            if (wifiMgr == null || ssid == null || ssid.isEmpty()) {
                return null
            }

            val configurations: List<WifiConfiguration> = configuredNetworks(context, wifiMgr)

            for (config in configurations) {
                if (ssid.equals(config.SSID) &&
                    (bssid == null || config.BSSID == null || bssid.equals(config.BSSID))
                ) {
                    return config
                }
            }
            return null
        }
    }
}
