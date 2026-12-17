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
import android.app.ProgressDialog
import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.MacAddress
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.SupplicantState
import android.net.wifi.WifiConfiguration
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import androidx.fragment.app.ListFragment
import androidx.core.content.ContextCompat
import androidx.core.view.MenuItemCompat
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import android.text.ClipboardManager
import android.text.Editable
import android.text.Html
import android.text.SpannableString
import android.text.TextWatcher
import android.text.style.RelativeSizeSpan
import android.text.style.StyleSpan
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.ImageView
import android.widget.ListView
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast

import org.csploit.android.core.ManagedReceiver
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.net.DeviceState
import org.csploit.android.net.Network
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.gui.dialogs.InputDialog
import org.csploit.android.gui.dialogs.InputDialog.InputDialogListener
import org.csploit.android.gui.dialogs.WifiCrackDialog
import org.csploit.android.services.NetworkRadar
import org.csploit.android.services.Services
import org.csploit.android.gui.dialogs.WifiCrackDialog.WifiCrackDialogListener
import org.csploit.android.wifi.Keygen
import org.csploit.android.wifi.NetworkManager
import org.csploit.android.wifi.WirelessMatcher

import java.net.InetAddress
import java.util.ArrayList
import java.util.Collections
import java.util.Comparator
import java.util.Locale

import android.net.wifi.WifiManager.EXTRA_RESULTS_UPDATED
import android.net.wifi.WifiManager.EXTRA_NEW_STATE
import android.net.wifi.WifiManager.SCAN_RESULTS_AVAILABLE_ACTION
import android.net.wifi.WifiManager.SUPPLICANT_STATE_CHANGED_ACTION

@Suppress("DEPRECATION")
open class WifiScannerFragment : ListFragment() {

    private var mWifiManager: WifiManager? = null
    private var mWifiMatcher: WirelessMatcher? = null
    private var mStatusText: TextView? = null
    private var mScanReceiver: ScanReceiver? = null
    private var mConnectionReceiver: ConnectionReceiver? = null
    private var mAdapter: ScanAdapter? = null
    private var mConnected: Boolean = false
    private var mScanning: Boolean = false
    private var mMenu: Menu? = null
    private var mCurrentAp: ScanResult? = null
    private var mKeyList: MutableList<String>? = null
    private var mCurrentKey: String? = null
    private var mCurrentNetworkId: Int = -1
    private var mClipboard: ClipboardManager? = null
    private var mPreviousConfig: WifiConfiguration? = null

    // Permiso/escaneo/conexión modernos
    private var mEmptyState: View? = null
    private var mEmptyTitle: TextView? = null
    private var mEmptyMessage: TextView? = null
    private var mEmptyButton: TextView? = null
    private var mEmptyAction: Int = EMPTY_NONE
    private var mBlockedCause: Int = EMPTY_NONE
    private val mHandler: Handler = Handler(Looper.getMainLooper())
    private var mScanTimeout: Runnable? = null
    // Reintento automatico espaciado cuando Android limita los
    // escaneos: la pantalla sigue usable con la cache de
    // WifiManager y sin mensaje bloqueante. Sin limite propio: un
    // toque del usuario siempre intenta escanear al momento.
    private var mScanRetry: Runnable? = null
    private var mScanAttempt: Int = 0
    private var mScanGeneration: Int = 0
    private var mAwaitingScanResults: Boolean = false
    private var mScanRetryPending: Boolean = false
    private var mScanAttemptStartedElapsed: Long = 0L
    private var mNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var mModernConnecting: Boolean = false

    // Pantalla RED (diseño de la imagen de referencia)
    private var mFilterMode: Int = FILTER_ALL
    private var mSearchQuery: String = ""
    private var mCurrentSsid: String? = null
    private var mCurrentBssid: String? = null
    private var mCurrentSsidText: TextView? = null
    private var mCurrentWifiDetailText: TextView? = null
    private var mCurrentConnectedChip: TextView? = null
    private var mLocalIpValue: TextView? = null
    private var mSubnetValue: TextView? = null
    private var mGatewayValue: TextView? = null
    private var mMaskValue: TextView? = null
    private var mDevicesCountText: TextView? = null
    private var mFoundCountText: TextView? = null
    private var mSignalValue: TextView? = null
    private var mSecurityValue: TextView? = null
    private var mBandValue: TextView? = null
    private var mChannelValue: TextView? = null
    private var mUpdatedText: TextView? = null
    private var mLastScanAtMs: Long = 0
    private var mSearchInput: EditText? = null
    private var mFilterChips: Array<TextView?>? = null
    private var mIsDark: Boolean = true

    // Panel de estado del descubrimiento de dispositivos (radar).
    private var mRedScanTitle: TextView? = null
    private var mRedScanSubtitle: TextView? = null
    private var mRedScanStopButton: TextView? = null
    private var mDiscoveryFailed: Boolean = false
    private val mDiscoveryReceiver: DiscoveryStateReceiver =
        DiscoveryStateReceiver()
    private val mDiscoveryHandler: Handler =
        Handler(Looper.getMainLooper())
    private var mDiscoveryTicker: Runnable? = null

    private fun onEnd() {
        if (Build.VERSION.SDK_INT >= 29)
            return // camino moderno: no se toca ninguna configuración guardada
        val configurations: List<WifiConfiguration> =
            NetworkManager.configuredNetworks(activity, mWifiManager)
        var restore = false

        if (configurations != null) {
            for (config in configurations) {
                mWifiManager!!.enableNetwork(config.networkId, false)
                restore = restore || (mPreviousConfig != null &&
                    mPreviousConfig!!.SSID.equals(config.SSID) &&
                    (mCurrentKey == null ||
                        !mCurrentKey!!.equals(mPreviousConfig!!.preSharedKey)))
            }
        }

        if (restore && !mConnected) {
            restorePreviousConfig()
        }
    }

    private fun restorePreviousConfig() {
        val config: WifiConfiguration? = NetworkManager.getWifiConfiguration(
            activity, mWifiManager!!, mPreviousConfig!!
        )

        if (config != null) {
            mWifiManager!!.removeNetwork(config.networkId)
        }

        if (mWifiManager!!.addNetwork(mPreviousConfig) != -1) {
            mWifiManager!!.saveConfiguration()
        }

        mPreviousConfig = null
    }

    open fun onSuccessfulConnection() {
        if (mCurrentAp == null)
            return
        if (mCurrentKey != null) {
            mStatusText!!.setText(
                Html.fromHtml(
                    getString(R.string.connected_to) + mCurrentAp!!.SSID +
                        getString(R.string.connected_to2) + mCurrentKey +
                        getString(R.string.connected_to3)
                )
            )
            Toast.makeText(
                requireActivity(), getString(R.string.wifi_key_copied),
                Toast.LENGTH_SHORT
            ).show()
            mClipboard!!.setText(mCurrentKey)
        } else
            mStatusText!!.setText(
                Html.fromHtml(
                    getString(R.string.connected_to) + mCurrentAp!!.SSID + "</b> !"
                )
            )

        mConnectionReceiver!!.unregister()
        mConnected = true

        onEnd()
        updateCurrentNetworkCard()
        if (mAdapter != null)
            mAdapter!!.notifyDataSetChanged()
    }

    open fun onFailedConnection() {
        if (mCurrentNetworkId != -1)
            mWifiManager!!.removeNetwork(mCurrentNetworkId)
        mCurrentNetworkId = -1

        if (mKeyList != null && !mKeyList!!.isEmpty()) {
            nextConnectionAttempt()
            return
        }

        if (mCurrentAp != null)
            mStatusText!!.setText(
                Html.fromHtml(
                    getString(R.string.connection_to) + mCurrentAp!!.SSID +
                        getString(R.string.connection_to2)
                )
            )
        if (activity != null && mCurrentAp != null)
            ErrorDialog(
                getString(R.string.wifi_connect_failed_title),
                getString(R.string.wifi_connect_unavailable, mCurrentAp!!.SSID),
                requireActivity()
            ).show()

        val configurations: List<WifiConfiguration> =
            NetworkManager.configuredNetworks(activity, mWifiManager)
        if (configurations != null) {
            for (config in configurations) {
                mWifiManager!!.enableNetwork(config.networkId, false)
            }
        }

        mConnectionReceiver!!.unregister()
        onEnd()
        updateCurrentNetworkCard()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs: SharedPreferences =
            requireActivity().getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark)
            requireActivity().setTheme(R.style.DarkTheme)
        else
            requireActivity().setTheme(R.style.AppTheme)
        setHasOptionsMenu(true)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        super.onCreateView(inflater, container, savedInstanceState)
        setHasOptionsMenu(true)
        return inflater.inflate(R.layout.wifi_scanner, container, false)
    }

    override fun onViewCreated(v: View, savedInstanceState: Bundle?) {
        val themePrefs: SharedPreferences =
            requireActivity().getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        mIsDark = isDark
        if (isDark) {
            requireActivity().setTheme(R.style.DarkTheme)
            v.setBackgroundColor(
                ContextCompat.getColor(
                    requireActivity(), R.color.background_window_dark
                )
            )
        } else {
            requireActivity().setTheme(R.style.AppTheme)
            v.setBackgroundColor(
                ContextCompat.getColor(
                    requireActivity(), R.color.background_window
                )
            )
        }
        mWifiManager = requireActivity().getSystemService(Context.WIFI_SERVICE)
            as WifiManager?
        mClipboard = requireActivity().getSystemService(Context.CLIPBOARD_SERVICE)
            as ClipboardManager?
        mWifiMatcher = WirelessMatcher(resources.openRawResource(R.raw.alice))
        mScanReceiver = ScanReceiver()
        mConnectionReceiver = ConnectionReceiver()
        mStatusText = v.findViewById<TextView>(R.id.scanStatusText)
        mCurrentSsidText = v.findViewById<TextView>(R.id.currentSsidText)
        mCurrentWifiDetailText =
            v.findViewById<TextView>(R.id.currentWifiDetailText)
        mCurrentConnectedChip =
            v.findViewById<TextView>(R.id.currentConnectedChip)
        mLocalIpValue = v.findViewById<TextView>(R.id.localIpValue)
        mSubnetValue = v.findViewById<TextView>(R.id.subnetValue)
        mGatewayValue = v.findViewById<TextView>(R.id.gatewayValue)
        mMaskValue = v.findViewById<TextView>(R.id.maskValue)
        mDevicesCountText = v.findViewById<TextView>(R.id.devicesCountText)
        mFoundCountText = v.findViewById<TextView>(R.id.foundCountText)
        mSignalValue = v.findViewById<TextView>(R.id.signalValue)
        mSecurityValue = v.findViewById<TextView>(R.id.securityValue)
        mBandValue = v.findViewById<TextView>(R.id.bandValue)
        mChannelValue = v.findViewById<TextView>(R.id.channelValue)
        mUpdatedText = v.findViewById<TextView>(R.id.updatedText)
        mSearchInput = v.findViewById<EditText>(R.id.searchInput)
        mEmptyState = v.findViewById(R.id.wifiEmptyState)
        mEmptyTitle = v.findViewById<TextView>(R.id.wifiEmptyTitle)
        mEmptyMessage = v.findViewById<TextView>(R.id.wifiEmptyMessage)
        mEmptyButton = v.findViewById<TextView>(R.id.wifiEmptyButton)
        mFilterChips = arrayOf<TextView?>(
            v.findViewById<TextView>(R.id.chipAll),
            v.findViewById<TextView>(R.id.chipOpen),
            v.findViewById<TextView>(R.id.chipSecure),
            v.findViewById<TextView>(R.id.chip5Ghz)
        )
        mAdapter = ScanAdapter()
        mKeyList = ArrayList()

        listView.adapter = mAdapter
        if (mEmptyState != null)
            listView.emptyView = mEmptyState
        setupNetworkUi(v)

        mStatusText!!.setText(getString(R.string.wifi_initializing))
        mScanReceiver!!.register(activity)

        updateCurrentNetworkCard()
        updateFoundCount()
        // Sin permiso/WiFi/ubicación, startWifiScan deja el estado vacío con
        // la causa y el botón para resolverlo; no lista vacía en silencio.
        startWifiScan()
    }

    override fun onResume() {
        super.onResume()
        if (activity != null)
            mDiscoveryReceiver.register(activity)
        updateDiscoveryPanel()
        if (mDiscoveryTicker == null) {
            mDiscoveryTicker = object : Runnable {
                override fun run() {
                    updateDiscoveryPanel()
                    mDiscoveryHandler.postDelayed(this, 1000L)
                }
            }
            mDiscoveryHandler.postDelayed(mDiscoveryTicker!!, 1000L)
        }
        val currentActivity = activity
        if (currentActivity is AppCompatActivity) {
            val bar: androidx.appcompat.app.ActionBar? =
                currentActivity.supportActionBar
            if (bar != null)
                bar.hide()
        }
        // Tarjeta de red actual siempre refrescada al volver a la pantalla.
        updateCurrentNetworkCard()
        // Cache real al volver: redes cercanas visibles ya, sin
        // esperar a un escaneo nuevo ni quedarse con datos viejos.
        showCachedScanResults()
        refreshEmptyState()
        // Si se resolvió el bloqueo (permiso/WiFi/ubicación) fuera de la app
        // o aun no hay resultados, escanear al volver.
        if (currentBlocker() == EMPTY_NONE && !mScanning
            && (mAdapter == null || !mAdapter!!.hasResults())
        ) {
            mBlockedCause = EMPTY_NONE
            startWifiScan()
        }
    }

    override fun onPause() {
        if (mDiscoveryTicker != null) {
            mDiscoveryHandler.removeCallbacks(mDiscoveryTicker!!)
            mDiscoveryTicker = null
        }
        mDiscoveryReceiver.unregister()
        super.onPause()
    }

    /**
     * Estado real del descubrimiento de dispositivos: activo solo
     * si el proceso radar corre; conteo solo de dispositivos
     * reales; Detener solo habilitado si hay algo que detener.
     */
    private fun updateDiscoveryPanel() {
        if (mRedScanTitle == null || activity == null)
            return
        val radar: NetworkRadar = Services.getNetworkRadar()
        val running: Boolean = radar.isRunning()
        val found: Int = DeviceState.countRealDevices(System.getTargets())
        if (mDiscoveryFailed && !running) {
            mRedScanTitle!!.setText(R.string.ui_scan_failed)
            mRedScanSubtitle!!.setText(
                R.string.net_discovery_start_failed
            )
        } else {
            mRedScanTitle!!.setText(
                if (running)
                    R.string.ui_discovery_on
                else
                    R.string.ui_discovery_off
            )
            mRedScanSubtitle!!.setText(
                getString(
                    R.string.ui_devices_found, found
                ) + (if (running) " \u00b7 " + getString(
                    R.string.ui_scan_monitor_continuous
                ) else "")
            )
        }
        if (mRedScanStopButton != null) {
            val canStop: Boolean = running || radar.isUserScanActive()
            // Siempre accionable: Detener si corre, Escanear si no
            // (antes quedaba deshabilitado y el apartado parecia muerto).
            mRedScanStopButton!!.setEnabled(true)
            mRedScanStopButton!!.setAlpha(1f)
            mRedScanStopButton!!.setText(
                if (canStop)
                    R.string.ui_stop_scan else R.string.ui_scan
            )
        }
    }

    /**
     * Detener desde Red: si hay sesión de escaneo del usuario se
     * cierra con resumen sin matar el descubrimiento de fondo que
     * ya corriera; sin sesión, detiene el descubrimiento activo.
     * No toca permisos ni la conexión WiFi.
     */
    private fun stopDiscoveryFromRed() {
        val radar: NetworkRadar = Services.getNetworkRadar()
        mDiscoveryFailed = false
        if (radar.isUserScanActive()) {
            val found: Int = DeviceState.countRealDevices(
                System.getTargets()
            )
            val elapsedMillis: Long = Math.max(
                0L,
                SystemClock.elapsedRealtime()
                    - radar.getUserScanStartElapsed()
            )
            ThreadHelper.getSharedExecutor().execute {
                val keepBackground: Boolean =
                    radar.endUserScan()
                if (activity == null)
                    return@execute
                requireActivity().runOnUiThread {
                    var summary: String = getString(
                        R.string.ui_devices_found, found
                    ) + " \u00b7 " + getString(
                        R.string.ui_elapsed,
                        formatElapsed(elapsedMillis / 1000L)
                    )
                    if (keepBackground)
                        summary += " \u00b7 " + getString(
                            R.string.ui_scan_background_kept
                        )
                    Toast.makeText(
                        requireActivity(), summary,
                        Toast.LENGTH_LONG
                    ).show()
                    updateDiscoveryPanel()
                    updateCurrentNetworkCard()
                }
            }
        } else if (radar.isRunning()) {
            val found: Int = DeviceState.countRealDevices(
                System.getTargets()
            )
            ThreadHelper.getSharedExecutor().execute {
                radar.cancelUserScan()
                radar.stop()
                if (activity == null)
                    return@execute
                requireActivity().runOnUiThread {
                    Toast.makeText(
                        requireActivity(),
                        getString(R.string.ui_discovery_off)
                            + " \u00b7 " + getString(
                            R.string.ui_devices_found,
                            found
                        ),
                        Toast.LENGTH_LONG
                    ).show()
                    updateDiscoveryPanel()
                    updateCurrentNetworkCard()
                }
            }
        }
        updateDiscoveryPanel()
    }

    /** Arranque/fallo/parada reales del radar para el panel de Red. */
    private inner class DiscoveryStateReceiver : ManagedReceiver() {
        private val mFilter: IntentFilter

        init {
            mFilter = IntentFilter()
            mFilter.addAction(NetworkRadar.NRDR_STARTED)
            mFilter.addAction(NetworkRadar.NRDR_START_FAILED)
            mFilter.addAction(NetworkRadar.NRDR_STOPPED)
        }

        override fun getFilter(): IntentFilter {
            return mFilter
        }

        override fun onReceive(context: Context?, intent: Intent?) {
            if (activity == null || intent == null)
                return
            requireActivity().runOnUiThread {
                if (NetworkRadar.NRDR_START_FAILED.equals(
                        intent.action
                    )
                )
                    mDiscoveryFailed = true
                else if (NetworkRadar.NRDR_STARTED.equals(
                        intent.action
                    )
                )
                    mDiscoveryFailed = false
                updateDiscoveryPanel()
            }
        }
    }

    /** Cableado de la pantalla RED: buscador, filtros, botones y navegación. */
    private fun setupNetworkUi(v: View) {
        // Botón central: escaneo de red automático en
        // Dispositivos con su panel; de paso se lanza también el
        // escaneo WiFi para que Redes cercanas se actualice.
        // Sin botón grande «Escanear redes» duplicado: el WiFi
        // queda en refresh y menú.
        val scanAction = Runnable {
            startWifiScan(true)
            val intent = Intent(
                requireActivity(),
                MainActivity::class.java
            )
            intent.addFlags(
                Intent.FLAG_ACTIVITY_CLEAR_TOP
                    or Intent.FLAG_ACTIVITY_SINGLE_TOP
            )
            intent.putExtra(
                MainActivity.EXTRA_START_NETWORK_SCAN, true
            )
            startActivity(intent)
        }

        BottomNav.setup(requireActivity(), v, BottomNav.NETWORK, scanAction)

        val scanNetworksButton: View? =
            v.findViewById(R.id.scanNetworksButton)
        if (scanNetworksButton != null)
            scanNetworksButton.setOnClickListener {
                startWifiScan(true)
            }
        val bellButton: View? = v.findViewById(
            R.id.btnNotificationsHeader
        )
        if (bellButton != null)
            bellButton.setOnClickListener {
                // Campana de la imagen: ajustes de
                // notificaciones reales de la app.
                try {
                    val intent = Intent(
                        Settings
                            .ACTION_APP_NOTIFICATION_SETTINGS
                    )
                    intent.putExtra(
                        Settings
                            .EXTRA_APP_PACKAGE,
                        requireActivity().packageName
                    )
                    startActivity(intent)
                } catch (e: Exception) {
                    val intent = Intent(
                        Settings
                            .ACTION_APPLICATION_DETAILS_SETTINGS
                    )
                    intent.data = Uri.parse(
                        "package:" + requireActivity()
                            .packageName
                    )
                    startActivity(intent)
                }
            }
        val refreshButton: View? = v.findViewById(R.id.refreshButton)
        if (refreshButton != null)
            refreshButton.setOnClickListener {
                startWifiScan(true)
            }

        mRedScanTitle = v.findViewById<TextView>(R.id.redScanTitle)
        mRedScanSubtitle = v.findViewById<TextView>(
            R.id.redScanSubtitle
        )
        mRedScanStopButton = v.findViewById<TextView>(
            R.id.redScanStopButton
        )
        if (mRedScanStopButton != null)
            mRedScanStopButton!!.setOnClickListener {
                val radar: NetworkRadar =
                    Services.getNetworkRadar()
                if (radar.isRunning()
                    || radar.isUserScanActive()
                )
                    stopDiscoveryFromRed()
                else
                    scanAction.run()
            }
        updateDiscoveryPanel()

        val devicesRow: View? = v.findViewById(R.id.devicesRow)
        if (devicesRow != null)
            devicesRow.setOnClickListener {
                val intent = Intent(requireActivity(), MainActivity::class.java)
                intent.addFlags(
                    Intent.FLAG_ACTIVITY_CLEAR_TOP
                        or Intent.FLAG_ACTIVITY_SINGLE_TOP
                )
                startActivity(intent)
            }

        if (mSearchInput != null)
            mSearchInput!!.addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(
                    s: CharSequence?, start: Int, count: Int, after: Int
                ) {
                }

                override fun onTextChanged(
                    s: CharSequence?, start: Int, before: Int, count: Int
                ) {
                }

                override fun afterTextChanged(s: Editable?) {
                    mSearchQuery = if (s == null) "" else
                        s.toString().trim().lowercase(Locale.ROOT)
                    refreshFilteredList()
                }
            })

        for (i in 0 until mFilterChips!!.size) {
            val mode = i
            if (mFilterChips!![i] != null)
                mFilterChips!![i]!!.setOnClickListener {
                    setFilterMode(mode)
                }
        }

        val filterButton: View? = v.findViewById(R.id.filterButton)
        if (filterButton != null)
            filterButton.setOnClickListener {
                // Alterna el filtro; al volver a «Todas» limpia también la búsqueda.
                val next = (mFilterMode + 1) % mFilterChips!!.size
                if (next == FILTER_ALL && mSearchInput != null
                    && mSearchInput!!.text.length > 0
                )
                    mSearchInput!!.setText("")
                setFilterMode(next)
            }

        if (mEmptyButton != null)
            mEmptyButton!!.setOnClickListener {
                onEmptyAction()
            }

        updateFilterChips()
    }

    private fun setFilterMode(mode: Int) {
        mFilterMode = mode
        updateFilterChips()
        refreshFilteredList()
    }

    private fun onSurfaceColor(): Int {
        return ContextCompat.getColor(
            requireActivity(),
            if (mIsDark) R.color.md_on_surface_dark
            else R.color.md_on_surface_light
        )
    }

    private fun secondaryColor(): Int {
        return ContextCompat.getColor(
            requireActivity(),
            if (mIsDark) R.color.md_secondary_dark
            else R.color.md_secondary_light
        )
    }

    private fun updateFilterChips() {
        if (mFilterChips == null || activity == null)
            return
        val chipLabels = intArrayOf(
            R.string.ui_filter_all,
            R.string.ui_filter_open, R.string.ui_filter_secure,
            R.string.ui_filter_5ghz
        )
        for (i in 0 until mFilterChips!!.size) {
            val chip: TextView? = mFilterChips!![i]
            if (chip == null)
                continue
            // Conteo real de cada filtro con la búsqueda activa:
            // lo que se vería al tocar ese chip.
            if (i < chipLabels.size)
                chip.setText(
                    getString(chipLabels[i]) + " "
                        + (if (mAdapter == null) 0
                    else mAdapter!!.countForFilter(i))
                )
            if (i == mFilterMode) {
                chip.setBackgroundResource(R.drawable.bg_chip_selected_ui)
                chip.setTextColor(
                    ContextCompat.getColor(
                        requireActivity(), R.color.md_on_primary_dark
                    )
                )
                chip.setTypeface(null, Typeface.BOLD)
            } else {
                chip.setBackgroundResource(R.drawable.bg_chip_ui)
                chip.setTextColor(onSurfaceColor())
                chip.setTypeface(null, Typeface.NORMAL)
            }
        }
    }

    private fun refreshFilteredList() {
        if (mAdapter != null) {
            mAdapter!!.applyFilter()
            mAdapter!!.notifyDataSetChanged()
        }
        updateFoundCount()
        refreshEmptyState()
        updateFilterChips()
    }

    private fun updateFoundCount() {
        if (mFoundCountText != null)
            mFoundCountText!!.setText(
                (if (mAdapter == null) 0 else mAdapter!!.getCount())
                    .toString()
            )
        if (mUpdatedText != null) {
            if (mLastScanAtMs <= 0) {
                mUpdatedText!!.setText("")
            } else {
                val seconds: Long = Math.max(
                    0L,
                    (java.lang.System.currentTimeMillis()
                        - mLastScanAtMs) / 1000L
                )
                mUpdatedText!!.setText(
                    if (seconds < 5)
                        "Actualizado ahora"
                    else if (seconds < 60)
                        "Actualizado hace " + seconds + " s"
                    else
                        "Actualizado hace "
                            + (seconds / 60) + " min"
                )
            }
        }
    }

    // ---- Permiso, estado vacío y escaneo honesto ----

    private fun hasWifiPermission(): Boolean {
        return activity != null
            && NetworkManager.hasWifiScanPermission(activity)
    }

    private fun locationServicesEnabled(): Boolean {
        if (activity == null)
            return false
        val lm: LocationManager? = requireActivity()
            .getSystemService(Context.LOCATION_SERVICE)
            as LocationManager?
        if (lm == null)
            return false
        if (Build.VERSION.SDK_INT >= 28)
            return lm.isLocationEnabled
        return lm.isProviderEnabled(LocationManager.GPS_PROVIDER)
            || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
    }

    /** Antes de Android 13 el escaneo exige servicios de ubicación activos. */
    private fun needsLocationServices(): Boolean {
        return Build.VERSION.SDK_INT < 33
    }

    private fun wifiEnabled(): Boolean {
        return mWifiManager != null && mWifiManager!!.isWifiEnabled
    }

    private fun currentBlocker(): Int {
        if (!hasWifiPermission())
            return EMPTY_PERMISSION
        if (!wifiEnabled())
            return EMPTY_WIFI_SETTINGS
        if (needsLocationServices() && !locationServicesEnabled())
            return EMPTY_LOCATION_SETTINGS
        return EMPTY_NONE
    }

    private fun refreshEmptyState() {
        if (activity == null || mEmptyState == null)
            return
        val blocker: Int = currentBlocker()
        val title: String
        val message: String
        val button: String?
        if (blocker == EMPTY_PERMISSION) {
            val asked: Boolean = requireActivity().getSharedPreferences("WIFI", 0)
                .getBoolean("perm_requested", false)
            val rationale: Boolean =
                ActivityCompat.shouldShowRequestPermissionRationale(
                    requireActivity(), NetworkManager.wifiScanPermission()
                )
            title = getString(R.string.wifi_perm_title)
            message = getString(
                if (Build.VERSION.SDK_INT >= 33)
                    R.string.wifi_perm_explanation_nearby
                else
                    R.string.wifi_perm_explanation_location
            )
            if (asked && !rationale) {
                mEmptyAction = EMPTY_APP_SETTINGS
                button = getString(R.string.wifi_open_settings)
            } else {
                mEmptyAction = EMPTY_PERMISSION
                button = getString(R.string.wifi_perm_grant)
            }
        } else if (blocker == EMPTY_WIFI_SETTINGS) {
            mEmptyAction = EMPTY_WIFI_SETTINGS
            title = getString(R.string.wifi_off_title)
            message = getString(R.string.wifi_off_message)
            button = getString(R.string.wifi_off_button)
        } else if (blocker == EMPTY_LOCATION_SETTINGS) {
            mEmptyAction = EMPTY_LOCATION_SETTINGS
            title = getString(R.string.wifi_location_off_title)
            message = getString(R.string.wifi_location_off_message)
            button = getString(R.string.wifi_location_off_button)
        } else if (mScanning) {
            mEmptyAction = EMPTY_NONE
            title = getString(R.string.ui_nearby_networks)
            message = getString(R.string.wifi_scanning_empty)
            button = null
        } else if (mAdapter != null && mAdapter!!.hasResults()) {
            mEmptyAction = EMPTY_CLEAR_FILTER
            title = getString(R.string.ui_nearby_networks)
            message = getString(R.string.wifi_empty_filtered)
            button = getString(R.string.wifi_empty_clear_filter)
        } else {
            mEmptyAction = EMPTY_RETRY
            title = getString(R.string.ui_nearby_networks)
            message = getString(R.string.wifi_empty_no_results)
            button = getString(R.string.wifi_scan_retry)
        }
        mEmptyTitle!!.setText(title)
        mEmptyMessage!!.setText(message)
        if (button == null) {
            mEmptyButton!!.setVisibility(View.GONE)
        } else {
            mEmptyButton!!.setVisibility(View.VISIBLE)
            mEmptyButton!!.setText(button)
        }
    }

    private fun onEmptyAction() {
        if (activity == null)
            return
        when (mEmptyAction) {
            EMPTY_PERMISSION ->
                requestWifiPermissionWithExplanation()
            EMPTY_APP_SETTINGS -> {
                val intent = Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", requireActivity().packageName, null)
                )
                startActivity(intent)
            }
            EMPTY_WIFI_SETTINGS ->
                if (Build.VERSION.SDK_INT >= 29)
                    startActivity(Intent(Settings.Panel.ACTION_WIFI))
                else
                    startActivity(Intent(Settings.ACTION_WIFI_SETTINGS))
            EMPTY_LOCATION_SETTINGS ->
                startActivity(
                    Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
                )
            EMPTY_CLEAR_FILTER -> {
                if (mSearchInput != null)
                    mSearchInput!!.setText("")
                setFilterMode(FILTER_ALL)
            }
            EMPTY_RETRY ->
                startWifiScan()
            else ->
                startWifiScan()
        }
    }

    private fun requestWifiPermissionWithExplanation() {
        if (activity == null)
            return
        AlertDialog.Builder(requireActivity())
            .setTitle(R.string.wifi_perm_title)
            .setMessage(
                if (Build.VERSION.SDK_INT >= 33)
                    R.string.wifi_perm_explanation_nearby
                else
                    R.string.wifi_perm_explanation_location
            )
            .setPositiveButton(
                R.string.wifi_perm_grant,
                object : DialogInterface.OnClickListener {
                    override fun onClick(
                        dialog: DialogInterface?, which: Int
                    ) {
                        requireActivity().getSharedPreferences("WIFI", 0)
                            .edit().putBoolean("perm_requested", true).apply()
                        requestPermissions(
                            arrayOf(NetworkManager.wifiScanPermission()),
                            REQ_WIFI_PERMISSION
                        )
                    }
                }
            )
            .setNegativeButton(R.string.cancel_dialog, null)
            .show()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(
            requestCode, permissions, grantResults
        )
        if (requestCode != REQ_WIFI_PERMISSION)
            return
        var granted: Boolean = grantResults.size > 0
        for (result in grantResults) {
            if (result !=
                android.content.pm.PackageManager.PERMISSION_GRANTED
            )
                granted = false
        }
        if (granted) {
            startWifiScan()
        } else {
            if (mStatusText != null)
                mStatusText!!.setText(getString(R.string.wifi_perm_denied))
            Toast.makeText(
                requireActivity(), R.string.wifi_perm_denied,
                Toast.LENGTH_LONG
            ).show()
            refreshEmptyState()
        }
    }

    private fun setScanningUi(scanning: Boolean) {
        if (mMenu != null) {
            val menuScan: MenuItem? = mMenu!!.findItem(R.id.scan)
            if (menuScan != null)
                MenuItemCompat.setActionView(
                    menuScan,
                    if (scanning && activity != null)
                        ProgressBar(requireActivity()) else null
                )
        }
    }

    private fun cancelScanCallbacks() {
        if (mScanTimeout != null) {
            mHandler.removeCallbacks(mScanTimeout!!)
            mScanTimeout = null
        }
        if (mScanRetry != null) {
            mHandler.removeCallbacks(mScanRetry!!)
            mScanRetry = null
        }
        mScanRetryPending = false
    }

    private fun finishScanUi() {
        mScanning = false
        mAwaitingScanResults = false
        cancelScanCallbacks()
        setScanningUi(false)
    }

    /**
     * Muestra ya los resultados cacheados de WifiManager (los del
     * ultimo escaneo, sea de esta app, del sistema o de shell) para
     * que la pantalla nunca quede bloqueada esperando ni vacia por
     * el limite de escaneos. Devuelve el timestamp mas reciente
     * (microsegundos desde el arranque) o 0 si no hay cache.
     */
    private fun showCachedScanResults(): Long {
        if (activity == null || mAdapter == null)
            return 0L
        val results: List<ScanResult> = NetworkManager.scanResults(
            activity, mWifiManager
        )
        var newest = 0L
        for (result in results) {
            if (result.timestamp > newest)
                newest = result.timestamp
        }
        if (newest > 0)
            mLastScanAtMs = java.lang.System.currentTimeMillis()
        mAdapter!!.reset()
        for (result in results)
            mAdapter!!.addResult(result)
        mAdapter!!.notifyDataSetChanged()
        updateCurrentNetworkCard()
        updateFoundCount()
        updateFilterChips()
        refreshEmptyState()
        return newest
    }

    /** Escaneo conseguido: cache al dia, sin reintentos pendientes. */
    private fun onScanSucceeded() {
        mScanAttempt = 0
        finishScanUi()
        if (mStatusText != null)
            mStatusText!!.setText(getString(R.string.wifi_scan_finished))
        refreshEmptyState()
    }

    /**
     * Android rechazo o no completo el escaneo (limite por uid u
     * otro fallo transitorio): se conserva la cache en pantalla y
     * se reintenta solo, espaciado, sin toast ni mensaje que
     * bloquee. Al agotar los reintentos se para en silencio con lo
     * ultimo conocido; el usuario puede volver a pedirlo cuando
     * quiera.
     */
    private fun scheduleScanRetry(generation: Int) {
        if (generation != mScanGeneration || activity == null)
            return
        mAwaitingScanResults = false
        if (mScanTimeout != null) {
            mHandler.removeCallbacks(mScanTimeout!!)
            mScanTimeout = null
        }
        showCachedScanResults()
        if (mScanAttempt >= MAX_SCAN_RETRIES) {
            finishScanUi()
            if (mStatusText != null)
                mStatusText!!.setText(
                    getString(
                        if (mAdapter != null && mAdapter!!.hasResults())
                            R.string.wifi_scan_finished
                        else
                            R.string.wifi_empty_no_results
                    )
                )
            refreshEmptyState()
            return
        }
        val delay: Long =
            NetworkManager.scanRetryDelayMillis(mScanAttempt++)
        mScanning = true
        mScanRetryPending = true
        setScanningUi(true)
        if (mStatusText != null)
            mStatusText!!.setText(getString(R.string.wifi_scanning))
        refreshEmptyState()
        mScanRetry = object : Runnable {
            override fun run() {
                mScanRetry = null
                mScanRetryPending = false
                if (generation == mScanGeneration && activity != null)
                    attemptWifiScan(generation)
            }
        }
        mHandler.postDelayed(mScanRetry!!, delay)
    }

    /**
     * Espera de resultados de un intento ya disparado. Si el aviso
     * no llega, se mira la cache: si trae resultados de este
     * intento se dan por buenos; si no, reintento espaciado.
     */
    private fun awaitScanResults(generation: Int) {
        mAwaitingScanResults = true
        if (mScanTimeout != null)
            mHandler.removeCallbacks(mScanTimeout!!)
        mScanTimeout = object : Runnable {
            override fun run() {
                mScanTimeout = null
                if (generation != mScanGeneration || !mScanning)
                    return
                val newest: Long = showCachedScanResults()
                if (newest >= mScanAttemptStartedElapsed * 1000L)
                    onScanSucceeded()
                else
                    scheduleScanRetry(generation)
            }
        }
        mHandler.postDelayed(mScanTimeout!!, 20000L)
    }

    /** Camino normal sin privilegios: WifiManager.startScan(). */
    private fun attemptWifiScanViaManager(generation: Int) {
        var started: Boolean
        try {
            started = mWifiManager != null && mWifiManager!!.startScan()
        } catch (e: SecurityException) {
            started = false
            System.errorLogging(e)
        }
        if (started)
            awaitScanResults(generation)
        else
            // Limite de Android u otro rechazo: cache + reintento
            // automatico espaciado, sin bloquear la app.
            scheduleScanRetry(generation)
    }

    /**
     * Un intento de escaneo: con root/Shizuku activo se dispara
     * desde shell (cmd wifi start-scan, fuera de la cuota de la
     * app) y los resultados se leen de la cache de WifiManager;
     * si no es viable, se cae al startScan normal.
     */
    private fun attemptWifiScan(generation: Int) {
        if (generation != mScanGeneration || activity == null)
            return
        val blocker: Int = currentBlocker()
        if (blocker != EMPTY_NONE) {
            // Bloqueo real (no el limite de escaneos): se para el
            // reintento y queda el estado vacio con su causa; al
            // volver a la pantalla se reanuda si ya se resolvio.
            mBlockedCause = blocker
            finishScanUi()
            refreshEmptyState()
            return
        }
        mScanning = true
        mScanAttemptStartedElapsed = SystemClock.elapsedRealtime()
        setScanningUi(true)
        refreshEmptyState()
        if (mStatusText != null)
            mStatusText!!.setText(getString(R.string.wifi_scanning))
        if (PrivilegeProvider.isRootActive()
            || PrivilegeProvider.isShizukuActive()
        ) {
            mAwaitingScanResults = true
            ThreadHelper.getSharedExecutor().execute {
                val started: Boolean =
                    PrivilegeProvider.startWifiScanViaShell()
                mHandler.post {
                    if (generation != mScanGeneration
                        || activity == null
                    )
                        return@post
                    if (started)
                        awaitScanResults(generation)
                    else
                        attemptWifiScanViaManager(generation)
                }
            }
        } else {
            attemptWifiScanViaManager(generation)
        }
    }

    private fun toggleWifiScan() {
        if (mScanning)
            stopWifiScan()
        else
            startWifiScan()
    }

    /** Detener = dejar de esperar y cancelar el reintento pendiente. */
    private fun stopWifiScan() {
        mScanGeneration++
        mScanAttempt = 0
        finishScanUi()
        if (mStatusText != null)
            mStatusText!!.setText(getString(R.string.wifi_scan_stopped))
        refreshEmptyState()
    }

    /**
     * Escaneo WiFi compartido por menú, botón, refresh y centro.
     * Sin limite propio: cada peticion muestra la cache al momento
     * e intenta escanear; si Android lo limita, queda el reintento
     * automatico espaciado sin bloquear la pantalla.
     */
    private fun startWifiScan() {
        startWifiScan(false)
    }

    private fun startWifiScan(userInitiated: Boolean) {
        if (mWifiManager == null || activity == null)
            return
        if (mScanning) {
            showCachedScanResults()
            if (mScanRetryPending) {
                // El usuario no espera al reintento: intento ya,
                // salvo bloqueo real nuevo (WiFi/permiso/ubicacion).
                cancelScanCallbacks()
                mScanAttempt = 0
                if (currentBlocker() != EMPTY_NONE) {
                    finishScanUi()
                    startWifiScan(userInitiated)
                } else {
                    attemptWifiScan(mScanGeneration)
                }
            }
            return
        }
        val blocker: Int = currentBlocker()
        mBlockedCause = blocker
        if (blocker != EMPTY_NONE) {
            // En APIs viejas la app sí puede activar el WiFi directamente.
            if (blocker == EMPTY_WIFI_SETTINGS
                && Build.VERSION.SDK_INT < 29
            ) {
                mStatusText!!.setText(
                    getString(R.string.wifi_activating_iface)
                )
                if (mWifiManager!!.setWifiEnabled(true)) {
                    mStatusText!!.setText(
                        getString(R.string.wifi_activated)
                    )
                    mBlockedCause = EMPTY_NONE
                } else {
                    refreshEmptyState()
                    return
                }
            } else {
                if (mStatusText != null)
                    mStatusText!!.setText(
                        if (blocker == EMPTY_PERMISSION)
                            getString(R.string.wifi_perm_title)
                        else if (blocker == EMPTY_WIFI_SETTINGS)
                            getString(R.string.wifi_off_title)
                        else
                            getString(R.string.wifi_location_off_title)
                    )
                refreshEmptyState()
                // Toque del usuario con bloqueo: abrir directamente
                // el permiso/panel que lo resuelve, no solo avisar.
                if (userInitiated)
                    onEmptyAction()
                return
            }
        }
        mScanAttempt = 0
        val generation: Int = ++mScanGeneration
        // Cache primero: la lista se ve ya, escanee o no Android.
        showCachedScanResults()
        attemptWifiScan(generation)
    }

    override fun onDestroyView() {
        mScanGeneration++
        cancelScanCallbacks()
        if (mScanReceiver != null)
            mScanReceiver!!.unregister()
        if (mConnectionReceiver != null)
            mConnectionReceiver!!.unregister()
        super.onDestroyView()
    }

    private fun valueOrUnknown(value: String?): String {
        return if (value == null || value.trim().isEmpty())
            getString(R.string.ui_unknown) else value.trim()
    }

    /** Tarjeta de red actual con datos reales; sin inventar valores. */
    private fun updateCurrentNetworkCard() {
        if (activity == null || mCurrentSsidText == null)
            return

        var ssid: String? = null
        var bssid: String? = null
        var frequency = 0
        var rssi = 0
        var connected = false

        try {
            val info: WifiInfo? =
                if (mWifiManager == null) null
                else mWifiManager!!.connectionInfo
            if (info != null) {
                ssid = cleanSsid(info.ssid)
                bssid = info.bssid
                frequency = info.frequency
                rssi = info.rssi
                connected = ssid != null && (info.networkId != -1
                    || info.supplicantState
                    == SupplicantState.COMPLETED
                    || (bssid != null && !bssid.isEmpty()
                    && !"02:00:00:00:00:00".equals(bssid)
                    && rssi != 0 && rssi != -127))
            }
        } catch (e: Exception) {
            System.errorLogging(e)
        }

        var network: Network? = null
        try {
            network = System.getNetwork()
        } catch (e: Exception) {
            System.errorLogging(e)
        }

        if (ssid == null && network != null) {
            try {
                ssid = cleanSsid(network.getSSID())
                if (ssid != null)
                    connected = network.isConnected()
            } catch (e: Exception) {
                System.errorLogging(e)
            }
        }

        // LAN real conectada aunque el SSID no se pueda leer
        // sin permiso WiFi: no decir «Sin conexión» con IP local.
        if (!connected && network != null && network.isConnected()) {
            connected = true
            if (ssid == null)
                ssid = getString(R.string.ui_my_local_network)
        }
        mCurrentSsid = if (connected) ssid else null
        mCurrentBssid = if (connected) bssid else null

        if (connected) {
            mCurrentSsidText!!.setText(ssid)
            val band: String? = bandLabel(frequency)
            var detail: String = getString(R.string.ui_current_wifi)
            if (band != null)
                detail += " \u00b7 " + band
            if (rssi != 0 && rssi != -127)
                detail += " \u00b7 " + rssi + " dBm"
            if (bssid != null && !bssid.isEmpty()
                && !"02:00:00:00:00:00".equals(bssid)
            )
                detail += " \u00b7 " + bssid
            mCurrentWifiDetailText!!.setText(detail)
            mCurrentConnectedChip!!.setText(
                "\u25cf " + getString(R.string.ui_connected)
            )
            mCurrentConnectedChip!!.setVisibility(View.VISIBLE)
        } else {
            mCurrentSsidText!!.setText(getString(R.string.ui_offline))
            mCurrentWifiDetailText!!.setText(
                getString(R.string.ui_disconnected)
            )
            mCurrentConnectedChip!!.setVisibility(View.GONE)
        }

        var localIp: String? = null
        var subnet: String? = null
        var gateway: String? = null
        var mask: String? = null
        // Solo una WiFi/LAN real conectada aporta IP/subred/puerta;
        // con solo datos moviles network es null y todo queda en
        // desconocido, sin subred /30 ni puerta 0.0.0.0.
        if (network != null && network.isConnected()) {
            try {
                localIp = network.getLocalAddressAsString()
            } catch (e: Exception) {
                System.errorLogging(e)
            }
            try {
                subnet = network.getNetworkRepresentation()
            } catch (e: Exception) {
                System.errorLogging(e)
            }
            try {
                val address: InetAddress? =
                    if (network.haveGateway())
                        network.getGatewayAddress() else null
                gateway = if (address == null
                    || "0.0.0.0".equals(address.hostAddress)
                )
                    null else address.hostAddress
            } catch (e: Exception) {
                System.errorLogging(e)
            }
            try {
                val address: InetAddress? = network.getNetmaskAddress()
                mask = if (address == null) null else address.hostAddress
            } catch (e: Exception) {
                System.errorLogging(e)
            }
        }
        mLocalIpValue!!.setText(valueOrUnknown(localIp))
        mSubnetValue!!.setText(valueOrUnknown(subnet))
        mGatewayValue!!.setText(valueOrUnknown(gateway))
        mMaskValue!!.setText(valueOrUnknown(mask))

        // Señal / Seguridad / Banda-Canal de la imagen Red,
        // con datos reales o «Desconocido», nunca inventados.
        if (mSignalValue != null)
            mSignalValue!!.setText(
                if (connected && rssi != 0
                    && rssi != -127
                ) rssi.toString() + " dBm"
                else getString(R.string.ui_unknown)
            )
        if (mBandValue != null) {
            val band: String? = bandLabel(frequency)
            mBandValue!!.setText(
                if (connected && band != null) band
                else getString(R.string.ui_unknown)
            )
        }
        if (mChannelValue != null) {
            val channel: Int = channelOf(frequency)
            mChannelValue!!.setText(
                if (connected && channel > 0)
                    "Canal " + channel else "Canal —"
            )
        }
        if (mSecurityValue != null)
            mSecurityValue!!.setText(
                if (connected)
                    currentSecurityLabel(bssid)
                else getString(R.string.ui_unknown)
            )
        // Detalle bajo el SSID: subred real como en la imagen.
        if (connected && subnet != null && !subnet.trim().isEmpty())
            mCurrentWifiDetailText!!.setText(subnet.trim())

        var devices = 0
        try {
            // Solo dispositivos reales: sin red, puerta, este
            // telefono ni perdidos.
            devices = DeviceState.countRealDevices(
                System.getTargets()
            )
        } catch (e: Exception) {
            System.errorLogging(e)
        }
        val devicesText: String =
            getString(R.string.ui_devices_on_network, devices)
        val spanned = SpannableString(devicesText)
        val numberStart: Int =
            devicesText.indexOf(devices.toString())
        if (numberStart >= 0) {
            val numberEnd: Int =
                numberStart + devices.toString().length
            spanned.setSpan(
                StyleSpan(Typeface.BOLD), numberStart, numberEnd, 0
            )
            spanned.setSpan(
                RelativeSizeSpan(1.3f), numberStart, numberEnd, 0
            )
        }
        mDevicesCountText!!.setText(spanned)
    }

    /** Seguridad real de la red actual según su BSSID en el escaneo. */
    @SuppressLint("MissingPermission") // protegido por try/catch SecurityException
    private fun currentSecurityLabel(bssid: String?): String {
        try {
            if (mWifiManager != null && bssid != null) {
                val results: List<ScanResult>? =
                    mWifiManager!!.scanResults
                if (results != null) {
                    for (result in results) {
                        if (bssid.equals(result.BSSID, ignoreCase = true)) {
                            val cap: String =
                                if (result.capabilities == null)
                                    "" else result.capabilities
                            if (cap.contains("WPA3")
                                || cap.contains("SAE")
                            )
                                return "WPA3"
                            if (cap.contains("WPA2")
                                || cap.contains("PSK")
                            )
                                return "WPA2"
                            if (cap.contains("WPA"))
                                return "WPA"
                            if (cap.contains("WEP"))
                                return "WEP"
                            if (cap.contains("EAP")
                                || cap.contains("802.1X")
                            )
                                return "WPA2-Enterprise"
                            return "Abierta"
                        }
                    }
                }
            }
        } catch (e: Exception) {
            System.errorLogging(e)
        }
        return getString(R.string.ui_unknown)
    }

    private fun showUnsupported(messageRes: Int, ap: ScanResult) {
        if (activity == null)
            return
        ErrorDialog(
            getString(R.string.wifi_unsupported_title),
            getString(messageRes, ap.SSID), requireActivity()
        ).show()
        if (mStatusText != null)
            mStatusText!!.setText(getString(messageRes, ap.SSID))
    }

    /**
     * Conecta sin tocar ninguna configuración guardada antes de confirmar.
     * Android 10+: WifiNetworkSpecifier con diálogo del sistema (cancelar
     * no pierde nada). APIs viejas: camino heredado con restauración.
     * Devuelve true si la solicitud quedó en marcha.
     */
    private fun connectToNetwork(ap: ScanResult?, key: String?): Boolean {
        if (ap == null || activity == null)
            return false
        if (isEap(ap)) {
            showUnsupported(R.string.wifi_eap_unsupported, ap)
            return false
        }
        if (Build.VERSION.SDK_INT >= 29) {
            if (isWep(ap)) {
                showUnsupported(R.string.wifi_wep_unsupported_modern, ap)
                return false
            }
            if (isOwe(ap) && Build.VERSION.SDK_INT < 30) {
                showUnsupported(R.string.wifi_owe_unsupported, ap)
                return false
            }
            if (needsPassword(ap) && (key == null || key.isEmpty())) {
                Toast.makeText(
                    requireActivity(), R.string.wifi_key_empty,
                    Toast.LENGTH_LONG
                ).show()
                return false
            }
            return performModernConnection(ap, key)
        }
        // Heredado: capturar la configuración previa solo ahora, ya
        // confirmado por el usuario, para poder restaurarla si falla.
        mPreviousConfig = NetworkManager.getWifiConfiguration(
            activity, mWifiManager!!, ap
        )
        mCurrentNetworkId = performLegacyConnection(ap, key)
        if (mCurrentNetworkId != -1) {
            mConnectionReceiver!!.register(activity)
            return true
        }
        mConnectionReceiver!!.unregister()
        ErrorDialog(
            getString(R.string.wifi_connect_failed_title),
            getString(R.string.wifi_legacy_failed, ap.SSID),
            requireActivity()
        ).show()
        if (mStatusText != null)
            mStatusText!!.setText(
                getString(R.string.wifi_legacy_failed, ap.SSID)
            )
        onEnd()
        return false
    }

    @SuppressLint("NewApi") // solo se llama con SDK >= 29 (ver performConnection)
    private fun performModernConnection(
        ap: ScanResult, key: String?
    ): Boolean {
        mCurrentAp = ap
        mCurrentKey = key
        val cap: String =
            if (ap.capabilities == null) "" else ap.capabilities
        val builder: WifiNetworkSpecifier.Builder =
            WifiNetworkSpecifier.Builder()
                .setSsid(ap.SSID)
        try {
            if (ap.BSSID != null)
                builder.setBssid(MacAddress.fromString(ap.BSSID))
        } catch (e: IllegalArgumentException) {
            System.errorLogging(e)
        }
        if (isOwe(ap) && Build.VERSION.SDK_INT >= 30) {
            builder.setIsEnhancedOpen(true)
        } else if (cap.contains("SAE")) {
            // WPA3 (solo o transición WPA2/WPA3): SAE con la misma clave.
            builder.setWpa3Passphrase(key!!)
        } else if (needsPassword(ap)) {
            builder.setWpa2Passphrase(key!!)
        }
        val request: NetworkRequest = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(builder.build())
            .build()
        val cm: ConnectivityManager? = requireActivity()
            .getSystemService(Context.CONNECTIVITY_SERVICE)
            as ConnectivityManager?
        if (cm == null)
            return false
        if (mNetworkCallback != null) {
            try {
                cm.unregisterNetworkCallback(mNetworkCallback!!)
            } catch (e: Exception) {
                System.errorLogging(e)
            }
            mNetworkCallback = null
        }
        mModernConnecting = true
        if (mStatusText != null)
            mStatusText!!.setText(
                Html.fromHtml(
                    getString(R.string.wifi_connecting_to)
                        + " <b>" + ap.SSID + "</b> ..."
                )
            )
        mNetworkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                mHandler.post {
                    mModernConnecting = false
                    mConnected = true
                    if (mStatusText != null)
                        mStatusText!!.setText(
                            getString(
                                R.string.wifi_connected_modern, ap.SSID
                            )
                        )
                    Toast.makeText(
                        requireActivity(),
                        getString(
                            R.string.wifi_connected_modern, ap.SSID
                        ),
                        Toast.LENGTH_LONG
                    ).show()
                    updateCurrentNetworkCard()
                    if (mAdapter != null)
                        mAdapter!!.notifyDataSetChanged()
                }
            }

            override fun onUnavailable() {
                mHandler.post {
                    mModernConnecting = false
                    mNetworkCallback = null
                    if (activity == null)
                        return@post
                    if (mStatusText != null)
                        mStatusText!!.setText(
                            getString(
                                R.string.wifi_connect_unavailable, ap.SSID
                            )
                        )
                    ErrorDialog(
                        getString(R.string.wifi_connect_failed_title),
                        getString(
                            R.string.wifi_connect_unavailable, ap.SSID
                        ),
                        requireActivity()
                    ).show()
                    updateCurrentNetworkCard()
                }
            }

            override fun onLost(network: android.net.Network) {
                mHandler.post {
                    if (mModernConnecting)
                        return@post
                    mConnected = false
                    if (mStatusText != null)
                        mStatusText!!.setText(
                            getString(
                                R.string.wifi_connect_lost, ap.SSID
                            )
                        )
                    updateCurrentNetworkCard()
                }
            }
        }
        try {
            // 60 s: tiempo para confirmar en el diálogo del sistema.
            cm.requestNetwork(request, mNetworkCallback!!, mHandler, 60000)
        } catch (e: SecurityException) {
            System.errorLogging(e)
            mModernConnecting = false
            mNetworkCallback = null
            ErrorDialog(
                getString(R.string.wifi_connect_failed_title),
                getString(R.string.wifi_connect_unavailable, ap.SSID),
                requireActivity()
            ).show()
            return false
        }
        return true
    }

    private fun performLegacyConnection(
        ap: ScanResult, key: String?
    ): Int {
        mWifiManager!!.disconnect()

        mCurrentKey = key
        mCurrentAp = ap

        requireActivity().runOnUiThread {
            if (key != null)
                mStatusText!!.setText(
                    Html.fromHtml(
                        getString(R.string.wifi_attempting_to)
                            + " <b>" + ap.SSID + "</b> "
                            + getString(R.string.wifi_with_key)
                            + " <b>" + key + "</b> ..."
                    )
                )
            else
                mStatusText!!.setText(
                    Html.fromHtml(
                        getString(R.string.wifi_connecting_to)
                            + " <b>" + ap.SSID + "</b> ..."
                    )
                )
        }

        var config: WifiConfiguration? = WifiConfiguration()
        var network = -1

        config!!.SSID = "\"" + ap.SSID + "\""
        config!!.BSSID = ap.BSSID

        /*
         * Configure security.
         */
        if (ap.capabilities.contains("WEP")) {
            config!!.wepKeys[0] = "\"" + key + "\""
            config!!.wepTxKeyIndex = 0
            config!!.status = WifiConfiguration.Status.ENABLED
            config!!.allowedKeyManagement.set(
                WifiConfiguration.KeyMgmt.NONE
            )
            config!!.allowedGroupCiphers.set(
                WifiConfiguration.GroupCipher.WEP40
            )
        } else if (ap.capabilities.contains("WPA"))
            config!!.preSharedKey = "\"" + key + "\""

        else
            config!!.allowedKeyManagement.set(
                WifiConfiguration.KeyMgmt.NONE
            )

        network = mWifiManager!!.addNetwork(config)
        if (network != -1) {
            if (mWifiManager!!.saveConfiguration()) {
                config = NetworkManager.getWifiConfiguration(
                    activity, mWifiManager!!, config!!
                )

                // Make it the highest priority.
                network = config!!.networkId

                val old_priority: Int = config!!.priority
                val max_priority: Int =
                    NetworkManager.getMaxPriority(
                        activity, mWifiManager
                    ) + 1

                if (max_priority > 9999) {
                    NetworkManager.shiftPriorityAndSave(
                        activity, mWifiManager!!
                    )
                    config = NetworkManager.getWifiConfiguration(
                        activity, mWifiManager!!, config!!
                    )
                }

                // Set highest priority to this configured network
                config!!.priority = max_priority
                network = mWifiManager!!.updateNetwork(config)

                if (network != -1) {
                    // Do not disable others
                    if (mWifiManager!!.enableNetwork(network, false)) {
                        if (mWifiManager!!.saveConfiguration()) {
                            // We have to retrieve the WifiConfiguration after save.
                            config = NetworkManager.getWifiConfiguration(
                                activity, mWifiManager!!, config!!
                            )
                            if (config != null) {
                                // Disable others, but do not save.
                                // Just to force the WifiManager to connect to it.
                                if (mWifiManager!!.enableNetwork(
                                        config!!.networkId, true
                                    )
                                ) {
                                    return if (mWifiManager!!.reassociate())
                                        config!!.networkId else -1
                                }
                            }
                        } else
                            config!!.priority = old_priority
                    } else
                        config!!.priority = old_priority
                }
            }
        }

        return network
    }

    private fun nextConnectionAttempt() {
        if (mKeyList!!.size > 0) {
            mCurrentKey = mKeyList!![0]

            mKeyList!!.removeAt(0)

            connectToNetwork(mCurrentAp, mCurrentKey)
        } else
            mConnectionReceiver!!.unregister()
    }

    private fun performCracking(keygen: Keygen, ap: ScanResult) {
        if (Build.VERSION.SDK_INT >= 29) {
            // Cada intento exigiría confirmar el diálogo del sistema:
            // no se finge un crackeo automático imposible en Android actual.
            ErrorDialog(
                getString(R.string.wifi_unsupported_title),
                getString(R.string.wifi_crack_unsupported_modern),
                requireActivity()
            ).show()
            return
        }

        val dialog: ProgressDialog = ProgressDialog.show(
            requireActivity(), "", getString(R.string.generating_keys), true, false
        )

        Thread {
            dialog.show()

            try {
                val keys: MutableList<String>? = keygen.getKeys()

                if (keys == null || keys.size == 0) {
                    requireActivity().runOnUiThread {
                        ErrorDialog(
                            getString(R.string.error),
                            if (keygen.getErrorMessage()!!.isEmpty())
                                getString(R.string.wifi_error_keys)
                            else keygen.getErrorMessage(),
                            requireActivity()
                        ).show()
                    }
                } else {
                    mCurrentAp = ap
                    mKeyList = keys

                    nextConnectionAttempt()
                }
            } catch (e: Exception) {
                System.errorLogging(e)
            } finally {
                dialog.dismiss()
            }
        }.start()
    }

    override fun onListItemClick(
        l: ListView, v: View, position: Int, id: Long
    ) {
        super.onListItemClick(l, v, position, id)

        val result: ScanResult? = mAdapter!!.getItem(position)
        if (result == null)
            return
        // Pulsar una red NO borra ni toca su configuración guardada.
        // Solo se actúa tras confirmar en el diálogo (o en el del sistema);
        // cancelar no pierde nada.
        if (isEap(result)) {
            showUnsupported(R.string.wifi_eap_unsupported, result)
            return
        }
        if (Build.VERSION.SDK_INT >= 29 && isWep(result)) {
            showUnsupported(R.string.wifi_wep_unsupported_modern, result)
            return
        }
        if (isOwe(result) && Build.VERSION.SDK_INT == 29) {
            showUnsupported(R.string.wifi_owe_unsupported, result)
            return
        }

        val keygen: Keygen? = mWifiMatcher!!.getKeygen(result)
        if (needsPassword(result)) {
            if (keygen != null && Build.VERSION.SDK_INT < 29) {
                mKeyList!!.clear()
                WifiCrackDialog(
                    result.SSID,
                    resources.getString(R.string.enter_key_or_crack),
                    requireActivity(),
                    object : WifiCrackDialogListener {
                        override fun onManualConnect(key: String) {
                            connectToNetwork(result, key)
                        }

                        override fun onCrack() {
                            performCracking(keygen, result)
                        }
                    }
                ).show()
            } else {
                InputDialog(
                    result.SSID, getString(R.string.enter_wifi_key),
                    null, true, true, requireActivity(),
                    object : InputDialogListener {
                        override fun onInputEntered(input: String) {
                            if (input.isEmpty()) {
                                Toast.makeText(
                                    requireActivity(), R.string.wifi_key_empty,
                                    Toast.LENGTH_LONG
                                ).show()
                                return
                            }
                            connectToNetwork(result, input)
                        }
                    }
                ).show()
            }
        } else {
            // Red abierta/OWE: confirmar antes de cambiar la conexión.
            AlertDialog.Builder(requireActivity())
                .setTitle(result.SSID)
                .setMessage(
                    getString(R.string.wifi_open_confirm, result.SSID)
                )
                .setPositiveButton(
                    R.string.connect,
                    object : DialogInterface.OnClickListener {
                        override fun onClick(
                            dialog: DialogInterface?, which: Int
                        ) {
                            connectToNetwork(result, null)
                        }
                    }
                )
                .setNegativeButton(R.string.cancel_dialog, null)
                .show()
        }
    }

    override fun onCreateOptionsMenu(menu: Menu, mi: MenuInflater) {
        mMenu = menu
        mi.inflate(R.menu.wifi_scanner, menu)

        if (mScanning) {
            val menuScan: MenuItem? = mMenu!!.findItem(R.id.scan)
            MenuItemCompat.setActionView(
                menuScan, ProgressBar(requireActivity())
            )
        }
        super.onCreateOptionsMenu(menu, mi)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == R.id.scan) {
            toggleWifiScan()
            return true
        }
        if (item.itemId == android.R.id.home) {
            onBackPressed()
            return true
        } else
            return super.onOptionsItemSelected(item)
    }

    open fun onBackPressed() {
        finishScanUi()
        mScanReceiver!!.unregister()
        mConnectionReceiver!!.unregister()

        val bundle = Bundle()
        bundle.putBoolean(CONNECTED, mConnected)

        val intent = Intent()
        intent.putExtras(bundle)

        requireActivity().setResult(AppCompatActivity.RESULT_OK, intent)
        requireActivity().finish()
        requireActivity().overridePendingTransition(
            R.anim.fadeout, R.anim.fadein
        )
    }

    open inner class ScanAdapter :
        ArrayAdapter<ScanResult>(
            this@WifiScannerFragment.requireActivity(),
            R.layout.wifi_scanner_list_item
        ) {
        private var mResults: ArrayList<ScanResult>
        private var mFiltered: ArrayList<ScanResult>

        init {
            mResults = ArrayList<ScanResult>()
            mFiltered = ArrayList<ScanResult>()
        }

        open fun addResult(result: ScanResult) {
            for (i in 0 until mResults.size) {
                val res: ScanResult = mResults[i]
                if (res.BSSID != null && res.BSSID.equals(result.BSSID)) {
                    if (result.level > res.level)
                        mResults[i] = result
                    applyFilter()
                    return
                }
            }

            mResults.add(result)

            Collections.sort(mResults, object : Comparator<ScanResult> {
                override fun compare(
                    lhs: ScanResult, rhs: ScanResult
                ): Int {
                    val lhsCurrent: Boolean = isCurrentNetwork(lhs)
                    val rhsCurrent: Boolean = isCurrentNetwork(rhs)
                    if (lhsCurrent != rhsCurrent)
                        return if (lhsCurrent) -1 else 1
                    if (lhs.level != rhs.level)
                        return rhs.level - lhs.level
                    val a: String = if (lhs.SSID == null) "" else lhs.SSID
                    val b: String = if (rhs.SSID == null) "" else rhs.SSID
                    return a.compareTo(b, ignoreCase = true)
                }
            })

            applyFilter()
        }

        open fun hasResults(): Boolean {
            return !mResults.isEmpty()
        }

        open fun reset() {
            mResults.clear()
            mFiltered.clear()
            notifyDataSetChanged()
        }

        /** Lista visible = resultados reales filtrados por búsqueda y chip. */
        open fun applyFilter() {
            mFiltered.clear()
            for (result in mResults) {
                if (matchesFilter(result))
                    mFiltered.add(result)
            }
        }

        /** Resultados que mostraría un chip con la búsqueda activa. */
        open fun countForFilter(mode: Int): Int {
            var count = 0
            for (result in mResults) {
                if (matchesFilter(result, mode))
                    count++
            }
            return count
        }

        private fun matchesFilter(result: ScanResult): Boolean {
            return matchesFilter(result, mFilterMode)
        }

        private fun matchesFilter(result: ScanResult, mode: Int): Boolean {
            if (mode == WifiScannerFragment.FILTER_OPEN
                && isSecure(result)
            )
                return false
            if (mode == WifiScannerFragment.FILTER_SECURE
                && !isSecure(result)
            )
                return false
            // Chip «5/6 GHz»: bandas de 5 y 6 GHz, sin mezclarlas bajo «5 GHz».
            if (mode == WifiScannerFragment.FILTER_5GHZ
                && (result.frequency < 4900
                || result.frequency >= 5900)
            )
                return false
            if (!mSearchQuery.isEmpty()) {
                val ssid: String = if (result.SSID == null) ""
                else result.SSID.lowercase(Locale.ROOT)
                val bssid: String = if (result.BSSID == null) ""
                else result.BSSID.lowercase(Locale.ROOT)
                if (!ssid.contains(mSearchQuery)
                    && !bssid.contains(mSearchQuery)
                )
                    return false
            }
            return true
        }

        override fun getCount(): Int {
            return mFiltered.size
        }

        override fun getItem(position: Int): ScanResult? {
            if (position < 0 || position >= mFiltered.size)
                return null
            return mFiltered[position]
        }

        private fun isSecure(result: ScanResult): Boolean {
            return WifiScannerFragment.needsPassword(result)
        }

        private fun securityLabel(result: ScanResult): String {
            val capabilities: String =
                if (result.capabilities == null) ""
                else result.capabilities
            if (WifiScannerFragment.isEap(result))
                return "WPA2/WPA3-Enterprise (EAP)"
            if (WifiScannerFragment.isOwe(result))
                return "OWE"
            val wpa3: Boolean = capabilities.contains("WPA3")
                || capabilities.contains("SAE")
            val wpa2: Boolean = capabilities.contains("WPA2")
                || capabilities.contains("PSK")
            if (wpa3 && wpa2)
                return "WPA2/WPA3"
            if (wpa3)
                return "WPA3"
            if (wpa2)
                return "WPA2"
            if (capabilities.contains("WPA"))
                return "WPA"
            if (capabilities.contains("WEP"))
                return "WEP"
            return getString(R.string.ui_chip_open)
        }

        private fun isCurrentNetwork(result: ScanResult): Boolean {
            if (mCurrentBssid != null && result.BSSID != null)
                return mCurrentBssid!!.equals(
                    result.BSSID, ignoreCase = true
                )
            return mCurrentSsid != null && mCurrentSsid.equals(result.SSID)
        }

        private fun signalBars(result: ScanResult): Int {
            if (result.level >= -55)
                return 4
            if (result.level >= -66)
                return 3
            if (result.level >= -77)
                return 2
            return 1
        }

        private fun paintBar(bar: View, on: Boolean) {
            val drawable = GradientDrawable()
            drawable.setShape(GradientDrawable.RECTANGLE)
            drawable.setCornerRadius(
                2f * resources.displayMetrics.density
            )
            drawable.setColor(
                ContextCompat.getColor(
                    requireActivity(),
                    if (on) R.color.md_primary_dark
                    else R.color.md_outline_dark
                )
            )
            bar.setBackground(drawable)
        }

        override fun getView(
            position: Int, convertView: View?, parent: ViewGroup
        ): View {
            var row: View? = convertView
            var holder: ResultHolder? = null

            if (row == null) {
                val inflater: LayoutInflater = requireActivity()
                    .getSystemService(Context.LAYOUT_INFLATER_SERVICE)
                    as LayoutInflater
                row = inflater.inflate(
                    R.layout.wifi_scanner_list_item, parent, false
                )

                holder = ResultHolder()

                holder!!.iconContainer =
                    row.findViewById<ImageView>(R.id.wifiIconContainer)
                holder!!.supported =
                    row.findViewById<ImageView>(R.id.supported)
                holder!!.lockIcon =
                    row.findViewById<ImageView>(R.id.lockIcon)
                holder!!.ssid = row.findViewById<TextView>(R.id.ssid)
                holder!!.detail =
                    row.findViewById<TextView>(R.id.wifiDetail)
                holder!!.bssid =
                    row.findViewById<TextView>(R.id.wifiBssid)
                holder!!.statusChip =
                    row.findViewById<TextView>(R.id.statusChip)
                holder!!.bars = arrayOf<View?>(
                    row.findViewById<View>(R.id.signalBar1),
                    row.findViewById<View>(R.id.signalBar2),
                    row.findViewById<View>(R.id.signalBar3),
                    row.findViewById<View>(R.id.signalBar4)
                )

                row.tag = holder

            } else {
                holder = row.tag as ResultHolder
            }

            val result: ScanResult = mFiltered[position]
            val secure: Boolean = isSecure(result)
            val current: Boolean = isCurrentNetwork(result)
            // Cuadrado redondeado de color según estado, como la imagen.
            holder!!.iconContainer!!.setBackgroundResource(
                if (current)
                    R.drawable.bg_device_green_ui
                else if (secure) R.drawable.bg_device_blue_ui
                else R.drawable.bg_device_orange_ui
            )
            holder!!.iconContainer!!.setImageResource(
                R.drawable.ic_ui_wifi
            )

            holder!!.ssid!!.setText(
                if (result.SSID == null || result.SSID.isEmpty())
                    getString(R.string.ui_unknown) else result.SSID
            )

            val band: String? =
                WifiScannerFragment.bandLabel(result.frequency)
            var detail: String = if (band == null) "" else band
            val channel: Int =
                WifiScannerFragment.channelOf(result.frequency)
            if (channel > 0)
                detail += (if (detail.isEmpty()) "" else " \u00b7 ") +
                    getString(R.string.wifi_channel, channel)
            detail += (if (detail.isEmpty()) "" else " \u00b7 ") +
                result.level + " dBm"
            detail += " \u00b7 " + securityLabel(result)
            holder!!.detail!!.setText(detail)
            if (holder!!.bssid != null)
                holder!!.bssid!!.setText(
                    if (result.BSSID == null) "" else result.BSSID
                )
            holder!!.lockIcon!!.setVisibility(
                if (secure) View.VISIBLE else View.GONE
            )

            val bars: Int = signalBars(result)
            for (i in 0 until holder!!.bars!!.size)
                paintBar(holder!!.bars!![i]!!, i < bars)

            if (current) {
                holder!!.statusChip!!.setBackgroundResource(
                    R.drawable.bg_chip_online_ui
                )
                holder!!.statusChip!!.setTextColor(
                    ContextCompat.getColor(
                        requireActivity(), R.color.md_primary_dark
                    )
                )
                holder!!.statusChip!!.setText(
                    "\u25cf " + getString(R.string.ui_chip_connected_f)
                )
            } else if (secure) {
                holder!!.statusChip!!.setBackgroundResource(
                    R.drawable.bg_chip_ui
                )
                holder!!.statusChip!!.setTextColor(secondaryColor())
                holder!!.statusChip!!.setText(
                    getString(R.string.ui_chip_secure)
                )
            } else {
                holder!!.statusChip!!.setBackgroundResource(
                    R.drawable.bg_chip_amber_ui
                )
                holder!!.statusChip!!.setTextColor(
                    ContextCompat.getColor(
                        requireActivity(), R.color.md_warning
                    )
                )
                holder!!.statusChip!!.setText(
                    getString(R.string.ui_chip_open)
                )
            }

            if (mWifiMatcher!!.getKeygen(result) != null || !secure)
                holder!!.supported!!.setImageResource(
                    R.drawable.ic_hex_check
                )
            else
                holder!!.supported!!.setImageResource(
                    R.drawable.ic_hex_warning
                )

            return row!!
        }

        internal inner class ResultHolder {
            @JvmField
            var iconContainer: ImageView? = null

            @JvmField
            var supported: ImageView? = null

            @JvmField
            var lockIcon: ImageView? = null

            @JvmField
            var ssid: TextView? = null

            @JvmField
            var detail: TextView? = null

            @JvmField
            var bssid: TextView? = null

            @JvmField
            var statusChip: TextView? = null

            @JvmField
            var bars: Array<View?>? = null
        }
    }

    private inner class ScanReceiver : ManagedReceiver() {
        private var mFilter: IntentFilter

        init {
            mFilter = IntentFilter(SCAN_RESULTS_AVAILABLE_ACTION)
        }

        override fun getFilter(): IntentFilter {
            return mFilter
        }

        override fun onReceive(context: Context?, intent: Intent?) {
            if (!SCAN_RESULTS_AVAILABLE_ACTION.equals(intent!!.action)
                || !mScanning
            )
                return // detenido por el usuario: resultados ignorados
            val updated: Boolean =
                intent.getBooleanExtra(EXTRA_RESULTS_UPDATED, true)
            if (updated) {
                // Resultados frescos (de la app, del sistema o del
                // escaneo shell): se lee la cache de WifiManager.
                showCachedScanResults()
                onScanSucceeded()
                updateCurrentNetworkCard()
            } else if (mAwaitingScanResults) {
                // Fallo o limite de escaneos de Android: cache en
                // pantalla y reintento automatico espaciado, sin
                // toast ni mensaje bloqueante.
                scheduleScanRetry(mScanGeneration)
            }
            // Si ya habia reintento pendiente, este aviso tardio no
            // cambia nada.
        }
    }

    private inner class ConnectionReceiver : ManagedReceiver() {
        private var mFilter: IntentFilter

        init {
            mFilter = IntentFilter(SUPPLICANT_STATE_CHANGED_ACTION)
        }

        override fun getFilter(): IntentFilter {
            return mFilter
        }

        override fun onReceive(context: Context?, intent: Intent?) {
            if (Build.VERSION.SDK_INT >= 29)
                return // la conexión moderna se sigue por NetworkCallback
            val state: SupplicantState? =
                intent!!.getParcelableExtra(EXTRA_NEW_STATE)

            if (state != null && mCurrentAp != null) {
                if (state == SupplicantState.COMPLETED) {
                    // Solo si la red conectada es la que se pidió.
                    val info: WifiInfo? = if (mWifiManager == null) null
                    else mWifiManager!!.connectionInfo
                    val ssid: String? = if (info == null) null
                    else WifiScannerFragment.cleanSsid(info.ssid)
                    if (ssid != null && ssid.equals(mCurrentAp!!.SSID))
                        onSuccessfulConnection()
                } else if (state == SupplicantState.DISCONNECTED) {
                    onFailedConnection()
                }
            }
        }
    }

    companion object {
        const val CONNECTED: String = "WifiScannerActivity.CONNECTED"

        private const val REQ_WIFI_PERMISSION: Int = 1013
        private const val EMPTY_NONE: Int = 0
        private const val EMPTY_PERMISSION: Int = 1
        private const val EMPTY_APP_SETTINGS: Int = 2
        private const val EMPTY_WIFI_SETTINGS: Int = 3
        private const val EMPTY_LOCATION_SETTINGS: Int = 4
        private const val EMPTY_RETRY: Int = 5
        private const val EMPTY_CLEAR_FILTER: Int = 6
        private const val MAX_SCAN_RETRIES: Int = 8
        private const val FILTER_ALL: Int = 0
        private const val FILTER_OPEN: Int = 1
        private const val FILTER_SECURE: Int = 2
        private const val FILTER_5GHZ: Int = 3

        private fun formatElapsed(secondsInput: Long): String {
            var seconds: Long = secondsInput
            seconds = Math.max(0L, seconds)
            if (seconds >= 3600L)
                return String.format(
                    Locale.US, "%d:%02d:%02d",
                    seconds / 3600L, (seconds % 3600L) / 60L,
                    seconds % 60L
                )
            return String.format(
                Locale.US, "%02d:%02d",
                seconds / 60L, seconds % 60L
            )
        }

        private fun cleanSsid(ssid: String?): String? {
            if (ssid == null)
                return null
            var res: String = ssid.trim()
            if (res.length >= 2 && res.startsWith("\"")
                && res.endsWith("\"")
            )
                res = res.substring(1, res.length - 1)
            if (res.isEmpty() || res.equals("<unknown ssid>"))
                return null
            return res
        }

        private fun channelOf(frequency: Int): Int {
            if (frequency == 2484)
                return 14
            if (frequency >= 2412 && frequency < 2484)
                return (frequency - 2407) / 5
            if (frequency >= 5000 && frequency < 5900)
                return (frequency - 5000) / 5
            if (frequency >= 5955)
                return (frequency - 5950) / 5
            return 0
        }

        private fun bandLabel(frequency: Int): String? {
            if (frequency >= 5900)
                return "6 GHz"
            if (frequency >= 4900)
                return "5 GHz"
            if (frequency >= 2400)
                return "2.4 GHz"
            return null
        }

        private fun isEap(ap: ScanResult): Boolean {
            val cap: String =
                if (ap.capabilities == null) "" else ap.capabilities
            return cap.contains("EAP") || cap.contains("802.1X")
        }

        private fun isOwe(ap: ScanResult): Boolean {
            val cap: String =
                if (ap.capabilities == null) "" else ap.capabilities
            return cap.contains("OWE")
        }

        private fun isWep(ap: ScanResult): Boolean {
            val cap: String =
                if (ap.capabilities == null) "" else ap.capabilities
            return cap.contains("WEP")
        }

        private fun needsPassword(ap: ScanResult): Boolean {
            val cap: String =
                if (ap.capabilities == null) "" else ap.capabilities
            return cap.contains("WPA") || cap.contains("WEP")
                || cap.contains("SAE")
                || isEap(ap)
        }
    }
}
