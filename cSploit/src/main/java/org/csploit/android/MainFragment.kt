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

import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.graphics.Typeface
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.fragment.app.Fragment
import androidx.core.content.ContextCompat
import androidx.appcompat.app.ActionBar
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.view.ActionMode
import android.text.Editable
import android.text.TextWatcher
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.util.TypedValue
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.view.animation.LinearInterpolator
import android.widget.AdapterView
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.ImageView
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast

import org.csploit.android.core.Child
import org.csploit.android.core.InternalBroadcasts
import org.csploit.android.core.Client
import org.csploit.android.core.CrashReporter
import org.csploit.android.core.Logger
import org.csploit.android.core.ManagedReceiver
import org.csploit.android.core.MultiAttackService
import org.csploit.android.core.Plugin
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.AppLog
import org.csploit.android.core.System
import org.csploit.android.events.Event
import org.csploit.android.gui.BottomNav
import org.csploit.android.gui.BrandHeader
import org.csploit.android.gui.dialogs.AboutDialog
import org.csploit.android.gui.dialogs.ChoiceDialog
import org.csploit.android.gui.dialogs.ConfirmDialog
import org.csploit.android.gui.dialogs.ConfirmDialog.ConfirmDialogListener
import org.csploit.android.gui.dialogs.ErrorDialog
import org.csploit.android.gui.dialogs.FatalDialog
import org.csploit.android.gui.dialogs.InputDialog
import org.csploit.android.gui.dialogs.InputDialog.InputDialogListener
import org.csploit.android.gui.dialogs.ListChoiceDialog
import org.csploit.android.gui.dialogs.MultipleChoiceDialog
import org.csploit.android.gui.dialogs.SpinnerDialog
import org.csploit.android.gui.dialogs.SpinnerDialog.SpinnerDialogListener
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.net.DeviceState
import org.csploit.android.net.Network
import org.csploit.android.net.Target
import org.csploit.android.plugins.ExploitFinder
import org.csploit.android.plugins.Inspector
import org.csploit.android.plugins.LoginCracker
import org.csploit.android.plugins.PacketForger
import org.csploit.android.plugins.PortScanner
import org.csploit.android.plugins.RouterPwn
import org.csploit.android.plugins.Sessions
import org.csploit.android.plugins.Traceroute
import org.csploit.android.plugins.mitm.MITM
import org.csploit.android.services.LanSweepScanner
import org.csploit.android.services.NetworkRadar
import org.csploit.android.services.Services
import org.csploit.android.services.UpdateChecker
import org.csploit.android.services.AppReleaseChecker
import org.csploit.android.services.UpdateFlow
import org.csploit.android.services.UpdateService
import org.csploit.android.services.receivers.MsfRpcdServiceReceiver
import org.csploit.android.services.receivers.NetworkRadarReceiver
import org.csploit.android.update.CoreUpdate
import org.csploit.android.update.MsfUpdate
import org.csploit.android.update.RubyUpdate
import org.csploit.android.update.Update

import java.io.File
import java.net.InetAddress
import java.io.IOException
import java.net.NoRouteToHostException
import java.util.ArrayDeque
import java.util.ArrayList
import java.util.Locale
import java.util.Observable
import java.util.Observer
import java.util.Timer
import java.util.TimerTask

@SuppressLint("NewApi")
open class MainFragment : Fragment() {
    private var EMPTY_LIST_MESSAGE = ""
    private var isAnyNetInterfaceAvailable = false
    private var mTargetAdapter: TargetAdapter? = null
    private var mRadarReceiver = NetworkRadarReceiver()
    private var mUpdateReceiver = UpdateReceiver()
    private var mWipeReceiver = WipeReceiver()
    private var mMsfReceiver = MsfRpcdServiceReceiver()
    private var mConnectivityReceiver = ConnectivityReceiver()
    private var mMenu: Menu? = null
    private var mEmptyTextView: TextView? = null
    private var mToast: Toast? = null
    // Pantalla 01 (principal): buscador, filtros y tarjeta de red.
    private var mRootView: View? = null
    private var mIsDark = true
    private var mActiveFilter = FILTER_ALL
    private var mSearchQuery = ""
    private var mSearchInput: EditText? = null
    private var mChips: Array<TextView?>? = null
    private var mNetworkSubnet: TextView? = null
    private var mNetworkStatus: TextView? = null
    private var mStatDevices: TextView? = null
    private var mStatGateway: TextView? = null
    private var mStatMask: TextView? = null
    // Estado de escaneo en curso (botón central / «Escanear»).
    private var mScanPanel: View? = null
    private var mScanRadarIcon: ImageView? = null
    private var mScanTitle: TextView? = null
    private var mScanSubtitle: TextView? = null
    private var mScanDevicesFound: TextView? = null
    private var mScanElapsed: TextView? = null
    private var mScanProgress: View? = null
    private var mScanStopButton: TextView? = null
    private var mScanFailedState = false
    private var mScanFailureReason: String? = null
    private var mScanStopRequested = false
    private val mScanStateReceiver: ScanStateReceiver =
            ScanStateReceiver()
    // Refresco periodico de estados («En linea», conteos) mientras
    // la pantalla esta visible.
    private val mRefreshHandler: Handler =
            Handler(Looper.getMainLooper())
    private var mRefreshTicker: Runnable? = null
    private var mScanAnimator: ObjectAnimator? = null
    private val mScanHandler: Handler =
            Handler(Looper.getMainLooper())
    private var mScanTicker: Runnable? = null
    private var mScanStartElapsed = 0L
    private var mScanPanelVisible = false
    private var mLastBackPressTime: Long = 0
    private var mActionMode: ActionMode? = null
    private var lv: ListView? = null
    private var isRootMissing = false
    private var mIfaces: Array<String>? = null
    private var mIsCoreInstalled = false
    private var mIsDaemonBeating = false
    private var mIsConnectivityAvailable = false
    private var mIsUpdateDownloading = false
    private var mHaveAnyWifiInterface = true // TODO: check is device have a wifi interface
    private var mOfflineMode = false

    override fun onActivityResult(requestCode: Int, resultCode: Int,
                                 intent: Intent?) {
        if (requestCode == WIFI_CONNECTION_REQUEST && resultCode == AppCompatActivity.RESULT_OK
                && intent!!.hasExtra(WifiScannerFragment.CONNECTED)) {
            init()
        }
    }

    private fun onInitializationError(message: String?) {
        if (activity == null) return
        requireActivity().runOnUiThread(object : Runnable {
            override fun run() {
                try {
                    if (activity == null || requireActivity().isFinishing
                            || requireActivity().isDestroyed || !isAdded)
                        return
                    FatalDialog(getString(R.string.initialization_error),
                            message, message != null && message.contains(">"),
                            requireActivity()).show()
                } catch (ignored: Throwable) {
                    // Diálogo imposible (p. ej. permiso en pantalla):
                    // la app sigue abierta, el estado queda en la UI.
                }
            }
        })
    }

    private fun onCoreUpdated() {
        System.onCoreInstalled()
        requireActivity().runOnUiThread(object : Runnable {
            override fun run() {
                init()
                startAllServices()
                if (mTargetAdapter != null)
                    mTargetAdapter!!.applyFilter()
                notifyMenuChanged()
            }
        })
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View? {
        super.onCreate(savedInstanceState)
        setHasOptionsMenu(true)
        return inflater.inflate(R.layout.target_layout, container, false)
    }

    override fun onViewCreated(v: View, savedInstanceState: Bundle?) {
        val themePrefs: SharedPreferences = requireActivity().getSharedPreferences("THEME", 0)
        val isDark: Boolean = themePrefs.getBoolean("isDark", true)
        if (isDark) {
            requireActivity().setTheme(R.style.DarkTheme)
            v.setBackgroundColor(ContextCompat.getColor(requireActivity(), R.color.background_window_dark))
        } else {
            requireActivity().setTheme(R.style.AppTheme)
            v.setBackgroundColor(ContextCompat.getColor(requireActivity(), R.color.background_window))
        }
        mRootView = v
        mIsDark = isDark
        lv = v.findViewById<ListView>(R.id.android_list)

        // Cabecera en el layout como la imagen 01: ojo de
        // escaneo hexagonal transparente, c verde + Sploit
        // degradado y «Red local». La ActionBar se oculta para
        // no duplicarla; el menú vive en el botón de la derecha
        // y el ActionMode de selección se superpone igual.
        if (activity is AppCompatActivity) {
            val actionBar: ActionBar? = (activity as AppCompatActivity)
                    .supportActionBar
            actionBar?.hide()
        }
        val headerAdd: View? = v.findViewById(R.id.headerAddButton)
        headerAdd?.setOnClickListener(object : View.OnClickListener {
            override fun onClick(view: View) {
                showHeaderMenu(view, R.id.add)
            }
        })
        val headerOverflow: View? =
                v.findViewById(R.id.headerOverflowButton)
        headerOverflow?.setOnClickListener(
                object : View.OnClickListener {
                    override fun onClick(view: View) {
                        showHeaderMenu(view, 0)
                    }
                })

        // «Escanear» junto a Dispositivos (imagen 01): misma
        // acción real que el botón central.
        val devicesScan: View? = v.findViewById(R.id.devicesScanButton)
        devicesScan?.setOnClickListener(
                object : View.OnClickListener {
                    override fun onClick(view: View) {
                        startScanWithState()
                    }
                })

        mTargetAdapter = TargetAdapter()
        lv!!.emptyView = v.findViewById(android.R.id.empty)
        lv!!.adapter = mTargetAdapter
        System.setTargetListObserver(mTargetAdapter)

        lv!!.onItemClickListener = object : AdapterView.OnItemClickListener {

            override fun onItemClick(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {

                if (mActionMode != null) {
                    mTargetAdapter!!.toggleSelection(position)
                    return
                }

                val target = mTargetAdapter!!.getItem(position) as Target?
                if (target == null)
                    return
                System.setCurrentTarget(target)

                ThreadHelper.getSharedExecutor().execute(object : Runnable {
                    override fun run() {

                        startActivityForResult(Intent(requireActivity(),
                                ActionActivity::class.java), WIFI_CONNECTION_REQUEST)

                        requireActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein)
                    }
                })

                Toast.makeText(requireActivity(),
                        getString(R.string.selected_) + System.getCurrentTarget(),
                        Toast.LENGTH_SHORT).show()

            }
        }
        lv!!.onItemLongClickListener = object : AdapterView.OnItemLongClickListener {
            override fun onItemLongClick(parent: AdapterView<*>?, view: View?, position: Int, id: Long): Boolean {
                val t = mTargetAdapter!!.getItem(position) as Target?
                if (t == null)
                    return true
                if (t.getType() == Target.Type.NETWORK) {
                    if (mActionMode == null)
                        targetAliasPrompt(t)
                    return true
                }
                if (mActionMode == null) {
                    mTargetAdapter!!.clearSelection()
                    mActionMode = (activity as AppCompatActivity).startSupportActionMode(mActionModeCallback)
                }
                mTargetAdapter!!.toggleSelection(position)
                return true
            }
        }

        BrandHeader.applyBrand(v.findViewById<TextView>(
                R.id.txtBrandNameHome))
        setupHomeUi(v)

        mRadarReceiver.register(activity)
        mScanStateReceiver.register(activity)
        mUpdateReceiver.register(activity)
        mWipeReceiver.register(activity)
        mMsfReceiver.register(activity)
        mConnectivityReceiver.register(activity)

        try { init() } catch (t: Throwable) {
            System.errorLogging(if (t is Exception) t else Exception(t))
        }
        startAllServices()
        try { mTargetAdapter!!.applyFilter() } catch (ignored: Throwable) {}
    }

    override fun onResume() {
        super.onResume()
        if (mTargetAdapter != null)
            mTargetAdapter!!.applyFilter()
        // Si la sesion de escaneo sigue activa (p. ej. tras abrir un
        // detalle o volver de Red) el panel vuelve con su estado
        // real; si el radar paro mientras tanto, no se finge.
        restoreScanPanelIfActive()
        startRefreshTicker()
        // Botón central desde otro apartado: escaneo de red
        // automático con panel, una sola vez por pulsación.
        if (activity != null && requireActivity().intent != null
                && requireActivity().intent.getBooleanExtra(
                        MainActivity.EXTRA_START_NETWORK_SCAN, false)) {
            requireActivity().intent.removeExtra(
                    MainActivity.EXTRA_START_NETWORK_SCAN)
            if (view != null) {
                requireView().post(object : Runnable {
                    override fun run() {
                        startScanWithState()
                    }
                })
            } else {
                startScanWithState()
            }
        }
    }

    override fun onPause() {
        // Al salir de la pantalla se detienen animación y
        // cronómetro; el radar de red sigue como estaba.
        pauseScanUi()
        stopRefreshTicker()
        super.onPause()
    }

    /** Refresco de estados cada 5 s mientras la pantalla se ve. */
    private fun startRefreshTicker() {
        stopRefreshTicker()
        mRefreshTicker = object : Runnable {
            override fun run() {
                if (mTargetAdapter != null && activity != null)
                    mTargetAdapter!!.applyFilter()
                mRefreshHandler.postDelayed(this, 5000L)
            }
        }
        mRefreshHandler.postDelayed(mRefreshTicker!!, 5000L)
    }

    private fun stopRefreshTicker() {
        if (mRefreshTicker != null) {
            mRefreshHandler.removeCallbacks(mRefreshTicker!!)
            mRefreshTicker = null
        }
    }

    override fun onDestroyView() {
        hideScanPanel()
        super.onDestroyView()
    }

    // ---- Pantalla 01: buscador, tarjeta de red, chips y cabecera ----

    private fun setupHomeUi(v: View) {
        mSearchInput = v.findViewById<EditText>(R.id.searchInput)
        mNetworkSubnet = v.findViewById<TextView>(R.id.networkSubnet)
        mNetworkStatus = v.findViewById<TextView>(R.id.networkStatus)
        mStatDevices = v.findViewById<TextView>(R.id.statDevices)
        mStatGateway = v.findViewById<TextView>(R.id.statGateway)
        mStatMask = v.findViewById<TextView>(R.id.statMask)
        mScanPanel = v.findViewById(R.id.scanPanel)
        mScanRadarIcon = v.findViewById<ImageView>(R.id.scanRadarIcon)
        mScanTitle = v.findViewById<TextView>(R.id.scanTitle)
        mScanSubtitle = v.findViewById<TextView>(R.id.scanSubtitle)
        mScanDevicesFound = v.findViewById<TextView>(
                R.id.scanDevicesFound)
        mScanElapsed = v.findViewById<TextView>(R.id.scanElapsed)
        mScanProgress = v.findViewById(R.id.scanProgress)
        mScanStopButton = v.findViewById<TextView>(R.id.scanStopButton)
        val scanStopButton: View? = mScanStopButton
        scanStopButton?.setOnClickListener(object : View.OnClickListener {
            override fun onClick(view: View) {
                stopScanWithState()
            }
        })

        val chipIds = intArrayOf(R.id.chipAll, R.id.chipOnline,
                R.id.chipRouters, R.id.chipMobiles, R.id.chipEquipment)
        mChips = arrayOfNulls<TextView>(chipIds.size)
        for (i in chipIds.indices) {
            val filter = i
            mChips!![i] = v.findViewById<TextView>(chipIds[i])
            if (mChips!![i] != null) {
                mChips!![i]!!.setOnClickListener(object : View.OnClickListener {
                    override fun onClick(view: View) {
                        setActiveFilter(filter)
                    }
                })
            }
        }
        refreshChips()

        if (mSearchInput != null) {
            mSearchInput!!.addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int,
                                              count: Int, after: Int) {
                }

                override fun onTextChanged(s: CharSequence?, start: Int,
                                          before: Int, count: Int) {
                }

                override fun afterTextChanged(s: Editable?) {
                    mSearchQuery = if (s == null) ""
                            else s.toString().trim().lowercase(Locale.ROOT)
                    if (mTargetAdapter != null)
                        mTargetAdapter!!.applyFilter()
                }
            })
        }

        val filterButton: View? = v.findViewById(R.id.searchFilter)
        filterButton?.setOnClickListener(object : View.OnClickListener {
            override fun onClick(view: View) {
                if (mSearchQuery.isNotEmpty()
                        || mActiveFilter != FILTER_ALL) {
                    // Limpia la búsqueda y el filtro activos.
                    if (mSearchInput != null)
                        mSearchInput!!.setText("")
                    setActiveFilter(FILTER_ALL)
                } else {
                    // Sin filtro activo: selector de interfaz real.
                    displayNetworkInterfaces(true)
                }
            }
        })

        // Sin botón «Escanear» duplicado en la cabecera: el
        // escaneo de red lo lanza el botón central.

        BottomNav.setup(requireActivity(), v, BottomNav.DEVICES,
                object : Runnable {
                    override fun run() {
                        startScanWithState()
                    }
                })
    }

    private fun setActiveFilter(filter: Int) {
        mActiveFilter = filter
        refreshChips()
        if (mTargetAdapter != null)
            mTargetAdapter!!.applyFilter()
    }

    private fun refreshChips() {
        if (mChips == null || activity == null)
            return
        for (i in mChips!!.indices) {
            if (mChips!![i] == null)
                continue
            val selected = i == mActiveFilter
            mChips!![i]!!.setBackgroundResource(if (selected)
                    R.drawable.bg_chip_selected_ui
                    else R.drawable.bg_chip_ui)
            mChips!![i]!!.setTextColor(ContextCompat.getColor(requireActivity(),
                    if (selected) R.color.md_on_primary_dark
                            else (if (mIsDark) R.color.md_on_surface_variant_dark
                            else R.color.md_on_surface_variant_light)))
            mChips!![i]!!.setTypeface(null,
                    if (selected) Typeface.BOLD else Typeface.NORMAL)
        }
    }

    private fun refreshHeader() {
        refreshHeader(System.getTargets())
    }

    /**
     * Tarjeta «Mi red local» y conteos con datos reales: solo
     * dispositivos reales conectados (sin la red, sin la puerta de
     * enlace, sin este teléfono y sin perdidos) en la tarjeta, en
     * «Todos N», en el panel de escaneo y en los chips.
     */
    private fun refreshHeader(all: List<Target>) {
        val realDevices = DeviceState.countRealDevices(all)
        updateScanDevicesFound(realDevices)
        if (activity == null || mStatDevices == null)
            return

        mStatDevices!!.text = realDevices.toString()

        if (mChips != null) {
            val chipLabels = intArrayOf(R.string.ui_all,
                    R.string.ui_online, R.string.ui_routers,
                    R.string.ui_mobiles, R.string.ui_equipment)
            for (filter in 0 until minOf(mChips!!.size, chipLabels.size)) {
                if (mChips!![filter] == null)
                    continue
                var count = 0
                for (target in all) {
                    // Conteo con la busqueda activa (lo que se
                    // veria al tocar el chip), pero «Todos» sigue
                    // contando solo dispositivos reales: ni la
                    // red, ni la puerta, ni este telefono.
                    val inFilter = if (filter == FILTER_ALL)
                            DeviceState.isRealDevice(target)
                            else matchesFilter(target, filter)
                    if (inFilter && matchesSearch(target))
                        count++
                }
                mChips!![filter]!!.text = getString(chipLabels[filter]) +
                        " " + count
            }
        }

        var subnet = getString(R.string.ui_unknown)
        var gateway = getString(R.string.ui_unknown)
        var mask = getString(R.string.ui_unknown)
        var connected = false
        try {
            val network: Network? = System.getNetwork()
            if (network != null && network.isConnected()) {
                // Solo WiFi/LAN real: sin ella network es null y la
                // tarjeta queda en desconocido/desconectado, sin la
                // subred movil ni puerta 0.0.0.0.
                val representation = network.getNetworkRepresentation()
                if (representation.isNotEmpty())
                    subnet = representation
                val gatewayAddress: InetAddress? = if (network.haveGateway())
                        network.getGatewayAddress() else null
                if (gatewayAddress != null
                        && "0.0.0.0" != gatewayAddress.hostAddress)
                    gateway = gatewayAddress.hostAddress
                val netmask: InetAddress? = network.getNetmaskAddress()
                if (netmask != null)
                    mask = "/" + prefixLength(netmask)
                connected = network.isConnected() && !mOfflineMode
            }
        } catch (e: Exception) {
            System.errorLogging(e)
        }
        mNetworkSubnet!!.text = subnet
        mStatGateway!!.text = gateway
        mStatMask!!.text = mask
        mNetworkStatus!!.text = "● " + getString(if (connected)
                R.string.ui_connected else R.string.ui_disconnected)
        mNetworkStatus!!.setBackgroundResource(if (connected)
                R.drawable.bg_chip_online_ui else R.drawable.bg_chip_ui)
        mNetworkStatus!!.setTextColor(ContextCompat.getColor(requireActivity(),
                if (connected) R.color.md_primary_dark
                        else (if (mIsDark) R.color.md_on_surface_variant_dark
                        else R.color.md_on_surface_variant_light)))

        updateEmptyMessage(all)
    }

    private fun updateEmptyMessage(all: List<Target>) {
        if (mEmptyTextView == null && mRootView != null)
            mEmptyTextView = mRootView!!
                    .findViewById<TextView>(R.id.emptyTextView)
        if (mEmptyTextView == null)
            return
        val filtering = mSearchQuery.isNotEmpty()
                || mActiveFilter != FILTER_ALL
        var anyVisible = false
        for (t in all) {
            if (matchesActiveFilter(t) && matchesSearch(t)) {
                anyVisible = true
                break
            }
        }
        if (filtering && !anyVisible && all.isNotEmpty()) {
            mEmptyTextView!!.text = getString(R.string.ui_devices) + ": 0"
        } else if (all.isEmpty() && EMPTY_LIST_MESSAGE.isNotEmpty()) {
            mEmptyTextView!!.text = EMPTY_LIST_MESSAGE.replace(
                    "#STATUS#", getString(R.string.checking))
        } else if (all.isEmpty()) {
            mEmptyTextView!!.setText(R.string.no_connectivity)
        }
    }

    private fun vendorOf(target: Target): String? {
        if (target.getType() != Target.Type.ENDPOINT
                || target.getEndpoint() == null)
            return null
        try {
            return System.getMacVendor(target.getEndpoint()!!.getHardware())
        } catch (e: Exception) {
            return null
        }
    }

    /**
     * Tipo visual/filtro de un objetivo a partir de datos reales, en
     * orden de fiabilidad: red/remoto, puerta de enlace, tipo y SO
     * detectados por el Inspector, alias y fabricante MAC. Sin
     * evidencia suficiente es «Desconocido», nunca «Computadora»
     * por defecto.
     */
    private fun classifyTarget(target: Target): Int {
        if (target.getType() == Target.Type.NETWORK)
            return KIND_NETWORK
        if (target.getType() == Target.Type.REMOTE)
            return KIND_REMOTE
        if (target.isRouter())
            return KIND_ROUTER

        val deviceType = if (target.getDeviceType() == null) ""
                else target.getDeviceType()!!.lowercase(Locale.ROOT)
        val deviceOs = if (target.getDeviceOS() == null) ""
                else target.getDeviceOS()!!.lowercase(Locale.ROOT)
        val alias = if (target.hasAlias())
                target.getAlias()!!.lowercase(Locale.ROOT) else ""
        val vendor = vendorOf(target)
        val vendorLower = if (vendor == null) ""
                else vendor.lowercase(Locale.ROOT)

        // Datos detectados por el Inspector: los mas fiables.
        if (deviceType.contains("router")
                || deviceType.contains("gateway")
                || deviceType.contains("access point"))
            return KIND_ROUTER
        if (deviceType.contains("tv")
                || deviceType.contains("television"))
            return KIND_TV
        if (deviceType.contains("phone")
                || deviceType.contains("mobile")
                || deviceType.contains("smartphone")
                || deviceType.contains("tablet")
                || deviceOs.contains("android")
                || deviceOs.contains("ios"))
            return KIND_MOBILE
        if (containsAny(deviceType, COMPUTER_KEYWORDS)
                || containsAny(deviceOs, COMPUTER_KEYWORDS))
            return KIND_COMPUTER

        // Alias que puso el usuario o anuncia la red.
        if (containsAny(alias, ROUTER_ALIAS_KEYWORDS))
            return KIND_ROUTER
        if (containsAny(alias, TV_KEYWORDS))
            return KIND_TV
        if (containsAny(alias, MOBILE_ALIAS_KEYWORDS))
            return KIND_MOBILE
        if (containsAny(alias, COMPUTER_KEYWORDS))
            return KIND_COMPUTER

        // Fabricante MAC (OUI), solo marcas poco ambiguas.
        if (containsAny(vendorLower, ROUTER_VENDOR_KEYWORDS))
            return KIND_ROUTER
        if (containsAny(vendorLower, TV_KEYWORDS))
            return KIND_TV
        if (containsAny(vendorLower, MOBILE_VENDOR_KEYWORDS))
            return KIND_MOBILE

        return KIND_UNKNOWN
    }

    private fun matchesActiveFilter(target: Target): Boolean {
        return matchesFilter(target, mActiveFilter)
    }

    private fun matchesFilter(target: Target, filter: Int): Boolean {
        when (filter) {
            FILTER_ONLINE ->
                // Solo dispositivos reales en linea: ni la red, ni
                // la puerta, ni este telefono, ni perdidos, ni
                // remotos (su estado no se comprueba).
                return DeviceState.isRealDevice(target)
            FILTER_ROUTERS ->
                return classifyTarget(target) == KIND_ROUTER
            FILTER_MOBILES ->
                return classifyTarget(target) == KIND_MOBILE
            FILTER_EQUIPMENT ->
                return target.getType() == Target.Type.ENDPOINT
                        && classifyTarget(target) != KIND_ROUTER
                        && classifyTarget(target) != KIND_MOBILE
            FILTER_ALL ->
                return true
            else ->
                return true
        }
    }

    private fun matchesSearch(target: Target): Boolean {
        if (mSearchQuery.isEmpty())
            return true
        val haystack = StringBuilder()
        if (target.hasAlias())
            haystack.append(target.getAlias()).append(' ')
        haystack.append(target.getDisplayAddress()).append(' ')
        if (target.getHostname() != null)
            haystack.append(target.getHostname()).append(' ')
        if (target.getEndpoint() != null)
            haystack.append(target.getEndpoint()!!.getHardwareAsString())
                    .append(' ')
        val vendor = vendorOf(target)
        if (vendor != null)
            haystack.append(vendor).append(' ')
        if (target.getDeviceType() != null)
            haystack.append(target.getDeviceType()).append(' ')
        if (target.getDeviceOS() != null)
            haystack.append(target.getDeviceOS()).append(' ')
        if (isAdded) {
            when (classifyTarget(target)) {
                KIND_NETWORK ->
                    haystack.append(getString(R.string.ui_my_local_network))
                KIND_ROUTER ->
                    haystack.append(getString(R.string.ui_router))
                KIND_MOBILE ->
                    haystack.append(getString(R.string.ui_mobile))
                KIND_REMOTE ->
                    haystack.append(getString(R.string.ui_remote))
                KIND_TV -> {
                    haystack.append(getString(R.string.ui_equipment))
                    haystack.append(" tv television")
                }
                KIND_COMPUTER ->
                    haystack.append(getString(R.string.ui_computer))
                else ->
                    haystack.append(getString(R.string.ui_unknown))
            }
        }
        val text = haystack.toString().lowercase(Locale.ROOT)
        if (text.contains(mSearchQuery))
            return true
        // MAC/IP también sin separadores (p. ej. «8c71f8» o «1921681»).
        val strippedQuery = mSearchQuery.replace(Regex("[^a-z0-9]"), "")
        return strippedQuery.isNotEmpty()
                && text.replace(Regex("[^a-z0-9]"), "").contains(strippedQuery)
    }

    private fun descriptionOf(context: Context, target: Target, kind: Int): String {
        if (kind == KIND_NETWORK)
            return context.getString(R.string.network_subnet_mask)
        if (kind == KIND_REMOTE) {
            val address: String? = if (target.getAddress() != null)
                    target.getAddress()!!.hostAddress
                    else target.getHostname()
            return if (address == null)
                    context.getString(R.string.ui_unknown) else address
        }
        val vendor = vendorOf(target)
        val mac = if (target.getEndpoint() != null)
                target.getEndpoint()!!.getHardwareAsString() else ""
        var description: String
        if (vendor != null && vendor.isNotEmpty() && mac.isNotEmpty())
            description = vendor + " · " + mac
        else if (mac.isNotEmpty())
            description = mac
        else if (vendor != null && vendor.isNotEmpty())
            description = vendor
        else
            description = context.getString(R.string.ui_unknown)
        try {
            val network: Network? = System.getNetwork()
            if (network != null && target.getAddress() != null
                    && target.getAddress() == network.getLocalAddress())
                description += context.getString(R.string.this_device)
        } catch (e: Exception) {
            System.errorLogging(e)
        }
        return description
    }

    private fun startAllServices() {
        // Ningún servicio de arranque puede tumbar la app al abrir.
        try { startNetworkRadar() } catch (t: Throwable) { System.errorLogging(if (t is Exception) t else Exception(t)) }
        try { startUpdateChecker() } catch (t: Throwable) { System.errorLogging(if (t is Exception) t else Exception(t)) }
        try { AppReleaseChecker.check(activity) } catch (t: Throwable) { System.errorLogging(if (t is Exception) t else Exception(t)) }
        try { startRPCServer() } catch (t: Throwable) { System.errorLogging(if (t is Exception) t else Exception(t)) }
    }

    private fun notifyMenuChanged() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.HONEYCOMB)
            requireActivity().invalidateOptionsMenu()
        else
            configureMenu()
    }

    /**
     * Performs the firsts actions when the app starts.
     * called also when the user connects to a wifi from the app, and when the core is updated.
     */
    fun init() {
        loadInterfaces()
        isAnyNetInterfaceAvailable = (mIfaces!!.size > 0)
        mIsConnectivityAvailable = isConnectivityAvailable()

        mIsCoreInstalled = System.isCoreInstalled()
        mIsDaemonBeating = System.isCoreInitialized()

        // check minimum requirements for system initialization

        if (!mIsCoreInstalled) {
            EMPTY_LIST_MESSAGE = if (mIsConnectivityAvailable)
                    getString(R.string.missing_core_update) else
                    getString(R.string.no_connectivity)
            return
        } else if (!mIsDaemonBeating
                && !PrivilegeProvider.isRootEnabled()) {
            // Root desactivado por el usuario (o denegado antes): no
            // se vuelve a pedir su al arrancar. La app sigue en modo
            // degradado (Shizuku/normal) y Ajustes permite reactivarlo.
            EMPTY_LIST_MESSAGE = getString(R.string.ui_root_off_empty)
            initSystem()
            return
        } else if (!mIsDaemonBeating) {
            try {
                System.initCore()
                mIsDaemonBeating = true

                if (Client.hadCrashed()) {
                    Logger.warning("Client has previously crashed, building a crash report.")
                    CrashReporter.notifyNativeLibraryCrash()
                    onInitializationError(getString(R.string.JNI_crash_detected))
                    return
                }
            } catch (e: UnsatisfiedLinkError) {
                onInitializationError("hi developer, you missed to build JNI stuff, thanks for playing with me :)")
                return
            } catch (e: System.SuException) {
                // Su denegado ya no es fatal: sin root la app sigue en
                // modo degradado y el usuario puede activar Shizuku o
                // reintentar root desde Ajustes. No se finge root.
                PrivilegeProvider.onRootDeniedAtStartup()
                EMPTY_LIST_MESSAGE = getString(R.string.ui_root_off_empty)
                initSystem()
                return
            } catch (e: System.DaemonException) {
                Logger.error(e.message)
            }

            if (!mIsDaemonBeating) {
                if (mIsConnectivityAvailable) {
                    EMPTY_LIST_MESSAGE = getString(R.string.heart_attack_update)
                } else {
                    onInitializationError(getString(R.string.heart_attack))
                }
                return
            }
        }

        // if all is initialized, configure the network
        initSystem()
    }

    /** Menú real de la cabecera (mismo R.menu.main de siempre). */
    private fun showHeaderMenu(anchor: View, onlyItemId: Int) {
        val popup =
                android.widget.PopupMenu(requireActivity(), anchor)
        popup.menuInflater.inflate(R.menu.main,
                popup.menu)
        val menu: Menu = popup.menu
        // Misma visibilidad/estado que configureMenu().
        if (menu.findItem(R.id.add) != null)
            menu.findItem(R.id.add)!!
                    .isVisible = isAnyNetInterfaceAvailable
        if (menu.findItem(R.id.scan) != null)
            menu.findItem(R.id.scan)!!
                    .isVisible = mHaveAnyWifiInterface
        if (menu.findItem(R.id.wifi_ifaces) != null)
            menu.findItem(R.id.wifi_ifaces)!!
                    .isEnabled = canChangeInterface()
        if (menu.findItem(R.id.ss_monitor) != null)
            Services.getNetworkRadar()
                    .buildMenuItem(menu.findItem(R.id.ss_monitor)!!)
        if (menu.findItem(R.id.ss_msfrpcd) != null)
            Services.getMsfRpcdService()
                    .buildMenuItem(menu.findItem(R.id.ss_msfrpcd)!!)
        if (onlyItemId != 0) {
            val item: MenuItem? = menu.findItem(onlyItemId)
            if (item != null && item.isVisible) {
                onOptionsItemSelected(item)
                return
            }
        }
        popup.setOnMenuItemClickListener(
                object : android.widget.PopupMenu.OnMenuItemClickListener {
                    override fun onMenuItemClick(item: MenuItem): Boolean {
                        return onOptionsItemSelected(item)
                    }
                })
        popup.show()
    }

    override fun onCreateOptionsMenu(menu: Menu, inflater: MenuInflater) {
        inflater.inflate(R.menu.main, menu)

        mMenu = menu
        configureMenu()
        super.onCreateOptionsMenu(menu, inflater)
        requireActivity().onCreateOptionsMenu(menu)
    }

    private fun isConnectivityAvailable(): Boolean {
        return Network.isConnectivityAvailable(activity) || Network.isWifiConnected(activity)
    }

    fun configureMenu() {
        if (mMenu == null)
            return
        mMenu!!.findItem(R.id.add)!!.isVisible = isAnyNetInterfaceAvailable
        mMenu!!.findItem(R.id.scan)!!.isVisible = mHaveAnyWifiInterface
        mMenu!!.findItem(R.id.wifi_ifaces)!!.isEnabled = canChangeInterface()
        mMenu!!.findItem(R.id.new_session)!!.isEnabled = isAnyNetInterfaceAvailable
        mMenu!!.findItem(R.id.save_session)!!.isEnabled = isAnyNetInterfaceAvailable
        mMenu!!.findItem(R.id.restore_session)!!.isEnabled = isAnyNetInterfaceAvailable
    }

    override fun onPrepareOptionsMenu(menu: Menu) {
        super.onPrepareOptionsMenu(menu)
        var item: MenuItem = menu.findItem(R.id.ss_monitor)!!

        Services.getNetworkRadar().buildMenuItem(item)

        item = menu.findItem(R.id.ss_msfrpcd)!!

        Services.getMsfRpcdService().buildMenuItem(item)

        mMenu = menu
        requireActivity().onPrepareOptionsMenu(menu)
    }

    private fun initSystem(): Boolean {
        // retry
        try {
            System.init(requireActivity().applicationContext)
        } catch (e: Exception) {
            val isFatal = e !is NoRouteToHostException

            if (isFatal) {
                System.errorLogging(e)
                onInitializationError(System.getLastError())
            }

            return !isFatal
        }

        registerPlugins()
        return true
    }

    private fun registerPlugins() {
        if (System.getPlugins()!!.isNotEmpty())
            return

        System.registerPlugin(RouterPwn())
        System.registerPlugin(Traceroute())
        System.registerPlugin(PortScanner())
        System.registerPlugin(Inspector())
        System.registerPlugin(ExploitFinder())
        System.registerPlugin(LoginCracker())
        System.registerPlugin(Sessions())
        System.registerPlugin(MITM())
        System.registerPlugin(PacketForger())
    }

    private fun loadInterfaces() {
        var menuChanged: Boolean
        // Solo interfaces WiFi/LAN reales: la movil no se ofrece
        // como interfaz de red local.
        val interfaces: List<String> = Network.getAvailableInterfaces(activity)
        val size = interfaces.size

        if (mIfaces != null) {
            menuChanged = mIfaces!!.size != size
            menuChanged = menuChanged and (mIfaces!!.size <= 1 || size <= 1)
        } else {
            menuChanged = true
        }

        mIfaces = interfaces.toTypedArray()
        isAnyNetInterfaceAvailable = mIfaces!!.size > 0

        if (menuChanged) {
            requireActivity().runOnUiThread(object : Runnable {
                override fun run() {
                    notifyMenuChanged()
                }
            })
        }
    }

    private fun canChangeInterface(): Boolean {
        return mIfaces!!.size > 1 || (mOfflineMode && isAnyNetInterfaceAvailable)
    }

    private fun haveInterface(ifname: String?): Boolean {
        for (s in mIfaces!!) {
            if (s == ifname)
                return true
        }
        return false
    }

    private fun onNetworkInterfaceChanged() {
        var toastMessage: String? = null

        stopNetworkRadar()

        if (!System.reloadNetworkMapping()) {
            var ifname: String? = System.getIfname()

            ifname = ifname ?: getString(R.string.any_interface)

            toastMessage = String.format(getString(R.string.error_initializing_interface), ifname)
        } else {
            startNetworkRadar()
            registerPlugins()
        }

        val msg: String? = toastMessage

        requireActivity().runOnUiThread(object : Runnable {
            override fun run() {
                if (msg != null) {
                    Toast.makeText(requireActivity(), msg, Toast.LENGTH_LONG).show()
                }
                if (mTargetAdapter != null)
                    mTargetAdapter!!.applyFilter()
                notifyMenuChanged()
            }
        })
    }

    private fun onConnectionLost() {
        if (mOfflineMode)
            return

        mOfflineMode = true

        stopNetworkRadar()
        System.markNetworkAsDisconnected()

        requireActivity().runOnUiThread(object : Runnable {
            override fun run() {
                ConfirmDialog(getString(R.string.connection_lost),
                        getString(R.string.connection_lost_prompt), requireActivity(),
                        object : ConfirmDialogListener {
                            override fun onConfirm() {
                                mOfflineMode = false
                                System.setIfname(null)
                                onNetworkInterfaceChanged()
                            }

                            override fun onCancel() {
                            }
                        }).show()
                refreshHeader()
            }
        })
    }

    private fun onConnectionResumed() {
        if (!mOfflineMode)
            return
        mOfflineMode = false
        System.markInitialNetworkTargetsAsConnected()
        startNetworkRadar()
        if (activity != null) {
            requireActivity().runOnUiThread(object : Runnable {
                override fun run() {
                    if (mTargetAdapter != null)
                        mTargetAdapter!!.applyFilter()
                }
            })
        }
    }

    /**
     * Displays a dialog for choose a network interface
     *
     * @param forceDialog forces to show the dialog even if there's only one interface
     */
    private fun displayNetworkInterfaces(forceDialog: Boolean) {
        // reload the interfaces list if we've invoked the dialog from the menu
        loadInterfaces()
        val autoload = !forceDialog && mIfaces!!.size == 1

        if (autoload) {
            System.setIfname(mIfaces!![0])
            onNetworkInterfaceChanged()
        } else if (isAnyNetInterfaceAvailable) {
            val title = getString(R.string.iface_dialog_title)

            ListChoiceDialog(title, mIfaces!!, requireActivity(), object : ChoiceDialog.ChoiceDialogListener {
                override fun onChoice(index: Int) {
                    System.setIfname(mIfaces!![index])
                    onNetworkInterfaceChanged()
                }
            }).show()
        } else {
            ErrorDialog(getString(android.R.string.dialog_alert_title),
                    getString(R.string.iface_error_no_available), requireActivity()).show()
        }
    }

    //FIXME: This method is never called. Is this a bug?
    private fun displayNetworkInterfaces() {
        displayNetworkInterfaces(false)
    }

    private fun targetAliasPrompt(target: Target?) {
        if (target == null || activity == null)
            return

        InputDialog(getString(R.string.target_alias),
                getString(R.string.set_alias),
                if (target.hasAlias()) target.getAlias() else "", true,
                false, requireActivity(), object : InputDialogListener {
            override fun onInputEntered(input: String) {
                target.setAlias(input)
                // Fuera de sesion: por MAC/host en preferencias, para
                // que el alias sobreviva a sesiones y reinicios.
                DeviceState.savePersistentAlias(target, input)
                mTargetAdapter!!.applyFilter()
            }
        }).show()
    }

    private var mActionModeCallback: ActionMode.Callback = object : ActionMode.Callback {

        override fun onCreateActionMode(mode: ActionMode, menu: Menu): Boolean {
            val inflater: MenuInflater = mode.menuInflater
            inflater.inflate(R.menu.main_multi, menu)
            return true
        }

        override fun onPrepareActionMode(mode: ActionMode, menu: Menu): Boolean {
            // Título, plugins comunes y objetivos del multi-ataque
            // cuentan solo la selección VISIBLE (filtro/búsqueda
            // activos). La selección oculta se conserva, se anuncia
            // en el título y nunca entra en la acción.
            val visible = mTargetAdapter!!.getSelectedCount()
            val hidden = mTargetAdapter!!.getHiddenSelectedCount()
            if (hidden > 0)
                mode.title = getString(
                        R.string.ui_selected_visible_hidden,
                        visible, hidden)
            else
                mode.title = visible.toString() + " " + getString((if (visible > 1)
                        R.string.targets_selected
                        else R.string.target_selected))
            val item: MenuItem? = menu.findItem(R.id.multi_action)
            if (item != null) {
                item.setIcon((if (visible > 1)
                        R.drawable.ic_hex_phone
                        else R.drawable.ic_hex_edit))
                item.isEnabled = visible > 0
            }
            return false
        }

        override fun onActionItemClicked(mode: ActionMode, item: MenuItem): Boolean {
            when (item.itemId) {
                R.id.multi_action -> {
                    // Solo visibles: la misma selección que anuncia el
                    // título y sobre la que se calculan los plugins
                    // comunes y los objetivos enviados al servicio.
                    val selected: ArrayList<Target> =
                            mTargetAdapter!!.getSelected()
                    if (selected.isEmpty()) {
                        // Sin visibles (p. ej. todo lo seleccionado
                        // quedó oculto por el filtro): estado claro,
                        // sin selected[0] y sin cerrar el modo, para
                        // que se pueda limpiar el filtro/búsqueda.
                        Toast.makeText(requireActivity(),
                                R.string.ui_no_visible_selected,
                                Toast.LENGTH_LONG).show()
                        return true
                    }
                    if (selected.size == 1) {
                        targetAliasPrompt(selected[0])
                        mode.finish()
                        return true
                    }
                    val commonPlugins: ArrayList<Plugin> =
                            System.getPluginsForTarget(selected[0])
                    for (i in 1 until selected.size) {
                        val targetPlugins: ArrayList<Plugin> = System
                                .getPluginsForTarget(selected[i])
                        val removeThem: ArrayList<Plugin> =
                                ArrayList<Plugin>()
                        for (plugin in commonPlugins) {
                            if (!targetPlugins.contains(plugin))
                                removeThem.add(plugin)
                        }
                        for (plugin in removeThem)
                            commonPlugins.remove(plugin)
                    }
                    // Solo acciones con trabajador real en
                    // MultiAttackService (escaneo de puertos,
                    // inspector y buscador de exploits): Trace y
                    // Login cracker estan «not implemented yet» en
                    // el servicio y el resto de plugins no tiene
                    // trabajador alli; ofrecerlos seria un boton
                    // que no hace nada.
                    val noWorker: ArrayList<Plugin> =
                            ArrayList<Plugin>()
                    for (plugin in commonPlugins) {
                        val name = plugin.getName()
                        if (name != R.string.port_scanner
                                && name != R.string.inspector
                                && name != R.string.exploit_finder)
                            noWorker.add(plugin)
                    }
                    for (plugin in noWorker)
                        commonPlugins.remove(plugin)
                    if (commonPlugins.isEmpty()) {
                        ErrorDialog(getString(R.string.error),
                                getString(R.string.ui_no_common_actions),
                                requireActivity()).show()
                        return true
                    }
                    val actions = IntArray(commonPlugins.size)
                    for (i in actions.indices)
                        actions[i] = commonPlugins[i].getName()
                    // Índices globales de los visibles seleccionados,
                    // capturados ahora: mode.finish() limpia la
                    // selección y el diálogo responde después.
                    val globalPositions: IntArray = mTargetAdapter!!
                            .getSelectedGlobalPositions()
                    MultipleChoiceDialog(R.string.choose_method,
                            actions, requireActivity(),
                            object : MultipleChoiceDialog
                                    .MultipleChoiceDialogListener {
                                override fun onChoice(choices: IntArray) {
                                    if (activity == null)
                                        return
                                    if (choices.isEmpty()
                                            || globalPositions.isEmpty()) {
                                        Toast.makeText(requireActivity(),
                                                R.string.ui_no_action_selected,
                                                Toast.LENGTH_SHORT).show()
                                        return
                                    }
                                    val selectedActions =
                                            IntArray(choices.size)
                                    for (i in selectedActions.indices) {
                                        if (choices[i] < 0
                                                || choices[i]
                                                >= actions.size)
                                            return
                                        selectedActions[i] =
                                                actions[choices[i]]
                                    }
                                    val intent = Intent(
                                            requireActivity(),
                                            MultiAttackService::class.java)
                                    intent.putExtra(
                                            MultiAttackService.MULTI_TARGETS,
                                            globalPositions)
                                    intent.putExtra(
                                            MultiAttackService.MULTI_ACTIONS,
                                            selectedActions)
                                    requireActivity().startService(intent)
                                }
                            }).show()
                    mode.finish() // Action picked, so close the CAB
                    return true
                }
                else ->
                    return false
            }
        }

        // called when the user exits the action mode
        override fun onDestroyActionMode(mode: ActionMode) {
            mActionMode = null
            mTargetAdapter!!.clearSelection()
        }
    }

    fun startUpdateChecker() {
        startUpdateChecker(false)
    }

    fun startUpdateChecker(force: Boolean) {
        if (!isConnectivityAvailable() || mIsUpdateDownloading)
            return
        if (System.getSettings().getBoolean("PREF_CHECK_UPDATES", true)) {
            UpdateChecker(requireActivity(), force).start()
            mIsUpdateDownloading = true
            schedulePeriodicUpdateCheck()
        } else {
            InternalBroadcasts.send(activity, Intent(UpdateChecker.UPDATE_NOT_AVAILABLE))
            mIsUpdateDownloading = false
        }
    }

    private val mUpdateHandler: android.os.Handler =
            android.os.Handler(android.os.Looper.getMainLooper())
    private var mPeriodicUpdateCheck: Runnable? = null

    /** Recomprobación periódica mientras la app sigue abierta (6 h). */
    private fun schedulePeriodicUpdateCheck() {
        if (mPeriodicUpdateCheck != null)
            mUpdateHandler.removeCallbacks(mPeriodicUpdateCheck!!)
        mPeriodicUpdateCheck = object : Runnable {
            override fun run() {
                mIsUpdateDownloading = false
                startUpdateChecker(false)
            }
        }
        mUpdateHandler.postDelayed(mPeriodicUpdateCheck!!,
                6L * 60L * 60L * 1000L)
    }

    fun startNetworkRadar() {
        if (!isAnyNetInterfaceAvailable || !mIsDaemonBeating) {
            return
        }
        ThreadHelper.getSharedExecutor().execute(object : Runnable {
            override fun run() {
                Services.getNetworkRadar().start()
            }
        })
    }

    /**
     * Escaneo lanzado por el usuario (botón central, «Escanear» o
     * menú). El radar es un monitor continuo: el panel muestra
     * «Iniciando» hasta que el proceso confirma el arranque
     * (NRDR_STARTED), «Escaneando» con la explicación de monitor
     * continuo y conteo solo de dispositivos reales, o el fallo con
     * su causa si no puede arrancar. Nunca gira como si escaneara
     * sin confirmación. El arranque automático de
     * startAllServices() no pasa por aquí y no muestra el panel.
     */
    fun startScanWithState() {
        if (mScanPanel == null || activity == null)
            return
        val radar: NetworkRadar = Services.getNetworkRadar()
        if (radar.isUserScanActive() || LanSweepScanner.isRunning()) {
            // Ya hay una sesión: mostrar su estado real, no reiniciar.
            showScanPanel()
            return
        }
        mScanFailedState = false
        mScanFailureReason = null
        mScanStopRequested = false
        mScanStartElapsed = SystemClock.elapsedRealtime()

        if (!isAnyNetInterfaceAvailable || System.getNetwork() == null
                || System.getNetwork()!!.getLocalAddress() == null) {
            AppLog.log("escaneo", "Escaneo de red no iniciado: " +
                    "sin interfaz de red disponible")
            showScanPanel()
            showScanFailed(getString(R.string.ui_scan_no_interface))
            return
        }

        AppLog.log("escaneo", "Escaneo de red iniciado desde " +
                "el botón central")
        showScanPanel()
        // Barrido LAN real sin root: resultados inmediatos en
        // Dispositivos aunque el daemon del core no responda.
        val sweep = LanSweepScanner.start(
                object : LanSweepScanner.Callback {
                    override fun onFinished(alive: Int,
                                           added: Int,
                                           elapsedMillis: Long,
                                           cancelled: Boolean) {
                        if (activity == null)
                            return
                        requireActivity().runOnUiThread(object : Runnable {
                            override fun run() {
                                onSweepFinished(alive, added,
                                        elapsedMillis, cancelled)
                            }
                        })
                    }
                })
        if (!sweep)
            AppLog.log("escaneo", "Barrido LAN no arrancó " +
                    "(ya en curso o sin red IPv4)")

        val failure: String? = scanStartFailureReason()
        if (failure == null) {
            val generation = radar.beginUserScan()
            if (!radar.isRunning()) {
                ThreadHelper.getSharedExecutor().execute(object : Runnable {
                    override fun run() {
                        Services.getNetworkRadar()
                                .startUserScan(generation)
                    }
                })
            }
        } else {
            // Sin daemon el barrido LAN es el escaneo; no se finge
            // fallo ni se deja el botón sin hacer nada.
            AppLog.log("escaneo", "Radar del core no disponible (" +
                    failure + "); escaneo por barrido LAN")
        }
        updateScanPanelState()
    }

    /** Fin del barrido: resumen y cierre si no queda radar activo. */
    private fun onSweepFinished(alive: Int, added: Int,
                                 elapsedMillis: Long,
                                 cancelled: Boolean) {
        if (mTargetAdapter != null)
            mTargetAdapter!!.applyFilter()
        updateScanDevicesFound(
                DeviceState.countRealDevices(System.getTargets()))
        if (Services.getNetworkRadar().isUserScanActive()) {
            // El radar sigue como monitor continuo: el panel queda
            // con su estado real.
            updateScanPanelState()
            return
        }
        if (!mScanPanelVisible || mScanFailedState)
            return
        hideScanPanel()
        if (!cancelled && activity != null) {
            val summary = getString(R.string.ui_devices_found,
                    DeviceState.countRealDevices(System.getTargets())) +
                    " · " + getString(R.string.ui_elapsed,
                    formatElapsed(elapsedMillis / 1000L))
            Toast.makeText(requireActivity(), summary,
                    Toast.LENGTH_LONG).show()
        }
    }

    /** Causa por la que el radar no puede arrancar, o null si puede. */
    private fun scanStartFailureReason(): String? {
        if (!isAnyNetInterfaceAvailable || System.getNetwork() == null)
            return getString(R.string.ui_scan_no_interface)
        if (!mIsDaemonBeating)
            return getString(R.string.ui_scan_daemon_unavailable)
        try {
            if (!System.getTools().networkRadar.isEnabled())
                return getString(R.string.ui_scan_daemon_unavailable)
        } catch (e: Exception) {
            System.errorLogging(e)
            return getString(R.string.ui_scan_daemon_unavailable)
        }
        return null
    }

    private fun showScanPanel() {
        mScanPanelVisible = true
        if (mScanPanel != null)
            mScanPanel!!.visibility = View.VISIBLE
        updateScanDevicesFound(
                DeviceState.countRealDevices(System.getTargets()))
        updateScanElapsed()
        updateScanPanelState()
        resumeScanUi()
    }

    /** Vuelve a mostrar el panel si la sesión sigue activa. */
    private fun restoreScanPanelIfActive() {
        val radar: NetworkRadar = Services.getNetworkRadar()
        if (radar.isUserScanActive() || LanSweepScanner.isRunning()) {
            mScanFailedState = false
            mScanFailureReason = null
            if (radar.isUserScanActive())
                mScanStartElapsed = radar.getUserScanStartElapsed()
            showScanPanel()
        } else if (mScanPanelVisible && !mScanFailedState) {
            // La sesión terminó mientras no se veía la pantalla.
            hideScanPanel()
        } else if (mScanPanelVisible) {
            resumeScanUi()
        }
    }

    /** Título, subtítulo, progreso y giro según el estado real. */
    private fun updateScanPanelState() {
        if (!mScanPanelVisible || activity == null)
            return
        val radar: NetworkRadar = Services.getNetworkRadar()
        if (mScanFailedState) {
            mScanTitle?.setText(R.string.ui_scan_failed)
            if (mScanSubtitle != null)
                mScanSubtitle!!.text = if (mScanFailureReason == null)
                        getString(R.string.net_discovery_start_failed)
                        else mScanFailureReason
            if (mScanProgress != null)
                mScanProgress!!.visibility = View.GONE
            mScanStopButton?.setText(R.string.ui_close)
            pauseScanAnimator()
            setCenterRadarAnimating(false)
            return
        }
        val confirmed = radar.isUserScanConfirmed()
                || LanSweepScanner.isRunning()
        if (mScanTitle != null)
            mScanTitle!!.setText(if (confirmed)
                    R.string.ui_scanning else R.string.ui_scan_starting)
        if (mScanSubtitle != null)
            mScanSubtitle!!.setText(if (radar.isUserScanActive())
                    R.string.ui_scan_monitor_continuous
                    else R.string.ui_scan_sweep_subtitle)
        if (mScanProgress != null)
            mScanProgress!!.visibility = View.VISIBLE
        mScanStopButton?.setText(R.string.ui_stop_scan)
        // Panel y botón central solo giran con el escaneo
        // real confirmado; «iniciando» no finge escaneo.
        if (confirmed) {
            resumeScanAnimator()
            setCenterRadarAnimating(true)
        } else {
            pauseScanAnimator()
            setCenterRadarAnimating(false)
        }
    }

    private fun showScanFailed(reason: String?) {
        mScanFailedState = true
        mScanFailureReason = reason
        updateScanDevicesFound(
                DeviceState.countRealDevices(System.getTargets()))
        updateScanElapsed()
        updateScanPanelState()
    }

    /**
     * «Detener»: cierra la sesión con resumen. Si el descubrimiento
     * ya corría de fondo antes de la sesión, sigue activo; si lo
     * arrancó la sesión, se detiene. En estado de fallo solo cierra
     * el panel.
     */
    fun stopScanWithState() {
        if (mScanFailedState) {
            mScanFailedState = false
            mScanFailureReason = null
            hideScanPanel()
            return
        }
        mScanStopRequested = true
        LanSweepScanner.cancel()
        AppLog.log("escaneo", "Escaneo de red detenido por el usuario")
        val found = DeviceState.countRealDevices(
                System.getTargets())
        val elapsedMillis = Math.max(0L,
                SystemClock.elapsedRealtime() - mScanStartElapsed)
        hideScanPanel()
        ThreadHelper.getSharedExecutor().execute(object : Runnable {
            override fun run() {
                val keepBackground = Services
                        .getNetworkRadar().endUserScan()
                if (activity == null)
                    return
                requireActivity().runOnUiThread(object : Runnable {
                    override fun run() {
                        showScanSummary(found, elapsedMillis,
                                keepBackground)
                    }
                })
            }
        })
    }

    /** Resumen al detener: dispositivos reales y tiempo real. */
    private fun showScanSummary(found: Int, elapsedMillis: Long,
                                 keepBackground: Boolean) {
        if (activity == null)
            return
        var summary = getString(R.string.ui_devices_found, found) +
                " · " + getString(R.string.ui_elapsed,
                formatElapsed(elapsedMillis / 1000L))
        if (keepBackground)
            summary += " · " + getString(
                    R.string.ui_scan_background_kept)
        Toast.makeText(requireActivity(), summary,
                Toast.LENGTH_LONG).show()
    }

    private fun hideScanPanel() {
        mScanPanelVisible = false
        pauseScanUi()
        if (mScanRadarIcon != null)
            mScanRadarIcon!!.rotation = 0f
        if (mScanPanel != null)
            mScanPanel!!.visibility = View.GONE
    }

    /** Detiene animación y cronómetro sin ocultar el panel. */
    /** Barrido del radar central: gira solo escaneando. */
    private fun setCenterRadarAnimating(animate: Boolean) {
        if (view == null)
            return
        // Barrido girando + pulso; al parar/cancelar/fallar se
        // detiene al instante, sin esperar al vigilante.
        BottomNav.setCenterAnimation(
                requireView().findViewById<View>(R.id.navScanCenter),
                animate)
    }

    private fun pauseScanUi() {
        setCenterRadarAnimating(false)
        pauseScanAnimator()
        if (mScanTicker != null) {
            mScanHandler.removeCallbacks(mScanTicker!!)
            mScanTicker = null
        }
    }

    private fun pauseScanAnimator() {
        if (mScanAnimator != null) {
            mScanAnimator!!.cancel()
            mScanAnimator = null
        }
        if (mScanRadarIcon != null)
            mScanRadarIcon!!.rotation = 0f
    }

    private fun resumeScanAnimator() {
        if (!mScanPanelVisible || mScanFailedState
                || mScanAnimator != null || mScanRadarIcon == null)
            return
        mScanAnimator = ObjectAnimator.ofFloat(mScanRadarIcon!!,
                "rotation", mScanRadarIcon!!.rotation,
                mScanRadarIcon!!.rotation + 360f)
        mScanAnimator!!.duration = 1400L
        mScanAnimator!!.repeatCount = ValueAnimator.INFINITE
        mScanAnimator!!.interpolator = LinearInterpolator()
        mScanAnimator!!.start()
    }

    /** (Re)arranca el cronómetro del panel y vigila el arranque. */
    private fun resumeScanUi() {
        if (!mScanPanelVisible || mScanPanel == null)
            return
        updateScanPanelState()
        if (mScanTicker == null) {
            mScanTicker = object : Runnable {
                override fun run() {
                    if (!mScanPanelVisible)
                        return
                    updateScanDevicesFound(DeviceState
                            .countRealDevices(System.getTargets()))
                    if (!mScanFailedState)
                        updateScanElapsed()
                    checkScanStartTimeout()
                    updateScanPanelState()
                    mScanHandler.postDelayed(this, 500L)
                }
            }
            mScanHandler.postDelayed(mScanTicker!!, 500L)
        }
    }

    /**
     * Si en 10 s el radar ni confirmó ni anunció el fallo, se
     * muestra el fallo en vez de seguir «iniciando» para siempre.
     */
    private fun checkScanStartTimeout() {
        if (mScanFailedState)
            return
        val radar: NetworkRadar = Services.getNetworkRadar()
        if (!radar.isUserScanActive() || radar.isUserScanConfirmed()
                || LanSweepScanner.isRunning())
            return
        if (SystemClock.elapsedRealtime() - mScanStartElapsed
                < 10000L)
            return
        radar.cancelUserScan()
        showScanFailed(getString(
                R.string.ui_scan_daemon_unavailable))
    }

    /** Conteo de dispositivos reales, sin inventar ninguno. */
    private fun updateScanDevicesFound(count: Int) {
        if (!mScanPanelVisible || mScanDevicesFound == null
                || activity == null)
            return
        mScanDevicesFound!!.text =
                getString(R.string.ui_devices_found, count)
    }

    /** Tiempo transcurrido real desde que se lanzó el escaneo. */
    private fun updateScanElapsed() {
        if (!mScanPanelVisible || mScanElapsed == null
                || activity == null)
            return
        val seconds = Math.max(0L, (SystemClock.elapsedRealtime()
                - mScanStartElapsed) / 1000L)
        mScanElapsed!!.text = getString(R.string.ui_elapsed,
                formatElapsed(seconds))
    }

    /**
     * Confirmación/fallo/parada reales del proceso radar para el
     * panel. No toca el receptor de actualizaciones.
     */
    private inner class ScanStateReceiver : ManagedReceiver() {
        private val mFilter: IntentFilter

        init {
            mFilter = IntentFilter()
            mFilter.addAction(NetworkRadar.NRDR_STARTED)
            mFilter.addAction(NetworkRadar.NRDR_START_FAILED)
            mFilter.addAction(NetworkRadar.NRDR_STOPPED)
        }

        override fun getFilter(): IntentFilter? {
            return mFilter
        }

        override fun onReceive(context: Context?, intent: Intent?) {
            if (activity == null || intent == null)
                return
            requireActivity().runOnUiThread(object : Runnable {
                override fun run() {
                    onScanStateIntent(intent.action)
                }
            })
        }
    }

    private fun onScanStateIntent(action: String?) {
        if (!mScanPanelVisible || action == null)
            return
        if (NetworkRadar.NRDR_STARTED == action) {
            mScanFailedState = false
            mScanFailureReason = null
            updateScanPanelState()
        } else if (NetworkRadar.NRDR_START_FAILED == action) {
            if (!mScanStopRequested && !LanSweepScanner.isRunning())
                showScanFailed(getString(
                        R.string.net_discovery_start_failed))
            else
                updateScanPanelState()
        } else if (NetworkRadar.NRDR_STOPPED == action) {
            if (mScanStopRequested) {
                mScanStopRequested = false
                return
            }
            // Parada no pedida desde el panel (menú, pérdida de
            // conexión, cambio de interfaz): resumen y cierre.
            if (!mScanFailedState) {
                showScanSummary(DeviceState.countRealDevices(
                        System.getTargets()),
                        Math.max(0L, SystemClock.elapsedRealtime()
                                - mScanStartElapsed), false)
            }
            hideScanPanel()
        }
    }

    fun stopNetworkRadar() {
        // Parada explícita del descubrimiento: la sesión del panel
        // se cierra con resumen y no queda girando.
        if (mScanPanelVisible && !mScanFailedState
                && Services.getNetworkRadar().isUserScanActive()
                && activity != null
                && !requireActivity().isFinishing) {
            mScanStopRequested = true
            showScanSummary(DeviceState.countRealDevices(
                    System.getTargets()),
                    Math.max(0L, SystemClock.elapsedRealtime()
                            - mScanStartElapsed), false)
            hideScanPanel()
        }
        Services.getNetworkRadar().cancelUserScan()
        ThreadHelper.getSharedExecutor().execute(object : Runnable {
            override fun run() {
                Services.getNetworkRadar().stop()
            }
        })
    }

    /**
     * start MSF RPC Daemon
     */
    fun startRPCServer() {
        ThreadHelper.getSharedExecutor().execute(object : Runnable {
            override fun run() {
                if (Services.getMsfRpcdService().isAvailable())
                    Services.getMsfRpcdService().start()
            }
        })
    }

    /**
     * stop MSF RPC Daemon
     */
    fun StopRPCServer() {
        ThreadHelper.getSharedExecutor().execute(object : Runnable {
            override fun run() {
                Services.getMsfRpcdService().stop()
            }
        })
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        when (item.itemId) {

            R.id.add -> {
                InputDialog(getString(R.string.add_custom_target),
                        getString(R.string.enter_url), requireActivity(),
                        object : InputDialogListener {
                            override fun onInputEntered(input: String) {
                                val target: Target? = Target.getFromString(input)
                                if (target != null) {
                                    ThreadHelper.getSharedExecutor().execute(object : Runnable {
                                        override fun run() {
                                            System.addOrderedTarget(target)
                                        }
                                    })
                                } else
                                    ErrorDialog(getString(R.string.error),
                                            getString(R.string.invalid_target),
                                            requireActivity()).show()
                            }
                        }).show()
                return true
            }

            R.id.scan -> {
                startScanWithState()
                return true
            }

            R.id.wifi_ifaces -> {
                displayNetworkInterfaces(true)
                return true
            }

            R.id.wifi_scan -> {
                stopNetworkRadar()

                mRadarReceiver.unregister()
                mUpdateReceiver.unregister()

                startActivityForResult(Intent(requireActivity(),
                        WifiScannerActivity::class.java), WIFI_CONNECTION_REQUEST)
                requireActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein)
                return true
            }

            R.id.new_session -> {
                ConfirmDialog(getString(R.string.warning),
                        getString(R.string.warning_new_session), requireActivity(),
                        object : ConfirmDialogListener {
                            override fun onConfirm() {
                                try {
                                    System.reset()

                                    Toast.makeText(
                                            requireActivity(),
                                            getString(R.string.new_session_started),
                                            Toast.LENGTH_SHORT).show()
                                } catch (e: Exception) {
                                    FatalDialog(getString(R.string.error), e
                                            .toString(), requireActivity()).show()
                                }
                            }

                            override fun onCancel() {
                            }

                        }).show()

                return true
            }

            R.id.save_session -> {
                InputDialog(getString(R.string.save_session),
                        getString(R.string.enter_session_name),
                        System.getSessionName(), true, false, requireActivity(),
                        object : InputDialogListener {
                            override fun onInputEntered(input: String) {
                                val name = input.trim().replace("/", "")
                                        .replace("..", "")

                                if (name.isNotEmpty()) {
                                    try {
                                        val filename = System.saveSession(name)

                                        Toast.makeText(
                                                requireActivity(),
                                                getString(R.string.session_saved_to) +
                                                        filename + " .",
                                                Toast.LENGTH_SHORT).show()
                                    } catch (e: IOException) {
                                        ErrorDialog(getString(R.string.error),
                                                e.toString(), requireActivity())
                                                .show()
                                    }
                                } else
                                    ErrorDialog(getString(R.string.error),
                                            getString(R.string.invalid_session),
                                            requireActivity()).show()
                            }
                        }).show()
                return true
            }

            R.id.restore_session -> {
                val sessions: ArrayList<String> = System
                        .getAvailableSessionFiles()

                if (sessions.size > 0) {
                    SpinnerDialog(getString(R.string.select_session),
                            getString(R.string.select_session_file),
                            sessions.toTypedArray(),
                            requireActivity(), object : SpinnerDialogListener {
                        override fun onItemSelected(index: Int) {
                            val session = sessions[index]

                            try {
                                System.loadSession(session)
                            } catch (e: Exception) {
                                e.printStackTrace()
                                ErrorDialog(getString(R.string.error),
                                        e.message, requireActivity())
                                        .show()
                            }
                        }
                    }).show()
                } else
                    ErrorDialog(getString(R.string.error),
                            getString(R.string.no_session_found), requireActivity())
                            .show()
                return true
            }

            R.id.settings -> {
                startActivity(Intent(requireActivity(), SettingsUiActivity::class.java))
                requireActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein)
                return true
            }

            R.id.ss_monitor -> {
                Thread(object : Runnable {
                    override fun run() {
                        Services.getNetworkRadar().onMenuClick(requireActivity(), item)
                    }
                }).start()
                return true
            }

            R.id.ss_msfrpcd -> {
                Thread(object : Runnable {
                    override fun run() {
                        Services.getMsfRpcdService().onMenuClick(requireActivity(), item)
                    }
                }).start()
                return true
            }

            R.id.submit_issue -> {
                val uri = getString(R.string.github_new_issue_url)
                val browser = Intent(Intent.ACTION_VIEW, Uri.parse(uri))
                startActivity(browser)
                // for fat-tire:
                //   String.format(getString(R.string.issue_message), getString(R.string.github_issues_url), getString(R.string.github_new_issue_url));
                return true
            }

            R.id.about -> {
                AboutDialog(requireActivity()).show()
                return true
            }

            else ->
                return super.onOptionsItemSelected(item)
        }
    }

    fun onBackPressed() {
        if (mLastBackPressTime < java.lang.System.currentTimeMillis() - 4000) {
            mToast = Toast.makeText(requireActivity(), getString(R.string.press_back),
                    Toast.LENGTH_SHORT)
            mToast!!.show()
            mLastBackPressTime = java.lang.System.currentTimeMillis()
        } else {
            if (mToast != null)
                mToast!!.cancel()

            ConfirmDialog(getString(R.string.exit),
                    getString(R.string.close_confirm), requireActivity(),
                    object : ConfirmDialogListener {
                        override fun onConfirm() {
                            requireActivity().finish()
                        }

                        override fun onCancel() {
                        }
                    }).show()

            mLastBackPressTime = 0
        }
    }

    override fun onDestroy() {
        hideScanPanel()
        stopNetworkRadar()
        StopRPCServer()

        mRadarReceiver.unregister()
        mScanStateReceiver.unregister()
        mUpdateReceiver.unregister()
        mWipeReceiver.unregister()
        mMsfReceiver.unregister()
        mConnectivityReceiver.unregister()

        // make sure no zombie process is running before destroying the activity
        System.clean(true)

        super.onDestroy()
    }

    inner class TargetAdapter : BaseAdapter(), Runnable, Observer {

        /** Todos los objetivos reales; la selección vive en ellos. */
        private var allTargets: List<Target> = System.getTargets()
        /** Objetivos visibles tras búsqueda + chip de filtro. */
        private var list: List<Target> = ArrayList<Target>(allTargets)

        /**
         * Reaplica búsqueda y filtro sobre los objetivos actuales y
         * actualiza la tarjeta de red y el contador Todos.
         */
        fun applyFilter() {
            val all: List<Target> = System.getTargets()
            val filtered: MutableList<Target> = ArrayList<Target>()
            for (t in all)
                if (matchesActiveFilter(t) && matchesSearch(t))
                    filtered.add(t)
            synchronized(this) {
                allTargets = all
                list = filtered
            }
            notifyDataSetChanged()
            refreshHeader(all)
            // Si el filtro/búsqueda oculta parte de la selección, el
            // título del modo de selección debe reflejarlo al momento.
            if (mActionMode != null)
                mActionMode!!.invalidate()
        }

        override fun getCount(): Int {
            synchronized(this) {
                return list.size
            }
        }

        override fun getItem(position: Int): Any? {
            synchronized(this) {
                return if (position >= 0 && position < list.size)
                        list[position] else null
            }
        }

        override fun getItemId(position: Int): Long {
            return position.toLong()
        }

        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            var row: View? = convertView
            val holder: TargetHolder

            if (row == null) {
                val inflater: LayoutInflater = LayoutInflater
                        .from(parent.context)
                row = inflater.inflate(R.layout.target_list_item,
                        parent, false)
                holder = TargetHolder()
                holder.card = row!!.findViewById<View>(R.id.itemCard)
                holder.itemImage = row!!.findViewById<ImageView>(R.id.itemIcon)
                holder.itemTitle = row!!.findViewById<TextView>(R.id.itemTitle)
                holder.itemAddress = row!!
                        .findViewById<TextView>(R.id.itemAddress)
                holder.itemDescription = row!!
                        .findViewById<TextView>(R.id.itemDescription)
                holder.itemStatus = row!!
                        .findViewById<TextView>(R.id.itemStatus)
                holder.portCount = row!!
                        .findViewById<TextView>(R.id.portCount)
                row!!.tag = holder
            } else
                holder = row!!.tag as TargetHolder

            val target: Target = synchronized(this) {
                if (list.isEmpty())
                    return row!!
                list[Math.min(position, list.size - 1)]
            }

            val context: Context = parent.context
            val kind = classifyTarget(target)
            val connected = target.isConnected()

            holder.card.setBackgroundResource(if (target.isSelected())
                    R.drawable.bg_card_gradient_ui
                    else R.drawable.bg_card_ui)

            // Tarjeta de dispositivo como la imagen 01: glifo
            // dentro de cuadrado redondeado de color por tipo
            // (los menús conservan el contorno hexagonal).
            var iconRes: Int
            var iconBg: Int
            when (kind) {
                KIND_NETWORK -> {
                    iconRes = R.drawable.ic_ui_wifi
                    iconBg = R.drawable.bg_device_green_ui
                }
                KIND_ROUTER -> {
                    iconRes = R.drawable.ic_ui_router
                    iconBg = R.drawable.bg_device_green_ui
                }
                KIND_MOBILE -> {
                    iconRes = R.drawable.ic_ui_phone
                    iconBg = R.drawable.bg_device_purple_ui
                }
                KIND_TV -> {
                    iconRes = R.drawable.ic_ui_tv
                    iconBg = R.drawable.bg_device_orange_ui
                }
                KIND_REMOTE -> {
                    iconRes = R.drawable.ic_ui_globe
                    iconBg = R.drawable.bg_device_purple_ui
                }
                KIND_UNKNOWN -> {
                    // Sin evidencia de tipo: icono neutro, no una
                    // computadora inventada.
                    iconRes = R.drawable.ic_ui_tools
                    iconBg = R.drawable.bg_device_green_ui
                }
                KIND_COMPUTER -> {
                    iconRes = R.drawable.ic_ui_computer
                    iconBg = R.drawable.bg_device_blue_ui
                }
                else -> {
                    iconRes = R.drawable.ic_ui_computer
                    iconBg = R.drawable.bg_device_blue_ui
                }
            }
            holder.itemImage.setBackgroundResource(iconBg)
            holder.itemImage.setImageResource(iconRes)
            holder.itemImage.colorFilter = null
            holder.itemImage.alpha = if (connected) 1f else 0.5f

            holder.itemTitle.text = if (target.hasAlias())
                    target.getAlias()
                    else if (kind == KIND_NETWORK)
                    context.getString(R.string.ui_my_local_network)
                    else target.getDisplayAddress()
            holder.itemTitle.setTextColor(ContextCompat.getColor(context,
                    if (connected)
                            (if (mIsDark) R.color.md_on_surface_dark
                            else R.color.md_on_surface_light)
                            else (if (mIsDark) R.color.md_on_surface_variant_dark
                            else R.color.md_on_surface_variant_light)))
            holder.itemAddress.text = target.getDisplayAddress()
            holder.itemAddress.setTextColor(ContextCompat.getColor(context,
                    if (mIsDark) R.color.md_secondary_dark
                            else R.color.md_secondary_light))
            holder.itemDescription.text =
                    descriptionOf(context, target, kind)

            if (kind == KIND_REMOTE) {
                // Remoto: su estado en linea no se comprueba, se
                // marca como remoto sin afirmar que este en linea.
                holder.itemStatus.text = "● " + context.getString(
                        R.string.ui_remote)
                holder.itemStatus.setBackgroundResource(
                        R.drawable.bg_chip_ui)
                holder.itemStatus.setTextColor(ContextCompat.getColor(
                        context, R.color.md_secondary_dark))
            } else {
                holder.itemStatus.text = "● " + context.getString(
                        if (connected) R.string.ui_online
                                else R.string.ui_offline)
                holder.itemStatus.setBackgroundResource(if (connected)
                        R.drawable.bg_chip_online_ui
                        else R.drawable.bg_chip_ui)
                holder.itemStatus.setTextColor(ContextCompat.getColor(
                        context, if (connected) R.color.md_primary_dark
                                else (if (mIsDark)
                                R.color.md_on_surface_variant_dark
                                else R.color.md_on_surface_variant_light)))
            }

            val openedPorts = target.getOpenPorts().size
            if (kind == KIND_NETWORK) {
                holder.portCount.visibility = View.GONE
            } else if (openedPorts > 0) {
                holder.portCount.visibility = View.VISIBLE
                holder.portCount.text = context.getString(
                        R.string.ui_ports_count, openedPorts)
            } else if (DeviceState.hasCompletedPortScan(target)) {
                // Escaneado de verdad y sin puertos: «0 puertos».
                holder.portCount.visibility = View.VISIBLE
                holder.portCount.text = context.getString(
                        R.string.ui_ports_count, 0)
            } else {
                holder.portCount.visibility = View.VISIBLE
                holder.portCount.setText(R.string.ui_not_scanned)
            }
            return row!!
        }

        fun clearSelection() {
            synchronized(this) {
                for (t in allTargets)
                    t.setSelected(false)
            }
            notifyDataSetChanged()
            if (mActionMode != null)
                mActionMode!!.finish()
        }

        fun toggleSelection(position: Int) {
            synchronized(this) {
                if (position < 0 || position >= list.size)
                    return
                val t = list[position]
                t.setSelected(!t.isSelected())
            }
            notifyDataSetChanged()
            if (mActionMode != null) {
                // Solo se cierra sin ninguna selección (visible u
                // oculta); con solo ocultos queda el estado claro.
                if (getSelectedCount() + getHiddenSelectedCount() > 0)
                    mActionMode!!.invalidate()
                else
                    mActionMode!!.finish()
            }
        }

        /** Seleccionados visibles con el filtro/búsqueda activos. */
        fun getSelectedCount(): Int {
            var i = 0
            synchronized(this) {
                for (t in list)
                    if (t.isSelected())
                        i++
            }
            return i
        }

        /**
         * Seleccionados que el filtro/búsqueda oculta. Se conservan
         * al cambiar el filtro, pero no entran en título, plugins
         * comunes ni objetivos del multi-ataque.
         */
        fun getHiddenSelectedCount(): Int {
            var i = 0
            synchronized(this) {
                for (t in allTargets)
                    if (t.isSelected() && !list.contains(t))
                        i++
            }
            return i
        }

        /** Objetivos seleccionados visibles, en orden de lista. */
        fun getSelected(): ArrayList<Target> {
            val result: ArrayList<Target> = ArrayList<Target>()
            synchronized(this) {
                for (t in list)
                    if (t.isSelected())
                        result.add(t)
            }
            return result
        }

        /** Posiciones de los seleccionados en la lista filtrada. */
        fun getSelectedPositions(): IntArray {
            var j = 0

            return synchronized(this) {
                var count = 0
                for (t in list)
                    if (t.isSelected())
                        count++
                val res = IntArray(count)
                for (i in list.indices)
                    if (list[i].isSelected())
                        res[j++] = i
                res
            }
        }

        /**
         * Índices de los seleccionados VISIBLES en
         * System.getTargets(), que es lo que espera
         * MultiAttackService en MULTI_TARGETS. Los ocultos por el
         * filtro/búsqueda quedan fuera, igual que en el título y en
         * los plugins comunes.
         */
        fun getSelectedGlobalPositions(): IntArray {
            val global: List<Target> = System.getTargets()
            val positions: ArrayList<Int> = ArrayList<Int>()
            synchronized(this) {
                for (t in list) {
                    if (!t.isSelected())
                        continue
                    for (i in global.indices) {
                        if (global[i] === t) {
                            positions.add(i)
                            break
                        }
                    }
                }
            }
            val res = IntArray(positions.size)
            for (i in res.indices)
                res[i] = positions[i]
            return res
        }

        override fun update(observable: Observable?, data: Any?) {
            val target = data as Target?

            if (activity == null)
                return
            if (target == null) {
                // update the whole list
                requireActivity().runOnUiThread(this)
                return
            }

            requireActivity().runOnUiThread(object : Runnable {
                override fun run() {
                    var index = -1
                    synchronized(this@TargetAdapter) {
                        for (i in list.indices) {
                            if (list[i] === target) {
                                index = i
                                break
                            }
                        }
                    }
                    var stillExists = false
                    for (t in System.getTargets()) {
                        if (t === target) {
                            stillExists = true
                            break
                        }
                    }
                    // Nuevo, eliminado o fuera del filtro/búsqueda:
                    // reaplicar todo (también actualiza la tarjeta).
                    if (!stillExists || index < 0
                            || !matchesActiveFilter(target)
                            || !matchesSearch(target)) {
                        applyFilter()
                        return
                    }
                    refreshHeader()
                    if (lv == null)
                        return
                    val start = lv!!.firstVisiblePosition
                    val end = lv!!.lastVisiblePosition
                    if (index >= start && index <= end) {
                        val view: View? = lv!!.getChildAt(index - start)
                        if (view != null)
                            getView(index, view, lv!!)
                    }
                }
            })
        }

        override fun run() {
            applyFilter()
        }

        internal inner class TargetHolder {
            lateinit var card: View
            lateinit var itemImage: ImageView
            lateinit var itemTitle: TextView
            lateinit var itemAddress: TextView
            lateinit var itemDescription: TextView
            lateinit var itemStatus: TextView
            lateinit var portCount: TextView
        }
    }

    private inner class WipeReceiver : ManagedReceiver() {
        private var mFilter: IntentFilter? = null

        init {
            mFilter = IntentFilter()

            mFilter!!.addAction(SettingsFragment.SETTINGS_WIPE_START)
        }

        override fun getFilter(): IntentFilter? {
            return mFilter
        }

        /** Escapa una ruta para incluirla entre comillas simples en shell. */
        private fun shellQuote(path: String): String {
            return "'" + path.replace("'", "'''") + "'"
        }

        /** true si la ruta canonica es raiz, home o raiz de almacenamiento. */
        private fun isForbiddenRoot(context: Context?, dir: File): Boolean {
            val path = dir.path
            if (dir.parent == null || "/" == path
                    || "/sdcard" == path || "/storage" == path
                    || "/storage/emulated" == path
                    || "/storage/emulated/0" == path)
                return true
            try {
                val home: String? = java.lang.System.getProperty("user.home")
                if (home != null && path == File(home).canonicalPath)
                    return true
                if (path == Environment.getExternalStorageDirectory().canonicalPath)
                    return true
                if (context != null) {
                    val files: File? = context.filesDir
                    if (files != null) {
                        if (path == files.canonicalPath)
                            return true
                        val appHome: File? = files.parentFile
                        if (appHome != null && path == appHome.canonicalPath)
                            return true
                    }
                    val cache: File? = context.cacheDir
                    if (cache != null && path == cache.canonicalPath)
                        return true
                }
            } catch (e: IOException) {
                return true
            }
            return false
        }

        /**
         * Valida una ruta pedida por extra: solo se acepta un directorio cuyo
         * nombre sea ruby o msf, que no sea raiz/home/storage y que contenga
         * marcadores de instalacion (VERSION, Gemfile.lock/Gemfile o lib/).
         * Devuelve la ruta canonica o null si hay que ignorarla.
         */
        private fun validateWipeDir(context: Context?, requested: String?): String? {
            if (requested == null || requested.trim().isEmpty())
                return null
            try {
                val dir = File(requested).canonicalFile
                val name = dir.name
                if ("ruby" != name && "msf" != name)
                    return null
                if (isForbiddenRoot(context, dir))
                    return null
                val hasMarker = File(dir, "VERSION").exists()
                        || File(dir, "Gemfile.lock").exists()
                        || File(dir, "Gemfile").exists()
                        || File(dir, "lib").isDirectory
                if (!hasMarker)
                    return null
                return dir.path
            } catch (e: IOException) {
                return null
            }
        }

        override fun onReceive(context: Context?, intent: Intent?) {

            if (SettingsFragment.SETTINGS_WIPE_START != intent!!.action)
                return

            try {
                val targets: MutableList<String> = ArrayList<String>()

                if (intent.hasExtra(SettingsFragment.SETTINGS_WIPE_DIR)) {
                    val validated = validateWipeDir(context,
                            intent.getStringExtra(SettingsFragment.SETTINGS_WIPE_DIR))
                    if (validated == null) {
                        // Ruta arbitraria/no reconocida: ignorar y avisar fin.
                        Logger.warning("wipe request ignored: unrecognized directory")
                        InternalBroadcasts.send(context,
                                Intent(SettingsFragment.SETTINGS_WIPE_DONE))
                        return
                    }
                    targets.add(validated)
                } else {
                    // Sin extra: ruby + msf actuales, como antes, pero con
                    // comando construido de forma segura.
                    val current = arrayOf<String?>(
                            System.getRubyPath(), System.getMsfPath())
                    for (path in current) {
                        if (path == null || path.trim().isEmpty())
                            continue
                        val dir = File(path).canonicalFile
                        if (!isForbiddenRoot(context, dir))
                            targets.add(dir.path)
                    }
                }

                if (targets.isEmpty()) {
                    InternalBroadcasts.send(context,
                            Intent(SettingsFragment.SETTINGS_WIPE_DONE))
                    return
                }

                val cmd = StringBuilder("rm -rf")
                for (target in targets)
                    cmd.append(' ').append(shellQuote(target))

                StopRPCServer()
                System.getTools().raw.async(cmd.toString(), object : Child.EventReceiver() {
                    override fun onEnd(exitCode: Int) {
                        InternalBroadcasts.send(context,
                                Intent(SettingsFragment.SETTINGS_WIPE_DONE))
                    }

                    override fun onDeath(signal: Int) {
                        InternalBroadcasts.send(context,
                                Intent(SettingsFragment.SETTINGS_WIPE_DONE))
                    }

                    override fun onEvent(e: Event?) {
                    }
                })
            } catch (e: Exception) {
                System.errorLogging(e)
                InternalBroadcasts.send(context,
                        Intent(SettingsFragment.SETTINGS_WIPE_DONE))
            }
        }
    }

    private inner class UpdateReceiver : ManagedReceiver() {
        private var mFilter: IntentFilter? = null
        // Compatibles aceptados pendientes de instalar seguidos:
        // al aceptar el diálogo se instalan todos, sin volver a
        // preguntar SI/NO por cada componente.
        private val mQueue: ArrayDeque<Update> =
                ArrayDeque<Update>()
        private var mQueueStartedByUs = false
        private var mNoCoreOfferShown = false

        init {
            mFilter = IntentFilter()

            mFilter!!.addAction(UpdateChecker.UPDATE_CHECKING)
            mFilter!!.addAction(UpdateChecker.UPDATE_AVAILABLE)
            mFilter!!.addAction(UpdateChecker.UPDATE_NOT_AVAILABLE)
            mFilter!!.addAction(UpdateChecker.UPDATE_INCOMPATIBLE)
            mFilter!!.addAction(UpdateService.ERROR)
            mFilter!!.addAction(UpdateService.DONE)
        }

        override fun getFilter(): IntentFilter? {
            return mFilter
        }

        private fun startUpdateDownload(update: Update) {
            // Único camino de descarga (para RPC, historial y
            // arranque del servicio): UpdateFlow.
            UpdateFlow.startDownload(requireActivity(), update)
            mIsUpdateDownloading = true
        }

        /** Instala todos los compatibles aceptados, en orden. */
        private fun startQueue(updates: List<Update>?) {
            mQueue.clear()
            if (updates != null)
                mQueue.addAll(updates)
            mQueueStartedByUs = mQueue.isNotEmpty()
            val first: Update? = mQueue.poll()
            if (first != null)
                startUpdateDownload(first)
            else
                mIsUpdateDownloading = false
        }

        private fun canShowDialog(): Boolean {
            return activity != null && isAdded
                    && !requireActivity().isFinishing
                    && !requireActivity().isDestroyed
        }

        /**
         * Resumen para el diálogo: primeras líneas y cuenta del
         * resto. La lista completa queda en Actualizaciones y en
         * el historial; el diálogo además es desplazable.
         */
        private fun summarizeForDialog(summary: String?): String? {
            if (summary == null)
                return null
            val lines = summary.split("\n")
            val max = 12
            if (lines.size <= max)
                return summary
            val sb = StringBuilder()
            for (i in 0 until max) {
                if (i > 0)
                    sb.append('\n')
                sb.append(lines[i])
            }
            sb.append("\n\u2026 (+").append(lines.size - max)
                    .append(')')
            return sb.toString()
        }

        private fun onUpdateAvailable(update: Update?,
                                       mandatory: Boolean,
                                       compatibleSummary: String?,
                                       incompatibleSummary: String?,
                                       status: String?,
                                       updates: List<Update>) {
            if (status != null) {
                // Hay versión nueva pero no se puede instalar aún
                // (sin clave de firma configurada o sin manifiesto
                // firmado): se informa sin prometer instalación ni
                // auto-descargar nada que UpdateService rechazaría.
                mIsUpdateDownloading = false
                if (!canShowDialog())
                    return
                requireActivity().runOnUiThread(object : Runnable {
                    override fun run() {
                        if (!canShowDialog())
                            return
                        ErrorDialog(getString(
                                R.string.ui_install_blocked_title),
                                status + "\n\n" + update!!.prompt,
                                requireActivity()).show()
                    }
                })
                return
            }
            // Sin descarga automática al abrir: solo aviso. La
            // descarga empieza cuando Dujani pulsa Sí aquí o
            // Actualizar en la pantalla de Actualizaciones.
            if (!canShowDialog()) {
                // Sin actividad viva no hay diálogo que responder:
                // el resultado queda persistido para Actualizaciones.
                mIsUpdateDownloading = false
                return
            }
            requireActivity().runOnUiThread(object : Runnable {
                override fun run() {
                    if (!canShowDialog()) {
                        mIsUpdateDownloading = false
                        return
                    }
                    // Diseno: compatible en verde, no compatible en ambar.
                    val message =
                            SpannableStringBuilder()
                    if (compatibleSummary != null) {
                        appendColored(message, getString(
                                R.string.compatible_update_list) +
                                "\n" + summarizeForDialog(
                                        compatibleSummary),
                                themeColor(androidx.appcompat.R.attr.colorPrimary))
                        message.append("\n\n")
                    }
                    message.append(update!!.prompt)
                    if (incompatibleSummary != null) {
                        message.append("\n\n")
                        appendColored(message, getString(
                                R.string.incompatible_update_info) +
                                "\n" + summarizeForDialog(
                                        incompatibleSummary),
                                warningColor())
                    }
                    ConfirmDialog(getString(
                            R.string.compatible_update_available),
                            message, requireActivity(), object : ConfirmDialogListener {
                        override fun onConfirm() {
                            // SI = instalar todos los compatibles
                            // seguidos, no solo el primero.
                            startQueue(updates)
                        }

                        override fun onCancel() {
                            mQueue.clear()
                            mQueueStartedByUs = false
                            mIsUpdateDownloading = false
                            if (!mandatory) {
                                return
                            }

                            onInitializationError(getString(R.string.mandatory_update))
                        }
                    }
                    ).show()
                }
            })
        }

        private fun themeColor(attr: Int): Int {
            val value = TypedValue()
            requireActivity().theme.resolveAttribute(attr, value, true)
            return value.data
        }

        private fun warningColor(): Int {
            val dark = requireActivity().getSharedPreferences("THEME", 0)
                    .getBoolean("isDark", true)
            return ContextCompat.getColor(requireActivity(),
                    if (dark) R.color.md_warning else R.color.md_warning_light)
        }

        private fun appendColored(builder: SpannableStringBuilder,
                                   text: String, color: Int) {
            val start = builder.length
            builder.append(text)
            builder.setSpan(ForegroundColorSpan(color), start,
                    builder.length, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
            builder.setSpan(StyleSpan(Typeface.BOLD), start,
                    builder.length, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
        }

        private fun onUpdateAvailable(update: Update?, intent: Intent) {
            val updates: MutableList<Update> = ArrayList<Update>()
            val extra: Any? = intent.getSerializableExtra(
                    UpdateChecker.EXTRA_UPDATES)
            if (extra is List<*>) {
                for (item in extra)
                    if (item is Update)
                        updates.add(item)
            }
            if (updates.isEmpty() && update != null)
                updates.add(update)
            var mandatory = false
            if (!System.isCoreInstalled())
                for (candidate in updates)
                    if (candidate is CoreUpdate)
                        mandatory = true
            onUpdateAvailable(update, mandatory,
                    intent.getStringExtra(
                            UpdateChecker.EXTRA_COMPATIBLE_SUMMARY),
                    intent.getStringExtra(
                            UpdateChecker.EXTRA_INCOMPATIBLE_SUMMARY),
                    intent.getStringExtra(
                            UpdateChecker.EXTRA_STATUS),
                    updates)
        }

        private fun onUpdateIncompatible(summary: String?) {
            mIsUpdateDownloading = false
            if (!System.getSettings().getBoolean(
                    "PREF_UPDATES_NOTIFY_INCOMPATIBLE", true))
                return
            if (!canShowDialog())
                return
            requireActivity().runOnUiThread(object : Runnable {
                override fun run() {
                    if (!canShowDialog())
                        return
                    val message =
                            SpannableStringBuilder(getString(
                                    R.string.incompatible_update_info))
                    if (summary != null) {
                        message.append("\n")
                        appendColored(message,
                                summarizeForDialog(summary)!!,
                                warningColor())
                    }
                    ErrorDialog(getString(
                            R.string.incompatible_update_title),
                            message,
                            requireActivity()).show()
                }
            })
        }

        private fun onUpdateDone(update: Update?) {

            // La activación del componente (puntero + overlay +
            // salud/rollback) ya la hizo UpdateService vía
            // UpdateFlow antes de anunciar DONE: aquí solo queda
            // refrescar la ejecución.

            System.reloadTools()

            val doneId: String? = UpdateFlow.componentIdOf(update)
            if ((update is MsfUpdate)
                    || (update is RubyUpdate)
                    || "ruby" == doneId || "msf" == doneId
                    || "msf-gems" == doneId
                    || "msf-gems-pure" == doneId) {
                startRPCServer()
            }

            if (update is CoreUpdate) {
                onCoreUpdated()
            }

            // Siguiente compatible aceptado, sin re-preguntar.
            val next: Update? = mQueue.poll()
            if (next != null) {
                startUpdateDownload(next)
                return
            }
            val wasOurs = mQueueStartedByUs
            mQueueStartedByUs = false
            mIsUpdateDownloading = false
            // Solo se recomprueba (y se vuelve a preguntar) si la
            // cola la arrancó este diálogo/auto-descarga; si la
            // instalación vino de la pantalla de Actualizaciones,
            // no se le encima un diálogo al usuario.
            if (wasOurs)
                startUpdateChecker(true)
        }

        private fun onUpdateError(update: Update?,
                                   message: Int,
                                   detail: String?) {

            // Un fallo corta la cola: no se sigue instalando el
            // resto a ciegas ni queda el estado colgado.
            mQueue.clear()
            mQueueStartedByUs = false
            mIsUpdateDownloading = false

            val text: String = detail ?: getString(message)
            // Si la pantalla de Actualizaciones está delante, el
            // diálogo con reintento lo muestra ella; aquí solo
            // cuando Dispositivos tiene el foco (sin duplicar).
            if (!canShowDialog()
                    || !requireActivity().hasWindowFocus()) {
                System.reloadTools()
                return
            }
            requireActivity().runOnUiThread(object : Runnable {
                override fun run() {
                    if (!canShowDialog())
                        return
                    if (update == null) {
                        ErrorDialog(getString(R.string.error),
                                text, requireActivity()).show()
                        return
                    }
                    // Causa en español + reintento al pulsar Sí:
                    // la descarga solo se repite si Dujani lo pide.
                    ConfirmDialog(getString(R.string.error),
                            text + "\n\n¿Reintentarlo ahora?",
                            requireActivity(),
                            object : ConfirmDialogListener {
                        override fun onConfirm() {
                            startUpdateDownload(update!!)
                        }

                        override fun onCancel() {
                        }
                    }).show()
                }
            })

            System.reloadTools()
        }

        @SuppressWarnings("ConstantConditions")
        override fun onReceive(context: Context?, intent: Intent?) {
            try { onReceiveChecked(context, intent!!) }
            catch (t: Throwable) {
                mIsUpdateDownloading = false
                System.errorLogging(if (t is Exception) t else Exception(t))
            }
        }

        private fun onReceiveChecked(context: Context?, intent: Intent) {
            val action: String? = intent.action
            if (action == null) return
            var update: Update? = null

            if (intent.hasExtra(UpdateService.UPDATE)) {
                update = intent.getSerializableExtra(UpdateService.UPDATE) as Update?
            }

            when (action) {
                UpdateChecker.UPDATE_CHECKING ->
                    if (mEmptyTextView != null)
                        mEmptyTextView!!.text = EMPTY_LIST_MESSAGE.replace(
                                "#STATUS#", getString(R.string.checking))
                UpdateChecker.UPDATE_NOT_AVAILABLE -> {
                    mIsUpdateDownloading = false
                    if (mEmptyTextView != null)
                        mEmptyTextView!!.text = EMPTY_LIST_MESSAGE.replace(
                                "#STATUS#", getString(R.string.no_updates_available))

                    if (!System.isCoreInstalled()
                            && !mNoCoreOfferShown
                            && canShowDialog()) {
                        // Sin core no hay error fatal en inglés:
                        // aviso en español, una vez por sesión, y
                        // descarga solo si Dujani acepta ir a
                        // Actualizaciones y pulsa Actualizar.
                        mNoCoreOfferShown = true
                        requireActivity().runOnUiThread(object : Runnable {
                            override fun run() {
                                if (!canShowDialog())
                                    return
                                ConfirmDialog(
                                        getString(R.string.ui_updates_settings),
                                        getString(R.string.no_core_found),
                                        requireActivity(),
                                        object : ConfirmDialogListener {
                                    override fun onConfirm() {
                                        startActivity(Intent(
                                                requireActivity(),
                                                UpdatesSettingsActivity::class.java))
                                    }

                                    override fun onCancel() {
                                    }
                                }).show()
                            }
                        })
                    }
                }
                UpdateChecker.UPDATE_AVAILABLE ->
                    onUpdateAvailable(update, intent)
                UpdateChecker.UPDATE_INCOMPATIBLE ->
                    onUpdateIncompatible(intent.getStringExtra(
                            UpdateChecker.EXTRA_INCOMPATIBLE_SUMMARY))
                UpdateService.DONE ->
                    onUpdateDone(update)
                UpdateService.ERROR -> {
                    val message = intent.getIntExtra(UpdateService.MESSAGE, R.string.error_occured)
                    onUpdateError(update, message,
                            intent.getStringExtra(
                                    UpdateService.MESSAGE_TEXT))
                }
            }
        }
    }

    private inner class ConnectivityReceiver : ManagedReceiver() {
        private val mFilter: IntentFilter
        private var mTask: TimerTask? = null

        init {
            mFilter = IntentFilter()
            mFilter.addAction(ConnectivityManager.CONNECTIVITY_ACTION)
        }

        override fun getFilter(): IntentFilter? {
            return mFilter
        }

        private fun ifacesToString(): String {
            val sb = StringBuilder()
            for (iface in mIfaces!!) {
                if (sb.length > 0) {
                    sb.append(", ")
                }
                sb.append(iface)
            }
            return sb.toString()
        }

        override fun onReceive(context: Context?, intent: Intent?) {
            synchronized(requireActivity()) {
                if (mTask != null) {
                    mTask!!.cancel()
                }
                mTask = object : TimerTask() {
                    override fun run() {
                        check()
                    }
                }
                Timer().schedule(mTask!!, CHECK_DELAY.toLong())
            }
        }

        override fun unregister() {
            super.unregister()
            synchronized(requireActivity()) {
                if (mTask != null) {
                    mTask!!.cancel()
                }
            }
        }

        private fun check() {
            synchronized(requireActivity()) {
                requireActivity().runOnUiThread(object : Runnable {
                    override fun run() {
                        loadInterfaces()

                        val current: String? = System.getIfname()

                        Logger.debug(String.format("current='%s', ifaces=[%s], haveInterface=%s, isAnyNetInterfaceAvailable=%s",
                                current ?: "(null)",
                                ifacesToString(), haveInterface(current), isAnyNetInterfaceAvailable))

                        if (haveInterface(current)) {
                            onConnectionResumed()
                        } else if (current != null) {
                            onConnectionLost()
                        } else if (isAnyNetInterfaceAvailable) {
                            onNetworkInterfaceChanged()
                        }

                    }
                })

                mTask = null
            }
        }
    }

    companion object {
        private const val WIFI_CONNECTION_REQUEST = 1012
        private const val CHECK_DELAY = 2000
        private const val FILTER_ALL = 0
        private const val FILTER_ONLINE = 1
        private const val FILTER_ROUTERS = 2
        private const val FILTER_MOBILES = 3
        private const val FILTER_EQUIPMENT = 4
        private const val KIND_NETWORK = 0
        private const val KIND_ROUTER = 1
        private const val KIND_MOBILE = 2
        private const val KIND_TV = 3
        private const val KIND_COMPUTER = 4
        private const val KIND_REMOTE = 5
        private const val KIND_UNKNOWN = 6

        private val TV_KEYWORDS: Array<String> = arrayOf(
                "lg electronics", "vizio", "tcl", "hisense", "philips",
                "panasonic", "sharp", "toshiba", "roku", "bravia",
                "smart tv", "fire tv", "chromecast", "oled", "qled", " tv",
                "television", "android tv", "apple tv", "shield tv")

        // Fabricantes cuyo OUI apunta a movil/tablet con razonable
        // seguridad. Se evitan marcas ambiguas (p. ej. Sony: moviles y
        // TV; Asus/Lenovo: moviles y portatiles) para no inventar el
        // tipo: sin mas datos quedan «Desconocido».
        private val MOBILE_VENDOR_KEYWORDS: Array<String> = arrayOf(
                "xiaomi", "redmi", "poco", "huawei", "honor", "oppo",
                "vivo", "realme", "oneplus", "motorola", "nokia", "zte",
                "alcatel", "infinix", "tecno", "nothing", "fairphone",
                "meizu", "wiko", "ulefone", "doogee", "cubot", "oukitel",
                "itel", "coolpad", "nubia", "iqoo", "samsung")

        private val MOBILE_ALIAS_KEYWORDS: Array<String> = arrayOf(
                "iphone", "ipad", "galaxy", "pixel", "redmi", "poco",
                "oneplus", "xperia", "android", "movil", "mobile",
                "phone", "telefono", "tablet")

        private val ROUTER_VENDOR_KEYWORDS: Array<String> = arrayOf(
                "ubiquiti", "mikrotik", "netgear", "tp-link", "tplink",
                "d-link", "linksys", "aruba", "ruckus", "zyxel", "fritz",
                "avm", "mercusys", "tenda", "edimax", "cudy", "gl.inet")

        private val ROUTER_ALIAS_KEYWORDS: Array<String> = arrayOf(
                "router", "gateway", "puerta de enlace", "access point",
                "punto de acceso", "repetidor", "extender")

        private val COMPUTER_KEYWORDS: Array<String> = arrayOf(
                "computer", "laptop", "desktop", "workstation", "notebook",
                "macbook", "imac", "thinkpad", "windows", "linux",
                "mac os", "macos", "ordenador", "computadora", "portatil",
                "pc-")

        private fun prefixLength(netmask: InetAddress): Int {
            var prefix = 0
            for (b in netmask.address)
                prefix += Integer.bitCount(b.toInt() and 0xff)
            return prefix
        }

        private fun containsAny(haystack: String, keywords: Array<String>): Boolean {
            for (keyword in keywords)
                if (haystack.contains(keyword))
                    return true
            return false
        }

        private fun formatElapsed(secondsInput: Long): String {
            var seconds = secondsInput
            seconds = Math.max(0L, seconds)
            if (seconds >= 3600L)
                return String.format(Locale.US, "%d:%02d:%02d",
                        seconds / 3600L, (seconds % 3600L) / 60L,
                        seconds % 60L)
            return String.format(Locale.US, "%02d:%02d",
                    seconds / 60L, seconds % 60L)
        }
    }
}
