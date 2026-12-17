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
import android.app.ProgressDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.MacAddress;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.SupplicantState;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiManager;
import android.net.wifi.WifiNetworkSpecifier;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import androidx.fragment.app.ListFragment;
import androidx.core.content.ContextCompat;
import androidx.core.view.MenuItemCompat;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.ActivityCompat;
import android.text.ClipboardManager;
import android.text.Editable;
import android.text.Html;
import android.text.SpannableString;
import android.text.TextWatcher;
import android.text.style.RelativeSizeSpan;
import android.text.style.StyleSpan;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import org.csploit.android.core.ManagedReceiver;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.helpers.ThreadHelper;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.Network;
import org.csploit.android.net.Target;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.gui.dialogs.InputDialog;
import org.csploit.android.gui.dialogs.InputDialog.InputDialogListener;
import org.csploit.android.gui.dialogs.WifiCrackDialog;
import org.csploit.android.services.NetworkRadar;
import org.csploit.android.services.Services;
import org.csploit.android.gui.dialogs.WifiCrackDialog.WifiCrackDialogListener;
import org.csploit.android.wifi.Keygen;
import org.csploit.android.wifi.NetworkManager;
import org.csploit.android.wifi.WirelessMatcher;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

import static android.net.wifi.WifiManager.EXTRA_RESULTS_UPDATED;
import static android.net.wifi.WifiManager.EXTRA_NEW_STATE;
import static android.net.wifi.WifiManager.SCAN_RESULTS_AVAILABLE_ACTION;
import static android.net.wifi.WifiManager.SUPPLICANT_STATE_CHANGED_ACTION;

@SuppressWarnings("deprecation")
public class WifiScannerFragment extends ListFragment
{
    public static final String CONNECTED = "WifiScannerActivity.CONNECTED";
    private WifiManager mWifiManager = null;
    private WirelessMatcher mWifiMatcher = null;
    private TextView mStatusText = null;
    private ScanReceiver mScanReceiver = null;
    private ConnectionReceiver mConnectionReceiver = null;
    private ScanAdapter mAdapter = null;
    private boolean mConnected = false;
    private boolean mScanning = false;
    private Menu mMenu = null;
    private ScanResult mCurrentAp = null;
    private List<String> mKeyList = null;
    private String mCurrentKey = null;
    private int mCurrentNetworkId = -1;
    private ClipboardManager mClipboard = null;
    private WifiConfiguration mPreviousConfig = null;

    // Permiso/escaneo/conexión modernos
    private static final int REQ_WIFI_PERMISSION = 1013;
    private static final int EMPTY_NONE = 0;
    private static final int EMPTY_PERMISSION = 1;
    private static final int EMPTY_APP_SETTINGS = 2;
    private static final int EMPTY_WIFI_SETTINGS = 3;
    private static final int EMPTY_LOCATION_SETTINGS = 4;
    private static final int EMPTY_RETRY = 5;
    private static final int EMPTY_CLEAR_FILTER = 6;
    private View mEmptyState = null;
    private TextView mEmptyTitle = null;
    private TextView mEmptyMessage = null;
    private TextView mEmptyButton = null;
    private int mEmptyAction = EMPTY_NONE;
    private int mBlockedCause = EMPTY_NONE;
    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private Runnable mScanTimeout = null;
    // Reintento automatico espaciado cuando Android limita los
    // escaneos: la pantalla sigue usable con la cache de
    // WifiManager y sin mensaje bloqueante. Sin limite propio: un
    // toque del usuario siempre intenta escanear al momento.
    private static final int MAX_SCAN_RETRIES = 8;
    private Runnable mScanRetry = null;
    private int mScanAttempt = 0;
    private int mScanGeneration = 0;
    private boolean mAwaitingScanResults = false;
    private boolean mScanRetryPending = false;
    private long mScanAttemptStartedElapsed = 0L;
    private ConnectivityManager.NetworkCallback mNetworkCallback = null;
    private boolean mModernConnecting = false;

    // Pantalla RED (diseño de la imagen de referencia)
    private static final int FILTER_ALL = 0;
    private static final int FILTER_OPEN = 1;
    private static final int FILTER_SECURE = 2;
    private static final int FILTER_5GHZ = 3;

    private int mFilterMode = FILTER_ALL;
    private String mSearchQuery = "";
    private String mCurrentSsid = null;
    private String mCurrentBssid = null;
    private TextView mCurrentSsidText = null;
    private TextView mCurrentWifiDetailText = null;
    private TextView mCurrentConnectedChip = null;
    private TextView mLocalIpValue = null;
    private TextView mSubnetValue = null;
    private TextView mGatewayValue = null;
    private TextView mMaskValue = null;
    private TextView mDevicesCountText = null;
    private TextView mFoundCountText = null;
    private TextView mSignalValue = null;
    private TextView mSecurityValue = null;
    private TextView mBandValue = null;
    private TextView mChannelValue = null;
    private TextView mUpdatedText = null;
    private long mLastScanAtMs = 0;
    private EditText mSearchInput = null;
    private TextView[] mFilterChips = null;
    private boolean mIsDark = true;

    // Panel de estado del descubrimiento de dispositivos (radar).
    private TextView mRedScanTitle = null;
    private TextView mRedScanSubtitle = null;
    private TextView mRedScanStopButton = null;
    private boolean mDiscoveryFailed = false;
    private final DiscoveryStateReceiver mDiscoveryReceiver =
            new DiscoveryStateReceiver();
    private final Handler mDiscoveryHandler =
            new Handler(Looper.getMainLooper());
    private Runnable mDiscoveryTicker = null;

    private void onEnd() {
        if(Build.VERSION.SDK_INT >= 29)
            return; // camino moderno: no se toca ninguna configuración guardada
        List<WifiConfiguration> configurations = NetworkManager.configuredNetworks(getActivity(), mWifiManager);
        boolean restore = false;

        if(configurations != null) {
            for(WifiConfiguration config : configurations){
                mWifiManager.enableNetwork(config.networkId, false);
                restore = restore || (mPreviousConfig != null && mPreviousConfig.SSID.equals(config.SSID) &&
                        ( mCurrentKey == null || !mCurrentKey.equals(mPreviousConfig.preSharedKey) ) );
            }
        }

        if(restore && !mConnected) {
            restorePreviousConfig();
        }
    }

    private void restorePreviousConfig() {
        WifiConfiguration config = NetworkManager.getWifiConfiguration(getActivity(), mWifiManager, mPreviousConfig);

        if(config != null) {
            mWifiManager.removeNetwork(config.networkId);
        }

        if(mWifiManager.addNetwork(mPreviousConfig) != -1) {
            mWifiManager.saveConfiguration();
        }

        mPreviousConfig = null;
    }

    public void onSuccessfulConnection(){
        if(mCurrentAp == null)
            return;
        if(mCurrentKey != null){
            mStatusText.setText(Html.fromHtml(getString(R.string.connected_to) + mCurrentAp.SSID + getString(R.string.connected_to2) + mCurrentKey + getString(R.string.connected_to3)));
            Toast.makeText(getActivity(), getString(R.string.wifi_key_copied), Toast.LENGTH_SHORT).show();
            mClipboard.setText(mCurrentKey);
        } else
            mStatusText.setText(Html.fromHtml(getString(R.string.connected_to) + mCurrentAp.SSID + "</b> !"));

        mConnectionReceiver.unregister();
        mConnected = true;

        onEnd();
        updateCurrentNetworkCard();
        if(mAdapter != null)
            mAdapter.notifyDataSetChanged();
    }

    public void onFailedConnection(){
        if(mCurrentNetworkId != -1)
            mWifiManager.removeNetwork(mCurrentNetworkId);
        mCurrentNetworkId = -1;

        if(mKeyList != null && !mKeyList.isEmpty()) {
            nextConnectionAttempt();
            return;
        }

        if(mCurrentAp != null)
            mStatusText.setText(Html.fromHtml(getString(R.string.connection_to) + mCurrentAp.SSID + getString(R.string.connection_to2)));
        if(getActivity() != null && mCurrentAp != null)
            new ErrorDialog(getString(R.string.wifi_connect_failed_title),
                    getString(R.string.wifi_connect_unavailable, mCurrentAp.SSID),
                    getActivity()).show();

        List<WifiConfiguration> configurations = NetworkManager.configuredNetworks(getActivity(), mWifiManager);
        if(configurations != null){
            for(WifiConfiguration config : configurations){
                mWifiManager.enableNetwork(config.networkId, false);
            }
        }

        mConnectionReceiver.unregister();
        onEnd();
        updateCurrentNetworkCard();
    }

    @Override
    public void onCreate(Bundle savedInstanceState){
        super.onCreate(savedInstanceState);
        SharedPreferences themePrefs = getActivity().getSharedPreferences("THEME", 0);
        Boolean isDark = themePrefs.getBoolean("isDark", true);
        if (isDark)
            getActivity().setTheme(R.style.DarkTheme);
        else
            getActivity().setTheme(R.style.AppTheme);
        setHasOptionsMenu(true);
    }

    @Override
    public View onCreateView(LayoutInflater inflater, ViewGroup container, Bundle savedInstanceState) {
        super.onCreateView(inflater, container, savedInstanceState);
        setHasOptionsMenu(true);
        return inflater.inflate(R.layout.wifi_scanner, container, false);
    }

    @Override
    public void onViewCreated(View v, Bundle savedInstanceState) {
        SharedPreferences themePrefs = getActivity().getSharedPreferences("THEME", 0);
        Boolean isDark = themePrefs.getBoolean("isDark", true);
        mIsDark = isDark;
        if (isDark) {
            getActivity().setTheme(R.style.DarkTheme);
            v.setBackgroundColor(ContextCompat.getColor(getActivity(), R.color.background_window_dark));
        }
        else {
            getActivity().setTheme(R.style.AppTheme);
            v.setBackgroundColor(ContextCompat.getColor(getActivity(), R.color.background_window));
        }
        mWifiManager = (WifiManager) getActivity().getSystemService(Context.WIFI_SERVICE);
        mClipboard = (ClipboardManager) getActivity().getSystemService(Context.CLIPBOARD_SERVICE);
        mWifiMatcher = new WirelessMatcher(getResources().openRawResource(R.raw.alice));
        mScanReceiver = new ScanReceiver();
        mConnectionReceiver = new ConnectionReceiver();
        mStatusText = (TextView) v.findViewById(R.id.scanStatusText);
        mCurrentSsidText = (TextView) v.findViewById(R.id.currentSsidText);
        mCurrentWifiDetailText = (TextView) v.findViewById(R.id.currentWifiDetailText);
        mCurrentConnectedChip = (TextView) v.findViewById(R.id.currentConnectedChip);
        mLocalIpValue = (TextView) v.findViewById(R.id.localIpValue);
        mSubnetValue = (TextView) v.findViewById(R.id.subnetValue);
        mGatewayValue = (TextView) v.findViewById(R.id.gatewayValue);
        mMaskValue = (TextView) v.findViewById(R.id.maskValue);
        mDevicesCountText = (TextView) v.findViewById(R.id.devicesCountText);
        mFoundCountText = (TextView) v.findViewById(R.id.foundCountText);
        mSignalValue = (TextView) v.findViewById(R.id.signalValue);
        mSecurityValue = (TextView) v.findViewById(R.id.securityValue);
        mBandValue = (TextView) v.findViewById(R.id.bandValue);
        mChannelValue = (TextView) v.findViewById(R.id.channelValue);
        mUpdatedText = (TextView) v.findViewById(R.id.updatedText);
        mSearchInput = (EditText) v.findViewById(R.id.searchInput);
        mEmptyState = v.findViewById(R.id.wifiEmptyState);
        mEmptyTitle = (TextView) v.findViewById(R.id.wifiEmptyTitle);
        mEmptyMessage = (TextView) v.findViewById(R.id.wifiEmptyMessage);
        mEmptyButton = (TextView) v.findViewById(R.id.wifiEmptyButton);
        mFilterChips = new TextView[]{
                (TextView) v.findViewById(R.id.chipAll),
                (TextView) v.findViewById(R.id.chipOpen),
                (TextView) v.findViewById(R.id.chipSecure),
                (TextView) v.findViewById(R.id.chip5Ghz)
        };
        mAdapter = new ScanAdapter();
        mKeyList = new ArrayList<>();

        getListView().setAdapter(mAdapter);
        if(mEmptyState != null)
            getListView().setEmptyView(mEmptyState);
        setupNetworkUi(v);

        mStatusText.setText( getString(R.string.wifi_initializing) );
        mScanReceiver.register(getActivity());

        updateCurrentNetworkCard();
        updateFoundCount();
        // Sin permiso/WiFi/ubicación, startWifiScan deja el estado vacío con
        // la causa y el botón para resolverlo; no lista vacía en silencio.
        startWifiScan();
    }

    @Override
    public void onResume() {
        super.onResume();
        if(getActivity() != null)
            mDiscoveryReceiver.register(getActivity());
        updateDiscoveryPanel();
        if(mDiscoveryTicker == null) {
            mDiscoveryTicker = new Runnable() {
                @Override
                public void run() {
                    updateDiscoveryPanel();
                    mDiscoveryHandler.postDelayed(this, 1000L);
                }
            };
            mDiscoveryHandler.postDelayed(mDiscoveryTicker, 1000L);
        }
        if(getActivity() instanceof AppCompatActivity) {
            androidx.appcompat.app.ActionBar bar =
                    ((AppCompatActivity) getActivity()).getSupportActionBar();
            if(bar != null)
                bar.hide();
        }
        // Tarjeta de red actual siempre refrescada al volver a la pantalla.
        updateCurrentNetworkCard();
        // Cache real al volver: redes cercanas visibles ya, sin
        // esperar a un escaneo nuevo ni quedarse con datos viejos.
        showCachedScanResults();
        refreshEmptyState();
        // Si se resolvió el bloqueo (permiso/WiFi/ubicación) fuera de la app
        // o aun no hay resultados, escanear al volver.
        if(currentBlocker() == EMPTY_NONE && !mScanning
                && (mAdapter == null || !mAdapter.hasResults())) {
            mBlockedCause = EMPTY_NONE;
            startWifiScan();
        }
    }

    @Override
    public void onPause() {
        if(mDiscoveryTicker != null) {
            mDiscoveryHandler.removeCallbacks(mDiscoveryTicker);
            mDiscoveryTicker = null;
        }
        mDiscoveryReceiver.unregister();
        super.onPause();
    }

    /**
     * Estado real del descubrimiento de dispositivos: activo solo
     * si el proceso radar corre; conteo solo de dispositivos
     * reales; Detener solo habilitado si hay algo que detener.
     */
    private void updateDiscoveryPanel() {
        if(mRedScanTitle == null || getActivity() == null)
            return;
        NetworkRadar radar = Services.getNetworkRadar();
        boolean running = radar.isRunning();
        int found = DeviceState.countRealDevices(System.getTargets());
        if(mDiscoveryFailed && !running) {
            mRedScanTitle.setText(R.string.ui_scan_failed);
            mRedScanSubtitle.setText(
                    R.string.net_discovery_start_failed);
        } else {
            mRedScanTitle.setText(running
                    ? R.string.ui_discovery_on
                    : R.string.ui_discovery_off);
            mRedScanSubtitle.setText(getString(
                    R.string.ui_devices_found, found)
                    + (running ? " \u00b7 " + getString(
                    R.string.ui_scan_monitor_continuous) : ""));
        }
        if(mRedScanStopButton != null) {
            boolean canStop = running || radar.isUserScanActive();
            // Siempre accionable: Detener si corre, Escanear si no
            // (antes quedaba deshabilitado y el apartado parecia muerto).
            mRedScanStopButton.setEnabled(true);
            mRedScanStopButton.setAlpha(1f);
            mRedScanStopButton.setText(canStop
                    ? R.string.ui_stop_scan : R.string.ui_scan);
        }
    }

    /**
     * Detener desde Red: si hay sesión de escaneo del usuario se
     * cierra con resumen sin matar el descubrimiento de fondo que
     * ya corriera; sin sesión, detiene el descubrimiento activo.
     * No toca permisos ni la conexión WiFi.
     */
    private void stopDiscoveryFromRed() {
        final NetworkRadar radar = Services.getNetworkRadar();
        mDiscoveryFailed = false;
        if(radar.isUserScanActive()) {
            final int found = DeviceState.countRealDevices(
                    System.getTargets());
            final long elapsedMillis = Math.max(0L,
                    SystemClock.elapsedRealtime()
                            - radar.getUserScanStartElapsed());
            ThreadHelper.getSharedExecutor().execute(new Runnable() {
                @Override
                public void run() {
                    final boolean keepBackground =
                            radar.endUserScan();
                    if(getActivity() == null)
                        return;
                    getActivity().runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            String summary = getString(
                                    R.string.ui_devices_found, found)
                                    + " \u00b7 " + getString(
                                    R.string.ui_elapsed,
                                    formatElapsed(elapsedMillis / 1000L));
                            if(keepBackground)
                                summary += " \u00b7 " + getString(
                                        R.string.ui_scan_background_kept);
                            Toast.makeText(getActivity(), summary,
                                    Toast.LENGTH_LONG).show();
                            updateDiscoveryPanel();
                            updateCurrentNetworkCard();
                        }
                    });
                }
            });
        } else if(radar.isRunning()) {
            final int found = DeviceState.countRealDevices(
                    System.getTargets());
            ThreadHelper.getSharedExecutor().execute(new Runnable() {
                @Override
                public void run() {
                    radar.cancelUserScan();
                    radar.stop();
                    if(getActivity() == null)
                        return;
                    getActivity().runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            Toast.makeText(getActivity(),
                                    getString(R.string.ui_discovery_off)
                                            + " \u00b7 " + getString(
                                            R.string.ui_devices_found,
                                            found),
                                    Toast.LENGTH_LONG).show();
                            updateDiscoveryPanel();
                            updateCurrentNetworkCard();
                        }
                    });
                }
            });
        }
        updateDiscoveryPanel();
    }

    private static String formatElapsed(long seconds) {
        seconds = Math.max(0L, seconds);
        if(seconds >= 3600L)
            return String.format(Locale.US, "%d:%02d:%02d",
                    seconds / 3600L, (seconds % 3600L) / 60L,
                    seconds % 60L);
        return String.format(Locale.US, "%02d:%02d",
                seconds / 60L, seconds % 60L);
    }

    /** Arranque/fallo/parada reales del radar para el panel de Red. */
    private class DiscoveryStateReceiver extends ManagedReceiver {
        private final IntentFilter mFilter;

        DiscoveryStateReceiver() {
            mFilter = new IntentFilter();
            mFilter.addAction(NetworkRadar.NRDR_STARTED);
            mFilter.addAction(NetworkRadar.NRDR_START_FAILED);
            mFilter.addAction(NetworkRadar.NRDR_STOPPED);
        }

        @Override
        public IntentFilter getFilter() {
            return mFilter;
        }

        @Override
        public void onReceive(Context context, final Intent intent) {
            if(getActivity() == null || intent == null)
                return;
            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if(NetworkRadar.NRDR_START_FAILED.equals(
                            intent.getAction()))
                        mDiscoveryFailed = true;
                    else if(NetworkRadar.NRDR_STARTED.equals(
                            intent.getAction()))
                        mDiscoveryFailed = false;
                    updateDiscoveryPanel();
                }
            });
        }
    }

    /** Cableado de la pantalla RED: buscador, filtros, botones y navegación. */
    private void setupNetworkUi(View v) {
        // Botón central: escaneo de red automático en
        // Dispositivos con su panel; de paso se lanza también el
        // escaneo WiFi para que Redes cercanas se actualice.
        // Sin botón grande «Escanear redes» duplicado: el WiFi
        // queda en refresh y menú.
        final Runnable scanAction = new Runnable() {
            @Override
            public void run() {
                startWifiScan(true);
                Intent intent = new Intent(getActivity(),
                        MainActivity.class);
                intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP
                        | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                intent.putExtra(
                        MainActivity.EXTRA_START_NETWORK_SCAN, true);
                startActivity(intent);
            }
        };

        BottomNav.setup(getActivity(), v, BottomNav.NETWORK, scanAction);


        View scanNetworksButton =
                v.findViewById(R.id.scanNetworksButton);
        if(scanNetworksButton != null)
            scanNetworksButton.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View view) {
                            startWifiScan(true);
                        }
                    });
        View bellButton = v.findViewById(
                R.id.btnNotificationsHeader);
        if(bellButton != null)
            bellButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    // Campana de la imagen: ajustes de
                    // notificaciones reales de la app.
                    try {
                        Intent intent = new Intent(
                                android.provider.Settings
                                        .ACTION_APP_NOTIFICATION_SETTINGS);
                        intent.putExtra(android.provider.Settings
                                .EXTRA_APP_PACKAGE,
                                getActivity().getPackageName());
                        startActivity(intent);
                    } catch (Exception e) {
                        Intent intent = new Intent(
                                android.provider.Settings
                                        .ACTION_APPLICATION_DETAILS_SETTINGS);
                        intent.setData(android.net.Uri.parse(
                                "package:" + getActivity()
                                        .getPackageName()));
                        startActivity(intent);
                    }
                }
            });
        View refreshButton = v.findViewById(R.id.refreshButton);
        if(refreshButton != null)
            refreshButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    startWifiScan(true);
                }
            });

        mRedScanTitle = (TextView) v.findViewById(R.id.redScanTitle);
        mRedScanSubtitle = (TextView) v.findViewById(
                R.id.redScanSubtitle);
        mRedScanStopButton = (TextView) v.findViewById(
                R.id.redScanStopButton);
        if(mRedScanStopButton != null)
            mRedScanStopButton.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View view) {
                            NetworkRadar radar =
                                    Services.getNetworkRadar();
                            if(radar.isRunning()
                                    || radar.isUserScanActive())
                                stopDiscoveryFromRed();
                            else
                                scanAction.run();
                        }
                    });
        updateDiscoveryPanel();

        View devicesRow = v.findViewById(R.id.devicesRow);
        if(devicesRow != null)
            devicesRow.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    Intent intent = new Intent(getActivity(), MainActivity.class);
                    intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP
                            | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                    startActivity(intent);
                }
            });

        if(mSearchInput != null)
            mSearchInput.addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s, int start, int count, int after) {
                }

                @Override
                public void onTextChanged(CharSequence s, int start, int before, int count) {
                }

                @Override
                public void afterTextChanged(Editable s) {
                    mSearchQuery = s == null ? "" : s.toString().trim().toLowerCase(Locale.ROOT);
                    refreshFilteredList();
                }
            });

        for(int i = 0; i < mFilterChips.length; i++) {
            final int mode = i;
            if(mFilterChips[i] != null)
                mFilterChips[i].setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View view) {
                        setFilterMode(mode);
                    }
                });
        }

        View filterButton = v.findViewById(R.id.filterButton);
        if(filterButton != null)
            filterButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    // Alterna el filtro; al volver a «Todas» limpia también la búsqueda.
                    int next = (mFilterMode + 1) % mFilterChips.length;
                    if(next == FILTER_ALL && mSearchInput != null
                            && mSearchInput.getText().length() > 0)
                        mSearchInput.setText("");
                    setFilterMode(next);
                }
            });

        if(mEmptyButton != null)
            mEmptyButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    onEmptyAction();
                }
            });

        updateFilterChips();
    }

    private void setFilterMode(int mode) {
        mFilterMode = mode;
        updateFilterChips();
        refreshFilteredList();
    }

    private int onSurfaceColor() {
        return ContextCompat.getColor(getActivity(),
                mIsDark ? R.color.md_on_surface_dark : R.color.md_on_surface_light);
    }

    private int secondaryColor() {
        return ContextCompat.getColor(getActivity(),
                mIsDark ? R.color.md_secondary_dark : R.color.md_secondary_light);
    }

    private void updateFilterChips() {
        if(mFilterChips == null || getActivity() == null)
            return;
        int[] chipLabels = new int[]{R.string.ui_filter_all,
                R.string.ui_filter_open, R.string.ui_filter_secure,
                R.string.ui_filter_5ghz};
        for(int i = 0; i < mFilterChips.length; i++) {
            TextView chip = mFilterChips[i];
            if(chip == null)
                continue;
            // Conteo real de cada filtro con la búsqueda activa:
            // lo que se vería al tocar ese chip.
            if(i < chipLabels.length)
                chip.setText(getString(chipLabels[i]) + " "
                        + (mAdapter == null ? 0
                        : mAdapter.countForFilter(i)));
            if(i == mFilterMode) {
                chip.setBackgroundResource(R.drawable.bg_chip_selected_ui);
                chip.setTextColor(ContextCompat.getColor(getActivity(), R.color.md_on_primary_dark));
                chip.setTypeface(null, Typeface.BOLD);
            } else {
                chip.setBackgroundResource(R.drawable.bg_chip_ui);
                chip.setTextColor(onSurfaceColor());
                chip.setTypeface(null, Typeface.NORMAL);
            }
        }
    }

    private void refreshFilteredList() {
        if(mAdapter != null) {
            mAdapter.applyFilter();
            mAdapter.notifyDataSetChanged();
        }
        updateFoundCount();
        refreshEmptyState();
        updateFilterChips();
    }

    private void updateFoundCount() {
        if(mFoundCountText != null)
            mFoundCountText.setText(String.valueOf(
                    mAdapter == null ? 0 : mAdapter.getCount()));
        if(mUpdatedText != null) {
            if(mLastScanAtMs <= 0) {
                mUpdatedText.setText("");
            } else {
                long seconds = Math.max(0,
                        (java.lang.System.currentTimeMillis()
                                - mLastScanAtMs) / 1000);
                mUpdatedText.setText(seconds < 5
                        ? "Actualizado ahora"
                        : seconds < 60
                        ? "Actualizado hace " + seconds + " s"
                        : "Actualizado hace "
                        + (seconds / 60) + " min");
            }
        }
    }

    // ---- Permiso, estado vacío y escaneo honesto ----

    private boolean hasWifiPermission() {
        return getActivity() != null
                && NetworkManager.hasWifiScanPermission(getActivity());
    }

    private boolean locationServicesEnabled() {
        if(getActivity() == null)
            return false;
        LocationManager lm = (LocationManager) getActivity()
                .getSystemService(Context.LOCATION_SERVICE);
        if(lm == null)
            return false;
        if(Build.VERSION.SDK_INT >= 28)
            return lm.isLocationEnabled();
        return lm.isProviderEnabled(LocationManager.GPS_PROVIDER)
                || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER);
    }

    /** Antes de Android 13 el escaneo exige servicios de ubicación activos. */
    private boolean needsLocationServices() {
        return Build.VERSION.SDK_INT < 33;
    }

    private boolean wifiEnabled() {
        return mWifiManager != null && mWifiManager.isWifiEnabled();
    }

    private int currentBlocker() {
        if(!hasWifiPermission())
            return EMPTY_PERMISSION;
        if(!wifiEnabled())
            return EMPTY_WIFI_SETTINGS;
        if(needsLocationServices() && !locationServicesEnabled())
            return EMPTY_LOCATION_SETTINGS;
        return EMPTY_NONE;
    }

    private void refreshEmptyState() {
        if(getActivity() == null || mEmptyState == null)
            return;
        int blocker = currentBlocker();
        String title;
        String message;
        String button;
        if(blocker == EMPTY_PERMISSION) {
            boolean asked = getActivity().getSharedPreferences("WIFI", 0)
                    .getBoolean("perm_requested", false);
            boolean rationale = ActivityCompat.shouldShowRequestPermissionRationale(
                    getActivity(), NetworkManager.wifiScanPermission());
            title = getString(R.string.wifi_perm_title);
            message = getString(Build.VERSION.SDK_INT >= 33
                    ? R.string.wifi_perm_explanation_nearby
                    : R.string.wifi_perm_explanation_location);
            if(asked && !rationale) {
                mEmptyAction = EMPTY_APP_SETTINGS;
                button = getString(R.string.wifi_open_settings);
            } else {
                mEmptyAction = EMPTY_PERMISSION;
                button = getString(R.string.wifi_perm_grant);
            }
        } else if(blocker == EMPTY_WIFI_SETTINGS) {
            mEmptyAction = EMPTY_WIFI_SETTINGS;
            title = getString(R.string.wifi_off_title);
            message = getString(R.string.wifi_off_message);
            button = getString(R.string.wifi_off_button);
        } else if(blocker == EMPTY_LOCATION_SETTINGS) {
            mEmptyAction = EMPTY_LOCATION_SETTINGS;
            title = getString(R.string.wifi_location_off_title);
            message = getString(R.string.wifi_location_off_message);
            button = getString(R.string.wifi_location_off_button);
        } else if(mScanning) {
            mEmptyAction = EMPTY_NONE;
            title = getString(R.string.ui_nearby_networks);
            message = getString(R.string.wifi_scanning_empty);
            button = null;
        } else if(mAdapter != null && mAdapter.hasResults()) {
            mEmptyAction = EMPTY_CLEAR_FILTER;
            title = getString(R.string.ui_nearby_networks);
            message = getString(R.string.wifi_empty_filtered);
            button = getString(R.string.wifi_empty_clear_filter);
        } else {
            mEmptyAction = EMPTY_RETRY;
            title = getString(R.string.ui_nearby_networks);
            message = getString(R.string.wifi_empty_no_results);
            button = getString(R.string.wifi_scan_retry);
        }
        mEmptyTitle.setText(title);
        mEmptyMessage.setText(message);
        if(button == null) {
            mEmptyButton.setVisibility(View.GONE);
        } else {
            mEmptyButton.setVisibility(View.VISIBLE);
            mEmptyButton.setText(button);
        }
    }

    private void onEmptyAction() {
        if(getActivity() == null)
            return;
        switch(mEmptyAction) {
            case EMPTY_PERMISSION:
                requestWifiPermissionWithExplanation();
                break;
            case EMPTY_APP_SETTINGS: {
                Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.fromParts("package", getActivity().getPackageName(), null));
                startActivity(intent);
                break;
            }
            case EMPTY_WIFI_SETTINGS:
                if(Build.VERSION.SDK_INT >= 29)
                    startActivity(new Intent(Settings.Panel.ACTION_WIFI));
                else
                    startActivity(new Intent(Settings.ACTION_WIFI_SETTINGS));
                break;
            case EMPTY_LOCATION_SETTINGS:
                startActivity(new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS));
                break;
            case EMPTY_CLEAR_FILTER:
                if(mSearchInput != null)
                    mSearchInput.setText("");
                setFilterMode(FILTER_ALL);
                break;
            case EMPTY_RETRY:
            default:
                startWifiScan();
                break;
        }
    }

    private void requestWifiPermissionWithExplanation() {
        if(getActivity() == null)
            return;
        new AlertDialog.Builder(getActivity())
                .setTitle(R.string.wifi_perm_title)
                .setMessage(Build.VERSION.SDK_INT >= 33
                        ? R.string.wifi_perm_explanation_nearby
                        : R.string.wifi_perm_explanation_location)
                .setPositiveButton(R.string.wifi_perm_grant,
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog, int which) {
                                getActivity().getSharedPreferences("WIFI", 0)
                                        .edit().putBoolean("perm_requested", true).apply();
                                requestPermissions(
                                        new String[]{NetworkManager.wifiScanPermission()},
                                        REQ_WIFI_PERMISSION);
                            }
                        })
                .setNegativeButton(R.string.cancel_dialog, null)
                .show();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if(requestCode != REQ_WIFI_PERMISSION)
            return;
        boolean granted = grantResults.length > 0;
        for(int result : grantResults) {
            if(result != android.content.pm.PackageManager.PERMISSION_GRANTED)
                granted = false;
        }
        if(granted) {
            startWifiScan();
        } else {
            if(mStatusText != null)
                mStatusText.setText(getString(R.string.wifi_perm_denied));
            Toast.makeText(getActivity(), R.string.wifi_perm_denied,
                    Toast.LENGTH_LONG).show();
            refreshEmptyState();
        }
    }

    private void setScanningUi(boolean scanning) {
        if(mMenu != null) {
            MenuItem menuScan = mMenu.findItem(R.id.scan);
            if(menuScan != null)
                MenuItemCompat.setActionView(menuScan,
                        scanning && getActivity() != null
                                ? new ProgressBar(getActivity()) : null);
        }
    }

    private void cancelScanCallbacks() {
        if(mScanTimeout != null) {
            mHandler.removeCallbacks(mScanTimeout);
            mScanTimeout = null;
        }
        if(mScanRetry != null) {
            mHandler.removeCallbacks(mScanRetry);
            mScanRetry = null;
        }
        mScanRetryPending = false;
    }

    private void finishScanUi() {
        mScanning = false;
        mAwaitingScanResults = false;
        cancelScanCallbacks();
        setScanningUi(false);
    }

    /**
     * Muestra ya los resultados cacheados de WifiManager (los del
     * ultimo escaneo, sea de esta app, del sistema o de shell) para
     * que la pantalla nunca quede bloqueada esperando ni vacia por
     * el limite de escaneos. Devuelve el timestamp mas reciente
     * (microsegundos desde el arranque) o 0 si no hay cache.
     */
    private long showCachedScanResults() {
        if(getActivity() == null || mAdapter == null)
            return 0L;
        List<ScanResult> results = NetworkManager.scanResults(
                getActivity(), mWifiManager);
        long newest = 0L;
        for(ScanResult result : results) {
            if(result.timestamp > newest)
                newest = result.timestamp;
        }
        if(newest > 0)
            mLastScanAtMs = java.lang.System.currentTimeMillis();
        mAdapter.reset();
        for(ScanResult result : results)
            mAdapter.addResult(result);
        mAdapter.notifyDataSetChanged();
        updateCurrentNetworkCard();
        updateFoundCount();
        updateFilterChips();
        refreshEmptyState();
        return newest;
    }

    /** Escaneo conseguido: cache al dia, sin reintentos pendientes. */
    private void onScanSucceeded() {
        mScanAttempt = 0;
        finishScanUi();
        if(mStatusText != null)
            mStatusText.setText(getString(R.string.wifi_scan_finished));
        refreshEmptyState();
    }

    /**
     * Android rechazo o no completo el escaneo (limite por uid u
     * otro fallo transitorio): se conserva la cache en pantalla y
     * se reintenta solo, espaciado, sin toast ni mensaje que
     * bloquee. Al agotar los reintentos se para en silencio con lo
     * ultimo conocido; el usuario puede volver a pedirlo cuando
     * quiera.
     */
    private void scheduleScanRetry(final int generation) {
        if(generation != mScanGeneration || getActivity() == null)
            return;
        mAwaitingScanResults = false;
        if(mScanTimeout != null) {
            mHandler.removeCallbacks(mScanTimeout);
            mScanTimeout = null;
        }
        showCachedScanResults();
        if(mScanAttempt >= MAX_SCAN_RETRIES) {
            finishScanUi();
            if(mStatusText != null)
                mStatusText.setText(getString(
                        mAdapter != null && mAdapter.hasResults()
                                ? R.string.wifi_scan_finished
                                : R.string.wifi_empty_no_results));
            refreshEmptyState();
            return;
        }
        long delay = NetworkManager.scanRetryDelayMillis(mScanAttempt++);
        mScanning = true;
        mScanRetryPending = true;
        setScanningUi(true);
        if(mStatusText != null)
            mStatusText.setText(getString(R.string.wifi_scanning));
        refreshEmptyState();
        mScanRetry = new Runnable() {
            @Override
            public void run() {
                mScanRetry = null;
                mScanRetryPending = false;
                if(generation == mScanGeneration && getActivity() != null)
                    attemptWifiScan(generation);
            }
        };
        mHandler.postDelayed(mScanRetry, delay);
    }

    /**
     * Espera de resultados de un intento ya disparado. Si el aviso
     * no llega, se mira la cache: si trae resultados de este
     * intento se dan por buenos; si no, reintento espaciado.
     */
    private void awaitScanResults(final int generation) {
        mAwaitingScanResults = true;
        if(mScanTimeout != null)
            mHandler.removeCallbacks(mScanTimeout);
        mScanTimeout = new Runnable() {
            @Override
            public void run() {
                mScanTimeout = null;
                if(generation != mScanGeneration || !mScanning)
                    return;
                long newest = showCachedScanResults();
                if(newest >= mScanAttemptStartedElapsed * 1000L)
                    onScanSucceeded();
                else
                    scheduleScanRetry(generation);
            }
        };
        mHandler.postDelayed(mScanTimeout, 20000L);
    }

    /** Camino normal sin privilegios: WifiManager.startScan(). */
    private void attemptWifiScanViaManager(final int generation) {
        boolean started;
        try {
            started = mWifiManager != null && mWifiManager.startScan();
        } catch(SecurityException e) {
            started = false;
            System.errorLogging(e);
        }
        if(started)
            awaitScanResults(generation);
        else
            // Limite de Android u otro rechazo: cache + reintento
            // automatico espaciado, sin bloquear la app.
            scheduleScanRetry(generation);
    }

    /**
     * Un intento de escaneo: con root/Shizuku activo se dispara
     * desde shell (cmd wifi start-scan, fuera de la cuota de la
     * app) y los resultados se leen de la cache de WifiManager;
     * si no es viable, se cae al startScan normal.
     */
    private void attemptWifiScan(final int generation) {
        if(generation != mScanGeneration || getActivity() == null)
            return;
        int blocker = currentBlocker();
        if(blocker != EMPTY_NONE) {
            // Bloqueo real (no el limite de escaneos): se para el
            // reintento y queda el estado vacio con su causa; al
            // volver a la pantalla se reanuda si ya se resolvio.
            mBlockedCause = blocker;
            finishScanUi();
            refreshEmptyState();
            return;
        }
        mScanning = true;
        mScanAttemptStartedElapsed = SystemClock.elapsedRealtime();
        setScanningUi(true);
        refreshEmptyState();
        if(mStatusText != null)
            mStatusText.setText(getString(R.string.wifi_scanning));
        if(PrivilegeProvider.isRootActive()
                || PrivilegeProvider.isShizukuActive()) {
            mAwaitingScanResults = true;
            ThreadHelper.getSharedExecutor().execute(new Runnable() {
                @Override
                public void run() {
                    final boolean started =
                            PrivilegeProvider.startWifiScanViaShell();
                    mHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            if(generation != mScanGeneration
                                    || getActivity() == null)
                                return;
                            if(started)
                                awaitScanResults(generation);
                            else
                                attemptWifiScanViaManager(generation);
                        }
                    });
                }
            });
        } else {
            attemptWifiScanViaManager(generation);
        }
    }

    private void toggleWifiScan() {
        if(mScanning)
            stopWifiScan();
        else
            startWifiScan();
    }

    /** Detener = dejar de esperar y cancelar el reintento pendiente. */
    private void stopWifiScan() {
        mScanGeneration++;
        mScanAttempt = 0;
        finishScanUi();
        if(mStatusText != null)
            mStatusText.setText(getString(R.string.wifi_scan_stopped));
        refreshEmptyState();
    }

    /**
     * Escaneo WiFi compartido por menú, botón, refresh y centro.
     * Sin limite propio: cada peticion muestra la cache al momento
     * e intenta escanear; si Android lo limita, queda el reintento
     * automatico espaciado sin bloquear la pantalla.
     */
    private void startWifiScan() {
        startWifiScan(false);
    }

    private void startWifiScan(boolean userInitiated) {
        if(mWifiManager == null || getActivity() == null)
            return;
        if(mScanning) {
            showCachedScanResults();
            if(mScanRetryPending) {
                // El usuario no espera al reintento: intento ya,
                // salvo bloqueo real nuevo (WiFi/permiso/ubicacion).
                cancelScanCallbacks();
                mScanAttempt = 0;
                if(currentBlocker() != EMPTY_NONE) {
                    finishScanUi();
                    startWifiScan(userInitiated);
                } else {
                    attemptWifiScan(mScanGeneration);
                }
            }
            return;
        }
        int blocker = currentBlocker();
        mBlockedCause = blocker;
        if(blocker != EMPTY_NONE) {
            // En APIs viejas la app sí puede activar el WiFi directamente.
            if(blocker == EMPTY_WIFI_SETTINGS && Build.VERSION.SDK_INT < 29) {
                mStatusText.setText(getString(R.string.wifi_activating_iface));
                if(mWifiManager.setWifiEnabled(true)) {
                    mStatusText.setText(getString(R.string.wifi_activated));
                    mBlockedCause = EMPTY_NONE;
                } else {
                    refreshEmptyState();
                    return;
                }
            } else {
                if(mStatusText != null)
                    mStatusText.setText(blocker == EMPTY_PERMISSION
                            ? getString(R.string.wifi_perm_title)
                            : blocker == EMPTY_WIFI_SETTINGS
                                    ? getString(R.string.wifi_off_title)
                                    : getString(R.string.wifi_location_off_title));
                refreshEmptyState();
                // Toque del usuario con bloqueo: abrir directamente
                // el permiso/panel que lo resuelve, no solo avisar.
                if(userInitiated)
                    onEmptyAction();
                return;
            }
        }
        mScanAttempt = 0;
        final int generation = ++mScanGeneration;
        // Cache primero: la lista se ve ya, escanee o no Android.
        showCachedScanResults();
        attemptWifiScan(generation);
    }

    @Override
    public void onDestroyView() {
        mScanGeneration++;
        cancelScanCallbacks();
        if(mScanReceiver != null)
            mScanReceiver.unregister();
        if(mConnectionReceiver != null)
            mConnectionReceiver.unregister();
        super.onDestroyView();
    }

    private static String cleanSsid(String ssid) {
        if(ssid == null)
            return null;
        String res = ssid.trim();
        if(res.length() >= 2 && res.startsWith("\"") && res.endsWith("\""))
            res = res.substring(1, res.length() - 1);
        if(res.isEmpty() || res.equals("<unknown ssid>"))
            return null;
        return res;
    }

    private static int channelOf(int frequency) {
        if(frequency == 2484)
            return 14;
        if(frequency >= 2412 && frequency < 2484)
            return (frequency - 2407) / 5;
        if(frequency >= 5000 && frequency < 5900)
            return (frequency - 5000) / 5;
        if(frequency >= 5955)
            return (frequency - 5950) / 5;
        return 0;
    }

    private static String bandLabel(int frequency) {
        if(frequency >= 5900)
            return "6 GHz";
        if(frequency >= 4900)
            return "5 GHz";
        if(frequency >= 2400)
            return "2.4 GHz";
        return null;
    }

    private String valueOrUnknown(String value) {
        return (value == null || value.trim().isEmpty())
                ? getString(R.string.ui_unknown) : value.trim();
    }

    /** Tarjeta de red actual con datos reales; sin inventar valores. */
    private void updateCurrentNetworkCard() {
        if(getActivity() == null || mCurrentSsidText == null)
            return;

        String ssid = null;
        String bssid = null;
        int frequency = 0;
        int rssi = 0;
        boolean connected = false;

        try {
            WifiInfo info = mWifiManager == null ? null : mWifiManager.getConnectionInfo();
            if(info != null) {
                ssid = cleanSsid(info.getSSID());
                bssid = info.getBSSID();
                frequency = info.getFrequency();
                rssi = info.getRssi();
                connected = ssid != null && (info.getNetworkId() != -1
                        || info.getSupplicantState()
                                == SupplicantState.COMPLETED
                        || (bssid != null && !bssid.isEmpty()
                                && !"02:00:00:00:00:00".equals(bssid)
                                && rssi != 0 && rssi != -127));
            }
        } catch(Exception e) {
            System.errorLogging(e);
        }

        Network network = null;
        try {
            network = System.getNetwork();
        } catch(Exception e) {
            System.errorLogging(e);
        }

        if(ssid == null && network != null) {
            try {
                ssid = cleanSsid(network.getSSID());
                if(ssid != null)
                    connected = network.isConnected();
            } catch(Exception e) {
                System.errorLogging(e);
            }
        }

        // LAN real conectada aunque el SSID no se pueda leer
        // sin permiso WiFi: no decir «Sin conexión» con IP local.
        if (!connected && network != null && network.isConnected()) {
            connected = true;
            if (ssid == null)
                ssid = getString(R.string.ui_my_local_network);
        }
        mCurrentSsid = connected ? ssid : null;
        mCurrentBssid = connected ? bssid : null;

        if(connected) {
            mCurrentSsidText.setText(ssid);
            String band = bandLabel(frequency);
            String detail = getString(R.string.ui_current_wifi);
            if(band != null)
                detail += " \u00b7 " + band;
            if(rssi != 0 && rssi != -127)
                detail += " \u00b7 " + rssi + " dBm";
            if(bssid != null && !bssid.isEmpty()
                    && !"02:00:00:00:00:00".equals(bssid))
                detail += " \u00b7 " + bssid;
            mCurrentWifiDetailText.setText(detail);
            mCurrentConnectedChip.setText("\u25cf " + getString(R.string.ui_connected));
            mCurrentConnectedChip.setVisibility(View.VISIBLE);
        } else {
            mCurrentSsidText.setText(getString(R.string.ui_offline));
            mCurrentWifiDetailText.setText(getString(R.string.ui_disconnected));
            mCurrentConnectedChip.setVisibility(View.GONE);
        }

        String localIp = null, subnet = null, gateway = null, mask = null;
        // Solo una WiFi/LAN real conectada aporta IP/subred/puerta;
        // con solo datos moviles network es null y todo queda en
        // desconocido, sin subred /30 ni puerta 0.0.0.0.
        if(network != null && network.isConnected()) {
            try {
                localIp = network.getLocalAddressAsString();
            } catch(Exception e) {
                System.errorLogging(e);
            }
            try {
                subnet = network.getNetworkRepresentation();
            } catch(Exception e) {
                System.errorLogging(e);
            }
            try {
                InetAddress address = network.haveGateway()
                        ? network.getGatewayAddress() : null;
                gateway = address == null
                        || "0.0.0.0".equals(address.getHostAddress())
                        ? null : address.getHostAddress();
            } catch(Exception e) {
                System.errorLogging(e);
            }
            try {
                InetAddress address = network.getNetmaskAddress();
                mask = address == null ? null : address.getHostAddress();
            } catch(Exception e) {
                System.errorLogging(e);
            }
        }
        mLocalIpValue.setText(valueOrUnknown(localIp));
        mSubnetValue.setText(valueOrUnknown(subnet));
        mGatewayValue.setText(valueOrUnknown(gateway));
        mMaskValue.setText(valueOrUnknown(mask));

        // Señal / Seguridad / Banda-Canal de la imagen Red,
        // con datos reales o «Desconocido», nunca inventados.
        if(mSignalValue != null)
            mSignalValue.setText(connected && rssi != 0
                    && rssi != -127 ? rssi + " dBm"
                    : getString(R.string.ui_unknown));
        if(mBandValue != null) {
            String band = bandLabel(frequency);
            mBandValue.setText(connected && band != null ? band
                    : getString(R.string.ui_unknown));
        }
        if(mChannelValue != null) {
            int channel = channelOf(frequency);
            mChannelValue.setText(connected && channel > 0
                    ? "Canal " + channel : "Canal —");
        }
        if(mSecurityValue != null)
            mSecurityValue.setText(connected
                    ? currentSecurityLabel(bssid)
                    : getString(R.string.ui_unknown));
        // Detalle bajo el SSID: subred real como en la imagen.
        if(connected && subnet != null && !subnet.trim().isEmpty())
            mCurrentWifiDetailText.setText(subnet.trim());

        int devices = 0;
        try {
            // Solo dispositivos reales: sin red, puerta, este
            // telefono ni perdidos.
            devices = DeviceState.countRealDevices(
                    System.getTargets());
        } catch(Exception e) {
            System.errorLogging(e);
        }
        String devicesText = getString(R.string.ui_devices_on_network, devices);
        SpannableString spanned = new SpannableString(devicesText);
        int numberStart = devicesText.indexOf(String.valueOf(devices));
        if(numberStart >= 0) {
            int numberEnd = numberStart + String.valueOf(devices).length();
            spanned.setSpan(new StyleSpan(Typeface.BOLD), numberStart, numberEnd, 0);
            spanned.setSpan(new RelativeSizeSpan(1.3f), numberStart, numberEnd, 0);
        }
        mDevicesCountText.setText(spanned);
    }

    /** Seguridad real de la red actual según su BSSID en el escaneo. */
    @SuppressLint("MissingPermission") // protegido por try/catch SecurityException
    private String currentSecurityLabel(String bssid) {
        try {
            if(mWifiManager != null && bssid != null) {
                List<ScanResult> results =
                        mWifiManager.getScanResults();
                if(results != null) {
                    for(ScanResult result : results) {
                        if(bssid.equalsIgnoreCase(result.BSSID)) {
                            String cap = result.capabilities == null
                                    ? "" : result.capabilities;
                            if(cap.contains("WPA3")
                                    || cap.contains("SAE"))
                                return "WPA3";
                            if(cap.contains("WPA2")
                                    || cap.contains("PSK"))
                                return "WPA2";
                            if(cap.contains("WPA"))
                                return "WPA";
                            if(cap.contains("WEP"))
                                return "WEP";
                            if(cap.contains("EAP")
                                    || cap.contains("802.1X"))
                                return "WPA2-Enterprise";
                            return "Abierta";
                        }
                    }
                }
            }
        } catch(Exception e) {
            System.errorLogging(e);
        }
        return getString(R.string.ui_unknown);
    }

    private static boolean isEap(ScanResult ap) {
        String cap = ap.capabilities == null ? "" : ap.capabilities;
        return cap.contains("EAP") || cap.contains("802.1X");
    }

    private static boolean isOwe(ScanResult ap) {
        String cap = ap.capabilities == null ? "" : ap.capabilities;
        return cap.contains("OWE");
    }

    private static boolean isWep(ScanResult ap) {
        String cap = ap.capabilities == null ? "" : ap.capabilities;
        return cap.contains("WEP");
    }

    private static boolean needsPassword(ScanResult ap) {
        String cap = ap.capabilities == null ? "" : ap.capabilities;
        return cap.contains("WPA") || cap.contains("WEP") || cap.contains("SAE")
                || isEap(ap);
    }

    private void showUnsupported(int messageRes, ScanResult ap) {
        if(getActivity() == null)
            return;
        new ErrorDialog(getString(R.string.wifi_unsupported_title),
                getString(messageRes, ap.SSID), getActivity()).show();
        if(mStatusText != null)
            mStatusText.setText(getString(messageRes, ap.SSID));
    }

    /**
     * Conecta sin tocar ninguna configuración guardada antes de confirmar.
     * Android 10+: WifiNetworkSpecifier con diálogo del sistema (cancelar
     * no pierde nada). APIs viejas: camino heredado con restauración.
     * Devuelve true si la solicitud quedó en marcha.
     */
    private boolean connectToNetwork(final ScanResult ap, final String key) {
        if(ap == null || getActivity() == null)
            return false;
        if(isEap(ap)) {
            showUnsupported(R.string.wifi_eap_unsupported, ap);
            return false;
        }
        if(Build.VERSION.SDK_INT >= 29) {
            if(isWep(ap)) {
                showUnsupported(R.string.wifi_wep_unsupported_modern, ap);
                return false;
            }
            if(isOwe(ap) && Build.VERSION.SDK_INT < 30) {
                showUnsupported(R.string.wifi_owe_unsupported, ap);
                return false;
            }
            if(needsPassword(ap) && (key == null || key.isEmpty())) {
                Toast.makeText(getActivity(), R.string.wifi_key_empty,
                        Toast.LENGTH_LONG).show();
                return false;
            }
            return performModernConnection(ap, key);
        }
        // Heredado: capturar la configuración previa solo ahora, ya
        // confirmado por el usuario, para poder restaurarla si falla.
        mPreviousConfig = NetworkManager.getWifiConfiguration(
                getActivity(), mWifiManager, ap);
        mCurrentNetworkId = performLegacyConnection(ap, key);
        if(mCurrentNetworkId != -1) {
            mConnectionReceiver.register(getActivity());
            return true;
        }
        mConnectionReceiver.unregister();
        new ErrorDialog(getString(R.string.wifi_connect_failed_title),
                getString(R.string.wifi_legacy_failed, ap.SSID),
                getActivity()).show();
        if(mStatusText != null)
            mStatusText.setText(getString(R.string.wifi_legacy_failed, ap.SSID));
        onEnd();
        return false;
    }

    @SuppressLint("NewApi") // solo se llama con SDK >= 29 (ver performConnection)
    private boolean performModernConnection(final ScanResult ap, final String key) {
        mCurrentAp = ap;
        mCurrentKey = key;
        String cap = ap.capabilities == null ? "" : ap.capabilities;
        WifiNetworkSpecifier.Builder builder = new WifiNetworkSpecifier.Builder()
                .setSsid(ap.SSID);
        try {
            if(ap.BSSID != null)
                builder.setBssid(MacAddress.fromString(ap.BSSID));
        } catch(IllegalArgumentException e) {
            System.errorLogging(e);
        }
        if(isOwe(ap) && Build.VERSION.SDK_INT >= 30) {
            builder.setIsEnhancedOpen(true);
        } else if(cap.contains("SAE")) {
            // WPA3 (solo o transición WPA2/WPA3): SAE con la misma clave.
            builder.setWpa3Passphrase(key);
        } else if(needsPassword(ap)) {
            builder.setWpa2Passphrase(key);
        }
        NetworkRequest request = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .setNetworkSpecifier(builder.build())
                .build();
        final ConnectivityManager cm = (ConnectivityManager) getActivity()
                .getSystemService(Context.CONNECTIVITY_SERVICE);
        if(cm == null)
            return false;
        if(mNetworkCallback != null) {
            try {
                cm.unregisterNetworkCallback(mNetworkCallback);
            } catch(Exception e) {
                System.errorLogging(e);
            }
            mNetworkCallback = null;
        }
        mModernConnecting = true;
        if(mStatusText != null)
            mStatusText.setText(Html.fromHtml(
                    getString(R.string.wifi_connecting_to) + " <b>" + ap.SSID + "</b> ..."));
        mNetworkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(android.net.Network network) {
                mHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        mModernConnecting = false;
                        mConnected = true;
                        if(mStatusText != null)
                            mStatusText.setText(getString(
                                    R.string.wifi_connected_modern, ap.SSID));
                        Toast.makeText(getActivity(),
                                getString(R.string.wifi_connected_modern, ap.SSID),
                                Toast.LENGTH_LONG).show();
                        updateCurrentNetworkCard();
                        if(mAdapter != null)
                            mAdapter.notifyDataSetChanged();
                    }
                });
            }

            @Override
            public void onUnavailable() {
                mHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        mModernConnecting = false;
                        mNetworkCallback = null;
                        if(getActivity() == null)
                            return;
                        if(mStatusText != null)
                            mStatusText.setText(getString(
                                    R.string.wifi_connect_unavailable, ap.SSID));
                        new ErrorDialog(getString(R.string.wifi_connect_failed_title),
                                getString(R.string.wifi_connect_unavailable, ap.SSID),
                                getActivity()).show();
                        updateCurrentNetworkCard();
                    }
                });
            }

            @Override
            public void onLost(android.net.Network network) {
                mHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        if(mModernConnecting)
                            return;
                        mConnected = false;
                        if(mStatusText != null)
                            mStatusText.setText(getString(
                                    R.string.wifi_connect_lost, ap.SSID));
                        updateCurrentNetworkCard();
                    }
                });
            }
        };
        try {
            // 60 s: tiempo para confirmar en el diálogo del sistema.
            cm.requestNetwork(request, mNetworkCallback, mHandler, 60000);
        } catch(SecurityException e) {
            System.errorLogging(e);
            mModernConnecting = false;
            mNetworkCallback = null;
            new ErrorDialog(getString(R.string.wifi_connect_failed_title),
                    getString(R.string.wifi_connect_unavailable, ap.SSID),
                    getActivity()).show();
            return false;
        }
        return true;
    }

    private int performLegacyConnection(final ScanResult ap, final String key){
        mWifiManager.disconnect();

        mCurrentKey = key;
        mCurrentAp = ap;

        getActivity().runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (key != null)
                    mStatusText.setText(Html.fromHtml(getString(R.string.wifi_attempting_to) + " <b>" + ap.SSID + "</b> " + getString(R.string.wifi_with_key) + " <b>" + key + "</b> ..."));
                else
                    mStatusText.setText(Html.fromHtml(getString(R.string.wifi_connecting_to) + " <b>" + ap.SSID + "</b> ..."));
            }
        });

        WifiConfiguration config = new WifiConfiguration();
        int network = -1;

        config.SSID = "\"" + ap.SSID + "\"";
        config.BSSID = ap.BSSID;

		/*
         * Configure security.
		 */
        if(ap.capabilities.contains("WEP")){
            config.wepKeys[0] = "\"" + key + "\"";
            config.wepTxKeyIndex = 0;
            config.status = WifiConfiguration.Status.ENABLED;
            config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
            config.allowedGroupCiphers.set(WifiConfiguration.GroupCipher.WEP40);
        } else if(ap.capabilities.contains("WPA"))
            config.preSharedKey = "\"" + key + "\"";

        else
            config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);

        network = mWifiManager.addNetwork(config);
        if(network != -1){
            if(mWifiManager.saveConfiguration()){
                config = NetworkManager.getWifiConfiguration(getActivity(), mWifiManager, config);

                // Make it the highest priority.
                network = config.networkId;

                int old_priority = config.priority,
                        max_priority = NetworkManager.getMaxPriority(getActivity(), mWifiManager) + 1;

                if(max_priority > 9999){
                    NetworkManager.shiftPriorityAndSave(getActivity(), mWifiManager);
                    config = NetworkManager.getWifiConfiguration(getActivity(), mWifiManager, config);
                }

                // Set highest priority to this configured network
                config.priority = max_priority;
                network = mWifiManager.updateNetwork(config);

                if(network != -1){
                    // Do not disable others
                    if(mWifiManager.enableNetwork(network, false)){
                        if(mWifiManager.saveConfiguration()){
                            // We have to retrieve the WifiConfiguration after save.
                            config = NetworkManager.getWifiConfiguration(getActivity(), mWifiManager, config);
                            if(config != null){
                                // Disable others, but do not save.
                                // Just to force the WifiManager to connect to it.
                                if(mWifiManager.enableNetwork(config.networkId, true)){
                                    return mWifiManager.reassociate() ? config.networkId : -1;
                                }
                            }
                        } else
                            config.priority = old_priority;
                    } else
                        config.priority = old_priority;
                }
            }
        }

        return network;
    }

    private void nextConnectionAttempt(){
        if(mKeyList.size() > 0){
            mCurrentKey = mKeyList.get(0);

            mKeyList.remove(0);

            connectToNetwork(mCurrentAp, mCurrentKey);
        } else
            mConnectionReceiver.unregister();
    }

    private void performCracking(final Keygen keygen, final ScanResult ap){
        if(Build.VERSION.SDK_INT >= 29) {
            // Cada intento exigiría confirmar el diálogo del sistema:
            // no se finge un crackeo automático imposible en Android actual.
            new ErrorDialog(getString(R.string.wifi_unsupported_title),
                    getString(R.string.wifi_crack_unsupported_modern),
                    getActivity()).show();
            return;
        }

        final ProgressDialog dialog = ProgressDialog.show(getActivity(), "", getString(R.string.generating_keys), true, false);

        new Thread(new Runnable(){
            @Override
            public void run(){
                dialog.show();

                try{
                    List<String> keys = keygen.getKeys();

                    if(keys == null || keys.size() == 0){
                        getActivity().runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                new ErrorDialog(getString(R.string.error), keygen.getErrorMessage().isEmpty() ? getString(R.string.wifi_error_keys) : keygen.getErrorMessage(), getActivity()).show();
                            }
                        });
                    }
                    else{
                        mCurrentAp = ap;
                        mKeyList = keys;

                        nextConnectionAttempt();
                    }
                }
                catch(Exception e){
                    System.errorLogging(e);
                } finally{
                    dialog.dismiss();
                }
            }
        }).start();
    }

    @Override
    public void onListItemClick(ListView l, View v, int position, long id){
        super.onListItemClick(l, v, position, id);

        final ScanResult result = mAdapter.getItem(position);
        if(result == null)
            return;
        // Pulsar una red NO borra ni toca su configuración guardada.
        // Solo se actúa tras confirmar en el diálogo (o en el del sistema);
        // cancelar no pierde nada.
        if(isEap(result)) {
            showUnsupported(R.string.wifi_eap_unsupported, result);
            return;
        }
        if(Build.VERSION.SDK_INT >= 29 && isWep(result)) {
            showUnsupported(R.string.wifi_wep_unsupported_modern, result);
            return;
        }
        if(isOwe(result) && Build.VERSION.SDK_INT == 29) {
            showUnsupported(R.string.wifi_owe_unsupported, result);
            return;
        }

        final Keygen keygen = mWifiMatcher.getKeygen(result);
        if(needsPassword(result)) {
            if(keygen != null && Build.VERSION.SDK_INT < 29){
                mKeyList.clear();
                new WifiCrackDialog
                        (
                                result.SSID,
                                getResources().getString(R.string.enter_key_or_crack),
                                getActivity(),
                                new WifiCrackDialogListener(){
                                    @Override
                                    public void onManualConnect(String key){
                                        connectToNetwork(result, key);
                                    }

                                    @Override
                                    public void onCrack(){
                                        performCracking(keygen, result);
                                    }
                                }
                        ).show();
            } else{
                new InputDialog(result.SSID, getString(R.string.enter_wifi_key), null, true, true, getActivity(), new InputDialogListener(){
                    @Override
                    public void onInputEntered(String input){
                        if(input == null || input.isEmpty()) {
                            Toast.makeText(getActivity(), R.string.wifi_key_empty,
                                    Toast.LENGTH_LONG).show();
                            return;
                        }
                        connectToNetwork(result, input);
                    }
                }).show();
            }
        } else {
            // Red abierta/OWE: confirmar antes de cambiar la conexión.
            new AlertDialog.Builder(getActivity())
                    .setTitle(result.SSID)
                    .setMessage(getString(R.string.wifi_open_confirm, result.SSID))
                    .setPositiveButton(R.string.connect,
                            new DialogInterface.OnClickListener() {
                                @Override
                                public void onClick(DialogInterface dialog, int which) {
                                    connectToNetwork(result, null);
                                }
                            })
                    .setNegativeButton(R.string.cancel_dialog, null)
                    .show();
        }
    }

    @Override
    public void onCreateOptionsMenu(Menu menu, MenuInflater mi){
        mMenu = menu;
        mi.inflate(R.menu.wifi_scanner, menu);

        if(mScanning) {
            MenuItem menuScan = mMenu.findItem(R.id.scan);
            MenuItemCompat.setActionView(menuScan, new ProgressBar(getActivity()));
        }
        super.onCreateOptionsMenu(menu, mi);
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item){
        if(item.getItemId() == R.id.scan){
            toggleWifiScan();
            return true;
        }
        if(item.getItemId() == android.R.id.home){
            onBackPressed();
            return true;
        } else
            return super.onOptionsItemSelected(item);
    }

    public void onBackPressed(){
        finishScanUi();
        mScanReceiver.unregister();
        mConnectionReceiver.unregister();

        Bundle bundle = new Bundle();
        bundle.putBoolean(CONNECTED, mConnected);

        Intent intent = new Intent();
        intent.putExtras(bundle);

        getActivity().setResult(AppCompatActivity.RESULT_OK, intent);
        getActivity().finish();
        getActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein);
    }

    public class ScanAdapter extends ArrayAdapter<ScanResult>{
        private ArrayList<ScanResult> mResults = null;
        private ArrayList<ScanResult> mFiltered = null;

        public ScanAdapter(){
            super(getActivity(), R.layout.wifi_scanner_list_item);

            mResults = new ArrayList<ScanResult>();
            mFiltered = new ArrayList<ScanResult>();
        }

        public void addResult(ScanResult result){
            for(int i = 0; i < mResults.size(); i++){
                ScanResult res = mResults.get(i);
                if(res.BSSID != null && res.BSSID.equals(result.BSSID)) {
                    if(result.level > res.level)
                        mResults.set(i, result);
                    applyFilter();
                    return;
                }
            }

            mResults.add(result);

            Collections.sort(mResults, new Comparator<ScanResult>(){
                @Override
                public int compare(ScanResult lhs, ScanResult rhs){
                    boolean lhsCurrent = isCurrentNetwork(lhs);
                    boolean rhsCurrent = isCurrentNetwork(rhs);
                    if(lhsCurrent != rhsCurrent)
                        return lhsCurrent ? -1 : 1;
                    if(lhs.level != rhs.level)
                        return rhs.level - lhs.level;
                    String a = lhs.SSID == null ? "" : lhs.SSID;
                    String b = rhs.SSID == null ? "" : rhs.SSID;
                    return a.compareToIgnoreCase(b);
                }
            });

            applyFilter();
        }

        public boolean hasResults(){
            return !mResults.isEmpty();
        }

        public void reset(){
            mResults.clear();
            mFiltered.clear();
            notifyDataSetChanged();
        }

        /** Lista visible = resultados reales filtrados por búsqueda y chip. */
        public void applyFilter(){
            mFiltered.clear();
            for(ScanResult result : mResults){
                if(matchesFilter(result))
                    mFiltered.add(result);
            }
        }

        /** Resultados que mostraría un chip con la búsqueda activa. */
        public int countForFilter(int mode){
            int count = 0;
            for(ScanResult result : mResults){
                if(matchesFilter(result, mode))
                    count++;
            }
            return count;
        }

        private boolean matchesFilter(ScanResult result){
            return matchesFilter(result, mFilterMode);
        }

        private boolean matchesFilter(ScanResult result, int mode){
            if(mode == FILTER_OPEN && isSecure(result))
                return false;
            if(mode == FILTER_SECURE && !isSecure(result))
                return false;
            // Chip «5/6 GHz»: bandas de 5 y 6 GHz, sin mezclarlas bajo «5 GHz».
            if(mode == FILTER_5GHZ && (result.frequency < 4900
                    || result.frequency >= 5900))
                return false;
            if(mSearchQuery != null && !mSearchQuery.isEmpty()){
                String ssid = result.SSID == null ? "" : result.SSID.toLowerCase(Locale.ROOT);
                String bssid = result.BSSID == null ? "" : result.BSSID.toLowerCase(Locale.ROOT);
                if(!ssid.contains(mSearchQuery) && !bssid.contains(mSearchQuery))
                    return false;
            }
            return true;
        }

        @Override
        public int getCount(){
            return mFiltered.size();
        }

        @Override
        public ScanResult getItem(int position){
            if(position < 0 || position >= mFiltered.size())
                return null;
            return mFiltered.get(position);
        }

        private boolean isSecure(ScanResult result){
            return needsPassword(result);
        }

        private String securityLabel(ScanResult result){
            String capabilities = result.capabilities == null ? "" : result.capabilities;
            if(isEap(result))
                return "WPA2/WPA3-Enterprise (EAP)";
            if(isOwe(result))
                return "OWE";
            boolean wpa3 = capabilities.contains("WPA3") || capabilities.contains("SAE");
            boolean wpa2 = capabilities.contains("WPA2") || capabilities.contains("PSK");
            if(wpa3 && wpa2)
                return "WPA2/WPA3";
            if(wpa3)
                return "WPA3";
            if(wpa2)
                return "WPA2";
            if(capabilities.contains("WPA"))
                return "WPA";
            if(capabilities.contains("WEP"))
                return "WEP";
            return getString(R.string.ui_chip_open);
        }

        private boolean isCurrentNetwork(ScanResult result){
            if(mCurrentBssid != null && result.BSSID != null)
                return mCurrentBssid.equalsIgnoreCase(result.BSSID);
            return mCurrentSsid != null && mCurrentSsid.equals(result.SSID);
        }

        private int signalBars(ScanResult result){
            if(result.level >= -55)
                return 4;
            if(result.level >= -66)
                return 3;
            if(result.level >= -77)
                return 2;
            return 1;
        }

        private void paintBar(View bar, boolean on){
            GradientDrawable drawable = new GradientDrawable();
            drawable.setShape(GradientDrawable.RECTANGLE);
            drawable.setCornerRadius(2f * getResources().getDisplayMetrics().density);
            drawable.setColor(ContextCompat.getColor(getActivity(),
                    on ? R.color.md_primary_dark : R.color.md_outline_dark));
            bar.setBackground(drawable);
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent){
            View row = convertView;
            ResultHolder holder = null;

            if(row == null){
                LayoutInflater inflater = (LayoutInflater) getActivity().getSystemService(Context.LAYOUT_INFLATER_SERVICE);
                row = inflater.inflate(R.layout.wifi_scanner_list_item, parent, false);

                holder = new ResultHolder();

                holder.iconContainer = (ImageView) row.findViewById(R.id.wifiIconContainer);
                holder.supported = (ImageView) row.findViewById(R.id.supported);
                holder.lockIcon = (ImageView) row.findViewById(R.id.lockIcon);
                holder.ssid = (TextView) row.findViewById(R.id.ssid);
                holder.detail = (TextView) row.findViewById(R.id.wifiDetail);
                holder.bssid = (TextView) row.findViewById(R.id.wifiBssid);
                holder.statusChip = (TextView) row.findViewById(R.id.statusChip);
                holder.bars = new View[]{
                        row.findViewById(R.id.signalBar1),
                        row.findViewById(R.id.signalBar2),
                        row.findViewById(R.id.signalBar3),
                        row.findViewById(R.id.signalBar4)
                };

                row.setTag(holder);

            } else{
                holder = (ResultHolder) row.getTag();
            }

            ScanResult result = mFiltered.get(position);
            boolean secure = isSecure(result);
            boolean current = isCurrentNetwork(result);
            // Cuadrado redondeado de color según estado, como la imagen.
            holder.iconContainer.setBackgroundResource(current
                    ? R.drawable.bg_device_green_ui
                    : secure ? R.drawable.bg_device_blue_ui
                    : R.drawable.bg_device_orange_ui);
            holder.iconContainer.setImageResource(
                    R.drawable.ic_ui_wifi);

            holder.ssid.setText(result.SSID == null || result.SSID.isEmpty()
                    ? getString(R.string.ui_unknown) : result.SSID);

            String band = bandLabel(result.frequency);
            String detail = band == null ? "" : band;
            int channel = channelOf(result.frequency);
            if(channel > 0)
                detail += (detail.isEmpty() ? "" : " \u00b7 ")
                        + getString(R.string.wifi_channel, channel);
            detail += (detail.isEmpty() ? "" : " \u00b7 ")
                    + result.level + " dBm";
            detail += " \u00b7 " + securityLabel(result);
            holder.detail.setText(detail);
            if(holder.bssid != null)
                holder.bssid.setText(result.BSSID == null ? "" : result.BSSID);
            holder.lockIcon.setVisibility(secure ? View.VISIBLE : View.GONE);

            int bars = signalBars(result);
            for(int i = 0; i < holder.bars.length; i++)
                paintBar(holder.bars[i], i < bars);

            if(current){
                holder.statusChip.setBackgroundResource(R.drawable.bg_chip_online_ui);
                holder.statusChip.setTextColor(ContextCompat.getColor(
                        getActivity(), R.color.md_primary_dark));
                holder.statusChip.setText("\u25cf " + getString(R.string.ui_chip_connected_f));
            } else if(secure){
                holder.statusChip.setBackgroundResource(R.drawable.bg_chip_ui);
                holder.statusChip.setTextColor(secondaryColor());
                holder.statusChip.setText(getString(R.string.ui_chip_secure));
            } else{
                holder.statusChip.setBackgroundResource(R.drawable.bg_chip_amber_ui);
                holder.statusChip.setTextColor(ContextCompat.getColor(
                        getActivity(), R.color.md_warning));
                holder.statusChip.setText(getString(R.string.ui_chip_open));
            }

            if(mWifiMatcher.getKeygen(result) != null || !secure)
                holder.supported.setImageResource(R.drawable.ic_hex_check);
            else
                holder.supported.setImageResource(R.drawable.ic_hex_warning);

            return row;
        }

        class ResultHolder{
            ImageView iconContainer;
            ImageView supported;
            ImageView lockIcon;
            TextView ssid;
            TextView detail;
            TextView bssid;
            TextView statusChip;
            View[] bars;
        }
    }

    private class ScanReceiver extends ManagedReceiver{
        private IntentFilter mFilter = null;

        public ScanReceiver(){
            mFilter = new IntentFilter(SCAN_RESULTS_AVAILABLE_ACTION);
        }

        public IntentFilter getFilter(){
            return mFilter;
        }

        @Override
        public void onReceive(Context context, Intent intent){
            if(!SCAN_RESULTS_AVAILABLE_ACTION.equals(intent.getAction()) || !mScanning)
                return; // detenido por el usuario: resultados ignorados
            boolean updated = intent.getBooleanExtra(EXTRA_RESULTS_UPDATED, true);
            if(updated) {
                // Resultados frescos (de la app, del sistema o del
                // escaneo shell): se lee la cache de WifiManager.
                showCachedScanResults();
                onScanSucceeded();
                updateCurrentNetworkCard();
            } else if(mAwaitingScanResults) {
                // Fallo o limite de escaneos de Android: cache en
                // pantalla y reintento automatico espaciado, sin
                // toast ni mensaje bloqueante.
                scheduleScanRetry(mScanGeneration);
            }
            // Si ya habia reintento pendiente, este aviso tardio no
            // cambia nada.
        }
    }

    private class ConnectionReceiver extends ManagedReceiver{
        private IntentFilter mFilter = null;

        public ConnectionReceiver(){
            mFilter = new IntentFilter(SUPPLICANT_STATE_CHANGED_ACTION);
        }

        public IntentFilter getFilter(){
            return mFilter;
        }

        @Override
        public void onReceive(Context context, Intent intent){
            if(Build.VERSION.SDK_INT >= 29)
                return; // la conexión moderna se sigue por NetworkCallback
            SupplicantState state = intent.getParcelableExtra(EXTRA_NEW_STATE);

            if(state != null && mCurrentAp != null){
                if(state.equals(SupplicantState.COMPLETED)){
                    // Solo si la red conectada es la que se pidió.
                    WifiInfo info = mWifiManager == null ? null
                            : mWifiManager.getConnectionInfo();
                    String ssid = info == null ? null : cleanSsid(info.getSSID());
                    if(ssid != null && ssid.equals(mCurrentAp.SSID))
                        onSuccessfulConnection();
                } else if(state.equals(SupplicantState.DISCONNECTED)){
                    onFailedConnection();
                }
            }
        }
    }
}
