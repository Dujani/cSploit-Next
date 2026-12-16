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

import android.app.ProgressDialog;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.SupplicantState;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import androidx.fragment.app.ListFragment;
import androidx.core.content.ContextCompat;
import androidx.core.view.MenuItemCompat;
import androidx.appcompat.app.AppCompatActivity;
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
        mWifiManager.removeNetwork(mCurrentNetworkId);

        if(!mKeyList.isEmpty()) {
            nextConnectionAttempt();
            return;
        }

        mStatusText.setText(Html.fromHtml(getString(R.string.connection_to) + mCurrentAp.SSID + getString(R.string.connection_to2)));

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
        mSearchInput = (EditText) v.findViewById(R.id.searchInput);
        mFilterChips = new TextView[]{
                (TextView) v.findViewById(R.id.chipAll),
                (TextView) v.findViewById(R.id.chipOpen),
                (TextView) v.findViewById(R.id.chipSecure),
                (TextView) v.findViewById(R.id.chip5Ghz)
        };
        mAdapter = new ScanAdapter();
        mKeyList = new ArrayList<>();

        getListView().setAdapter(mAdapter);
        setupNetworkUi(v);

        mStatusText.setText( getString(R.string.wifi_initializing) );

        if(!mWifiManager.isWifiEnabled()){
            mStatusText.setText( getString(R.string.wifi_activating_iface) );
            mWifiManager.setWifiEnabled(true);
            mStatusText.setText(getString(R.string.wifi_activated));
        }

        mScanReceiver.register(getActivity());

        updateCurrentNetworkCard();
        updateFoundCount();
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
            mRedScanStopButton.setEnabled(canStop);
            mRedScanStopButton.setAlpha(canStop ? 1f : 0.4f);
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
        final Runnable scanAction = new Runnable() {
            @Override
            public void run() {
                startWifiScan();
            }
        };

        BottomNav.setup(getActivity(), v, BottomNav.NETWORK, scanAction);

        View scanButton = v.findViewById(R.id.scanButton);
        if(scanButton != null)
            scanButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    startWifiScan();
                }
            });

        View refreshButton = v.findViewById(R.id.refreshButton);
        if(refreshButton != null)
            refreshButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    startWifiScan();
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
                            stopDiscoveryFromRed();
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
        for(int i = 0; i < mFilterChips.length; i++) {
            TextView chip = mFilterChips[i];
            if(chip == null)
                continue;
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
    }

    private void updateFoundCount() {
        if(mFoundCountText != null && getActivity() != null)
            mFoundCountText.setText(getString(R.string.ui_found_count,
                    mAdapter == null ? 0 : mAdapter.getCount()));
    }

    /** Escaneo WiFi existente, compartido por menú, botón, refresh y centro. */
    private void startWifiScan() {
        if(mWifiManager == null || getActivity() == null)
            return;
        if(mMenu != null) {
            MenuItem menuScan = mMenu.findItem(R.id.scan);
            if(menuScan != null)
                MenuItemCompat.setActionView(menuScan, new ProgressBar(getActivity()));
        }
        boolean started = mWifiManager.startScan();
        mScanning = started;
        if(mStatusText != null)
            mStatusText.setText(getString(started
                    ? R.string.wifi_scanning
                    : R.string.ui_wifi_scan_failed));
        if(!started && mMenu != null) {
            MenuItem menuScan = mMenu.findItem(R.id.scan);
            if(menuScan != null)
                MenuItemCompat.setActionView(menuScan, null);
        }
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
        boolean connected = false;

        try {
            WifiInfo info = mWifiManager == null ? null : mWifiManager.getConnectionInfo();
            if(info != null) {
                ssid = cleanSsid(info.getSSID());
                bssid = info.getBSSID();
                frequency = info.getFrequency();
                connected = ssid != null && info.getNetworkId() != -1;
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

        mCurrentSsid = connected ? ssid : null;
        mCurrentBssid = connected ? bssid : null;

        if(connected) {
            mCurrentSsidText.setText(ssid);
            String band = bandLabel(frequency);
            mCurrentWifiDetailText.setText(band == null
                    ? getString(R.string.ui_current_wifi)
                    : getString(R.string.ui_current_wifi) + " \u00b7 " + band);
            mCurrentConnectedChip.setText("\u25cf " + getString(R.string.ui_connected));
            mCurrentConnectedChip.setVisibility(View.VISIBLE);
        } else {
            mCurrentSsidText.setText(getString(R.string.ui_offline));
            mCurrentWifiDetailText.setText(getString(R.string.ui_disconnected));
            mCurrentConnectedChip.setVisibility(View.GONE);
        }

        String localIp = null, subnet = null, gateway = null, mask = null;
        if(network != null) {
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
                InetAddress address = network.getGatewayAddress();
                gateway = address == null ? null : address.getHostAddress();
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

    private int performConnection(final ScanResult ap, final String key){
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

            mCurrentNetworkId = performConnection(mCurrentAp, mCurrentKey);
            if(mCurrentNetworkId != -1)
                mConnectionReceiver.register(getActivity());

            else
                mConnectionReceiver.unregister();
        } else
            mConnectionReceiver.unregister();
    }

    private void performCracking(final Keygen keygen, final ScanResult ap){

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
        if(result != null){
            final Keygen keygen = mWifiMatcher.getKeygen(result);

            mPreviousConfig = NetworkManager.getWifiConfiguration(getActivity(), mWifiManager, result);

            if(mPreviousConfig != null ) {
                mWifiManager.removeNetwork(mPreviousConfig.networkId);
            }

            if(keygen != null && (result.capabilities.contains("WEP") || result.capabilities.contains("WPA"))){
                mKeyList.clear();
                new WifiCrackDialog
                        (
                                result.SSID,
                                getResources().getString(R.string.enter_key_or_crack),
                                getActivity(),
                                new WifiCrackDialogListener(){
                                    @Override
                                    public void onManualConnect(String key){
                                        mCurrentNetworkId = performConnection(result, key);
                                        if(mCurrentNetworkId != -1)
                                            mConnectionReceiver.register(getActivity());

                                        else
                                            mConnectionReceiver.unregister();
                                    }

                                    @Override
                                    public void onCrack(){
                                        performCracking(keygen, result);
                                    }
                                }
                        ).show();
            } else{
                if(result.capabilities.contains("WEP") || result.capabilities.contains("WPA")){
                    new InputDialog(result.SSID, getString(R.string.enter_wifi_key), null, true, true, getActivity(), new InputDialogListener(){
                        @Override
                        public void onInputEntered(String input){
                            mCurrentNetworkId = performConnection(result, input);
                            if(mCurrentNetworkId != -1)
                                mConnectionReceiver.register(getActivity());
                            else
                                mConnectionReceiver.unregister();
                        }
                    }).show();
                } else
                    performConnection(result, null);
            }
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
            startWifiScan();
            return true;
        }
        if(item.getItemId() == android.R.id.home){
            onBackPressed();
            return true;
        } else
            return super.onOptionsItemSelected(item);
    }

    public void onBackPressed(){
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
            for(ScanResult res : mResults){
                if(res.BSSID != null && res.BSSID.equals(result.BSSID))
                    return;
            }

            mResults.add(result);

            Collections.sort(mResults, new Comparator<ScanResult>(){
                @Override
                public int compare(ScanResult lhs, ScanResult rhs){
                    if(lhs.level > rhs.level)
                        return -1;

                    else if(rhs.level > lhs.level)
                        return 1;

                    else
                        return 0;
                }
            });

            applyFilter();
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

        private boolean matchesFilter(ScanResult result){
            if(mFilterMode == FILTER_OPEN && isSecure(result))
                return false;
            if(mFilterMode == FILTER_SECURE && !isSecure(result))
                return false;
            if(mFilterMode == FILTER_5GHZ && result.frequency < 4900)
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
            String capabilities = result.capabilities == null ? "" : result.capabilities;
            return capabilities.contains("WPA") || capabilities.contains("WEP")
                    || capabilities.contains("SAE");
        }

        private String securityLabel(ScanResult result){
            String capabilities = result.capabilities == null ? "" : result.capabilities;
            boolean wpa3 = capabilities.contains("WPA3") || capabilities.contains("SAE");
            boolean wpa2 = capabilities.contains("WPA2");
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

            int[] containerBackgrounds = new int[]{
                    R.drawable.bg_icon_green_ui,
                    R.drawable.bg_icon_blue_ui,
                    R.drawable.bg_icon_purple_ui,
                    R.drawable.bg_icon_orange_ui
            };
            holder.iconContainer.setBackgroundResource(
                    containerBackgrounds[position % containerBackgrounds.length]);

            holder.ssid.setText(result.SSID == null || result.SSID.isEmpty()
                    ? getString(R.string.ui_unknown) : result.SSID);

            String band = bandLabel(result.frequency);
            holder.detail.setText(band == null
                    ? securityLabel(result)
                    : securityLabel(result) + " \u00b7 " + band);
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
                holder.supported.setImageResource(R.drawable.ic_possible);
            else
                holder.supported.setImageResource(R.drawable.ic_impossible);

            return row;
        }

        class ResultHolder{
            ImageView iconContainer;
            ImageView supported;
            ImageView lockIcon;
            TextView ssid;
            TextView detail;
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

        @SuppressWarnings("ConstantConditions")
        @Override
        public void onReceive(Context context, Intent intent){
            if(intent.getAction().equals(SCAN_RESULTS_AVAILABLE_ACTION)){
                if(mScanning){
                    mAdapter.reset();

                    if(mMenu != null){
                        MenuItem menuScan = mMenu.findItem(R.id.scan);
                        MenuItemCompat.setActionView(menuScan, null);
                    }

                    List<ScanResult> results = NetworkManager.scanResults(context, mWifiManager);

                    for(ScanResult result : results){
                        mAdapter.addResult(result);
                    }

                    mScanning = false;
                    mStatusText.setText(getString(R.string.wifi_scan_finished));
                    updateCurrentNetworkCard();
                    updateFoundCount();
                }

                mAdapter.notifyDataSetChanged();
            }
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
            SupplicantState state = intent.getParcelableExtra(EXTRA_NEW_STATE);

            if(state != null){
                if(state.equals(SupplicantState.COMPLETED)){
                    onSuccessfulConnection();
                } else if(state.equals(SupplicantState.DISCONNECTED)){
                    onFailedConnection();
                }
            }
        }
    }
}
