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

import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.annotation.SuppressLint;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;
import androidx.core.content.ContextCompat;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.view.ActionMode;
import android.text.Editable;
import android.text.TextWatcher;
import android.text.Spannable;
import android.text.SpannableStringBuilder;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.util.TypedValue;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.view.animation.LinearInterpolator;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import org.csploit.android.core.Child;
import org.csploit.android.core.InternalBroadcasts;
import org.csploit.android.core.Client;
import org.csploit.android.core.CrashReporter;
import org.csploit.android.core.Logger;
import org.csploit.android.core.ManagedReceiver;
import org.csploit.android.core.MultiAttackService;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.AppLog;
import org.csploit.android.core.System;
import org.csploit.android.events.Event;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.BrandHeader;
import org.csploit.android.gui.dialogs.AboutDialog;
import org.csploit.android.gui.dialogs.ChoiceDialog;
import org.csploit.android.gui.dialogs.ConfirmDialog;
import org.csploit.android.gui.dialogs.ConfirmDialog.ConfirmDialogListener;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.gui.dialogs.FatalDialog;
import org.csploit.android.gui.dialogs.InputDialog;
import org.csploit.android.gui.dialogs.InputDialog.InputDialogListener;
import org.csploit.android.gui.dialogs.ListChoiceDialog;
import org.csploit.android.gui.dialogs.MultipleChoiceDialog;
import org.csploit.android.gui.dialogs.SpinnerDialog;
import org.csploit.android.gui.dialogs.SpinnerDialog.SpinnerDialogListener;
import org.csploit.android.helpers.ThreadHelper;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.Network;
import org.csploit.android.net.Target;
import org.csploit.android.plugins.ExploitFinder;
import org.csploit.android.plugins.Inspector;
import org.csploit.android.plugins.LoginCracker;
import org.csploit.android.plugins.PacketForger;
import org.csploit.android.plugins.PortScanner;
import org.csploit.android.plugins.RouterPwn;
import org.csploit.android.plugins.Sessions;
import org.csploit.android.plugins.Traceroute;
import org.csploit.android.plugins.mitm.MITM;
import org.csploit.android.services.LanSweepScanner;
import org.csploit.android.services.NetworkRadar;
import org.csploit.android.services.Services;
import org.csploit.android.services.UpdateChecker;
import org.csploit.android.services.AppReleaseChecker;
import org.csploit.android.services.UpdateFlow;
import org.csploit.android.services.UpdateService;
import org.csploit.android.services.receivers.MsfRpcdServiceReceiver;
import org.csploit.android.services.receivers.NetworkRadarReceiver;
import org.csploit.android.update.CoreUpdate;
import org.csploit.android.update.MsfUpdate;
import org.csploit.android.update.RubyUpdate;
import org.csploit.android.update.Update;

import java.io.File;
import java.net.InetAddress;
import java.io.IOException;
import java.net.NoRouteToHostException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Observable;
import java.util.Observer;
import java.util.Timer;
import java.util.TimerTask;

import static org.csploit.android.services.UpdateChecker.UPDATE_AVAILABLE;
import static org.csploit.android.services.UpdateChecker.UPDATE_CHECKING;
import static org.csploit.android.services.UpdateChecker.UPDATE_NOT_AVAILABLE;
import static org.csploit.android.services.UpdateChecker.UPDATE_INCOMPATIBLE;

@SuppressLint("NewApi")
public class MainFragment extends Fragment {
    private String EMPTY_LIST_MESSAGE = "";
    private static final int WIFI_CONNECTION_REQUEST = 1012;
    private boolean isAnyNetInterfaceAvailable = false;
    private TargetAdapter mTargetAdapter = null;
    private NetworkRadarReceiver mRadarReceiver = new NetworkRadarReceiver();
    private UpdateReceiver mUpdateReceiver = new UpdateReceiver();
    private WipeReceiver mWipeReceiver = new WipeReceiver();
    private MsfRpcdServiceReceiver mMsfReceiver = new MsfRpcdServiceReceiver();
    private ConnectivityReceiver mConnectivityReceiver = new ConnectivityReceiver();
    private Menu mMenu = null;
    private TextView mEmptyTextView = null;
    private Toast mToast = null;
    // Pantalla 01 (principal): buscador, filtros y tarjeta de red.
    private static final int FILTER_ALL = 0;
    private static final int FILTER_ONLINE = 1;
    private static final int FILTER_ROUTERS = 2;
    private static final int FILTER_MOBILES = 3;
    private static final int FILTER_EQUIPMENT = 4;
    private static final int KIND_NETWORK = 0;
    private static final int KIND_ROUTER = 1;
    private static final int KIND_MOBILE = 2;
    private static final int KIND_TV = 3;
    private static final int KIND_COMPUTER = 4;
    private static final int KIND_REMOTE = 5;
    private static final int KIND_UNKNOWN = 6;
    private View mRootView = null;
    private boolean mIsDark = true;
    private int mActiveFilter = FILTER_ALL;
    private String mSearchQuery = "";
    private EditText mSearchInput = null;
    private TextView[] mChips = null;
    private TextView mNetworkSubnet = null;
    private TextView mNetworkStatus = null;
    private TextView mStatDevices = null;
    private TextView mStatGateway = null;
    private TextView mStatMask = null;
    // Estado de escaneo en curso (botón central / «Escanear»).
    private View mScanPanel = null;
    private ImageView mScanRadarIcon = null;
    private TextView mScanTitle = null;
    private TextView mScanSubtitle = null;
    private TextView mScanDevicesFound = null;
    private TextView mScanElapsed = null;
    private View mScanProgress = null;
    private TextView mScanStopButton = null;
    private boolean mScanFailedState = false;
    private String mScanFailureReason = null;
    private boolean mScanStopRequested = false;
    private final ScanStateReceiver mScanStateReceiver =
            new ScanStateReceiver();
    // Refresco periodico de estados («En linea», conteos) mientras
    // la pantalla esta visible.
    private final Handler mRefreshHandler =
            new Handler(Looper.getMainLooper());
    private Runnable mRefreshTicker = null;
    private ObjectAnimator mScanAnimator = null;
    private final Handler mScanHandler =
            new Handler(Looper.getMainLooper());
    private Runnable mScanTicker = null;
    private long mScanStartElapsed = 0L;
    private boolean mScanPanelVisible = false;
    private long mLastBackPressTime = 0;
    private ActionMode mActionMode = null;
    private ListView lv;
    private boolean isRootMissing = false;
    private String[] mIfaces = null;
    private boolean mIsCoreInstalled = false;
    private boolean mIsDaemonBeating = false;
    private boolean mIsConnectivityAvailable = false;
    private boolean mIsUpdateDownloading = false;
    private boolean mHaveAnyWifiInterface = true; // TODO: check is device have a wifi interface
    private boolean mOfflineMode = false;

    @Override
    public void onActivityResult(int requestCode, int resultCode,
                                 Intent intent) {
        if (requestCode == WIFI_CONNECTION_REQUEST && resultCode == AppCompatActivity.RESULT_OK
                && intent.hasExtra(WifiScannerFragment.CONNECTED)) {
            init();
        }
    }

    private void onInitializationError(final String message) {
        if (getActivity() == null) return;
        getActivity().runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    if (getActivity() == null || getActivity().isFinishing()
                            || getActivity().isDestroyed() || !isAdded())
                        return;
                    new FatalDialog(getString(R.string.initialization_error),
                            message, message != null && message.contains(">"),
                            getActivity()).show();
                } catch (Throwable ignored) {
                    // Diálogo imposible (p. ej. permiso en pantalla):
                    // la app sigue abierta, el estado queda en la UI.
                }
            }
        });
    }

    private void onCoreUpdated() {
        System.onCoreInstalled();
        getActivity().runOnUiThread(new Runnable() {
            @Override
            public void run() {
                init();
                startAllServices();
                if (mTargetAdapter != null)
                    mTargetAdapter.applyFilter();
                notifyMenuChanged();
            }
        });
    }

    @Nullable
    @Override
    public View onCreateView(LayoutInflater inflater, ViewGroup container, Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setHasOptionsMenu(true);
        return inflater.inflate(R.layout.target_layout, container, false);
    }

    @Override
    public void onViewCreated(View v, Bundle savedInstanceState) {
        SharedPreferences themePrefs = getActivity().getSharedPreferences("THEME", 0);
        Boolean isDark = themePrefs.getBoolean("isDark", true);
        if (isDark) {
            getActivity().setTheme(R.style.DarkTheme);
            v.setBackgroundColor(ContextCompat.getColor(getActivity(), R.color.background_window_dark));
        } else {
            getActivity().setTheme(R.style.AppTheme);
            v.setBackgroundColor(ContextCompat.getColor(getActivity(), R.color.background_window));
        }
        mRootView = v;
        mIsDark = isDark;
        lv = (ListView) v.findViewById(R.id.android_list);

        // Cabecera en el layout como la imagen 01: ojo de
        // escaneo hexagonal transparente, c verde + Sploit
        // degradado y «Red local». La ActionBar se oculta para
        // no duplicarla; el menú vive en el botón de la derecha
        // y el ActionMode de selección se superpone igual.
        if (getActivity() instanceof AppCompatActivity) {
            ActionBar actionBar = ((AppCompatActivity) getActivity())
                    .getSupportActionBar();
            if (actionBar != null)
                actionBar.hide();
        }
        View headerAdd = v.findViewById(R.id.headerAddButton);
        if (headerAdd != null)
            headerAdd.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    showHeaderMenu(view, R.id.add);
                }
            });
        View headerOverflow =
                v.findViewById(R.id.headerOverflowButton);
        if (headerOverflow != null)
            headerOverflow.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View view) {
                            showHeaderMenu(view, 0);
                        }
                    });

        // «Escanear» junto a Dispositivos (imagen 01): misma
        // acción real que el botón central.
        View devicesScan = v.findViewById(R.id.devicesScanButton);
        if (devicesScan != null)
            devicesScan.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View view) {
                            startScanWithState();
                        }
                    });

        mTargetAdapter = new TargetAdapter();
        lv.setEmptyView(v.findViewById(android.R.id.empty));
        lv.setAdapter(mTargetAdapter);
        System.setTargetListObserver(mTargetAdapter);

        lv.setOnItemClickListener(new ListView.OnItemClickListener() {

            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {

                if (mActionMode != null) {
                    mTargetAdapter.toggleSelection(position);
                    return;
                }

                Target target = (Target) mTargetAdapter.getItem(position);
                if (target == null)
                    return;
                System.setCurrentTarget(target);

                ThreadHelper.getSharedExecutor().execute(new Runnable() {
                    @Override
                    public void run() {

                        startActivityForResult(new Intent(getActivity(),
                                ActionActivity.class), WIFI_CONNECTION_REQUEST);

                        getActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein);
                    }
                });

                Toast.makeText(getActivity(),
                        getString(R.string.selected_) + System.getCurrentTarget(),
                        Toast.LENGTH_SHORT).show();

            }
        });
        lv.setOnItemLongClickListener(new AdapterView.OnItemLongClickListener() {
            @Override
            public boolean onItemLongClick(AdapterView<?> parent, View view, int position, long id) {
                Target t = (Target) mTargetAdapter.getItem(position);
                if (t == null)
                    return true;
                if (t.getType() == Target.Type.NETWORK) {
                    if (mActionMode == null)
                        targetAliasPrompt(t);
                    return true;
                }
                if (mActionMode == null) {
                    mTargetAdapter.clearSelection();
                    mActionMode = ((AppCompatActivity) getActivity()).startSupportActionMode(mActionModeCallback);
                }
                mTargetAdapter.toggleSelection(position);
                return true;
            }
        });

        BrandHeader.applyBrand((TextView) v.findViewById(
                R.id.txtBrandNameHome));
        setupHomeUi(v);

        mRadarReceiver.register(getActivity());
        mScanStateReceiver.register(getActivity());
        mUpdateReceiver.register(getActivity());
        mWipeReceiver.register(getActivity());
        mMsfReceiver.register(getActivity());
        mConnectivityReceiver.register(getActivity());

        try { init(); } catch (Throwable t) {
            System.errorLogging(t instanceof Exception ? (Exception) t : new Exception(t));
        }
        startAllServices();
        try { mTargetAdapter.applyFilter(); } catch (Throwable ignored) {}
    }

    @Override
    public void onResume() {
        super.onResume();
        if (mTargetAdapter != null)
            mTargetAdapter.applyFilter();
        // Si la sesion de escaneo sigue activa (p. ej. tras abrir un
        // detalle o volver de Red) el panel vuelve con su estado
        // real; si el radar paro mientras tanto, no se finge.
        restoreScanPanelIfActive();
        startRefreshTicker();
        // Botón central desde otro apartado: escaneo de red
        // automático con panel, una sola vez por pulsación.
        if (getActivity() != null && getActivity().getIntent() != null
                && getActivity().getIntent().getBooleanExtra(
                        MainActivity.EXTRA_START_NETWORK_SCAN, false)) {
            getActivity().getIntent().removeExtra(
                    MainActivity.EXTRA_START_NETWORK_SCAN);
            if (getView() != null) {
                getView().post(new Runnable() {
                    @Override
                    public void run() {
                        startScanWithState();
                    }
                });
            } else {
                startScanWithState();
            }
        }
    }

    @Override
    public void onPause() {
        // Al salir de la pantalla se detienen animación y
        // cronómetro; el radar de red sigue como estaba.
        pauseScanUi();
        stopRefreshTicker();
        super.onPause();
    }

    /** Refresco de estados cada 5 s mientras la pantalla se ve. */
    private void startRefreshTicker() {
        stopRefreshTicker();
        mRefreshTicker = new Runnable() {
            @Override
            public void run() {
                if (mTargetAdapter != null && getActivity() != null)
                    mTargetAdapter.applyFilter();
                mRefreshHandler.postDelayed(this, 5000L);
            }
        };
        mRefreshHandler.postDelayed(mRefreshTicker, 5000L);
    }

    private void stopRefreshTicker() {
        if (mRefreshTicker != null) {
            mRefreshHandler.removeCallbacks(mRefreshTicker);
            mRefreshTicker = null;
        }
    }

    @Override
    public void onDestroyView() {
        hideScanPanel();
        super.onDestroyView();
    }

    // ---- Pantalla 01: buscador, tarjeta de red, chips y cabecera ----

    private void setupHomeUi(final View v) {
        mSearchInput = (EditText) v.findViewById(R.id.searchInput);
        mNetworkSubnet = (TextView) v.findViewById(R.id.networkSubnet);
        mNetworkStatus = (TextView) v.findViewById(R.id.networkStatus);
        mStatDevices = (TextView) v.findViewById(R.id.statDevices);
        mStatGateway = (TextView) v.findViewById(R.id.statGateway);
        mStatMask = (TextView) v.findViewById(R.id.statMask);
        mScanPanel = v.findViewById(R.id.scanPanel);
        mScanRadarIcon = (ImageView) v.findViewById(R.id.scanRadarIcon);
        mScanTitle = (TextView) v.findViewById(R.id.scanTitle);
        mScanSubtitle = (TextView) v.findViewById(R.id.scanSubtitle);
        mScanDevicesFound = (TextView) v.findViewById(
                R.id.scanDevicesFound);
        mScanElapsed = (TextView) v.findViewById(R.id.scanElapsed);
        mScanProgress = v.findViewById(R.id.scanProgress);
        mScanStopButton = (TextView) v.findViewById(R.id.scanStopButton);
        View scanStopButton = mScanStopButton;
        if (scanStopButton != null) {
            scanStopButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    stopScanWithState();
                }
            });
        }

        int[] chipIds = new int[]{R.id.chipAll, R.id.chipOnline,
                R.id.chipRouters, R.id.chipMobiles, R.id.chipEquipment};
        mChips = new TextView[chipIds.length];
        for (int i = 0; i < chipIds.length; i++) {
            final int filter = i;
            mChips[i] = (TextView) v.findViewById(chipIds[i]);
            if (mChips[i] != null) {
                mChips[i].setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View view) {
                        setActiveFilter(filter);
                    }
                });
            }
        }
        refreshChips();

        if (mSearchInput != null) {
            mSearchInput.addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s, int start,
                                              int count, int after) {
                }

                @Override
                public void onTextChanged(CharSequence s, int start,
                                          int before, int count) {
                }

                @Override
                public void afterTextChanged(Editable s) {
                    mSearchQuery = s == null ? ""
                            : s.toString().trim().toLowerCase(Locale.ROOT);
                    if (mTargetAdapter != null)
                        mTargetAdapter.applyFilter();
                }
            });
        }

        View filterButton = v.findViewById(R.id.searchFilter);
        if (filterButton != null) {
            filterButton.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    if (!mSearchQuery.isEmpty()
                            || mActiveFilter != FILTER_ALL) {
                        // Limpia la búsqueda y el filtro activos.
                        if (mSearchInput != null)
                            mSearchInput.setText("");
                        setActiveFilter(FILTER_ALL);
                    } else {
                        // Sin filtro activo: selector de interfaz real.
                        displayNetworkInterfaces(true);
                    }
                }
            });
        }

        // Sin botón «Escanear» duplicado en la cabecera: el
        // escaneo de red lo lanza el botón central.

        BottomNav.setup(getActivity(), v, BottomNav.DEVICES,
                new Runnable() {
                    @Override
                    public void run() {
                        startScanWithState();
                    }
                });
    }

    private void setActiveFilter(int filter) {
        mActiveFilter = filter;
        refreshChips();
        if (mTargetAdapter != null)
            mTargetAdapter.applyFilter();
    }

    private void refreshChips() {
        if (mChips == null || getActivity() == null)
            return;
        for (int i = 0; i < mChips.length; i++) {
            if (mChips[i] == null)
                continue;
            boolean selected = i == mActiveFilter;
            mChips[i].setBackgroundResource(selected
                    ? R.drawable.bg_chip_selected_ui
                    : R.drawable.bg_chip_ui);
            mChips[i].setTextColor(ContextCompat.getColor(getActivity(),
                    selected ? R.color.md_on_primary_dark
                            : (mIsDark ? R.color.md_on_surface_variant_dark
                            : R.color.md_on_surface_variant_light)));
            mChips[i].setTypeface(null,
                    selected ? Typeface.BOLD : Typeface.NORMAL);
        }
    }

    private void refreshHeader() {
        refreshHeader(System.getTargets());
    }

    /**
     * Tarjeta «Mi red local» y conteos con datos reales: solo
     * dispositivos reales conectados (sin la red, sin la puerta de
     * enlace, sin este teléfono y sin perdidos) en la tarjeta, en
     * «Todos N», en el panel de escaneo y en los chips.
     */
    private void refreshHeader(List<Target> all) {
        int realDevices = DeviceState.countRealDevices(all);
        updateScanDevicesFound(realDevices);
        if (getActivity() == null || mStatDevices == null)
            return;

        mStatDevices.setText(String.valueOf(realDevices));

        if (mChips != null) {
            int[] chipLabels = new int[]{R.string.ui_all,
                    R.string.ui_online, R.string.ui_routers,
                    R.string.ui_mobiles, R.string.ui_equipment};
            for (int filter = 0; filter < mChips.length
                    && filter < chipLabels.length; filter++) {
                if (mChips[filter] == null)
                    continue;
                int count = 0;
                for (Target target : all) {
                    // Conteo con la busqueda activa (lo que se
                    // veria al tocar el chip), pero «Todos» sigue
                    // contando solo dispositivos reales: ni la
                    // red, ni la puerta, ni este telefono.
                    boolean inFilter = filter == FILTER_ALL
                            ? DeviceState.isRealDevice(target)
                            : matchesFilter(target, filter);
                    if (inFilter && matchesSearch(target))
                        count++;
                }
                mChips[filter].setText(getString(chipLabels[filter])
                        + " " + count);
            }
        }

        String subnet = getString(R.string.ui_unknown);
        String gateway = getString(R.string.ui_unknown);
        String mask = getString(R.string.ui_unknown);
        boolean connected = false;
        try {
            Network network = System.getNetwork();
            if (network != null && network.isConnected()) {
                // Solo WiFi/LAN real: sin ella network es null y la
                // tarjeta queda en desconocido/desconectado, sin la
                // subred movil ni puerta 0.0.0.0.
                String representation = network.getNetworkRepresentation();
                if (!representation.isEmpty())
                    subnet = representation;
                InetAddress gatewayAddress = network.haveGateway()
                        ? network.getGatewayAddress() : null;
                if (gatewayAddress != null
                        && !"0.0.0.0".equals(gatewayAddress.getHostAddress()))
                    gateway = gatewayAddress.getHostAddress();
                InetAddress netmask = network.getNetmaskAddress();
                if (netmask != null)
                    mask = "/" + prefixLength(netmask);
                connected = network.isConnected() && !mOfflineMode;
            }
        } catch (Exception e) {
            System.errorLogging(e);
        }
        mNetworkSubnet.setText(subnet);
        mStatGateway.setText(gateway);
        mStatMask.setText(mask);
        mNetworkStatus.setText("● " + getString(connected
                ? R.string.ui_connected : R.string.ui_disconnected));
        mNetworkStatus.setBackgroundResource(connected
                ? R.drawable.bg_chip_online_ui : R.drawable.bg_chip_ui);
        mNetworkStatus.setTextColor(ContextCompat.getColor(getActivity(),
                connected ? R.color.md_primary_dark
                        : (mIsDark ? R.color.md_on_surface_variant_dark
                        : R.color.md_on_surface_variant_light)));

        updateEmptyMessage(all);
    }

    private static int prefixLength(InetAddress netmask) {
        int prefix = 0;
        for (byte b : netmask.getAddress())
            prefix += Integer.bitCount(b & 0xff);
        return prefix;
    }

    private void updateEmptyMessage(List<Target> all) {
        if (mEmptyTextView == null && mRootView != null)
            mEmptyTextView = (TextView) mRootView
                    .findViewById(R.id.emptyTextView);
        if (mEmptyTextView == null)
            return;
        boolean filtering = !mSearchQuery.isEmpty()
                || mActiveFilter != FILTER_ALL;
        boolean anyVisible = false;
        for (Target t : all) {
            if (matchesActiveFilter(t) && matchesSearch(t)) {
                anyVisible = true;
                break;
            }
        }
        if (filtering && !anyVisible && !all.isEmpty()) {
            mEmptyTextView.setText(getString(R.string.ui_devices) + ": 0");
        } else if (all.isEmpty() && !EMPTY_LIST_MESSAGE.isEmpty()) {
            mEmptyTextView.setText(EMPTY_LIST_MESSAGE.replace(
                    "#STATUS#", getString(R.string.checking)));
        } else if (all.isEmpty()) {
            mEmptyTextView.setText(R.string.no_connectivity);
        }
    }

    private String vendorOf(Target target) {
        if (target.getType() != Target.Type.ENDPOINT
                || target.getEndpoint() == null)
            return null;
        try {
            return System.getMacVendor(target.getEndpoint().getHardware());
        } catch (Exception e) {
            return null;
        }
    }

    private static final String[] TV_KEYWORDS = new String[]{
            "lg electronics", "vizio", "tcl", "hisense", "philips",
            "panasonic", "sharp", "toshiba", "roku", "bravia",
            "smart tv", "fire tv", "chromecast", "oled", "qled", " tv",
            "television", "android tv", "apple tv", "shield tv"};

    // Fabricantes cuyo OUI apunta a movil/tablet con razonable
    // seguridad. Se evitan marcas ambiguas (p. ej. Sony: moviles y
    // TV; Asus/Lenovo: moviles y portatiles) para no inventar el
    // tipo: sin mas datos quedan «Desconocido».
    private static final String[] MOBILE_VENDOR_KEYWORDS = new String[]{
            "xiaomi", "redmi", "poco", "huawei", "honor", "oppo",
            "vivo", "realme", "oneplus", "motorola", "nokia", "zte",
            "alcatel", "infinix", "tecno", "nothing", "fairphone",
            "meizu", "wiko", "ulefone", "doogee", "cubot", "oukitel",
            "itel", "coolpad", "nubia", "iqoo", "samsung"};

    private static final String[] MOBILE_ALIAS_KEYWORDS = new String[]{
            "iphone", "ipad", "galaxy", "pixel", "redmi", "poco",
            "oneplus", "xperia", "android", "movil", "mobile",
            "phone", "telefono", "tablet"};

    private static final String[] ROUTER_VENDOR_KEYWORDS = new String[]{
            "ubiquiti", "mikrotik", "netgear", "tp-link", "tplink",
            "d-link", "linksys", "aruba", "ruckus", "zyxel", "fritz",
            "avm", "mercusys", "tenda", "edimax", "cudy", "gl.inet"};

    private static final String[] ROUTER_ALIAS_KEYWORDS = new String[]{
            "router", "gateway", "puerta de enlace", "access point",
            "punto de acceso", "repetidor", "extender"};

    private static final String[] COMPUTER_KEYWORDS = new String[]{
            "computer", "laptop", "desktop", "workstation", "notebook",
            "macbook", "imac", "thinkpad", "windows", "linux",
            "mac os", "macos", "ordenador", "computadora", "portatil",
            "pc-"};

    private static boolean containsAny(String haystack, String[] keywords) {
        for (String keyword : keywords)
            if (haystack.contains(keyword))
                return true;
        return false;
    }

    /**
     * Tipo visual/filtro de un objetivo a partir de datos reales, en
     * orden de fiabilidad: red/remoto, puerta de enlace, tipo y SO
     * detectados por el Inspector, alias y fabricante MAC. Sin
     * evidencia suficiente es «Desconocido», nunca «Computadora»
     * por defecto.
     */
    private int classifyTarget(Target target) {
        if (target.getType() == Target.Type.NETWORK)
            return KIND_NETWORK;
        if (target.getType() == Target.Type.REMOTE)
            return KIND_REMOTE;
        if (target.isRouter())
            return KIND_ROUTER;

        String deviceType = target.getDeviceType() == null ? ""
                : target.getDeviceType().toLowerCase(Locale.ROOT);
        String deviceOs = target.getDeviceOS() == null ? ""
                : target.getDeviceOS().toLowerCase(Locale.ROOT);
        String alias = target.hasAlias()
                ? target.getAlias().toLowerCase(Locale.ROOT) : "";
        String vendor = vendorOf(target);
        String vendorLower = vendor == null ? ""
                : vendor.toLowerCase(Locale.ROOT);

        // Datos detectados por el Inspector: los mas fiables.
        if (deviceType.contains("router")
                || deviceType.contains("gateway")
                || deviceType.contains("access point"))
            return KIND_ROUTER;
        if (deviceType.contains("tv")
                || deviceType.contains("television"))
            return KIND_TV;
        if (deviceType.contains("phone")
                || deviceType.contains("mobile")
                || deviceType.contains("smartphone")
                || deviceType.contains("tablet")
                || deviceOs.contains("android")
                || deviceOs.contains("ios"))
            return KIND_MOBILE;
        if (containsAny(deviceType, COMPUTER_KEYWORDS)
                || containsAny(deviceOs, COMPUTER_KEYWORDS))
            return KIND_COMPUTER;

        // Alias que puso el usuario o anuncia la red.
        if (containsAny(alias, ROUTER_ALIAS_KEYWORDS))
            return KIND_ROUTER;
        if (containsAny(alias, TV_KEYWORDS))
            return KIND_TV;
        if (containsAny(alias, MOBILE_ALIAS_KEYWORDS))
            return KIND_MOBILE;
        if (containsAny(alias, COMPUTER_KEYWORDS))
            return KIND_COMPUTER;

        // Fabricante MAC (OUI), solo marcas poco ambiguas.
        if (containsAny(vendorLower, ROUTER_VENDOR_KEYWORDS))
            return KIND_ROUTER;
        if (containsAny(vendorLower, TV_KEYWORDS))
            return KIND_TV;
        if (containsAny(vendorLower, MOBILE_VENDOR_KEYWORDS))
            return KIND_MOBILE;

        return KIND_UNKNOWN;
    }

    private boolean matchesActiveFilter(Target target) {
        return matchesFilter(target, mActiveFilter);
    }

    private boolean matchesFilter(Target target, int filter) {
        switch (filter) {
            case FILTER_ONLINE:
                // Solo dispositivos reales en linea: ni la red, ni
                // la puerta, ni este telefono, ni perdidos, ni
                // remotos (su estado no se comprueba).
                return DeviceState.isRealDevice(target);
            case FILTER_ROUTERS:
                return classifyTarget(target) == KIND_ROUTER;
            case FILTER_MOBILES:
                return classifyTarget(target) == KIND_MOBILE;
            case FILTER_EQUIPMENT:
                return target.getType() == Target.Type.ENDPOINT
                        && classifyTarget(target) != KIND_ROUTER
                        && classifyTarget(target) != KIND_MOBILE;
            case FILTER_ALL:
            default:
                return true;
        }
    }

    private boolean matchesSearch(Target target) {
        if (mSearchQuery.isEmpty())
            return true;
        StringBuilder haystack = new StringBuilder();
        if (target.hasAlias())
            haystack.append(target.getAlias()).append(' ');
        haystack.append(target.getDisplayAddress()).append(' ');
        if (target.getHostname() != null)
            haystack.append(target.getHostname()).append(' ');
        if (target.getEndpoint() != null)
            haystack.append(target.getEndpoint().getHardwareAsString())
                    .append(' ');
        String vendor = vendorOf(target);
        if (vendor != null)
            haystack.append(vendor).append(' ');
        if (target.getDeviceType() != null)
            haystack.append(target.getDeviceType()).append(' ');
        if (target.getDeviceOS() != null)
            haystack.append(target.getDeviceOS()).append(' ');
        if (isAdded()) {
            switch (classifyTarget(target)) {
                case KIND_NETWORK:
                    haystack.append(getString(R.string.ui_my_local_network));
                    break;
                case KIND_ROUTER:
                    haystack.append(getString(R.string.ui_router));
                    break;
                case KIND_MOBILE:
                    haystack.append(getString(R.string.ui_mobile));
                    break;
                case KIND_REMOTE:
                    haystack.append(getString(R.string.ui_remote));
                    break;
                case KIND_TV:
                    haystack.append(getString(R.string.ui_equipment));
                    haystack.append(" tv television");
                    break;
                case KIND_COMPUTER:
                    haystack.append(getString(R.string.ui_computer));
                    break;
                default:
                    haystack.append(getString(R.string.ui_unknown));
                    break;
            }
        }
        String text = haystack.toString().toLowerCase(Locale.ROOT);
        if (text.contains(mSearchQuery))
            return true;
        // MAC/IP también sin separadores (p. ej. «8c71f8» o «1921681»).
        String strippedQuery = mSearchQuery.replaceAll("[^a-z0-9]", "");
        return !strippedQuery.isEmpty()
                && text.replaceAll("[^a-z0-9]", "").contains(strippedQuery);
    }

    private String descriptionOf(Context context, Target target, int kind) {
        if (kind == KIND_NETWORK)
            return context.getString(R.string.network_subnet_mask);
        if (kind == KIND_REMOTE) {
            String address = target.getAddress() != null
                    ? target.getAddress().getHostAddress()
                    : target.getHostname();
            return address == null
                    ? context.getString(R.string.ui_unknown) : address;
        }
        String vendor = vendorOf(target);
        String mac = target.getEndpoint() != null
                ? target.getEndpoint().getHardwareAsString() : "";
        String description;
        if (vendor != null && !vendor.isEmpty() && !mac.isEmpty())
            description = vendor + " · " + mac;
        else if (!mac.isEmpty())
            description = mac;
        else if (vendor != null && !vendor.isEmpty())
            description = vendor;
        else
            description = context.getString(R.string.ui_unknown);
        try {
            Network network = System.getNetwork();
            if (network != null && target.getAddress() != null
                    && target.getAddress().equals(network.getLocalAddress()))
                description += context.getString(R.string.this_device);
        } catch (Exception e) {
            System.errorLogging(e);
        }
        return description;
    }

    private void startAllServices() {
        // Ningún servicio de arranque puede tumbar la app al abrir.
        try { startNetworkRadar(); } catch (Throwable t) { System.errorLogging(t instanceof Exception ? (Exception) t : new Exception(t)); }
        try { startUpdateChecker(); } catch (Throwable t) { System.errorLogging(t instanceof Exception ? (Exception) t : new Exception(t)); }
        try { AppReleaseChecker.check(getActivity()); } catch (Throwable t) { System.errorLogging(t instanceof Exception ? (Exception) t : new Exception(t)); }
        try { startRPCServer(); } catch (Throwable t) { System.errorLogging(t instanceof Exception ? (Exception) t : new Exception(t)); }
    }

    private void notifyMenuChanged() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.HONEYCOMB)
            getActivity().invalidateOptionsMenu();
        else
            configureMenu();
    }

    /**
     * Performs the firsts actions when the app starts.
     * called also when the user connects to a wifi from the app, and when the core is updated.
     */
    public void init() {
        loadInterfaces();
        isAnyNetInterfaceAvailable = (mIfaces.length > 0);
        mIsConnectivityAvailable = isConnectivityAvailable();

        mIsCoreInstalled = System.isCoreInstalled();
        mIsDaemonBeating = System.isCoreInitialized();

        // check minimum requirements for system initialization

        if (!mIsCoreInstalled) {
            EMPTY_LIST_MESSAGE = mIsConnectivityAvailable ?
                    getString(R.string.missing_core_update) :
                    getString(R.string.no_connectivity);
            return;
        } else if (!mIsDaemonBeating
                && !PrivilegeProvider.isRootEnabled()) {
            // Root desactivado por el usuario (o denegado antes): no
            // se vuelve a pedir su al arrancar. La app sigue en modo
            // degradado (Shizuku/normal) y Ajustes permite reactivarlo.
            EMPTY_LIST_MESSAGE = getString(R.string.ui_root_off_empty);
            initSystem();
            return;
        } else if (!mIsDaemonBeating) {
            try {
                System.initCore();
                mIsDaemonBeating = true;

                if (Client.hadCrashed()) {
                    Logger.warning("Client has previously crashed, building a crash report.");
                    CrashReporter.notifyNativeLibraryCrash();
                    onInitializationError(getString(R.string.JNI_crash_detected));
                    return;
                }
            } catch (UnsatisfiedLinkError e) {
                onInitializationError("hi developer, you missed to build JNI stuff, thanks for playing with me :)");
                return;
            } catch (System.SuException e) {
                // Su denegado ya no es fatal: sin root la app sigue en
                // modo degradado y el usuario puede activar Shizuku o
                // reintentar root desde Ajustes. No se finge root.
                PrivilegeProvider.onRootDeniedAtStartup();
                EMPTY_LIST_MESSAGE = getString(R.string.ui_root_off_empty);
                initSystem();
                return;
            } catch (System.DaemonException e) {
                Logger.error(e.getMessage());
            }

            if (!mIsDaemonBeating) {
                if (mIsConnectivityAvailable) {
                    EMPTY_LIST_MESSAGE = getString(R.string.heart_attack_update);
                } else {
                    onInitializationError(getString(R.string.heart_attack));
                }
                return;
            }
        }

        // if all is initialized, configure the network
        initSystem();
    }

    /** Menú real de la cabecera (mismo R.menu.main de siempre). */
    private void showHeaderMenu(View anchor, int onlyItemId) {
        android.widget.PopupMenu popup =
                new android.widget.PopupMenu(getActivity(), anchor);
        popup.getMenuInflater().inflate(R.menu.main,
                popup.getMenu());
        Menu menu = popup.getMenu();
        // Misma visibilidad/estado que configureMenu().
        if (menu.findItem(R.id.add) != null)
            menu.findItem(R.id.add)
                    .setVisible(isAnyNetInterfaceAvailable);
        if (menu.findItem(R.id.scan) != null)
            menu.findItem(R.id.scan)
                    .setVisible(mHaveAnyWifiInterface);
        if (menu.findItem(R.id.wifi_ifaces) != null)
            menu.findItem(R.id.wifi_ifaces)
                    .setEnabled(canChangeInterface());
        if (menu.findItem(R.id.ss_monitor) != null)
            Services.getNetworkRadar()
                    .buildMenuItem(menu.findItem(R.id.ss_monitor));
        if (menu.findItem(R.id.ss_msfrpcd) != null)
            Services.getMsfRpcdService()
                    .buildMenuItem(menu.findItem(R.id.ss_msfrpcd));
        if (onlyItemId != 0) {
            MenuItem item = menu.findItem(onlyItemId);
            if (item != null && item.isVisible()) {
                onOptionsItemSelected(item);
                return;
            }
        }
        popup.setOnMenuItemClickListener(
                new android.widget.PopupMenu.OnMenuItemClickListener() {
                    @Override
                    public boolean onMenuItemClick(MenuItem item) {
                        return onOptionsItemSelected(item);
                    }
                });
        popup.show();
    }

    @Override
    public void onCreateOptionsMenu(Menu menu, MenuInflater inflater) {
        inflater.inflate(R.menu.main, menu);

        mMenu = menu;
        configureMenu();
        super.onCreateOptionsMenu(menu, inflater);
        getActivity().onCreateOptionsMenu(menu);
    }

    private boolean isConnectivityAvailable() {
        return Network.isConnectivityAvailable(getActivity()) || Network.isWifiConnected(getActivity());
    }

    public void configureMenu() {
        if (mMenu == null)
            return;
        mMenu.findItem(R.id.add).setVisible(isAnyNetInterfaceAvailable);
        mMenu.findItem(R.id.scan).setVisible(mHaveAnyWifiInterface);
        mMenu.findItem(R.id.wifi_ifaces).setEnabled(canChangeInterface());
        mMenu.findItem(R.id.new_session).setEnabled(isAnyNetInterfaceAvailable);
        mMenu.findItem(R.id.save_session).setEnabled(isAnyNetInterfaceAvailable);
        mMenu.findItem(R.id.restore_session).setEnabled(isAnyNetInterfaceAvailable);
    }

    @Override
    public void onPrepareOptionsMenu(Menu menu) {
        super.onPrepareOptionsMenu(menu);
        MenuItem item = menu.findItem(R.id.ss_monitor);

        Services.getNetworkRadar().buildMenuItem(item);

        item = menu.findItem(R.id.ss_msfrpcd);

        Services.getMsfRpcdService().buildMenuItem(item);

        mMenu = menu;
        getActivity().onPrepareOptionsMenu(menu);
    }

    private boolean initSystem() {
        // retry
        try {
            System.init(getActivity().getApplicationContext());
        } catch (Exception e) {
            boolean isFatal = !(e instanceof NoRouteToHostException);

            if (isFatal) {
                System.errorLogging(e);
                onInitializationError(System.getLastError());
            }

            return !isFatal;
        }

        registerPlugins();
        return true;
    }

    private void registerPlugins() {
        if (!System.getPlugins().isEmpty())
            return;

        System.registerPlugin(new RouterPwn());
        System.registerPlugin(new Traceroute());
        System.registerPlugin(new PortScanner());
        System.registerPlugin(new Inspector());
        System.registerPlugin(new ExploitFinder());
        System.registerPlugin(new LoginCracker());
        System.registerPlugin(new Sessions());
        System.registerPlugin(new MITM());
        System.registerPlugin(new PacketForger());
    }

    private void loadInterfaces() {
        boolean menuChanged;
        // Solo interfaces WiFi/LAN reales: la movil no se ofrece
        // como interfaz de red local.
        List<String> interfaces = Network.getAvailableInterfaces(getActivity());
        int size = interfaces.size();

        if (mIfaces != null) {
            menuChanged = mIfaces.length != size;
            menuChanged &= mIfaces.length <= 1 || size <= 1;
        } else {
            menuChanged = true;
        }

        mIfaces = new String[size];
        interfaces.toArray(mIfaces);
        isAnyNetInterfaceAvailable = mIfaces.length > 0;

        if (menuChanged) {
            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    notifyMenuChanged();
                }
            });
        }
    }

    private boolean canChangeInterface() {
        return mIfaces.length > 1 || (mOfflineMode && isAnyNetInterfaceAvailable);
    }

    private boolean haveInterface(String ifname) {
        for (String s : mIfaces) {
            if (s.equals(ifname))
                return true;
        }
        return false;
    }

    private void onNetworkInterfaceChanged() {
        String toastMessage = null;

        stopNetworkRadar();

        if (!System.reloadNetworkMapping()) {
            String ifname = System.getIfname();

            ifname = ifname == null ? getString(R.string.any_interface) : ifname;

            toastMessage = String.format(getString(R.string.error_initializing_interface), ifname);
        } else {
            startNetworkRadar();
            registerPlugins();
        }

        final String msg = toastMessage;

        getActivity().runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (msg != null) {
                    Toast.makeText(getActivity(), msg, Toast.LENGTH_LONG).show();
                }
                if (mTargetAdapter != null)
                    mTargetAdapter.applyFilter();
                notifyMenuChanged();
            }
        });
    }

    private void onConnectionLost() {
        if (mOfflineMode)
            return;

        mOfflineMode = true;

        stopNetworkRadar();
        System.markNetworkAsDisconnected();

        getActivity().runOnUiThread(new Runnable() {
            @Override
            public void run() {
                new ConfirmDialog(getString(R.string.connection_lost),
                        getString(R.string.connection_lost_prompt), getActivity(),
                        new ConfirmDialogListener() {
                            @Override
                            public void onConfirm() {
                                mOfflineMode = false;
                                System.setIfname(null);
                                onNetworkInterfaceChanged();
                            }

                            @Override
                            public void onCancel() {
                            }
                        }).show();
                refreshHeader();
            }
        });
    }

    private void onConnectionResumed() {
        if (!mOfflineMode)
            return;
        mOfflineMode = false;
        System.markInitialNetworkTargetsAsConnected();
        startNetworkRadar();
        if (getActivity() != null) {
            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (mTargetAdapter != null)
                        mTargetAdapter.applyFilter();
                }
            });
        }
    }

    /**
     * Displays a dialog for choose a network interface
     *
     * @param forceDialog forces to show the dialog even if there's only one interface
     */
    private void displayNetworkInterfaces(final boolean forceDialog) {
        // reload the interfaces list if we've invoked the dialog from the menu
        loadInterfaces();
        boolean autoload = !forceDialog && mIfaces.length == 1;

        if (autoload) {
            System.setIfname(mIfaces[0]);
            onNetworkInterfaceChanged();
        } else if (isAnyNetInterfaceAvailable) {
            String title = getString(R.string.iface_dialog_title);

            new ListChoiceDialog(title, mIfaces, getActivity(), new ChoiceDialog.ChoiceDialogListener() {
                @Override
                public void onChoice(int index) {
                    System.setIfname(mIfaces[index]);
                    onNetworkInterfaceChanged();
                }
            }).show();
        } else {
            new ErrorDialog(getString(android.R.string.dialog_alert_title),
                    getString(R.string.iface_error_no_available), getActivity()).show();
        }
    }

    //FIXME: This method is never called. Is this a bug?
    private void displayNetworkInterfaces() {
        displayNetworkInterfaces(false);
    }

    private void targetAliasPrompt(final Target target) {
        if (target == null || getActivity() == null)
            return;

        new InputDialog(getString(R.string.target_alias),
                getString(R.string.set_alias),
                target.hasAlias() ? target.getAlias() : "", true,
                false, getActivity(), new InputDialogListener() {
            @Override
            public void onInputEntered(String input) {
                target.setAlias(input);
                // Fuera de sesion: por MAC/host en preferencias, para
                // que el alias sobreviva a sesiones y reinicios.
                DeviceState.savePersistentAlias(target, input);
                mTargetAdapter.applyFilter();
            }
        }).show();
    }

    private ActionMode.Callback mActionModeCallback = new ActionMode.Callback() {

        public boolean onCreateActionMode(ActionMode mode, Menu menu) {
            MenuInflater inflater = mode.getMenuInflater();
            inflater.inflate(R.menu.main_multi, menu);
            return true;
        }

        public boolean onPrepareActionMode(ActionMode mode, Menu menu) {
            // Título, plugins comunes y objetivos del multi-ataque
            // cuentan solo la selección VISIBLE (filtro/búsqueda
            // activos). La selección oculta se conserva, se anuncia
            // en el título y nunca entra en la acción.
            int visible = mTargetAdapter.getSelectedCount();
            int hidden = mTargetAdapter.getHiddenSelectedCount();
            if (hidden > 0)
                mode.setTitle(getString(
                        R.string.ui_selected_visible_hidden,
                        visible, hidden));
            else
                mode.setTitle(visible + " " + getString((visible > 1
                        ? R.string.targets_selected
                        : R.string.target_selected)));
            MenuItem item = menu.findItem(R.id.multi_action);
            if (item != null) {
                item.setIcon((visible > 1
                        ? R.drawable.ic_hex_phone
                        : R.drawable.ic_hex_edit));
                item.setEnabled(visible > 0);
            }
            return false;
        }

        public boolean onActionItemClicked(ActionMode mode, MenuItem item) {
            switch (item.getItemId()) {
                case R.id.multi_action: {
                    // Solo visibles: la misma selección que anuncia el
                    // título y sobre la que se calculan los plugins
                    // comunes y los objetivos enviados al servicio.
                    final ArrayList<Target> selected =
                            mTargetAdapter.getSelected();
                    if (selected.isEmpty()) {
                        // Sin visibles (p. ej. todo lo seleccionado
                        // quedó oculto por el filtro): estado claro,
                        // sin selected[0] y sin cerrar el modo, para
                        // que se pueda limpiar el filtro/búsqueda.
                        Toast.makeText(getActivity(),
                                R.string.ui_no_visible_selected,
                                Toast.LENGTH_LONG).show();
                        return true;
                    }
                    if (selected.size() == 1) {
                        targetAliasPrompt(selected.get(0));
                        mode.finish();
                        return true;
                    }
                    ArrayList<Plugin> commonPlugins =
                            System.getPluginsForTarget(selected.get(0));
                    for (int i = 1; i < selected.size(); i++) {
                        ArrayList<Plugin> targetPlugins = System
                                .getPluginsForTarget(selected.get(i));
                        ArrayList<Plugin> removeThem =
                                new ArrayList<Plugin>();
                        for (Plugin plugin : commonPlugins) {
                            if (!targetPlugins.contains(plugin))
                                removeThem.add(plugin);
                        }
                        for (Plugin plugin : removeThem)
                            commonPlugins.remove(plugin);
                    }
                    // Solo acciones con trabajador real en
                    // MultiAttackService (escaneo de puertos,
                    // inspector y buscador de exploits): Trace y
                    // Login cracker estan «not implemented yet» en
                    // el servicio y el resto de plugins no tiene
                    // trabajador alli; ofrecerlos seria un boton
                    // que no hace nada.
                    ArrayList<Plugin> noWorker =
                            new ArrayList<Plugin>();
                    for (Plugin plugin : commonPlugins) {
                        int name = plugin.getName();
                        if (name != R.string.port_scanner
                                && name != R.string.inspector
                                && name != R.string.exploit_finder)
                            noWorker.add(plugin);
                    }
                    for (Plugin plugin : noWorker)
                        commonPlugins.remove(plugin);
                    if (commonPlugins.isEmpty()) {
                        new ErrorDialog(getString(R.string.error),
                                getString(R.string.ui_no_common_actions),
                                getActivity()).show();
                        return true;
                    }
                    final int[] actions =
                            new int[commonPlugins.size()];
                    for (int i = 0; i < actions.length; i++)
                        actions[i] = commonPlugins.get(i).getName();
                    // Índices globales de los visibles seleccionados,
                    // capturados ahora: mode.finish() limpia la
                    // selección y el diálogo responde después.
                    final int[] globalPositions = mTargetAdapter
                            .getSelectedGlobalPositions();
                    new MultipleChoiceDialog(R.string.choose_method,
                            actions, getActivity(),
                            new MultipleChoiceDialog
                                    .MultipleChoiceDialogListener() {
                                @Override
                                public void onChoice(int[] choices) {
                                    if (getActivity() == null)
                                        return;
                                    if (choices == null
                                            || choices.length == 0
                                            || globalPositions.length == 0) {
                                        Toast.makeText(getActivity(),
                                                R.string.ui_no_action_selected,
                                                Toast.LENGTH_SHORT).show();
                                        return;
                                    }
                                    int[] selectedActions =
                                            new int[choices.length];
                                    for (int i = 0;
                                            i < selectedActions.length;
                                            i++) {
                                        if (choices[i] < 0
                                                || choices[i]
                                                >= actions.length)
                                            return;
                                        selectedActions[i] =
                                                actions[choices[i]];
                                    }
                                    Intent intent = new Intent(
                                            getActivity(),
                                            MultiAttackService.class);
                                    intent.putExtra(
                                            MultiAttackService.MULTI_TARGETS,
                                            globalPositions);
                                    intent.putExtra(
                                            MultiAttackService.MULTI_ACTIONS,
                                            selectedActions);
                                    getActivity().startService(intent);
                                }
                            }).show();
                    mode.finish(); // Action picked, so close the CAB
                    return true;
                }
                default:
                    return false;
            }
        }

        // called when the user exits the action mode
        public void onDestroyActionMode(ActionMode mode) {
            mActionMode = null;
            mTargetAdapter.clearSelection();
        }
    };

    public void startUpdateChecker() {
        startUpdateChecker(false);
    }

    public void startUpdateChecker(boolean force) {
        if (!isConnectivityAvailable() || mIsUpdateDownloading)
            return;
        if (System.getSettings().getBoolean("PREF_CHECK_UPDATES", true)) {
            new UpdateChecker(getActivity(), force).start();
            mIsUpdateDownloading = true;
            schedulePeriodicUpdateCheck();
        } else {
            InternalBroadcasts.send(getActivity(), new Intent(UPDATE_NOT_AVAILABLE));
            mIsUpdateDownloading = false;
        }
    }

    private final android.os.Handler mUpdateHandler =
            new android.os.Handler(android.os.Looper.getMainLooper());
    private Runnable mPeriodicUpdateCheck = null;

    /** Recomprobación periódica mientras la app sigue abierta (6 h). */
    private void schedulePeriodicUpdateCheck() {
        if (mPeriodicUpdateCheck != null)
            mUpdateHandler.removeCallbacks(mPeriodicUpdateCheck);
        mPeriodicUpdateCheck = new Runnable() {
            @Override
            public void run() {
                mIsUpdateDownloading = false;
                startUpdateChecker(false);
            }
        };
        mUpdateHandler.postDelayed(mPeriodicUpdateCheck,
                6L * 60L * 60L * 1000L);
    }

    public void startNetworkRadar() {
        if (!isAnyNetInterfaceAvailable || !mIsDaemonBeating) {
            return;
        }
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                Services.getNetworkRadar().start();
            }
        });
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
    public void startScanWithState() {
        if (mScanPanel == null || getActivity() == null)
            return;
        NetworkRadar radar = Services.getNetworkRadar();
        if (radar.isUserScanActive() || LanSweepScanner.isRunning()) {
            // Ya hay una sesión: mostrar su estado real, no reiniciar.
            showScanPanel();
            return;
        }
        mScanFailedState = false;
        mScanFailureReason = null;
        mScanStopRequested = false;
        mScanStartElapsed = SystemClock.elapsedRealtime();

        if (!isAnyNetInterfaceAvailable || System.getNetwork() == null
                || System.getNetwork().getLocalAddress() == null) {
            AppLog.log("escaneo", "Escaneo de red no iniciado: "
                    + "sin interfaz de red disponible");
            showScanPanel();
            showScanFailed(getString(R.string.ui_scan_no_interface));
            return;
        }

        AppLog.log("escaneo", "Escaneo de red iniciado desde "
                + "el botón central");
        showScanPanel();
        // Barrido LAN real sin root: resultados inmediatos en
        // Dispositivos aunque el daemon del core no responda.
        boolean sweep = LanSweepScanner.start(
                new LanSweepScanner.Callback() {
                    @Override
                    public void onFinished(final int alive,
                                           final int added,
                                           final long elapsedMillis,
                                           final boolean cancelled) {
                        if (getActivity() == null)
                            return;
                        getActivity().runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                onSweepFinished(alive, added,
                                        elapsedMillis, cancelled);
                            }
                        });
                    }
                });
        if (!sweep)
            AppLog.log("escaneo", "Barrido LAN no arrancó "
                    + "(ya en curso o sin red IPv4)");

        String failure = scanStartFailureReason();
        if (failure == null) {
            final int generation = radar.beginUserScan();
            if (!radar.isRunning()) {
                ThreadHelper.getSharedExecutor().execute(new Runnable() {
                    @Override
                    public void run() {
                        Services.getNetworkRadar()
                                .startUserScan(generation);
                    }
                });
            }
        } else {
            // Sin daemon el barrido LAN es el escaneo; no se finge
            // fallo ni se deja el botón sin hacer nada.
            AppLog.log("escaneo", "Radar del core no disponible ("
                    + failure + "); escaneo por barrido LAN");
        }
        updateScanPanelState();
    }

    /** Fin del barrido: resumen y cierre si no queda radar activo. */
    private void onSweepFinished(int alive, int added,
                                 long elapsedMillis,
                                 boolean cancelled) {
        if (mTargetAdapter != null)
            mTargetAdapter.applyFilter();
        updateScanDevicesFound(
                DeviceState.countRealDevices(System.getTargets()));
        if (Services.getNetworkRadar().isUserScanActive()) {
            // El radar sigue como monitor continuo: el panel queda
            // con su estado real.
            updateScanPanelState();
            return;
        }
        if (!mScanPanelVisible || mScanFailedState)
            return;
        hideScanPanel();
        if (!cancelled && getActivity() != null) {
            String summary = getString(R.string.ui_devices_found,
                    DeviceState.countRealDevices(System.getTargets()))
                    + " · " + getString(R.string.ui_elapsed,
                    formatElapsed(elapsedMillis / 1000L));
            Toast.makeText(getActivity(), summary,
                    Toast.LENGTH_LONG).show();
        }
    }

    /** Causa por la que el radar no puede arrancar, o null si puede. */
    private String scanStartFailureReason() {
        if (!isAnyNetInterfaceAvailable || System.getNetwork() == null)
            return getString(R.string.ui_scan_no_interface);
        if (!mIsDaemonBeating)
            return getString(R.string.ui_scan_daemon_unavailable);
        try {
            if (!System.getTools().networkRadar.isEnabled())
                return getString(R.string.ui_scan_daemon_unavailable);
        } catch (Exception e) {
            System.errorLogging(e);
            return getString(R.string.ui_scan_daemon_unavailable);
        }
        return null;
    }

    private void showScanPanel() {
        mScanPanelVisible = true;
        if (mScanPanel != null)
            mScanPanel.setVisibility(View.VISIBLE);
        updateScanDevicesFound(
                DeviceState.countRealDevices(System.getTargets()));
        updateScanElapsed();
        updateScanPanelState();
        resumeScanUi();
    }

    /** Vuelve a mostrar el panel si la sesión sigue activa. */
    private void restoreScanPanelIfActive() {
        NetworkRadar radar = Services.getNetworkRadar();
        if (radar.isUserScanActive() || LanSweepScanner.isRunning()) {
            mScanFailedState = false;
            mScanFailureReason = null;
            if (radar.isUserScanActive())
                mScanStartElapsed = radar.getUserScanStartElapsed();
            showScanPanel();
        } else if (mScanPanelVisible && !mScanFailedState) {
            // La sesión terminó mientras no se veía la pantalla.
            hideScanPanel();
        } else if (mScanPanelVisible) {
            resumeScanUi();
        }
    }

    /** Título, subtítulo, progreso y giro según el estado real. */
    private void updateScanPanelState() {
        if (!mScanPanelVisible || getActivity() == null)
            return;
        NetworkRadar radar = Services.getNetworkRadar();
        if (mScanFailedState) {
            if (mScanTitle != null)
                mScanTitle.setText(R.string.ui_scan_failed);
            if (mScanSubtitle != null)
                mScanSubtitle.setText(mScanFailureReason == null
                        ? getString(R.string.net_discovery_start_failed)
                        : mScanFailureReason);
            if (mScanProgress != null)
                mScanProgress.setVisibility(View.GONE);
            if (mScanStopButton != null)
                mScanStopButton.setText(R.string.ui_close);
            pauseScanAnimator();
            setCenterRadarAnimating(false);
            return;
        }
        boolean confirmed = radar.isUserScanConfirmed()
                || LanSweepScanner.isRunning();
        if (mScanTitle != null)
            mScanTitle.setText(confirmed
                    ? R.string.ui_scanning : R.string.ui_scan_starting);
        if (mScanSubtitle != null)
            mScanSubtitle.setText(radar.isUserScanActive()
                    ? R.string.ui_scan_monitor_continuous
                    : R.string.ui_scan_sweep_subtitle);
        if (mScanProgress != null)
            mScanProgress.setVisibility(View.VISIBLE);
        if (mScanStopButton != null)
            mScanStopButton.setText(R.string.ui_stop_scan);
        // Panel y botón central solo giran con el escaneo
        // real confirmado; «iniciando» no finge escaneo.
        if (confirmed) {
            resumeScanAnimator();
            setCenterRadarAnimating(true);
        } else {
            pauseScanAnimator();
            setCenterRadarAnimating(false);
        }
    }

    private void showScanFailed(String reason) {
        mScanFailedState = true;
        mScanFailureReason = reason;
        updateScanDevicesFound(
                DeviceState.countRealDevices(System.getTargets()));
        updateScanElapsed();
        updateScanPanelState();
    }

    /**
     * «Detener»: cierra la sesión con resumen. Si el descubrimiento
     * ya corría de fondo antes de la sesión, sigue activo; si lo
     * arrancó la sesión, se detiene. En estado de fallo solo cierra
     * el panel.
     */
    public void stopScanWithState() {
        if (mScanFailedState) {
            mScanFailedState = false;
            mScanFailureReason = null;
            hideScanPanel();
            return;
        }
        mScanStopRequested = true;
        LanSweepScanner.cancel();
        AppLog.log("escaneo", "Escaneo de red detenido por el usuario");
        final int found = DeviceState.countRealDevices(
                System.getTargets());
        final long elapsedMillis = Math.max(0L,
                SystemClock.elapsedRealtime() - mScanStartElapsed);
        hideScanPanel();
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                final boolean keepBackground = Services
                        .getNetworkRadar().endUserScan();
                if (getActivity() == null)
                    return;
                getActivity().runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        showScanSummary(found, elapsedMillis,
                                keepBackground);
                    }
                });
            }
        });
    }

    /** Resumen al detener: dispositivos reales y tiempo real. */
    private void showScanSummary(int found, long elapsedMillis,
                                 boolean keepBackground) {
        if (getActivity() == null)
            return;
        String summary = getString(R.string.ui_devices_found, found)
                + " · " + getString(R.string.ui_elapsed,
                formatElapsed(elapsedMillis / 1000L));
        if (keepBackground)
            summary += " · " + getString(
                    R.string.ui_scan_background_kept);
        Toast.makeText(getActivity(), summary,
                Toast.LENGTH_LONG).show();
    }

    private static String formatElapsed(long seconds) {
        seconds = Math.max(0L, seconds);
        if (seconds >= 3600L)
            return String.format(Locale.US, "%d:%02d:%02d",
                    seconds / 3600L, (seconds % 3600L) / 60L,
                    seconds % 60L);
        return String.format(Locale.US, "%02d:%02d",
                seconds / 60L, seconds % 60L);
    }

    private void hideScanPanel() {
        mScanPanelVisible = false;
        pauseScanUi();
        if (mScanRadarIcon != null)
            mScanRadarIcon.setRotation(0f);
        if (mScanPanel != null)
            mScanPanel.setVisibility(View.GONE);
    }

    /** Detiene animación y cronómetro sin ocultar el panel. */
    /** Barrido del radar central: gira solo escaneando. */
    private void setCenterRadarAnimating(boolean animate) {
        if (getView() == null)
            return;
        // Barrido girando + pulso; al parar/cancelar/fallar se
        // detiene al instante, sin esperar al vigilante.
        BottomNav.setCenterAnimation(
                getView().findViewById(R.id.navScanCenter),
                animate);
    }

    private void pauseScanUi() {
        setCenterRadarAnimating(false);
        pauseScanAnimator();
        if (mScanTicker != null) {
            mScanHandler.removeCallbacks(mScanTicker);
            mScanTicker = null;
        }
    }

    private void pauseScanAnimator() {
        if (mScanAnimator != null) {
            mScanAnimator.cancel();
            mScanAnimator = null;
        }
        if (mScanRadarIcon != null)
            mScanRadarIcon.setRotation(0f);
    }

    private void resumeScanAnimator() {
        if (!mScanPanelVisible || mScanFailedState
                || mScanAnimator != null || mScanRadarIcon == null)
            return;
        mScanAnimator = ObjectAnimator.ofFloat(mScanRadarIcon,
                "rotation", mScanRadarIcon.getRotation(),
                mScanRadarIcon.getRotation() + 360f);
        mScanAnimator.setDuration(1400L);
        mScanAnimator.setRepeatCount(ValueAnimator.INFINITE);
        mScanAnimator.setInterpolator(new LinearInterpolator());
        mScanAnimator.start();
    }

    /** (Re)arranca el cronómetro del panel y vigila el arranque. */
    private void resumeScanUi() {
        if (!mScanPanelVisible || mScanPanel == null)
            return;
        updateScanPanelState();
        if (mScanTicker == null) {
            mScanTicker = new Runnable() {
                @Override
                public void run() {
                    if (!mScanPanelVisible)
                        return;
                    updateScanDevicesFound(DeviceState
                            .countRealDevices(System.getTargets()));
                    if (!mScanFailedState)
                        updateScanElapsed();
                    checkScanStartTimeout();
                    updateScanPanelState();
                    mScanHandler.postDelayed(this, 500L);
                }
            };
            mScanHandler.postDelayed(mScanTicker, 500L);
        }
    }

    /**
     * Si en 10 s el radar ni confirmó ni anunció el fallo, se
     * muestra el fallo en vez de seguir «iniciando» para siempre.
     */
    private void checkScanStartTimeout() {
        if (mScanFailedState)
            return;
        NetworkRadar radar = Services.getNetworkRadar();
        if (!radar.isUserScanActive() || radar.isUserScanConfirmed()
                || LanSweepScanner.isRunning())
            return;
        if (SystemClock.elapsedRealtime() - mScanStartElapsed
                < 10000L)
            return;
        radar.cancelUserScan();
        showScanFailed(getString(
                R.string.ui_scan_daemon_unavailable));
    }

    /** Conteo de dispositivos reales, sin inventar ninguno. */
    private void updateScanDevicesFound(int count) {
        if (!mScanPanelVisible || mScanDevicesFound == null
                || getActivity() == null)
            return;
        mScanDevicesFound.setText(
                getString(R.string.ui_devices_found, count));
    }

    /** Tiempo transcurrido real desde que se lanzó el escaneo. */
    private void updateScanElapsed() {
        if (!mScanPanelVisible || mScanElapsed == null
                || getActivity() == null)
            return;
        long seconds = Math.max(0L, (SystemClock.elapsedRealtime()
                - mScanStartElapsed) / 1000L);
        mScanElapsed.setText(getString(R.string.ui_elapsed,
                formatElapsed(seconds)));
    }

    /**
     * Confirmación/fallo/parada reales del proceso radar para el
     * panel. No toca el receptor de actualizaciones.
     */
    private class ScanStateReceiver extends ManagedReceiver {
        private final IntentFilter mFilter;

        ScanStateReceiver() {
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
            if (getActivity() == null || intent == null)
                return;
            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    onScanStateIntent(intent.getAction());
                }
            });
        }
    }

    private void onScanStateIntent(String action) {
        if (!mScanPanelVisible || action == null)
            return;
        if (NetworkRadar.NRDR_STARTED.equals(action)) {
            mScanFailedState = false;
            mScanFailureReason = null;
            updateScanPanelState();
        } else if (NetworkRadar.NRDR_START_FAILED.equals(action)) {
            if (!mScanStopRequested && !LanSweepScanner.isRunning())
                showScanFailed(getString(
                        R.string.net_discovery_start_failed));
            else
                updateScanPanelState();
        } else if (NetworkRadar.NRDR_STOPPED.equals(action)) {
            if (mScanStopRequested) {
                mScanStopRequested = false;
                return;
            }
            // Parada no pedida desde el panel (menú, pérdida de
            // conexión, cambio de interfaz): resumen y cierre.
            if (!mScanFailedState) {
                showScanSummary(DeviceState.countRealDevices(
                        System.getTargets()),
                        Math.max(0L, SystemClock.elapsedRealtime()
                                - mScanStartElapsed), false);
            }
            hideScanPanel();
        }
    }

    public void stopNetworkRadar() {
        // Parada explícita del descubrimiento: la sesión del panel
        // se cierra con resumen y no queda girando.
        if (mScanPanelVisible && !mScanFailedState
                && Services.getNetworkRadar().isUserScanActive()
                && getActivity() != null
                && !getActivity().isFinishing()) {
            mScanStopRequested = true;
            showScanSummary(DeviceState.countRealDevices(
                    System.getTargets()),
                    Math.max(0L, SystemClock.elapsedRealtime()
                            - mScanStartElapsed), false);
            hideScanPanel();
        }
        Services.getNetworkRadar().cancelUserScan();
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                Services.getNetworkRadar().stop();
            }
        });
    }

    /**
     * start MSF RPC Daemon
     */
    public void startRPCServer() {
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                if (Services.getMsfRpcdService().isAvailable())
                    Services.getMsfRpcdService().start();
            }
        });
    }

    /**
     * stop MSF RPC Daemon
     */
    public void StopRPCServer() {
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                Services.getMsfRpcdService().stop();
            }
        });
    }

    @Override
    public boolean onOptionsItemSelected(final MenuItem item) {
        switch (item.getItemId()) {

            case R.id.add:
                new InputDialog(getString(R.string.add_custom_target),
                        getString(R.string.enter_url), getActivity(),
                        new InputDialogListener() {
                            @Override
                            public void onInputEntered(String input) {
                                final Target target = Target.getFromString(input);
                                if (target != null) {
                                    ThreadHelper.getSharedExecutor().execute(new Runnable() {
                                        @Override
                                        public void run() {
                                            System.addOrderedTarget(target);
                                        }
                                    });
                                } else
                                    new ErrorDialog(getString(R.string.error),
                                            getString(R.string.invalid_target),
                                            getActivity()).show();
                            }
                        }).show();
                return true;

            case R.id.scan:
                startScanWithState();
                return true;

            case R.id.wifi_ifaces:
                displayNetworkInterfaces(true);
                return true;

            case R.id.wifi_scan:
                stopNetworkRadar();

                mRadarReceiver.unregister();
                mUpdateReceiver.unregister();

                startActivityForResult(new Intent(getActivity(),
                        WifiScannerActivity.class), WIFI_CONNECTION_REQUEST);
                getActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein);
                return true;

            case R.id.new_session:
                new ConfirmDialog(getString(R.string.warning),
                        getString(R.string.warning_new_session), getActivity(),
                        new ConfirmDialogListener() {
                            @Override
                            public void onConfirm() {
                                try {
                                    System.reset();

                                    Toast.makeText(
                                            getActivity(),
                                            getString(R.string.new_session_started),
                                            Toast.LENGTH_SHORT).show();
                                } catch (Exception e) {
                                    new FatalDialog(getString(R.string.error), e
                                            .toString(), getActivity()).show();
                                }
                            }

                            @Override
                            public void onCancel() {
                            }

                        }).show();

                return true;

            case R.id.save_session:
                new InputDialog(getString(R.string.save_session),
                        getString(R.string.enter_session_name),
                        System.getSessionName(), true, false, getActivity(),
                        new InputDialogListener() {
                            @Override
                            public void onInputEntered(String input) {
                                String name = input.trim().replace("/", "")
                                        .replace("..", "");

                                if (!name.isEmpty()) {
                                    try {
                                        String filename = System.saveSession(name);

                                        Toast.makeText(
                                                getActivity(),
                                                getString(R.string.session_saved_to)
                                                        + filename + " .",
                                                Toast.LENGTH_SHORT).show();
                                    } catch (IOException e) {
                                        new ErrorDialog(getString(R.string.error),
                                                e.toString(), getActivity())
                                                .show();
                                    }
                                } else
                                    new ErrorDialog(getString(R.string.error),
                                            getString(R.string.invalid_session),
                                            getActivity()).show();
                            }
                        }).show();
                return true;

            case R.id.restore_session:
                final ArrayList<String> sessions = System
                        .getAvailableSessionFiles();

                if (sessions != null && sessions.size() > 0) {
                    new SpinnerDialog(getString(R.string.select_session),
                            getString(R.string.select_session_file),
                            sessions.toArray(new String[sessions.size()]),
                            getActivity(), new SpinnerDialogListener() {
                        @Override
                        public void onItemSelected(int index) {
                            String session = sessions.get(index);

                            try {
                                System.loadSession(session);
                            } catch (Exception e) {
                                e.printStackTrace();
                                new ErrorDialog(getString(R.string.error),
                                        e.getMessage(), getActivity())
                                        .show();
                            }
                        }
                    }).show();
                } else
                    new ErrorDialog(getString(R.string.error),
                            getString(R.string.no_session_found), getActivity())
                            .show();
                return true;

            case R.id.settings:
                startActivity(new Intent(getActivity(), SettingsUiActivity.class));
                getActivity().overridePendingTransition(R.anim.fadeout, R.anim.fadein);
                return true;

            case R.id.ss_monitor:
                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        Services.getNetworkRadar().onMenuClick(getActivity(), item);
                    }
                }).start();
                return true;

            case R.id.ss_msfrpcd:
                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        Services.getMsfRpcdService().onMenuClick(getActivity(), item);
                    }
                }).start();
                return true;

            case R.id.submit_issue:
                String uri = getString(R.string.github_new_issue_url);
                Intent browser = new Intent(Intent.ACTION_VIEW, Uri.parse(uri));
                startActivity(browser);
                // for fat-tire:
                //   String.format(getString(R.string.issue_message), getString(R.string.github_issues_url), getString(R.string.github_new_issue_url));
                return true;

            case R.id.about:
                new AboutDialog(getActivity()).show();
                return true;

            default:
                return super.onOptionsItemSelected(item);
        }
    }

    public void onBackPressed() {
        if (mLastBackPressTime < java.lang.System.currentTimeMillis() - 4000) {
            mToast = Toast.makeText(getActivity(), getString(R.string.press_back),
                    Toast.LENGTH_SHORT);
            mToast.show();
            mLastBackPressTime = java.lang.System.currentTimeMillis();
        } else {
            if (mToast != null)
                mToast.cancel();

            new ConfirmDialog(getString(R.string.exit),
                    getString(R.string.close_confirm), getActivity(),
                    new ConfirmDialogListener() {
                        @Override
                        public void onConfirm() {
                            getActivity().finish();
                        }

                        @Override
                        public void onCancel() {
                        }
                    }).show();

            mLastBackPressTime = 0;
        }
    }

    @Override
    public void onDestroy() {
        hideScanPanel();
        stopNetworkRadar();
        StopRPCServer();

        mRadarReceiver.unregister();
        mScanStateReceiver.unregister();
        mUpdateReceiver.unregister();
        mWipeReceiver.unregister();
        mMsfReceiver.unregister();
        mConnectivityReceiver.unregister();

        // make sure no zombie process is running before destroying the activity
        System.clean(true);

        super.onDestroy();
    }

    public class TargetAdapter extends BaseAdapter implements Runnable, Observer {

        /** Todos los objetivos reales; la selección vive en ellos. */
        private List<Target> allTargets = System.getTargets();
        /** Objetivos visibles tras búsqueda + chip de filtro. */
        private List<Target> list = new ArrayList<Target>(allTargets);

        /**
         * Reaplica búsqueda y filtro sobre los objetivos actuales y
         * actualiza la tarjeta de red y el contador Todos.
         */
        public void applyFilter() {
            List<Target> all = System.getTargets();
            List<Target> filtered = new ArrayList<Target>();
            for (Target t : all)
                if (matchesActiveFilter(t) && matchesSearch(t))
                    filtered.add(t);
            synchronized (this) {
                allTargets = all;
                list = filtered;
            }
            notifyDataSetChanged();
            refreshHeader(all);
            // Si el filtro/búsqueda oculta parte de la selección, el
            // título del modo de selección debe reflejarlo al momento.
            if (mActionMode != null)
                mActionMode.invalidate();
        }

        @Override
        public int getCount() {
            synchronized (this) {
                return list.size();
            }
        }

        @Override
        public Object getItem(int position) {
            synchronized (this) {
                return position >= 0 && position < list.size()
                        ? list.get(position) : null;
            }
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            View row = convertView;
            TargetHolder holder;

            if (row == null) {
                LayoutInflater inflater = LayoutInflater
                        .from(parent.getContext());
                row = inflater.inflate(R.layout.target_list_item,
                        parent, false);
                holder = new TargetHolder();
                holder.card = row.findViewById(R.id.itemCard);
                holder.itemImage = (ImageView) row.findViewById(R.id.itemIcon);
                holder.itemTitle = (TextView) row.findViewById(R.id.itemTitle);
                holder.itemAddress = (TextView) row
                        .findViewById(R.id.itemAddress);
                holder.itemDescription = (TextView) row
                        .findViewById(R.id.itemDescription);
                holder.itemStatus = (TextView) row
                        .findViewById(R.id.itemStatus);
                holder.portCount = (TextView) row
                        .findViewById(R.id.portCount);
                row.setTag(holder);
            } else
                holder = (TargetHolder) row.getTag();

            Target target;
            synchronized (this) {
                if (list.isEmpty())
                    return row;
                target = list.get(Math.min(position, list.size() - 1));
            }

            Context context = parent.getContext();
            int kind = classifyTarget(target);
            boolean connected = target.isConnected();

            holder.card.setBackgroundResource(target.isSelected()
                    ? R.drawable.bg_card_gradient_ui
                    : R.drawable.bg_card_ui);

            // Tarjeta de dispositivo como la imagen 01: glifo
            // dentro de cuadrado redondeado de color por tipo
            // (los menús conservan el contorno hexagonal).
            int iconRes;
            int iconBg;
            switch (kind) {
                case KIND_NETWORK:
                    iconRes = R.drawable.ic_ui_wifi;
                    iconBg = R.drawable.bg_device_green_ui;
                    break;
                case KIND_ROUTER:
                    iconRes = R.drawable.ic_ui_router;
                    iconBg = R.drawable.bg_device_green_ui;
                    break;
                case KIND_MOBILE:
                    iconRes = R.drawable.ic_ui_phone;
                    iconBg = R.drawable.bg_device_purple_ui;
                    break;
                case KIND_TV:
                    iconRes = R.drawable.ic_ui_tv;
                    iconBg = R.drawable.bg_device_orange_ui;
                    break;
                case KIND_REMOTE:
                    iconRes = R.drawable.ic_ui_globe;
                    iconBg = R.drawable.bg_device_purple_ui;
                    break;
                case KIND_UNKNOWN:
                    // Sin evidencia de tipo: icono neutro, no una
                    // computadora inventada.
                    iconRes = R.drawable.ic_ui_tools;
                    iconBg = R.drawable.bg_device_green_ui;
                    break;
                case KIND_COMPUTER:
                default:
                    iconRes = R.drawable.ic_ui_computer;
                    iconBg = R.drawable.bg_device_blue_ui;
                    break;
            }
            holder.itemImage.setBackgroundResource(iconBg);
            holder.itemImage.setImageResource(iconRes);
            holder.itemImage.setColorFilter(null);
            holder.itemImage.setAlpha(connected ? 1f : 0.5f);

            holder.itemTitle.setText(target.hasAlias()
                    ? target.getAlias()
                    : kind == KIND_NETWORK
                    ? context.getString(R.string.ui_my_local_network)
                    : target.getDisplayAddress());
            holder.itemTitle.setTextColor(ContextCompat.getColor(context,
                    connected
                            ? (mIsDark ? R.color.md_on_surface_dark
                            : R.color.md_on_surface_light)
                            : (mIsDark ? R.color.md_on_surface_variant_dark
                            : R.color.md_on_surface_variant_light)));
            holder.itemAddress.setText(target.getDisplayAddress());
            holder.itemAddress.setTextColor(ContextCompat.getColor(context,
                    mIsDark ? R.color.md_secondary_dark
                            : R.color.md_secondary_light));
            holder.itemDescription.setText(
                    descriptionOf(context, target, kind));

            if (kind == KIND_REMOTE) {
                // Remoto: su estado en linea no se comprueba, se
                // marca como remoto sin afirmar que este en linea.
                holder.itemStatus.setText("● " + context.getString(
                        R.string.ui_remote));
                holder.itemStatus.setBackgroundResource(
                        R.drawable.bg_chip_ui);
                holder.itemStatus.setTextColor(ContextCompat.getColor(
                        context, R.color.md_secondary_dark));
            } else {
                holder.itemStatus.setText("● " + context.getString(
                        connected ? R.string.ui_online
                                : R.string.ui_offline));
                holder.itemStatus.setBackgroundResource(connected
                        ? R.drawable.bg_chip_online_ui
                        : R.drawable.bg_chip_ui);
                holder.itemStatus.setTextColor(ContextCompat.getColor(
                        context, connected ? R.color.md_primary_dark
                                : (mIsDark
                                ? R.color.md_on_surface_variant_dark
                                : R.color.md_on_surface_variant_light)));
            }

            int openedPorts = target.getOpenPorts().size();
            if (kind == KIND_NETWORK) {
                holder.portCount.setVisibility(View.GONE);
            } else if (openedPorts > 0) {
                holder.portCount.setVisibility(View.VISIBLE);
                holder.portCount.setText(context.getString(
                        R.string.ui_ports_count, openedPorts));
            } else if (DeviceState.hasCompletedPortScan(target)) {
                // Escaneado de verdad y sin puertos: «0 puertos».
                holder.portCount.setVisibility(View.VISIBLE);
                holder.portCount.setText(context.getString(
                        R.string.ui_ports_count, 0));
            } else {
                holder.portCount.setVisibility(View.VISIBLE);
                holder.portCount.setText(R.string.ui_not_scanned);
            }
            return row;
        }

        public void clearSelection() {
            synchronized (this) {
                for (Target t : allTargets)
                    t.setSelected(false);
            }
            notifyDataSetChanged();
            if (mActionMode != null)
                mActionMode.finish();
        }

        public void toggleSelection(int position) {
            synchronized (this) {
                if (position < 0 || position >= list.size())
                    return;
                Target t = list.get(position);
                t.setSelected(!t.isSelected());
            }
            notifyDataSetChanged();
            if (mActionMode != null) {
                // Solo se cierra sin ninguna selección (visible u
                // oculta); con solo ocultos queda el estado claro.
                if (getSelectedCount() + getHiddenSelectedCount() > 0)
                    mActionMode.invalidate();
                else
                    mActionMode.finish();
            }
        }

        /** Seleccionados visibles con el filtro/búsqueda activos. */
        public int getSelectedCount() {
            int i = 0;
            synchronized (this) {
                for (Target t : list)
                    if (t.isSelected())
                        i++;
            }
            return i;
        }

        /**
         * Seleccionados que el filtro/búsqueda oculta. Se conservan
         * al cambiar el filtro, pero no entran en título, plugins
         * comunes ni objetivos del multi-ataque.
         */
        public int getHiddenSelectedCount() {
            int i = 0;
            synchronized (this) {
                for (Target t : allTargets)
                    if (t.isSelected() && !list.contains(t))
                        i++;
            }
            return i;
        }

        /** Objetivos seleccionados visibles, en orden de lista. */
        public ArrayList<Target> getSelected() {
            ArrayList<Target> result = new ArrayList<Target>();
            synchronized (this) {
                for (Target t : list)
                    if (t.isSelected())
                        result.add(t);
            }
            return result;
        }

        /** Posiciones de los seleccionados en la lista filtrada. */
        public int[] getSelectedPositions() {
            int[] res;
            int j = 0;

            synchronized (this) {
                int count = 0;
                for (Target t : list)
                    if (t.isSelected())
                        count++;
                res = new int[count];
                for (int i = 0; i < list.size(); i++)
                    if (list.get(i).isSelected())
                        res[j++] = i;
            }
            return res;
        }

        /**
         * Índices de los seleccionados VISIBLES en
         * System.getTargets(), que es lo que espera
         * MultiAttackService en MULTI_TARGETS. Los ocultos por el
         * filtro/búsqueda quedan fuera, igual que en el título y en
         * los plugins comunes.
         */
        public int[] getSelectedGlobalPositions() {
            List<Target> global = System.getTargets();
            ArrayList<Integer> positions = new ArrayList<Integer>();
            synchronized (this) {
                for (Target t : list) {
                    if (!t.isSelected())
                        continue;
                    for (int i = 0; i < global.size(); i++) {
                        if (global.get(i) == t) {
                            positions.add(i);
                            break;
                        }
                    }
                }
            }
            int[] res = new int[positions.size()];
            for (int i = 0; i < res.length; i++)
                res[i] = positions.get(i);
            return res;
        }

        @Override
        public void update(Observable observable, Object data) {
            final Target target = (Target) data;

            if (getActivity() == null)
                return;
            if (target == null) {
                // update the whole list
                getActivity().runOnUiThread(this);
                return;
            }

            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    int index = -1;
                    synchronized (TargetAdapter.this) {
                        for (int i = 0; i < list.size(); i++) {
                            if (list.get(i) == target) {
                                index = i;
                                break;
                            }
                        }
                    }
                    boolean stillExists = false;
                    for (Target t : System.getTargets()) {
                        if (t == target) {
                            stillExists = true;
                            break;
                        }
                    }
                    // Nuevo, eliminado o fuera del filtro/búsqueda:
                    // reaplicar todo (también actualiza la tarjeta).
                    if (!stillExists || index < 0
                            || !matchesActiveFilter(target)
                            || !matchesSearch(target)) {
                        applyFilter();
                        return;
                    }
                    refreshHeader();
                    if (lv == null)
                        return;
                    int start = lv.getFirstVisiblePosition();
                    int end = lv.getLastVisiblePosition();
                    if (index >= start && index <= end) {
                        View view = lv.getChildAt(index - start);
                        if (view != null)
                            getView(index, view, lv);
                    }
                }
            });
        }

        @Override
        public void run() {
            applyFilter();
        }

        class TargetHolder {
            View card;
            ImageView itemImage;
            TextView itemTitle;
            TextView itemAddress;
            TextView itemDescription;
            TextView itemStatus;
            TextView portCount;
        }
    }

    private class WipeReceiver extends ManagedReceiver {
        private IntentFilter mFilter = null;

        public WipeReceiver() {
            mFilter = new IntentFilter();

            mFilter.addAction(SettingsFragment.SETTINGS_WIPE_START);
        }

        public IntentFilter getFilter() {
            return mFilter;
        }

        /** Escapa una ruta para incluirla entre comillas simples en shell. */
        private String shellQuote(String path) {
            return "'" + path.replace("'", "'\''") + "'";
        }

        /** true si la ruta canonica es raiz, home o raiz de almacenamiento. */
        private boolean isForbiddenRoot(Context context, File dir) {
            String path = dir.getPath();
            if (dir.getParent() == null || "/".equals(path)
                    || "/sdcard".equals(path) || "/storage".equals(path)
                    || "/storage/emulated".equals(path)
                    || "/storage/emulated/0".equals(path))
                return true;
            try {
                String home = java.lang.System.getProperty("user.home");
                if (home != null && path.equals(new File(home).getCanonicalPath()))
                    return true;
                if (path.equals(Environment.getExternalStorageDirectory().getCanonicalPath()))
                    return true;
                if (context != null) {
                    File files = context.getFilesDir();
                    if (files != null) {
                        if (path.equals(files.getCanonicalPath()))
                            return true;
                        File appHome = files.getParentFile();
                        if (appHome != null && path.equals(appHome.getCanonicalPath()))
                            return true;
                    }
                    File cache = context.getCacheDir();
                    if (cache != null && path.equals(cache.getCanonicalPath()))
                        return true;
                }
            } catch (IOException e) {
                return true;
            }
            return false;
        }

        /**
         * Valida una ruta pedida por extra: solo se acepta un directorio cuyo
         * nombre sea ruby o msf, que no sea raiz/home/storage y que contenga
         * marcadores de instalacion (VERSION, Gemfile.lock/Gemfile o lib/).
         * Devuelve la ruta canonica o null si hay que ignorarla.
         */
        private String validateWipeDir(Context context, String requested) {
            if (requested == null || requested.trim().isEmpty())
                return null;
            try {
                File dir = new File(requested).getCanonicalFile();
                String name = dir.getName();
                if (!"ruby".equals(name) && !"msf".equals(name))
                    return null;
                if (isForbiddenRoot(context, dir))
                    return null;
                boolean hasMarker = new File(dir, "VERSION").exists()
                        || new File(dir, "Gemfile.lock").exists()
                        || new File(dir, "Gemfile").exists()
                        || new File(dir, "lib").isDirectory();
                if (!hasMarker)
                    return null;
                return dir.getPath();
            } catch (IOException e) {
                return null;
            }
        }

        @Override
        public void onReceive(final Context context, Intent intent) {

            if (!SettingsFragment.SETTINGS_WIPE_START.equals(intent.getAction()))
                return;

            try {
                final java.util.List<String> targets = new ArrayList<String>();

                if (intent.hasExtra(SettingsFragment.SETTINGS_WIPE_DIR)) {
                    String validated = validateWipeDir(context,
                            intent.getStringExtra(SettingsFragment.SETTINGS_WIPE_DIR));
                    if (validated == null) {
                        // Ruta arbitraria/no reconocida: ignorar y avisar fin.
                        Logger.warning("wipe request ignored: unrecognized directory");
                        InternalBroadcasts.send(context,
                                new Intent(SettingsFragment.SETTINGS_WIPE_DONE));
                        return;
                    }
                    targets.add(validated);
                } else {
                    // Sin extra: ruby + msf actuales, como antes, pero con
                    // comando construido de forma segura.
                    String[] current = new String[]{
                            System.getRubyPath(), System.getMsfPath()};
                    for (String path : current) {
                        if (path == null || path.trim().isEmpty())
                            continue;
                        File dir = new File(path).getCanonicalFile();
                        if (!isForbiddenRoot(context, dir))
                            targets.add(dir.getPath());
                    }
                }

                if (targets.isEmpty()) {
                    InternalBroadcasts.send(context,
                            new Intent(SettingsFragment.SETTINGS_WIPE_DONE));
                    return;
                }

                StringBuilder cmd = new StringBuilder("rm -rf");
                for (String target : targets)
                    cmd.append(' ').append(shellQuote(target));

                StopRPCServer();
                System.getTools().raw.async(cmd.toString(), new Child.EventReceiver() {
                    @Override
                    public void onEnd(int exitCode) {
                        InternalBroadcasts.send(context,
                                new Intent(SettingsFragment.SETTINGS_WIPE_DONE));
                    }

                    @Override
                    public void onDeath(int signal) {
                        InternalBroadcasts.send(context,
                                new Intent(SettingsFragment.SETTINGS_WIPE_DONE));
                    }

                    @Override
                    public void onEvent(Event e) {
                    }
                });
            } catch (Exception e) {
                System.errorLogging(e);
                InternalBroadcasts.send(context,
                        new Intent(SettingsFragment.SETTINGS_WIPE_DONE));
            }
        }
    }

    private class UpdateReceiver extends ManagedReceiver {
        private IntentFilter mFilter = null;
        // Compatibles aceptados pendientes de instalar seguidos:
        // al aceptar el diálogo se instalan todos, sin volver a
        // preguntar SI/NO por cada componente.
        private final ArrayDeque<Update> mQueue =
                new ArrayDeque<Update>();
        private boolean mQueueStartedByUs = false;
        private boolean mNoCoreOfferShown = false;

        public UpdateReceiver() {
            mFilter = new IntentFilter();

            mFilter.addAction(UPDATE_CHECKING);
            mFilter.addAction(UPDATE_AVAILABLE);
            mFilter.addAction(UPDATE_NOT_AVAILABLE);
            mFilter.addAction(UPDATE_INCOMPATIBLE);
            mFilter.addAction(UpdateService.ERROR);
            mFilter.addAction(UpdateService.DONE);
        }

        public IntentFilter getFilter() {
            return mFilter;
        }

        private void startUpdateDownload(Update update) {
            // Único camino de descarga (para RPC, historial y
            // arranque del servicio): UpdateFlow.
            UpdateFlow.startDownload(getActivity(), update);
            mIsUpdateDownloading = true;
        }

        /** Instala todos los compatibles aceptados, en orden. */
        private void startQueue(List<Update> updates) {
            mQueue.clear();
            if (updates != null)
                mQueue.addAll(updates);
            mQueueStartedByUs = !mQueue.isEmpty();
            Update first = mQueue.poll();
            if (first != null)
                startUpdateDownload(first);
            else
                mIsUpdateDownloading = false;
        }

        private boolean canShowDialog() {
            return getActivity() != null && isAdded()
                    && !getActivity().isFinishing()
                    && !getActivity().isDestroyed();
        }

        /**
         * Resumen para el diálogo: primeras líneas y cuenta del
         * resto. La lista completa queda en Actualizaciones y en
         * el historial; el diálogo además es desplazable.
         */
        private String summarizeForDialog(String summary) {
            if (summary == null)
                return null;
            String[] lines = summary.split("\n");
            int max = 12;
            if (lines.length <= max)
                return summary;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < max; i++) {
                if (i > 0)
                    sb.append('\n');
                sb.append(lines[i]);
            }
            sb.append("\n\u2026 (+").append(lines.length - max)
                    .append(')');
            return sb.toString();
        }

        private void onUpdateAvailable(final Update update,
                                       final boolean mandatory,
                                       final String compatibleSummary,
                                       final String incompatibleSummary,
                                       final String status,
                                       final List<Update> updates) {
            if (status != null) {
                // Hay versión nueva pero no se puede instalar aún
                // (sin clave de firma configurada o sin manifiesto
                // firmado): se informa sin prometer instalación ni
                // auto-descargar nada que UpdateService rechazaría.
                mIsUpdateDownloading = false;
                if (!canShowDialog())
                    return;
                getActivity().runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (!canShowDialog())
                            return;
                        new ErrorDialog(getString(
                                R.string.ui_install_blocked_title),
                                status + "\n\n" + update.prompt,
                                getActivity()).show();
                    }
                });
                return;
            }
            // Sin descarga automática al abrir: solo aviso. La
            // descarga empieza cuando Dujani pulsa Sí aquí o
            // Actualizar en la pantalla de Actualizaciones.
            if (!canShowDialog()) {
                // Sin actividad viva no hay diálogo que responder:
                // el resultado queda persistido para Actualizaciones.
                mIsUpdateDownloading = false;
                return;
            }
            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (!canShowDialog()) {
                        mIsUpdateDownloading = false;
                        return;
                    }
                    // Diseno: compatible en verde, no compatible en ambar.
                    SpannableStringBuilder message =
                            new SpannableStringBuilder();
                    if (compatibleSummary != null) {
                        appendColored(message, getString(
                                R.string.compatible_update_list)
                                + "\n" + summarizeForDialog(
                                        compatibleSummary),
                                themeColor(androidx.appcompat.R.attr.colorPrimary));
                        message.append("\n\n");
                    }
                    message.append(update.prompt);
                    if (incompatibleSummary != null) {
                        message.append("\n\n");
                        appendColored(message, getString(
                                R.string.incompatible_update_info)
                                + "\n" + summarizeForDialog(
                                        incompatibleSummary),
                                warningColor());
                    }
                    new ConfirmDialog(getString(
                            R.string.compatible_update_available),
                            message, getActivity(), new ConfirmDialogListener() {
                        @Override
                        public void onConfirm() {
                            // SI = instalar todos los compatibles
                            // seguidos, no solo el primero.
                            startQueue(updates);
                        }

                        @Override
                        public void onCancel() {
                            mQueue.clear();
                            mQueueStartedByUs = false;
                            mIsUpdateDownloading = false;
                            if (!mandatory) {
                                return;
                            }

                            onInitializationError(getString(R.string.mandatory_update));
                        }
                    }
                    ).show();
                }
            });
        }

        private int themeColor(int attr) {
            TypedValue value = new TypedValue();
            getActivity().getTheme().resolveAttribute(attr, value, true);
            return value.data;
        }

        private int warningColor() {
            boolean dark = getActivity().getSharedPreferences("THEME", 0)
                    .getBoolean("isDark", true);
            return ContextCompat.getColor(getActivity(),
                    dark ? R.color.md_warning : R.color.md_warning_light);
        }

        private void appendColored(SpannableStringBuilder builder,
                                   String text, int color) {
            int start = builder.length();
            builder.append(text);
            builder.setSpan(new ForegroundColorSpan(color), start,
                    builder.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
            builder.setSpan(new StyleSpan(Typeface.BOLD), start,
                    builder.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
        }

        private void onUpdateAvailable(Update update, Intent intent) {
            List<Update> updates = new ArrayList<Update>();
            Object extra = intent.getSerializableExtra(
                    UpdateChecker.EXTRA_UPDATES);
            if (extra instanceof List) {
                for (Object item : (List<?>) extra)
                    if (item instanceof Update)
                        updates.add((Update) item);
            }
            if (updates.isEmpty() && update != null)
                updates.add(update);
            boolean mandatory = false;
            if (!System.isCoreInstalled())
                for (Update candidate : updates)
                    if (candidate instanceof CoreUpdate)
                        mandatory = true;
            onUpdateAvailable(update, mandatory,
                    intent.getStringExtra(
                            UpdateChecker.EXTRA_COMPATIBLE_SUMMARY),
                    intent.getStringExtra(
                            UpdateChecker.EXTRA_INCOMPATIBLE_SUMMARY),
                    intent.getStringExtra(
                            UpdateChecker.EXTRA_STATUS),
                    updates);
        }

        private void onUpdateIncompatible(final String summary) {
            mIsUpdateDownloading = false;
            if (!System.getSettings().getBoolean(
                    "PREF_UPDATES_NOTIFY_INCOMPATIBLE", true))
                return;
            if (!canShowDialog())
                return;
            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (!canShowDialog())
                        return;
                    SpannableStringBuilder message =
                            new SpannableStringBuilder(getString(
                                    R.string.incompatible_update_info));
                    if (summary != null) {
                        message.append("\n");
                        appendColored(message,
                                summarizeForDialog(summary),
                                warningColor());
                    }
                    new ErrorDialog(getString(
                            R.string.incompatible_update_title),
                            message,
                            getActivity()).show();
                }
            });
        }

        private void onUpdateDone(Update update) {

            // La activación del componente (puntero + overlay +
            // salud/rollback) ya la hizo UpdateService vía
            // UpdateFlow antes de anunciar DONE: aquí solo queda
            // refrescar la ejecución.

            System.reloadTools();

            String doneId = UpdateFlow.componentIdOf(update);
            if ((update instanceof MsfUpdate)
                    || (update instanceof RubyUpdate)
                    || "ruby".equals(doneId) || "msf".equals(doneId)
                    || "msf-gems".equals(doneId)
                    || "msf-gems-pure".equals(doneId)) {
                startRPCServer();
            }

            if (update instanceof CoreUpdate) {
                onCoreUpdated();
            }

            // Siguiente compatible aceptado, sin re-preguntar.
            Update next = mQueue.poll();
            if (next != null) {
                startUpdateDownload(next);
                return;
            }
            boolean wasOurs = mQueueStartedByUs;
            mQueueStartedByUs = false;
            mIsUpdateDownloading = false;
            // Solo se recomprueba (y se vuelve a preguntar) si la
            // cola la arrancó este diálogo/auto-descarga; si la
            // instalación vino de la pantalla de Actualizaciones,
            // no se le encima un diálogo al usuario.
            if (wasOurs)
                startUpdateChecker(true);
        }

        private void onUpdateError(final Update update,
                                   final int message,
                                   final String detail) {

            // Un fallo corta la cola: no se sigue instalando el
            // resto a ciegas ni queda el estado colgado.
            mQueue.clear();
            mQueueStartedByUs = false;
            mIsUpdateDownloading = false;

            final String text = detail != null ? detail
                    : getString(message);
            // Si la pantalla de Actualizaciones está delante, el
            // diálogo con reintento lo muestra ella; aquí solo
            // cuando Dispositivos tiene el foco (sin duplicar).
            if (!canShowDialog()
                    || !getActivity().hasWindowFocus()) {
                System.reloadTools();
                return;
            }
            getActivity().runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (!canShowDialog())
                        return;
                    if (update == null) {
                        new ErrorDialog(getString(R.string.error),
                                text, getActivity()).show();
                        return;
                    }
                    // Causa en español + reintento al pulsar Sí:
                    // la descarga solo se repite si Dujani lo pide.
                    new ConfirmDialog(getString(R.string.error),
                            text + "\n\n¿Reintentarlo ahora?",
                            getActivity(),
                            new ConfirmDialogListener() {
                        @Override
                        public void onConfirm() {
                            startUpdateDownload(update);
                        }

                        @Override
                        public void onCancel() {
                        }
                    }).show();
                }
            });

            System.reloadTools();
        }

        @SuppressWarnings("ConstantConditions")
        @Override
        public void onReceive(Context context, Intent intent) {
            try { onReceiveChecked(context, intent); }
            catch (Throwable t) {
                mIsUpdateDownloading = false;
                System.errorLogging(t instanceof Exception ? (Exception) t : new Exception(t));
            }
        }

        private void onReceiveChecked(Context context, Intent intent) {
            String action = intent.getAction();
            if (action == null) return;
            Update update = null;

            if (intent.hasExtra(UpdateService.UPDATE)) {
                update = (Update) intent.getSerializableExtra(UpdateService.UPDATE);
            }

            switch (action) {
                case UPDATE_CHECKING:
                    if (mEmptyTextView != null)
                        mEmptyTextView.setText(EMPTY_LIST_MESSAGE.replace(
                                "#STATUS#", getString(R.string.checking)));
                    break;
                case UPDATE_NOT_AVAILABLE:
                    mIsUpdateDownloading = false;
                    if (mEmptyTextView != null)
                        mEmptyTextView.setText(EMPTY_LIST_MESSAGE.replace(
                                "#STATUS#", getString(R.string.no_updates_available)));

                    if (!System.isCoreInstalled()
                            && !mNoCoreOfferShown
                            && canShowDialog()) {
                        // Sin core no hay error fatal en inglés:
                        // aviso en español, una vez por sesión, y
                        // descarga solo si Dujani acepta ir a
                        // Actualizaciones y pulsa Actualizar.
                        mNoCoreOfferShown = true;
                        getActivity().runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                if (!canShowDialog())
                                    return;
                                new ConfirmDialog(
                                        getString(R.string.ui_updates_settings),
                                        getString(R.string.no_core_found),
                                        getActivity(),
                                        new ConfirmDialogListener() {
                                    @Override
                                    public void onConfirm() {
                                        startActivity(new Intent(
                                                getActivity(),
                                                UpdatesSettingsActivity.class));
                                    }

                                    @Override
                                    public void onCancel() {
                                    }
                                }).show();
                            }
                        });
                    }
                    break;
                case UPDATE_AVAILABLE:
                    onUpdateAvailable(update, intent);
                    break;
                case UPDATE_INCOMPATIBLE:
                    onUpdateIncompatible(intent.getStringExtra(
                            UpdateChecker.EXTRA_INCOMPATIBLE_SUMMARY));
                    break;
                case UpdateService.DONE:
                    onUpdateDone(update);
                    break;
                case UpdateService.ERROR:
                    int message = intent.getIntExtra(UpdateService.MESSAGE, R.string.error_occured);
                    onUpdateError(update, message,
                            intent.getStringExtra(
                                    UpdateService.MESSAGE_TEXT));
                    break;
            }
        }
    }

    private class ConnectivityReceiver extends ManagedReceiver {
        private static final int CHECK_DELAY = 2000;

        private final IntentFilter mFilter;
        private TimerTask mTask = null;

        public ConnectivityReceiver() {
            mFilter = new IntentFilter();
            mFilter.addAction(ConnectivityManager.CONNECTIVITY_ACTION);
        }

        @Override
        public IntentFilter getFilter() {
            return mFilter;
        }

        private String ifacesToString() {
            StringBuilder sb = new StringBuilder();
            for (String iface : mIfaces) {
                if (sb.length() > 0) {
                    sb.append(", ");
                }
                sb.append(iface);
            }
            return sb.toString();
        }

        @Override
        public void onReceive(Context context, Intent intent) {
            synchronized (getActivity()) {
                if (mTask != null) {
                    mTask.cancel();
                }
                mTask = new TimerTask() {
                    @Override
                    public void run() {
                        check();
                    }
                };
                new Timer().schedule(mTask, CHECK_DELAY);
            }
        }

        @Override
        public void unregister() {
            super.unregister();
            synchronized (getActivity()) {
                if (mTask != null) {
                    mTask.cancel();
                }
            }
        }

        private void check() {
            synchronized (getActivity()) {
                getActivity().runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        loadInterfaces();

                        String current = System.getIfname();

                        Logger.debug(String.format("current='%s', ifaces=[%s], haveInterface=%s, isAnyNetInterfaceAvailable=%s",
                                current != null ? current : "(null)",
                                ifacesToString(), haveInterface(current), isAnyNetInterfaceAvailable));

                        if (haveInterface(current)) {
                            onConnectionResumed();
                        } else if (current != null) {
                            onConnectionLost();
                        } else if (isAnyNetInterfaceAvailable) {
                            onNetworkInterfaceChanged();
                        }

                    }
                });

                mTask = null;
            }
        }
    }
}