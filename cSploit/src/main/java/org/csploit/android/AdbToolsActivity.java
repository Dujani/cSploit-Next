package org.csploit.android;

import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.os.Build;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;

import org.csploit.android.adb.AdbUsbClient;
import org.csploit.android.core.ActivityLog;
import org.csploit.android.adb.AdbWirelessManager;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.System;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.net.Target;
import org.csploit.android.plugins.PortScanner;
import org.csploit.android.usb.UsbInspector;

import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Pantalla de opciones de «Depuración inalámbrica» y «Conexión USB»,
 * clon de las imágenes «Diseño completo nuevo 04» (negro, verde
 * fosforescente): héroe con chip de estado, estadísticas,
 * Emparejamiento, Conexión ADB, Dispositivos autorizados, Acciones,
 * Modo de conexión/Capacidades, Permisos e Identificación USB. Todo es real: emparejamiento/conexión ADB, getprop,
 * shell con salida real y escaneo TCP de puertos comunes contra el
 * aparato conectado (o el escáner existente si el host es el
 * objetivo actual). Los errores se muestran distinguiendo timeout,
 * rechazo, código incorrecto y clave no autorizada.
 */
public class AdbToolsActivity extends AppCompatActivity {

    public static final String EXTRA_MODE = "AdbToolsActivity.MODE";
    public static final String MODE_WIRELESS = "wireless";
    public static final String MODE_USB = "usb";

    private static final String ACTION_USB_PERMISSION =
            BuildConfig.APPLICATION_ID + ".USB_PERMISSION";
    private static final int[] COMMON_PORTS = new int[]{
            21, 22, 23, 53, 80, 139, 443, 445, 5037, 5555, 8080, 8443};

    private boolean mUsbMode;
    private final ExecutorService mExecutor =
            Executors.newCachedThreadPool();
    private AdbUsbClient mUsbClient;
    private UsbDevice mUsbDevice;
    private String mConnectedHost;
    private String mTetherGateway;
    private BroadcastReceiver mUsbPermissionReceiver;

    private TextView mStatus;
    private View mProgress;
    private TextView mDeviceInfo;
    private TextView mShellOutput;
    private TextView mScanOutput;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
        setTheme(themePrefs.getBoolean("isDark", true)
                ? R.style.DarkTheme : R.style.AppTheme);
        setContentView(R.layout.adb_tools);
        if (getSupportActionBar() != null)
            getSupportActionBar().hide();
        BottomNav.setup(this, findViewById(R.id.adbRoot),
                BottomNav.TOOLS, null);

        String mode = getIntent().getStringExtra(EXTRA_MODE);
        mUsbMode = MODE_USB.equals(mode);
        mUsbClient = new AdbUsbClient(this);

        mStatus = findViewById(R.id.adbStatus);
        mProgress = findViewById(R.id.adbProgress);
        mDeviceInfo = findViewById(R.id.adbDeviceInfo);
        mShellOutput = findViewById(R.id.adbShellOutput);
        mScanOutput = findViewById(R.id.adbScanOutput);

        TextView title = findViewById(R.id.adbTitle);
        TextView subtitle = findViewById(R.id.adbSubtitle);
        ImageView headerIcon = findViewById(R.id.adbHeaderIcon);
        title.setText(mUsbMode ? R.string.ui_module_usb
                : R.string.ui_module_wireless_debug);
        subtitle.setText(mUsbMode ? R.string.ui_adb_usb_subtitle
                : R.string.ui_adb_wireless_subtitle);
        headerIcon.setImageResource(mUsbMode ? R.drawable.ic_hex_usb
                : R.drawable.ic_hex_wireless_debug);
        headerIcon.setColorFilter(null);
        TextView heroTitle = findViewById(R.id.adbHeroTitle);
        if (mUsbMode)
            heroTitle.setText("Dispositivo USB");
        else
            heroTitle.setText(R.string.ui_module_wireless_debug);
        ((TextView) findViewById(R.id.adbStat1Label)).setText(
                mUsbMode ? "Tipo" : "Autorizados");
        ((TextView) findViewById(R.id.adbStat2Label)).setText(
                mUsbMode ? "Interfaces" : "Última conexión");
        ((TextView) findViewById(R.id.adbStat3Label)).setText(
                mUsbMode ? "Permiso USB" : "ADB seguro");
        findViewById(R.id.adbWirelessCard).setVisibility(
                mUsbMode ? View.GONE : View.VISIBLE);
        findViewById(R.id.adbUsbCard).setVisibility(
                mUsbMode ? View.VISIBLE : View.GONE);

        // Si venimos de un objetivo, su IP es el host de partida real.
        Target target = System.getCurrentTarget();
        if (target != null && target.getAddress() != null) {
            EditText host = findViewById(R.id.adbHost);
            host.setText(target.getAddress().getHostAddress());
        }

        findViewById(R.id.adbBack).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        finish();
                    }
                });
        findViewById(R.id.adbPairButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        pairWireless();
                    }
                });
        findViewById(R.id.adbConnectButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        connectWireless();
                    }
                });
        findViewById(R.id.adbDisconnectButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        disconnectAll();
                    }
                });
        findViewById(R.id.adbMenu).setOnClickListener(v -> showMenu());
        findViewById(R.id.adbUsbDisconnectButton).setOnClickListener(
                v -> disconnectAll());
        findViewById(R.id.adbAuthorizedRefresh).setOnClickListener(
                v -> {
                    refreshStatus();
                    if (isConnected())
                        loadDeviceInfo();
                });
        findViewById(R.id.adbUsbCapsRefresh).setOnClickListener(
                v -> {
                    refreshUsbDevices();
                    refreshTether();
                });
        findViewById(R.id.adbAddAction).setOnClickListener(v -> {
            EditText host = findViewById(R.id.adbHost);
            host.requestFocus();
            host.setSelection(host.getText().length());
        });
        findViewById(R.id.adbSyncAction).setOnClickListener(v -> {
            refreshStatus();
            if (isConnected())
                loadDeviceInfo();
            else
                toast(R.string.ui_adb_disconnected);
        });
        findViewById(R.id.adbCleanAction).setOnClickListener(
                v -> forgetPairing());
        findViewById(R.id.adbUsbRefreshButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        refreshUsbDevices();
                    }
                });
        findViewById(R.id.adbUsbPermissionButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        requestUsbPermission();
                    }
                });
        findViewById(R.id.adbUsbConnectButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        connectUsb();
                    }
                });
        findViewById(R.id.adbTetherScanButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        if (mTetherGateway != null)
                            scanHost(mTetherGateway);
                        else
                            toast(R.string.ui_adb_tether_none);
                    }
                });
        findViewById(R.id.adbShellRunButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        runShell();
                    }
                });
        findViewById(R.id.adbScanButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        if (mConnectedHost != null)
                            scanHost(mConnectedHost);
                        else
                            toast(R.string.ui_adb_no_info);
                    }
                });
        findViewById(R.id.adbScanExistingButton).setOnClickListener(
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        openExistingScanner();
                    }
                });

        if (mUsbMode) {
            registerUsbPermissionReceiver();
            refreshUsbDevices();
            refreshTether();
        }
        setupAdvanced();
        refreshStatus();
    }

    @Override
    protected void onDestroy() {
        if (mUsbPermissionReceiver != null) {
            try {
                unregisterReceiver(mUsbPermissionReceiver);
            } catch (Exception e) {
                // Ya desregistrado.
            }
        }
        mExecutor.shutdownNow();
        super.onDestroy();
    }

    // ------------------------------------------------------------------
    // Inalámbrico
    // ------------------------------------------------------------------

    private String hostInput() {
        EditText host = findViewById(R.id.adbHost);
        return host.getText().toString().trim();
    }

    private int portInput(int id) {
        EditText field = findViewById(id);
        try {
            int port = Integer.parseInt(field.getText().toString().trim());
            return port >= 1 && port <= 65535 ? port : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private boolean validHost(String host) {
        return host != null && !host.isEmpty()
                && host.matches("[A-Za-z0-9.\\-:]+");
    }

    private void pairWireless() {
        final String host = hostInput();
        final int pairPort = portInput(R.id.adbPairPort);
        EditText codeField = findViewById(R.id.adbPairCode);
        final String code = codeField.getText().toString().trim();
        if (!validHost(host)) {
            toast(R.string.ui_adb_error_invalid_host);
            return;
        }
        if (pairPort < 0) {
            toast(R.string.ui_adb_error_invalid_port);
            return;
        }
        if (!code.matches("\\d{6}")) {
            toast(R.string.ui_adb_error_invalid_code);
            return;
        }
        setWorking(true);
        runAsync(new Callable<String>() {
            @Override
            public String call() throws Exception {
                AdbWirelessManager.getInstance(AdbToolsActivity.this)
                        .pairDevice(host, pairPort, code);
                return getString(R.string.ui_adb_paired_ok);
            }
        }, 45, true);
    }

    private void connectWireless() {
        final String host = hostInput();
        final int port = portInput(R.id.adbConnectPort);
        if (!validHost(host)) {
            toast(R.string.ui_adb_error_invalid_host);
            return;
        }
        if (port < 0) {
            toast(R.string.ui_adb_error_invalid_port);
            return;
        }
        setWorking(true);
        runAsync(new Callable<String>() {
            @Override
            public String call() throws Exception {
                AdbWirelessManager manager =
                        AdbWirelessManager.getInstance(
                                AdbToolsActivity.this);
                manager.connectDevice(host, port);
                mConnectedHost = host;
                ActivityLog.record(ActivityLog.Type.ADB, null, 0);
                return getString(R.string.ui_adb_connected_ok);
            }
        }, 30, false);
    }

    // ------------------------------------------------------------------
    // USB
    // ------------------------------------------------------------------

    private void registerUsbPermissionReceiver() {
        mUsbPermissionReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                if (!ACTION_USB_PERMISSION.equals(intent.getAction()))
                    return;
                boolean granted = intent.getBooleanExtra(
                        UsbManager.EXTRA_PERMISSION_GRANTED, false);
                toast(granted
                        ? R.string.ui_adb_usb_permission_granted
                        : R.string.ui_adb_usb_permission_denied);
                refreshUsbDevices();
            }
        };
        ContextCompat.registerReceiver(this, mUsbPermissionReceiver,
                new IntentFilter(ACTION_USB_PERMISSION),
                ContextCompat.RECEIVER_NOT_EXPORTED);
    }

    private void refreshUsbDevices() {
        List<UsbDevice> devices = AdbUsbClient.findAdbDevices(this);
        TextView text = findViewById(R.id.adbUsbDevices);
        if (devices.isEmpty()) {
            mUsbDevice = null;
            text.setText(R.string.ui_adb_usb_none);
            refreshUsbPanels(null);
            return;
        }
        mUsbDevice = devices.get(0);
        StringBuilder builder = new StringBuilder();
        UsbManager manager = (UsbManager) getSystemService(USB_SERVICE);
        for (UsbDevice device : devices) {
            if (builder.length() > 0)
                builder.append('\n');
            String name = Build.VERSION.SDK_INT >= 21
                    ? device.getProductName() : null;
            builder.append(name != null ? name : device.getDeviceName());
            builder.append(" · ")
                    .append(String.format(Locale.US, "%04x:%04x",
                            device.getVendorId(), device.getProductId()));
            if (manager != null && !manager.hasPermission(device))
                builder.append(" · ")
                        .append(getString(
                                R.string.ui_state_no_permission));
        }
        text.setText(builder.toString());
        refreshUsbPanels(mUsbDevice);
    }

    /** Héroe, estadísticas, capacidades, permisos e identificación
     *  USB con datos reales del aparato (o su ausencia declarada). */
    private void refreshUsbPanels(UsbDevice device) {
        TextView heroDetail = findViewById(R.id.adbHeroDetail);
        TextView identify = findViewById(R.id.adbUsbIdentify);
        LinearLayout caps = findViewById(R.id.adbUsbCapabilities);
        caps.removeAllViews();
        if (device == null) {
            heroDetail.setText(R.string.ui_adb_usb_none);
            identify.setText("");
            setText(R.id.adbStat1Value, "—");
            setText(R.id.adbStat2Value, "0");
            setText(R.id.adbStat3Value, "—");
            setText(R.id.adbUsbPermState,
                    "Sin aparato USB conectado");
            setText(R.id.adbUsbPermChip, "—");
            setText(R.id.adbUsbAdbState,
                    "Sin aparato USB conectado");
            setText(R.id.adbUsbAdbChip, "—");
            caps.addView(infoRow("Sin aparatos USB",
                    "Conecta uno por OTG y pulsa «Buscar de nuevo».",
                    "—", false));
            return;
        }
        UsbManager manager = (UsbManager) getSystemService(USB_SERVICE);
        boolean permission = manager != null
                && manager.hasPermission(device);
        boolean adb = UsbInspector.hasAdbInterface(device);
        String name = Build.VERSION.SDK_INT >= 21
                ? device.getProductName() : null;
        String maker = Build.VERSION.SDK_INT >= 21
                ? device.getManufacturerName() : null;
        heroDetail.setText((name != null ? name : device.getDeviceName())
                + (maker != null ? " · " + maker : "")
                + " · " + String.format(Locale.US, "%04x:%04x",
                        device.getVendorId(), device.getProductId())
                + (Build.VERSION.SDK_INT >= 23
                        ? " · USB " + device.getVersion() : ""));
        setText(R.id.adbStat1Value,
                UsbInspector.className(device.getDeviceClass()));
        setText(R.id.adbStat2Value,
                String.valueOf(device.getInterfaceCount()));
        setText(R.id.adbStat3Value, permission ? "Concedido" : "Sin permiso");
        setText(R.id.adbUsbPermState, permission
                ? "Permitido para cSploit"
                : "Requiere autorización");
        setText(R.id.adbUsbPermChip,
                permission ? "● Concedido" : "○ Pendiente");
        setText(R.id.adbUsbAdbState, adb
                ? (isConnected() ? "Conectado y autorizado"
                        : "Interfaz ADB presente; falta conectar")
                : "Sin interfaz ADB en este aparato");
        setText(R.id.adbUsbAdbChip, adb ? "● Disponible" : "○ No expuesto");
        for (UsbInspector.Capability capability
                : UsbInspector.capabilities(device)) {
            caps.addView(infoRow(capability.label, capability.evidence,
                    capability.available ? "Disponible" : "No expuesto",
                    capability.available));
        }
        identify.setText(UsbInspector.describe(device));
    }

    private void setText(int id, String value) {
        ((TextView) findViewById(id)).setText(value);
    }

    /** Fila tarjeta de la imagen: icono, título, detalle y chip. */
    private View infoRow(String title, String detail, String chip,
                         boolean highlighted) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackgroundResource(highlighted
                ? R.drawable.bg_design04_icon
                : R.drawable.bg_design04_card);
        int pad = dp(13);
        row.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams rowParams =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        rowParams.topMargin = dp(8);
        row.setLayoutParams(rowParams);
        ImageView icon = new ImageView(this);
        icon.setImageResource(mUsbMode ? R.drawable.ic_hex_usb
                : R.drawable.ic_hex_phone);
        icon.setBackgroundResource(R.drawable.bg_design04_icon);
        icon.setPadding(dp(9), dp(9), dp(9), dp(9));
        row.addView(icon, new LinearLayout.LayoutParams(dp(48), dp(48)));
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams textsParams =
                new LinearLayout.LayoutParams(0,
                        LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        textsParams.setMarginStart(dp(12));
        texts.setLayoutParams(textsParams);
        TextView titleView = new TextView(this);
        titleView.setText(title);
        titleView.setTextColor(Color.WHITE);
        titleView.setTextSize(15);
        titleView.setTypeface(null, android.graphics.Typeface.BOLD);
        texts.addView(titleView);
        TextView detailView = new TextView(this);
        detailView.setText(detail);
        detailView.setTextColor(Color.parseColor("#B9D8C0"));
        detailView.setTextSize(13);
        texts.addView(detailView);
        row.addView(texts);
        TextView chipView = new TextView(this);
        chipView.setText(chip);
        chipView.setTextColor(Color.parseColor(
                highlighted ? "#39FF6A" : "#B9D8C0"));
        chipView.setTextSize(12);
        chipView.setTypeface(null, android.graphics.Typeface.BOLD);
        chipView.setBackgroundResource(R.drawable.bg_design04_chip);
        chipView.setPadding(dp(10), dp(3), dp(10), dp(3));
        row.addView(chipView);
        return row;
    }

    private int dp(int value) {
        return Math.round(value
                * getResources().getDisplayMetrics().density);
    }

    private void requestUsbPermission() {
        refreshUsbDevices();
        if (mUsbDevice == null) {
            toast(R.string.ui_adb_usb_none);
            return;
        }
        UsbManager manager = (UsbManager) getSystemService(USB_SERVICE);
        if (manager == null)
            return;
        if (manager.hasPermission(mUsbDevice)) {
            toast(R.string.ui_adb_usb_permission_granted);
            return;
        }
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            flags |= PendingIntent.FLAG_MUTABLE;
        PendingIntent intent = PendingIntent.getBroadcast(this, 0,
                new Intent(ACTION_USB_PERMISSION), flags);
        manager.requestPermission(mUsbDevice, intent);
    }

    private void connectUsb() {
        refreshUsbDevices();
        if (mUsbDevice == null) {
            toast(R.string.ui_adb_usb_none);
            return;
        }
        UsbManager manager = (UsbManager) getSystemService(USB_SERVICE);
        if (manager == null || !manager.hasPermission(mUsbDevice)) {
            toast(R.string.ui_adb_usb_permission_denied);
            requestUsbPermission();
            return;
        }
        final UsbDevice device = mUsbDevice;
        setWorking(true);
        runAsync(new Callable<String>() {
            @Override
            public String call() throws Exception {
                mUsbClient.connect(device);
                ActivityLog.record(ActivityLog.Type.ADB, null, 0);
                String name = Build.VERSION.SDK_INT >= 21
                        ? device.getProductName() : null;
                mConnectedHost = null;
                return getString(R.string.ui_adb_connected_to,
                        name != null ? name : device.getDeviceName());
            }
        }, 75, false);
    }

    /** Anclaje USB/adaptador: interfaz usb/rndis/eth con IPv4 real. */
    private void refreshTether() {
        TextView text = findViewById(R.id.adbTetherInfo);
        mTetherGateway = null;
        try {
            Enumeration<NetworkInterface> interfaces =
                    NetworkInterface.getNetworkInterfaces();
            while (interfaces.hasMoreElements()) {
                NetworkInterface iface = interfaces.nextElement();
                String name = iface.getName().toLowerCase(Locale.US);
                if (!name.contains("usb") && !name.contains("rndis")
                        && !name.contains("eth"))
                    continue;
                Enumeration<InetAddress> addresses =
                        iface.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    InetAddress address = addresses.nextElement();
                    if (!(address instanceof Inet4Address)
                            || address.isLoopbackAddress())
                        continue;
                    String ip = address.getHostAddress();
                    text.setText(getString(R.string.ui_adb_tether_found,
                            iface.getName(), ip));
                    int lastDot = ip.lastIndexOf('.');
                    if (lastDot > 0)
                        mTetherGateway = ip.substring(0, lastDot) + ".1";
                    return;
                }
            }
        } catch (Exception e) {
            // Sin interfaces legibles: se declara abajo.
        }
        text.setText(R.string.ui_adb_tether_none);
    }

    // ------------------------------------------------------------------
    // Común: estado, información, shell, escaneo
    // ------------------------------------------------------------------

    private boolean isConnected() {
        return mUsbMode ? mUsbClient.isConnected()
                : AdbWirelessManager.getInstance(this)
                        .isDeviceConnected();
    }

    private void refreshStatus() {
        if (isConnected()) {
            String where = mUsbMode
                    ? (mUsbDevice != null
                            ? mUsbDevice.getDeviceName() : "USB")
                    : mConnectedHost + ":"
                            + AdbWirelessManager.getInstance(this)
                                    .connectedPort();
            mStatus.setText(getString(R.string.ui_adb_connected_to,
                    where));
        } else {
            mStatus.setText(R.string.ui_adb_disconnected);
        }
        // El escáner existente solo encaja si el host conectado es
        // el objetivo actual (PortScanner trabaja sobre él).
        boolean existingFits = false;
        if (!mUsbMode && mConnectedHost != null) {
            Target target = System.getCurrentTarget();
            existingFits = target != null && target.getAddress() != null
                    && mConnectedHost.equals(
                            target.getAddress().getHostAddress());
        }
        findViewById(R.id.adbScanExistingButton).setVisibility(
                existingFits ? View.VISIBLE : View.GONE);
        refreshPanels();
    }

    /** Chip de estado, estadísticas, autorizados y registro reales. */
    private void refreshPanels() {
        boolean connected = isConnected();
        TextView chip = findViewById(R.id.adbStateChip);
        chip.setText(connected ? "● En línea"
                : "○ " + getString(R.string.ui_adb_disconnected));
        chip.setTextColor(Color.parseColor(
                connected ? "#39FF6A" : "#B9D8C0"));
        if (!mUsbMode) {
            String host = mConnectedHost != null ? mConnectedHost
                    : hostInput();
            int port = connected
                    ? AdbWirelessManager.getInstance(this)
                            .connectedPort()
                    : portInput(R.id.adbConnectPort);
            setText(R.id.adbConnDetail, host.isEmpty() ? ""
                    : host + (port > 0 ? " : " + port : ""));
            setText(R.id.adbConnState, connected
                    ? "● Conexión segura establecida"
                    : "○ Sin conexión · Empareja y conecta");
            String local = localIpv4();
            setText(R.id.adbNetValue, local != null ? local : "—");
            setText(R.id.adbPortValue,
                    port > 0 ? String.valueOf(port) : "—");
            setText(R.id.adbHeroDetail, connected
                    ? host + ":" + port + " · ADB por Wi-Fi"
                    : "Permite depurar otro aparato por Wi-Fi sin cables");
            setText(R.id.adbStat1Value, connected ? "1" : "0");
            setText(R.id.adbStat2Value, lastAdbActivity());
            setText(R.id.adbStat3Value, "TLS");
            LinearLayout list = findViewById(R.id.adbAuthorizedList);
            list.removeAllViews();
            if (connected) {
                list.addView(infoRow(
                        mConnectedHost != null ? mConnectedHost : "ADB",
                        "Puerto " + port
                                + " · Conexión segura TLS",
                        "Autorizado", true));
            } else if (!host.isEmpty()) {
                list.addView(infoRow(host,
                        "Objetivo actual · Sin conectar todavía",
                        "Sin autorizar", false));
            } else {
                list.addView(infoRow("Sin dispositivos autorizados",
                        "Empareja un aparato con su código para verlo aquí.",
                        "—", false));
            }
        }
        if (mUsbMode)
            refreshUsbPanels(mUsbDevice);
        refreshActivityLog();
    }

    private String lastAdbActivity() {
        long last = 0;
        for (ActivityLog.Event event : ActivityLog.events()) {
            if (event.type == ActivityLog.Type.ADB
                    && event.timestamp > last)
                last = event.timestamp;
        }
        if (last == 0)
            return "—";
        return new java.text.SimpleDateFormat("dd/MM HH:mm",
                Locale.getDefault()).format(new java.util.Date(last));
    }

    private void refreshActivityLog() {
        StringBuilder builder = new StringBuilder();
        java.text.SimpleDateFormat format =
                new java.text.SimpleDateFormat("dd/MM HH:mm",
                        Locale.getDefault());
        List<ActivityLog.Event> events = ActivityLog.events();
        int shown = 0;
        for (int i = events.size() - 1; i >= 0 && shown < 6; i--) {
            ActivityLog.Event event = events.get(i);
            if (event.type != ActivityLog.Type.ADB)
                continue;
            if (builder.length() > 0)
                builder.append('\n');
            builder.append(format.format(
                    new java.util.Date(event.timestamp)))
                    .append("  Conexión ADB registrada  ●");
            shown++;
        }
        setText(R.id.adbActivityLog, shown == 0
                ? "Sin actividad ADB registrada todavía."
                : builder.toString());
    }

    /** IPv4 local real de la interfaz Wi-Fi/ethernet, si existe. */
    private String localIpv4() {
        try {
            Enumeration<NetworkInterface> interfaces =
                    NetworkInterface.getNetworkInterfaces();
            while (interfaces.hasMoreElements()) {
                NetworkInterface iface = interfaces.nextElement();
                if (!iface.isUp() || iface.isLoopback())
                    continue;
                Enumeration<InetAddress> addresses =
                        iface.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    InetAddress address = addresses.nextElement();
                    if (address instanceof Inet4Address
                            && !address.isLoopbackAddress())
                        return address.getHostAddress();
                }
            }
        } catch (Exception e) {
            // Sin interfaces legibles: se muestra «—».
        }
        return null;
    }

    private void showMenu() {
        String[] actions = {"Sincronizar estado",
                getString(R.string.ui_adb_disconnect),
                "Desconectar y olvidar emparejamiento"};
        new androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle(mUsbMode ? R.string.ui_module_usb
                        : R.string.ui_module_wireless_debug)
                .setItems(actions, (dialog, which) -> {
                    if (which == 0) {
                        if (mUsbMode) {
                            refreshUsbDevices();
                            refreshTether();
                        }
                        refreshStatus();
                    } else if (which == 1) {
                        disconnectAll();
                    } else {
                        forgetPairing();
                    }
                })
                .show();
    }

    private void forgetPairing() {
        confirmDialog("Olvidar emparejamiento",
                "Se borra la clave ADB de cSploit; habrá que volver a emparejar/autorizar.",
                () -> runAdvanced(() -> {
                    disconnectAll();
                    org.csploit.android.adb.AdbKeyStore.get(this)
                            .reset();
                    return "Desconectado y clave ADB borrada.";
                }, false));
    }

    private void disconnectAll() {
        mExecutor.execute(new Runnable() {
            @Override
            public void run() {
                AdbWirelessManager.getInstance(AdbToolsActivity.this)
                        .disconnectDevice();
                mUsbClient.disconnect();
                mConnectedHost = null;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        mDeviceInfo.setText(R.string.ui_adb_no_info);
                        refreshStatus();
                    }
                });
            }
        });
    }

    private String shellBlocking(String command) throws Exception {
        return mUsbMode ? mUsbClient.shell(command)
                : AdbWirelessManager.getInstance(this).shell(command);
    }

    /** getprop real: fabricante, modelo, Android, SDK e id. */
    private void loadDeviceInfo() {
        mExecutor.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    String info = shellBlocking(
                            "echo Fabricante: $(getprop ro.product.manufacturer); "
                                    + "echo Modelo: $(getprop ro.product.model); "
                                    + "echo Android: $(getprop ro.build.version.release) "
                                    + "(SDK $(getprop ro.build.version.sdk)); id");
                    final String text = info.trim();
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            mDeviceInfo.setText(text.isEmpty()
                                    ? getString(R.string.ui_adb_no_info)
                                    : text);
                        }
                    });
                } catch (final Exception e) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            mDeviceInfo.setText(errorMessage(e, false));
                        }
                    });
                }
            }
        });
    }

    private void runShell() {
        EditText input = findViewById(R.id.adbShellInput);
        final String command = input.getText().toString().trim();
        if (command.isEmpty())
            return;
        if (!isConnected()) {
            toast(R.string.ui_adb_disconnected);
            return;
        }
        setWorking(true);
        mExecutor.execute(new Runnable() {
            @Override
            public void run() {
                String output;
                try {
                    output = shellBlocking(command);
                } catch (Exception e) {
                    output = errorMessage(e, false);
                }
                final String text = "$ " + command + "\n" + output;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        setWorking(false);
                        mShellOutput.setText(text);
                    }
                });
            }
        });
    }

    /** Escaneo TCP real de puertos comunes contra ese aparato. */
    private void scanHost(final String host) {
        setWorking(true);
        mScanOutput.setText(R.string.ui_adb_working);
        mExecutor.execute(new Runnable() {
            @Override
            public void run() {
                List<Integer> open =
                        Collections.synchronizedList(
                                new ArrayList<Integer>());
                List<Thread> threads = new ArrayList<Thread>();
                for (final int port : COMMON_PORTS) {
                    Thread thread = new Thread(new Runnable() {
                        @Override
                        public void run() {
                            Socket socket = new Socket();
                            try {
                                socket.connect(new InetSocketAddress(
                                        host, port), 600);
                                open.add(port);
                            } catch (Exception e) {
                                // Cerrado o filtrado: no se lista.
                            } finally {
                                try {
                                    socket.close();
                                } catch (Exception e) {
                                    // Nada que hacer.
                                }
                            }
                        }
                    });
                    threads.add(thread);
                    thread.start();
                }
                for (Thread thread : threads) {
                    try {
                        thread.join(3000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                Collections.sort(open);
                final StringBuilder builder = new StringBuilder();
                builder.append(host).append('\n');
                if (open.isEmpty()) {
                    builder.append(getString(
                            R.string.ui_adb_scan_none));
                } else {
                    for (int port : open) {
                        builder.append(getString(
                                R.string.ui_adb_scan_result_open, port))
                                .append('\n');
                    }
                }
                final String text = builder.toString().trim();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        setWorking(false);
                        mScanOutput.setText(text);
                    }
                });
            }
        });
    }

    private void openExistingScanner() {
        if (System.getCurrentTarget() == null) {
            toast(R.string.ui_scan_unavailable);
            return;
        }
        ArrayList<Plugin> plugins = System.getPluginsForTarget();
        if (plugins != null) {
            for (Plugin plugin : plugins) {
                if (plugin instanceof PortScanner) {
                    System.setCurrentPlugin(plugin);
                    Intent intent = new Intent(this, plugin.getClass());
                    intent.putExtra(PortScanner.EXTRA_AUTO_START_SCAN,
                            true);
                    startActivity(intent);
                    return;
                }
            }
        }
        toast(R.string.ui_scan_unavailable);
    }


    // ------------------------------------------------------------------
    // ADB completo + USB universal
    // ------------------------------------------------------------------

    private static final int REQ_INSTALL_APK = 7201;
    private static final int REQ_PUSH_FILE = 7202;
    private static final int REQ_IMPORT_USB_DB = 7203;
    private TextView mAdvancedOutput;

    private void setupAdvanced() {
        mAdvancedOutput = findViewById(R.id.adbAdvancedOutput);
        android.widget.LinearLayout box =
                findViewById(R.id.adbAdvancedButtons);
        addAdvancedButton(box, "Información completa del aparato",
                () -> runAdvancedShell("echo Modelo:; getprop ro.product.manufacturer; getprop ro.product.model; echo Android:; getprop ro.build.version.release; getprop ro.build.version.sdk; echo Red:; ip addr 2>/dev/null | grep -E 'inet |wlan|eth'; dumpsys wifi 2>/dev/null | grep -m 5 -E 'SSID|mWifiInfo'; echo Almacenamiento:; df -h /data /sdcard 2>/dev/null; echo Bateria:; dumpsys battery"));
        addAdvancedButton(box, "Logcat (filtrar y guardar)",
                () -> inputDialog("Filtro logcat (vacío = todo)",
                        filter -> runAdvanced(() -> {
                            String log = shellBlocking(
                                    "logcat -d -t 500");
                            if (!filter.isEmpty()) {
                                StringBuilder kept = new StringBuilder();
                                for (String line : log.split("\n")) {
                                    if (line.toLowerCase(Locale.US)
                                            .contains(filter.toLowerCase(
                                                    Locale.US)))
                                        kept.append(line).append('\n');
                                }
                                log = kept.toString();
                            }
                            java.io.File file = savePrivate(
                                    "adb-logcat-" + java.lang.System.currentTimeMillis()
                                            + ".txt",
                                    log.getBytes(java.nio.charset
                                            .StandardCharsets.UTF_8));
                            return log + "\nGuardado en " + file;
                        })));
        addAdvancedButton(box, "Aplicaciones instaladas",
                () -> runAdvancedShell(
                        "pm list packages -3; echo --- Sistema ---; pm list packages -s | head -n 100"));
        addAdvancedButton(box, "Acción sobre aplicación…",
                () -> inputDialog("Paquete (ej. com.example.app)",
                        pkg -> packageActions(pkg.trim())));
        addAdvancedButton(box, "Instalar APK en el aparato",
                () -> pickFile(REQ_INSTALL_APK));
        addAdvancedButton(box, "Captura de pantalla",
                () -> runAdvanced(() -> {
                    byte[] png = shellBytesBlocking(
                            "screencap -p", 32L * 1024 * 1024);
                    java.io.File file = savePrivate(
                            "adb-captura-" + java.lang.System.currentTimeMillis()
                                    + ".png", png);
                    openPrivateFile(file, "image/png");
                    return "Captura guardada: " + file + " (" + png.length
                            + " bytes)";
                }));
        addAdvancedButton(box, "Grabar pantalla 10 s",
                () -> confirmDialog("Grabar pantalla",
                        "Se grabarán 10 segundos en el aparato autorizado.",
                        () -> runAdvanced(() -> {
                            shellBlocking("screenrecord --time-limit 10 "
                                    + "/data/local/tmp/csploit-record.mp4");
                            byte[] mp4 = shellBytesBlocking(
                                    "cat /data/local/tmp/csploit-record.mp4",
                                    128L * 1024 * 1024);
                            java.io.File file = savePrivate(
                                    "adb-grabacion-"
                                            + java.lang.System.currentTimeMillis()
                                            + ".mp4", mp4);
                            openPrivateFile(file, "video/mp4");
                            return "Grabación guardada: " + file;
                        })));
        addAdvancedButton(box, "Control remoto…", this::remoteControl);
        addAdvancedButton(box, "Enviar archivo (push)…",
                () -> pickFile(REQ_PUSH_FILE));
        addAdvancedButton(box, "Recibir archivo (pull)…",
                () -> inputDialog("Ruta en el aparato",
                        path -> runAdvanced(() -> {
                            byte[] data = shellBytesBlocking("cat '"
                                    + path.trim().replace("'", "'\\''")
                                    + "'", 128L * 1024 * 1024);
                            String name = path.trim();
                            name = name.substring(
                                    name.lastIndexOf('/') + 1);
                            java.io.File file = savePrivate(
                                    name.isEmpty() ? "adb-pull.bin" : name,
                                    data);
                            return "Recibido: " + file + " ("
                                    + data.length + " bytes)";
                        })));
        addAdvancedButton(box, "Escaneo desde el aparato…",
                () -> inputDialog("IP/host a escanear desde el aparato",
                        host -> runAdvancedShell(
                                "for p in 21 22 23 53 80 139 443 445 5555 8080 8443; do "
                                        + "nc -z -w 1 " + shellWord(host)
                                        + " $p 2>/dev/null && echo abierto $p; done; "
                                        + "echo fin")));
        addAdvancedButton(box, "Reenvío de puertos ADB…",
                () -> inputDialog("Puerto local:remoto (ej. 8080:80)",
                        value -> runAdvanced(() -> forwardPort(value))));
        addAdvancedButton(box, "Ajustes y dumpsys",
                () -> runAdvancedShell(
                        "settings get global device_name; settings get secure android_id; dumpsys activity activities | grep -m 5 -E 'topResumedActivity|mResumedActivity'; dumpsys package | grep -m 5 version"));
        addAdvancedButton(box, "Reiniciar aparato",
                () -> confirmDialog("Reiniciar",
                        "El aparato autorizado se reiniciará.",
                        () -> runAdvancedShell("reboot; echo reiniciando")));
        addAdvancedButton(box, "Desconectar y olvidar emparejamiento",
                this::forgetPairing);
        addAdvancedButton(box, "USB universal: identificar aparatos",
                () -> runAdvanced(() -> {
                    List<UsbDevice> devices = UsbInspector.devices(this);
                    if (devices.isEmpty())
                        return "Sin aparatos USB conectados.";
                    StringBuilder builder = new StringBuilder();
                    for (UsbDevice device : devices) {
                        builder.append(UsbInspector.describe(device))
                                .append("\n\n");
                    }
                    ActivityLog.record(ActivityLog.Type.ADB, null,
                            devices.size());
                    return builder.toString().trim();
                }, false));
        addAdvancedButton(box, "USB universal: vulnerabilidades",
                () -> runAdvanced(() -> {
                    List<UsbDevice> devices = UsbInspector.devices(this);
                    if (devices.isEmpty())
                        return "Sin aparatos USB conectados.";
                    StringBuilder builder = new StringBuilder();
                    for (UsbDevice device : devices) {
                        builder.append(UsbInspector.describe(device))
                                .append("\n\n")
                                .append(UsbInspector.vulnerabilityReport(
                                        this, device, isConnected()))
                                .append("\n\n");
                    }
                    return builder.toString().trim();
                }, false));
        addAdvancedButton(box, "Importar base de avisos USB (JSON)",
                () -> pickFile(REQ_IMPORT_USB_DB));
        addAdvancedButton(box, "Explicar USB con IA",
                () -> startActivity(new Intent(this, AiActivity.class)));
    }

    private interface SimpleAction {
        void run();
    }

    private interface InputAction {
        void run(String value);
    }

    private interface AdvancedTask {
        String run() throws Exception;
    }

    private LinearLayout mAdvancedRow;

    /** Acciones en cuadrícula de dos columnas, como la imagen. */
    private void addAdvancedButton(LinearLayout box,
                                   String label, SimpleAction action) {
        if (mAdvancedRow == null || mAdvancedRow.getChildCount() >= 2) {
            mAdvancedRow = new LinearLayout(this);
            mAdvancedRow.setOrientation(LinearLayout.HORIZONTAL);
            box.addView(mAdvancedRow);
        }
        Button button = new Button(this);
        button.setText(label);
        button.setAllCaps(false);
        button.setTextColor(Color.WHITE);
        button.setTextSize(13);
        button.setMinHeight(dp(64));
        button.setBackgroundResource(R.drawable.bg_design04_card);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        params.topMargin = dp(8);
        if (mAdvancedRow.getChildCount() == 1)
            params.setMarginStart(dp(9));
        button.setLayoutParams(params);
        button.setOnClickListener(v -> action.run());
        mAdvancedRow.addView(button);
    }

    private void runAdvancedShell(String command) {
        runAdvanced(() -> shellBlocking(command));
    }

    private void runAdvanced(AdvancedTask task) {
        runAdvanced(task, true);
    }

    private void runAdvanced(AdvancedTask task, boolean needsAdb) {
        if (needsAdb && !isConnected()) {
            toast(R.string.ui_adb_disconnected);
            return;
        }
        setWorking(true);
        mAdvancedOutput.setText(R.string.ui_adb_working);
        mExecutor.execute(() -> {
            String output;
            try {
                output = task.run();
                ActivityLog.record(ActivityLog.Type.ADB, null, 0);
            } catch (Exception e) {
                output = errorMessage(e, false);
            }
            final String text = output == null || output.trim().isEmpty()
                    ? "(sin salida)" : output.trim();
            runOnUiThread(() -> {
                setWorking(false);
                mAdvancedOutput.setText(text);
            });
        });
    }

    private byte[] shellBytesBlocking(String command, long maxBytes)
            throws Exception {
        return mUsbMode ? mUsbClient.shellBytes(command, maxBytes)
                : AdbWirelessManager.getInstance(this)
                        .shellBytes(command, maxBytes);
    }

    private void pushBytesBlocking(String remotePath, byte[] data)
            throws Exception {
        if (mUsbMode)
            mUsbClient.pushBytes(remotePath, data);
        else
            AdbWirelessManager.getInstance(this)
                    .pushBytes(remotePath, data);
    }

    private String shellWord(String value) {
        return "'" + value.trim().replace("'", "'\\''") + "'";
    }

    private java.io.File savePrivate(String name, byte[] data)
            throws Exception {
        java.io.File dir = new java.io.File(getFilesDir(), "adb");
        if (!dir.exists())
            dir.mkdirs();
        java.io.File file = new java.io.File(dir,
                name.replaceAll("[^A-Za-z0-9._-]", "_"));
        java.io.FileOutputStream out = new java.io.FileOutputStream(file);
        try {
            out.write(data);
        } finally {
            out.close();
        }
        return file;
    }

    private void openPrivateFile(java.io.File file, String type) {
        runOnUiThread(() -> {
            try {
                android.net.Uri uri = androidx.core.content.FileProvider
                        .getUriForFile(this,
                                org.csploit.android.core.PrivateFiles.FILE_PROVIDER_AUTHORITY, file);
                Intent intent = new Intent(Intent.ACTION_VIEW);
                intent.setDataAndType(uri, type);
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivity(intent);
            } catch (Exception e) {
                toastText(file.getAbsolutePath());
            }
        });
    }

    private void inputDialog(String title, InputAction action) {
        EditText input = new EditText(this);
        input.setSingleLine(true);
        new androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle(title)
                .setView(input)
                .setPositiveButton(android.R.string.ok,
                        (dialog, which) -> action.run(
                                input.getText().toString()))
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void confirmDialog(String title, String message,
                               SimpleAction action) {
        new androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton("Sí", (dialog, which) -> action.run())
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void packageActions(String pkg) {
        if (!pkg.matches("[A-Za-z0-9._]+")) {
            toastText("Paquete no válido");
            return;
        }
        String[] actions = {"Abrir", "Forzar cierre", "Limpiar caché",
                "Limpiar datos", "Desactivar (preinstalada)",
                "Reactivar", "Desinstalar"};
        new androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle(pkg)
                .setItems(actions, (dialog, which) -> {
                    switch (which) {
                        case 0:
                            runAdvancedShell("monkey -p " + pkg
                                    + " -c android.intent.category.LAUNCHER 1");
                            break;
                        case 1:
                            runAdvancedShell("am force-stop " + pkg
                                    + "; echo cerrado");
                            break;
                        case 2:
                            confirmDialog("Limpiar caché", pkg,
                                    () -> runAdvancedShell(
                                            "pm clear --cache-only " + pkg
                                                    + " 2>/dev/null || cmd package clear --cache-only "
                                                    + pkg));
                            break;
                        case 3:
                            confirmDialog("Limpiar datos",
                                    "Se borrarán los datos de " + pkg,
                                    () -> runAdvancedShell(
                                            "pm clear " + pkg));
                            break;
                        case 4:
                            confirmDialog("Desactivar aplicación",
                                    "Desactivar una preinstalada puede afectar al sistema. " + pkg,
                                    () -> runAdvancedShell(
                                            "pm disable-user --user 0 " + pkg));
                            break;
                        case 5:
                            runAdvancedShell("pm enable " + pkg);
                            break;
                        default:
                            confirmDialog("Desinstalar", pkg,
                                    () -> runAdvancedShell(
                                            "pm uninstall " + pkg));
                            break;
                    }
                })
                .show();
    }

    private void remoteControl() {
        String[] actions = {"Atrás", "Inicio", "Recientes", "Arriba",
                "Abajo", "Izquierda", "Derecha", "OK/Enter", "Volumen +",
                "Volumen -", "Encendido", "Escribir texto…", "Toque x,y…"};
        int[] codes = {4, 3, 187, 19, 20, 21, 22, 66, 24, 25, 26};
        new androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Control remoto")
                .setItems(actions, (dialog, which) -> {
                    if (which < codes.length) {
                        runAdvancedShell("input keyevent " + codes[which]
                                + "; echo enviado");
                    } else if (which == codes.length) {
                        inputDialog("Texto a escribir",
                                text -> runAdvancedShell("input text "
                                        + shellWord(text.replace(" ", "%s"))
                                        + "; echo enviado"));
                    } else {
                        inputDialog("Toque x,y", value -> {
                            String[] parts = value.split(",");
                            if (parts.length == 2) {
                                runAdvancedShell("input tap "
                                        + parts[0].trim() + " "
                                        + parts[1].trim()
                                        + "; echo enviado");
                            }
                        });
                    }
                })
                .show();
    }

    private String forwardPort(String value) throws Exception {
        String[] parts = value.trim().split(":");
        if (parts.length != 2)
            throw new IllegalArgumentException(
                    "Formato puertoLocal:puertoRemoto");
        int local = Integer.parseInt(parts[0].trim());
        int remote = Integer.parseInt(parts[1].trim());
        if (local < 1 || local > 65535 || remote < 1 || remote > 65535)
            throw new IllegalArgumentException("Puerto no válido");
        // Reenvío real sin servidor adb: escucha local y puentea por
        // el servicio tcp: del aparato autorizado.
        if (mUsbMode)
            throw new IllegalStateException(
                    "Reenvío por USB no disponible en esta pasada; usa depuración inalámbrica");
        final AdbWirelessManager manager =
                AdbWirelessManager.getInstance(this);
        final java.net.ServerSocket server =
                new java.net.ServerSocket(local);
        Thread thread = new Thread(() -> {
            try {
                while (!server.isClosed()) {
                    final Socket client = server.accept();
                    new Thread(() -> {
                        try {
                            io.github.muntashirakon.adb.AdbStream stream =
                                    manager.openStreamPublic(
                                            "tcp:" + remote);
                            Thread up = new Thread(() -> {
                                try {
                                    java.io.InputStream in =
                                            client.getInputStream();
                                    java.io.OutputStream out =
                                            stream.openOutputStream();
                                    byte[] buffer = new byte[8192];
                                    int read;
                                    while ((read = in.read(buffer)) != -1) {
                                        out.write(buffer, 0, read);
                                        out.flush();
                                    }
                                } catch (Exception ignored) {
                                }
                            });
                            up.start();
                            java.io.InputStream in =
                                    stream.openInputStream();
                            java.io.OutputStream out =
                                    client.getOutputStream();
                            byte[] buffer = new byte[8192];
                            int read;
                            while ((read = in.read(buffer)) != -1) {
                                out.write(buffer, 0, read);
                                out.flush();
                            }
                            client.close();
                            stream.close();
                        } catch (Exception ignored) {
                        }
                    }).start();
                }
            } catch (Exception ignored) {
            }
        }, "adb-forward-" + local);
        thread.setDaemon(true);
        thread.start();
        return "Reenviando 127.0.0.1:" + local + " -> aparato:" + remote
                + " mientras la app siga abierta.";
    }

    private void pickFile(int requestCode) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.setType("*/*");
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(intent, requestCode);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode,
                                    Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null
                || data.getData() == null)
            return;
        final android.net.Uri uri = data.getData();
        if (requestCode == REQ_IMPORT_USB_DB) {
            runAdvanced(() -> {
                byte[] bytes = readUri(uri, 4L * 1024 * 1024);
                org.json.JSONObject json = new org.json.JSONObject(
                        new String(bytes,
                                java.nio.charset.StandardCharsets.UTF_8));
                if (!json.has("source") || !json.has("date")
                        || json.optJSONArray("advisories") == null)
                    throw new IllegalArgumentException(
                            "JSON sin source/date/advisories");
                java.io.File file = new java.io.File(getFilesDir(),
                        "usb-vuln-db.json");
                java.io.FileOutputStream out =
                        new java.io.FileOutputStream(file);
                try {
                    out.write(bytes);
                } finally {
                    out.close();
                }
                return "Base USB actualizada: "
                        + json.optString("source") + " "
                        + json.optString("date") + ", avisos "
                        + json.optJSONArray("advisories").length();
            }, false);
            return;
        }
        if (!isConnected()) {
            toast(R.string.ui_adb_disconnected);
            return;
        }
        runAdvanced(() -> {
            byte[] bytes = readUri(uri, 512L * 1024 * 1024);
            if (requestCode == REQ_INSTALL_APK) {
                String remote = "/data/local/tmp/csploit-install.apk";
                pushBytesBlocking(remote, bytes);
                return shellBlocking("pm install -r " + remote
                        + "; rm " + remote);
            }
            String name = uri.getLastPathSegment();
            if (name == null || name.isEmpty())
                name = "archivo.bin";
            name = name.substring(name.lastIndexOf('/') + 1)
                    .replaceAll("[^A-Za-z0-9._-]", "_");
            String remote = "/sdcard/Download/" + name;
            pushBytesBlocking(remote, bytes);
            return "Enviado a " + remote + " (" + bytes.length
                    + " bytes)";
        });
    }

    private byte[] readUri(android.net.Uri uri, long maxBytes)
            throws Exception {
        java.io.InputStream in = getContentResolver().openInputStream(uri);
        if (in == null)
            throw new IllegalStateException("No se pudo abrir el archivo");
        try {
            java.io.ByteArrayOutputStream out =
                    new java.io.ByteArrayOutputStream();
            byte[] buffer = new byte[32768];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                if (out.size() > maxBytes)
                    throw new IllegalStateException("Archivo demasiado grande");
            }
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    // ------------------------------------------------------------------
    // Utilidades
    // ------------------------------------------------------------------

    /**
     * Ejecuta con timeout visible: si vence, se desconecta para no
     * dejar la librería colgada y se muestra el error de timeout.
     */
    private void runAsync(final Callable<String> task,
                          final int timeoutSeconds,
                          final boolean pairing) {
        mExecutor.execute(new Runnable() {
            @Override
            public void run() {
                Future<String> future = mExecutor.submit(task);
                String message = null;
                Exception error = null;
                try {
                    message = future.get(timeoutSeconds,
                            TimeUnit.SECONDS);
                } catch (TimeoutException e) {
                    future.cancel(true);
                    AdbWirelessManager.getInstance(
                            AdbToolsActivity.this).disconnectDevice();
                    mUsbClient.disconnect();
                    error = e;
                } catch (Exception e) {
                    error = e.getCause() instanceof Exception
                            ? (Exception) e.getCause() : e;
                }
                final String resultMessage = message;
                final Exception resultError = error;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        setWorking(false);
                        if (resultError != null) {
                            toastText(errorMessage(resultError, pairing));
                        } else if (resultMessage != null) {
                            toastText(resultMessage);
                            if (!pairing && isConnected())
                                loadDeviceInfo();
                        }
                        refreshStatus();
                    }
                });
            }
        });
    }

    /** Error visible y distinguible, sin tragar la causa real. */
    private String errorMessage(Exception error, boolean pairing) {
        String detail = error.getMessage();
        String lower = (error.getClass().getSimpleName() + " "
                + (detail == null ? "" : detail))
                .toLowerCase(Locale.US);
        if (error instanceof TimeoutException
                || error instanceof SocketTimeoutException
                || lower.contains("timed out")
                || lower.contains("timeout"))
            return getString(R.string.ui_adb_error_timeout);
        if (error instanceof ConnectException
                || lower.contains("connection refused")
                || lower.contains("econnrefused"))
            return getString(R.string.ui_adb_error_refused);
        if (error instanceof UnknownHostException)
            return getString(R.string.ui_adb_error_invalid_host);
        if (lower.contains("unauthorized")
                || lower.contains("not authorized")
                || lower.contains("pairing required")
                || lower.contains("authentication"))
            return getString(R.string.ui_adb_error_unauthorized);
        if (pairing)
            return getString(R.string.ui_adb_error_pairing);
        return getString(R.string.ui_adb_error_generic,
                detail == null || detail.isEmpty()
                        ? error.getClass().getSimpleName() : detail);
    }

    private void setWorking(boolean working) {
        mProgress.setVisibility(working ? View.VISIBLE : View.GONE);
        if (working)
            setText(R.id.adbStateChip,
                    getString(R.string.ui_adb_working));
        if (working)
            mStatus.setText(R.string.ui_adb_working);
        else
            refreshStatus();
    }

    private void toast(int resId) {
        Toast.makeText(this, resId, Toast.LENGTH_LONG).show();
    }

    private void toastText(String text) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show();
    }
}
