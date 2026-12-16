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
import android.os.Bundle;
import android.view.View;
import android.widget.EditText;
import android.widget.ImageView;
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
 * Pantalla de opciones de «Depuración inalámbrica» y «Conexión USB»
 * (bloque G), mismo diseño Material 3 oscuro verde/cian que
 * Herramientas. Todo es real: emparejamiento/conexión ADB, getprop,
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
            "org.csploit.android.USB_PERMISSION";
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
        headerIcon.setColorFilter(ContextCompat.getColor(this,
                mUsbMode ? R.color.md_secondary_dark
                        : R.color.md_primary_dark));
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
                            "getprop ro.product.manufacturer; "
                                    + "getprop ro.product.model; "
                                    + "getprop ro.build.version.release; "
                                    + "getprop ro.build.version.sdk; id");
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
