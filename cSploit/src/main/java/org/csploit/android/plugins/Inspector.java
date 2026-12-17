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
package org.csploit.android.plugins;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.view.View;
import android.widget.ImageButton;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.core.content.ContextCompat;

import org.csploit.android.R;
import org.csploit.android.core.AppLog;
import org.csploit.android.core.ChildManager;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.helpers.ThreadHelper;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.KnownServices;
import org.csploit.android.net.Network;
import org.csploit.android.net.PingTraceroute;
import org.csploit.android.net.ServiceProbe;
import org.csploit.android.net.Target;
import org.csploit.android.net.Target.Port;
import org.csploit.android.net.TcpConnectScanner;
import org.csploit.android.tools.NMap.InspectionReceiver;

import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Fingerprint (Inspector) funcional en los dos modos:
 *
 * <ul>
 *   <li>Root/daemon con nmap: inspección nmap -sV/-O de siempre.</li>
 *   <li>Sin root (o solo Shizuku): escaneo TCP connect de los
 *   puertos comunes (o solo los ya abiertos en modo enfocado),
 *   banner real de cada servicio y estimación de SO por el TTL
 *   de respuesta ICMP, etiquetada como estimación. La
 *   detección exacta de SO por pila TCP/IP (-O) sí requiere
 *   root: se dice en pantalla, no se finge.</li>
 * </ul>
 *
 * Servicios en columnas Puerto | Estado | Servicio con banner,
 * progreso en vivo y registro de cada hallazgo.
 */
public class Inspector extends Plugin {

    private ImageButton mStartButton = null;
    private TextView mToggleLabel = null;
    private ProgressBar mActivity = null;
    private TextView mStatus = null;
    private TextView mPercent = null;
    private LiveLog mLog = null;
    private TextView mDeviceType = null;
    private TextView mDeviceOS = null;
    private TextView mDeviceServices = null;
    private volatile boolean mRunning = false;
    private volatile boolean mUserCancelled = false;
    private boolean mFocusedScan = false;
    private boolean mHasRun = false;
    private Receiver mReceiver = null;
    private volatile TcpConnectScanner mConnectScanner = null;
    private String empty = null;

    public Inspector() {
        super(R.string.inspector, R.string.inspector_desc,
                new Target.Type[]{Target.Type.ENDPOINT,
                        Target.Type.REMOTE},
                R.layout.plugin_inspector,
                R.drawable.ic_hex_inspector);
    }

    private boolean daemonNmapAvailable() {
        try {
            return PrivilegeProvider.isRootActive()
                    && System.getTools() != null
                    && System.getTools().nmap.isEnabled();
        } catch (Exception e) {
            return false;
        }
    }

    private String modeLabel() {
        if (daemonNmapAvailable())
            return "nmap -sV/-O con root/daemon";
        if (PrivilegeProvider.isShizukuActive())
            return "TCP connect + banner + TTL, sin root "
                    + "(Shizuku no da sockets crudos; el -O exacto "
                    + "de nmap requiere root/daemon)";
        return "TCP connect + banner + TTL, sin root "
                + "(el -O exacto de nmap requiere root/daemon)";
    }

    private void setStatus(final String text) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (mStatus != null)
                    mStatus.setText(text);
            }
        });
    }

    private void showIdleStatus() {
        Target target = System.getCurrentTarget();
        String host = target == null ? "?"
                : target.getCommandLineRepresentation();
        setStatus("Objetivo: " + host + "\nModo: " + modeLabel()
                + (mFocusedScan
                ? "\nEnfocado: solo puertos ya abiertos."
                : "\nSe probarán los puertos comunes.")
                + " Pulsa ANALIZAR.");
    }

    private void setStartedUi() {
        mRunning = true;
        mUserCancelled = false;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (mActivity != null) {
                    mActivity.setVisibility(View.VISIBLE);
                    mActivity.setProgress(0);
                }
                if (mPercent != null)
                    mPercent.setText("0%");
                if (mStartButton != null)
                    mStartButton.setImageDrawable(
                            ContextCompat.getDrawable(Inspector.this,
                                    R.drawable.ic_hex_stop));
                if (mToggleLabel != null)
                    mToggleLabel.setText("DETENER");
            }
        });
    }

    private void setStoppedState(final String finalStatus) {
        mRunning = false;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (mActivity != null)
                    mActivity.setVisibility(View.INVISIBLE);
                if (mStartButton != null)
                    mStartButton.setImageDrawable(
                            ContextCompat.getDrawable(Inspector.this,
                                    R.drawable.ic_hex_play));
                if (mToggleLabel != null)
                    mToggleLabel.setText("ANALIZAR");
                if (finalStatus != null && mStatus != null)
                    mStatus.setText(finalStatus);
            }
        });
    }

    /**
     * Servicios en columnas Puerto | Estado | Servicio, con el
     * banner real cuando se obtuvo. Todos los abiertos, ordenados.
     */
    private void writeServices() {
        Target target = System.getCurrentTarget();
        if (target == null || mDeviceServices == null)
            return;
        List<Port> ports = new ArrayList<>(target.getOpenPorts());
        Collections.sort(ports, new Comparator<Port>() {
            @Override
            public int compare(Port a, Port b) {
                return Integer.compare(a.getNumber(),
                        b.getNumber());
            }
        });
        if (ports.isEmpty()) {
            mDeviceServices.setText(mRunning
                    ? "Analizando… aún sin servicios confirmados."
                    : "Sin servicios confirmados todavía. Pulsa "
                    + "ANALIZAR o ejecuta antes el escaneo de "
                    + "puertos.");
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.ROOT, "%-12s %-9s %s",
                "PUERTO", "ESTADO", "SERVICIO"));
        for (Port port : ports) {
            String banner = port.getVersion() != null
                    && !port.getVersion().isEmpty()
                    ? port.getVersion() : null;
            String service = KnownServices.identifyBanner(banner);
            if (service == null)
                service = KnownServices.nameForPort(
                        port.getNumber());
            if (service == null && port.getService() != null
                    && !port.getService().isEmpty())
                service = port.getService()
                        .toUpperCase(Locale.ROOT);
            if (service == null)
                service = "Desconocido";
            sb.append("\n").append(String.format(Locale.ROOT,
                    "%-12s %-9s %s",
                    port.getNumber() + "/"
                            + port.getProtocol().toString()
                            .toLowerCase(Locale.ROOT),
                    "Abierto",
                    banner == null ? service
                            : service + " · " + banner));
        }
        mDeviceServices.setText(sb.toString());
    }

    private void updateView() {
        if (ThreadHelper.isOnMainThread()) {
            writeServices();
        } else {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    writeServices();
                }
            });
        }
    }

    private void startInspect() {
        if (mRunning)
            return;
        final Target target = System.getCurrentTarget();
        if (target == null) {
            String msg = "No hay objetivo seleccionado: vuelve a "
                    + "Dispositivos y elige uno antes de analizar.";
            setStatus(msg);
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            return;
        }
        mHasRun = true;
        setStartedUi();
        updateView();
        if (mLog != null) {
            mLog.clear();
            mLog.log("Fingerprint de "
                    + target.getCommandLineRepresentation()
                    + " · modo " + modeLabel());
        }
        AppLog.log("FINGERPRINT", "Inspector iniciado contra "
                + target.getCommandLineRepresentation()
                + " · modo " + modeLabel());

        if (daemonNmapAvailable()) {
            try {
                mProcess = System.getTools().nmap.inpsect(target,
                        mReceiver, mFocusedScan);
                setStatus("Analizando "
                        + target.getCommandLineRepresentation()
                        + " con nmap (root/daemon)…");
                return;
            } catch (ChildManager.ChildNotStartedException e) {
                String msg = "El daemon no pudo iniciar nmap; se "
                        + "continúa sin root con TCP connect + "
                        + "banner + TTL.";
                AppLog.error("Inspector: " + msg, e);
                if (mLog != null)
                    mLog.log(msg);
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            }
        }
        startConnectInspect(target);
    }

    private List<Integer> portsToInspect(Target target) {
        if (mFocusedScan && target.hasOpenPorts()) {
            List<Integer> ports = new ArrayList<>();
            for (Port port : target.getOpenPorts()) {
                if (port.getProtocol() == Network.Protocol.TCP
                        && !ports.contains(port.getNumber()))
                    ports.add(port.getNumber());
            }
            if (!ports.isEmpty())
                return ports;
        }
        return TcpConnectScanner.topPorts();
    }

    private void startConnectInspect(final Target target) {
        final String host = target.getCommandLineRepresentation();
        final List<Integer> ports = portsToInspect(target);
        final TcpConnectScanner scanner = new TcpConnectScanner();
        mConnectScanner = scanner;
        setStatus("Analizando " + host + " sin root: "
                + ports.size() + " puertos TCP, banner de cada "
                + "servicio y TTL ICMP…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                // TTL en paralelo al escaneo: pista de SO.
                final int[] replyTtl = {-1};
                Thread ttlThread = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        replyTtl[0] = new PingTraceroute()
                                .pingReplyTtl(host, 2);
                    }
                }, "fingerprint-ttl");
                ttlThread.start();
                try {
                    TcpConnectScanner.Result result = scanner.scan(
                            host, ports, 900, 64,
                            new TcpConnectScanner.Listener() {
                                @Override
                                public void onOpen(final int port) {
                                    target.addOpenPort(port,
                                            Network.Protocol.TCP);
                                    if (mLog != null)
                                        mLog.log("Puerto abierto: "
                                                + port + "/tcp · "
                                                + "Abierto · "
                                                + KnownServices
                                                .displayName(port,
                                                        null));
                                    updateView();
                                    probeBanner(target, host, port);
                                }

                                @Override
                                public void onProgress(
                                        final int done,
                                        final int total,
                                        final int openCount) {
                                    runOnUiThread(new Runnable() {
                                        @Override
                                        public void run() {
                                            int pct = total == 0
                                                    ? 0 : done * 100
                                                    / total;
                                            if (mActivity != null)
                                                mActivity.setProgress(
                                                        pct);
                                            if (mPercent != null)
                                                mPercent.setText(
                                                        pct + "%");
                                            if (mRunning
                                                    && mStatus != null)
                                                mStatus.setText(
                                                        "Analizando "
                                                        + host + ": "
                                                        + done + "/"
                                                        + total
                                                        + " puertos, "
                                                        + openCount
                                                        + " abierto(s)…");
                                        }
                                    });
                                }
                            });
                    try {
                        ttlThread.join(3000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    finishConnectInspect(target, host, result,
                            replyTtl[0]);
                } catch (UnknownHostException e) {
                    String msg = "No se pudo resolver el objetivo «"
                            + host + "»: comprueba la dirección y "
                            + "la conexión. No se ha analizado nada.";
                    AppLog.error("Inspector: " + msg, e);
                    if (mLog != null)
                        mLog.log("Error: " + msg);
                    setStoppedState(msg);
                } catch (Exception e) {
                    String msg = "El análisis sin root falló: "
                            + (e.getMessage() == null
                            ? e.getClass().getSimpleName()
                            : e.getMessage())
                            + ". Lo ya confirmado queda en pantalla.";
                    AppLog.error("Inspector: " + msg, e);
                    if (mLog != null)
                        mLog.log("Error: " + msg);
                    setStoppedState(msg);
                } finally {
                    mConnectScanner = null;
                }
            }
        }, "fingerprint-connect").start();
    }

    private void probeBanner(final Target target, final String host,
                             final int port) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                String banner = ServiceProbe.probeBanner(host, port,
                        800);
                if (banner == null)
                    return;
                String service = KnownServices
                        .identifyBanner(banner);
                if (service == null)
                    service = KnownServices.nameForPort(port);
                target.addOpenPort(new Port(port,
                        Network.Protocol.TCP,
                        service == null ? ""
                                : service.toLowerCase(Locale.ROOT)
                                .split("/")[0],
                        banner));
                if (mLog != null)
                    mLog.log("Banner " + port + "/tcp ("
                            + KnownServices.displayName(port, banner)
                            + "): " + banner);
                updateView();
            }
        }, "fingerprint-probe-" + port).start();
    }

    private void finishConnectInspect(final Target target,
                                      String host,
                                      TcpConnectScanner.Result result,
                                      int replyTtl) {
        // Espera breve a los banners en curso para que el
        // resumen y la tabla salgan completos.
        try {
            Thread.sleep(900);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        updateView();
        final String osGuess = PingTraceroute.osGuessFromTtl(
                replyTtl);
        if (osGuess != null && target.getDeviceOS() == null) {
            final String text = "Estimación por TTL ICMP ("
                    + replyTtl + "): " + osGuess
                    + ". Sin root no hay -O exacto.";
            target.setDeviceOS(text);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (mDeviceOS != null)
                        mDeviceOS.setText(text);
                }
            });
            if (mLog != null)
                mLog.log(text);
        } else if (replyTtl <= 0 && mLog != null) {
            mLog.log("Sin respuesta ICMP: no se estima el SO por "
                    + "TTL. El -O exacto requiere root/daemon.");
        }
        String deviceGuess = guessDeviceType(target);
        if (deviceGuess != null
                && target.getDeviceType() == null) {
            target.setDeviceType(deviceGuess);
            final String text = deviceGuess;
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (mDeviceType != null)
                        mDeviceType.setText(text);
                }
            });
            if (mLog != null)
                mLog.log("Tipo probable: " + text);
        }
        String summary;
        if (result.cancelled || mUserCancelled) {
            summary = "Análisis cancelado tras probar "
                    + result.probed + "/" + result.total
                    + " puertos en " + host + ": "
                    + result.openPorts.size()
                    + " abierto(s) confirmado(s).";
            AppLog.log("FINGERPRINT", summary);
        } else {
            DeviceState.markPortScanCompleted(target);
            summary = "Fingerprint sin root terminado en " + host
                    + ": " + result.openPorts.size()
                    + " servicio(s) abierto(s) de " + result.total
                    + " puertos probados, con banner real cuando "
                    + "el servicio respondió. SO exacto (-O) y UDP "
                    + "requieren nmap con root/daemon.";
            AppLog.result(summary);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (mPercent != null)
                        mPercent.setText("100%");
                }
            });
        }
        if (mLog != null)
            mLog.log(summary);
        setStoppedState(summary);
    }

    /** Pista de tipo por servicios, etiquetada como probable. */
    private String guessDeviceType(Target target) {
        boolean smb = false, rdp = false, ssh = false;
        boolean http = false, printer = false, adb = false;
        for (Port port : target.getOpenPorts()) {
            switch (port.getNumber()) {
                case 139: case 445: smb = true; break;
                case 3389: rdp = true; break;
                case 22: case 2222: ssh = true; break;
                case 80: case 443: case 8080: case 8443:
                    http = true; break;
                case 515: case 631: case 9100:
                    printer = true; break;
                case 5555: adb = true; break;
                default: break;
            }
        }
        if (printer)
            return "Probable impresora / servidor de impresión "
                    + "(puertos de impresión abiertos)";
        if (adb)
            return "Probable Android con ADB por red (5555)";
        if (smb && rdp)
            return "Probable Windows (SMB + RDP abiertos)";
        if (smb)
            return "Probable Windows o NAS/Samba (SMB abierto)";
        if (ssh && http)
            return "Probable servidor Linux/Unix o router "
                    + "(SSH + web abiertos)";
        if (http)
            return "Probable equipo con panel web (router, NAS, "
                    + "cámara o servidor HTTP)";
        return null;
    }

    private void stopInspect() {
        mUserCancelled = true;
        TcpConnectScanner scanner = mConnectScanner;
        if (scanner != null)
            scanner.cancel();
        if (mProcess != null) {
            mProcess.kill();
            mProcess = null;
        }
        if (mLog != null)
            mLog.log("Detención pedida por el usuario…");
        if (scanner == null)
            setStoppedState("Análisis detenido. Lo ya confirmado "
                    + "queda en pantalla.");
        else
            setStatus("Deteniendo el análisis…");
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        SharedPreferences themePrefs =
                getSharedPreferences("THEME", 0);
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme);
        else
            setTheme(R.style.AppTheme);
        super.onCreate(savedInstanceState);

        mStartButton =
                (ImageButton) findViewById(R.id.inspectToggleButton);
        mToggleLabel =
                (TextView) findViewById(R.id.inspectToggleLabel);
        mActivity = (ProgressBar) findViewById(R.id.inspectActivity);
        mStatus = (TextView) findViewById(R.id.inspectStatus);
        mPercent = (TextView) findViewById(R.id.inspectPercent);
        mLog = new LiveLog(this);
        TextView deviceName =
                (TextView) findViewById(R.id.deviceName);
        mDeviceType = (TextView) findViewById(R.id.deviceType);
        mDeviceOS = (TextView) findViewById(R.id.deviceOS);
        mDeviceServices =
                (TextView) findViewById(R.id.deviceServices);

        Target target = System.getCurrentTarget();
        empty = getText(R.string.unknown).toString();
        if (target == null) {
            deviceName.setText(empty);
            setStatus("No hay objetivo seleccionado: vuelve a "
                    + "Dispositivos y elige uno antes de analizar.");
            mStartButton.setEnabled(false);
            writeServices();
            return;
        }
        mFocusedScan = target.hasOpenPorts();
        deviceName.setText(target.toString());
        if (target.getDeviceType() != null)
            mDeviceType.setText(target.getDeviceType());
        if (target.getDeviceOS() != null)
            mDeviceOS.setText(target.getDeviceOS());
        writeServices();
        showIdleStatus();
        if (mLog != null)
            mLog.log("Listo. Modo: " + modeLabel() + ".");

        mStartButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (mRunning)
                    stopInspect();
                else
                    startInspect();
            }
        });
        mReceiver = new Receiver(target);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!mRunning && !mHasRun
                && System.getCurrentTarget() != null)
            showIdleStatus();
    }

    @Override
    protected void onDestroy() {
        TcpConnectScanner scanner = mConnectScanner;
        if (scanner != null)
            scanner.cancel();
        if (mProcess != null) {
            mProcess.kill();
            mProcess = null;
        }
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (mRunning)
            stopInspect();
        super.onBackPressed();
        overridePendingTransition(R.anim.fadeout, R.anim.fadein);
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        MenuInflater inflater = getMenuInflater();
        inflater.inflate(R.menu.inspector, menu);
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onPrepareOptionsMenu(Menu menu) {
        MenuItem item = menu.findItem(R.id.focused_scan);
        if (item != null) {
            item.setChecked(mFocusedScan);
            Target target = System.getCurrentTarget();
            item.setEnabled(target != null
                    && target.hasOpenPorts());
        }
        return super.onPrepareOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        switch (item.getItemId()) {
            case R.id.focused_scan:
                mFocusedScan = !item.isChecked();
                item.setChecked(mFocusedScan);
                if (!mRunning)
                    showIdleStatus();
                return true;
            default:
                return super.onOptionsItemSelected(item);
        }
    }

    /** Receptor de la inspección nmap del daemon (modo root). */
    private class Receiver extends InspectionReceiver {
        private final Target target;

        Receiver(Target target) {
            this.target = target;
        }

        @Override
        public void onServiceFound(int port, String protocol,
                                   String service, String version) {
            Port p = new Port(port,
                    Network.Protocol.fromString(protocol));
            service = service == null ? null : service.trim();
            service = service != null && service.isEmpty()
                    ? null : service;
            version = version != null ? version.trim() : null;
            version = version != null && !version.isEmpty()
                    ? version : null;
            p.setService(service);
            p.setVersion(version);
            target.addOpenPort(p);
            if (mLog != null)
                mLog.log("Servicio " + port + "/" + protocol
                        + ": " + (service == null
                        ? KnownServices.displayName(port, version)
                        : service)
                        + (version == null ? "" : " · " + version));
            updateView();
        }

        @Override
        public void onOpenPortFound(int port, String protocol) {
            target.addOpenPort(port,
                    Network.Protocol.fromString(protocol));
            if (mLog != null)
                mLog.log("Puerto abierto: " + port + "/" + protocol
                        + " · Abierto · "
                        + KnownServices.displayName(port, null));
            updateView();
        }

        @Override
        public void onOsFound(final String os) {
            target.setDeviceOS(os);
            if (mLog != null)
                mLog.log("Sistema operativo (nmap -O): " + os);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    mDeviceOS.setText(os);
                }
            });
        }

        @Override
        public void onDeviceFound(final String device) {
            target.setDeviceType(device);
            if (mLog != null)
                mLog.log("Tipo de dispositivo: " + device);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    mDeviceType.setText(device);
                }
            });
        }

        @Override
        public void onEnd(final int code) {
            super.onEnd(code);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    mProcess = null;
                    if (mUserCancelled) {
                        setStoppedState("Análisis nmap detenido. "
                                + "Lo ya confirmado queda en "
                                + "pantalla.");
                        return;
                    }
                    if (code == 0) {
                        DeviceState.markPortScanCompleted(target);
                        String summary = "Fingerprint nmap "
                                + "terminado: "
                                + target.getOpenPorts().size()
                                + " servicio(s) en la tabla.";
                        AppLog.result(summary);
                        if (mLog != null)
                            mLog.log(summary);
                        if (mPercent != null)
                            mPercent.setText("100%");
                        updateView();
                        setStoppedState(summary);
                    } else {
                        String msg = "nmap terminó con código "
                                + code + "; se reintenta sin root "
                                + "con TCP connect + banner + TTL.";
                        AppLog.error("Inspector: " + msg);
                        if (mLog != null)
                            mLog.log(msg);
                        startConnectInspect(target);
                    }
                }
            });
        }

        @Override
        public void onDeath(final int signal) {
            super.onDeath(signal);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    mProcess = null;
                    if (mUserCancelled) {
                        setStoppedState("Análisis nmap detenido.");
                        return;
                    }
                    String msg = "El proceso nmap murió por la "
                            + "señal " + signal + "; se reintenta "
                            + "sin root.";
                    AppLog.error("Inspector: " + msg);
                    if (mLog != null)
                        mLog.log(msg);
                    startConnectInspect(target);
                }
            });
        }
    }
}
