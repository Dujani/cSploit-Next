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
import android.widget.ImageView;
import android.widget.LinearLayout;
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
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.ConfidenceRingView;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.gui.NetworkSparkView;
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

    private View mStartButton = null;
    private ImageView mToggleIcon = null;
    private TextView mHeaderSubtitle = null;
    private TextView mTargetIp = null;
    private TextView mOnlineChip = null;
    private ConfidenceRingView mConfidenceRing = null;
    private TextView mConfidence = null;
    private TextView mConfidenceLabel = null;
    private TextView mOsSub = null;
    private TextView mVendor = null;
    private TextView mArch = null;
    private TextView mArchSub = null;
    private TextView mMac = null;
    private TextView mMacSub = null;
    private TextView mHostname = null;
    private TextView mHostnameSub = null;
    private TextView mTtl = null;
    private TextView mTtlSub = null;
    private LinearLayout mServiceChips = null;
    private TextView mSeeAll = null;
    private NetworkSparkView mSpark = null;
    private TextView mPing = null;
    private TextView mPortsCount = null;
    private TextView mTtlValue = null;
    private boolean mShowAllServices = false;
    private volatile int mReplyTtl = -1;
    private volatile double mPingMs = -1;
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
        setStatus("Modo: " + modeLabel()
                + (mFocusedScan
                ? " Enfocado: solo puertos ya abiertos."
                : " Se probarán los puertos comunes.")
                + " Pulsa REINICIAR FINGERPRINT.");
        refreshFingerprint();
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
                if (mToggleIcon != null) {
                    mToggleIcon.setImageDrawable(
                            ContextCompat.getDrawable(Inspector.this,
                                    R.drawable.ic_hex_stop));
                    mToggleIcon.setColorFilter(0xFF031507);
                }
                if (mToggleLabel != null)
                    mToggleLabel.setText("DETENER FINGERPRINT");
                if (mOnlineChip != null)
                    mOnlineChip.setText("● Analizando");
            }
        });
    }

    private void setStoppedState(final String finalStatus) {
        mRunning = false;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (mActivity != null)
                    mActivity.setProgress(100);
                if (mToggleIcon != null) {
                    mToggleIcon.setImageDrawable(
                            ContextCompat.getDrawable(Inspector.this,
                                    R.drawable.ic_hex_radar));
                    mToggleIcon.setColorFilter(0xFF031507);
                }
                if (mToggleLabel != null)
                    mToggleLabel.setText("REINICIAR FINGERPRINT");
                if (finalStatus != null && mStatus != null)
                    mStatus.setText(finalStatus);
                refreshFingerprint();
            }
        });
    }

    private String serviceLabel(Port port) {
        String banner = port.haveVersion()
                ? port.getVersion() : null;
        String service = KnownServices.identifyBanner(banner);
        if (service == null)
            service = KnownServices.nameForPort(port.getNumber());
        if (service == null && port.haveService())
            service = port.getService().toUpperCase(Locale.ROOT);
        if (service == null)
            service = "Desconocido";
        return banner == null ? service
                : service + " • "
                + KnownServices.versionDetail(banner);
    }

    private List<Port> sortedPorts(Target target) {
        List<Port> ports = new ArrayList<>(target.getOpenPorts());
        Collections.sort(ports, new Comparator<Port>() {
            @Override
            public int compare(Port a, Port b) {
                return Integer.compare(a.getNumber(),
                        b.getNumber());
            }
        });
        return ports;
    }

    /**
     * Servicios detectados como chips de la imagen 02
     * (SSH • OpenSSH 8.9), con banner real cuando respondió.
     */
    private void writeServices() {
        Target target = System.getCurrentTarget();
        if (mDeviceServices == null || mServiceChips == null)
            return;
        mServiceChips.removeAllViews();
        if (target == null) {
            mDeviceServices.setText(
                    "Sin objetivo seleccionado.");
            return;
        }
        List<Port> ports = sortedPorts(target);
        if (ports.isEmpty()) {
            mDeviceServices.setText(mRunning
                    ? "Analizando… aún sin servicios confirmados."
                    : "Sin servicios confirmados todavía. Pulsa "
                    + "REINICIAR FINGERPRINT o ejecuta antes el "
                    + "escaneo de puertos.");
            mDeviceServices.setVisibility(View.VISIBLE);
            return;
        }
        mDeviceServices.setVisibility(View.GONE);
        int limit = mShowAllServices
                ? ports.size() : Math.min(4, ports.size());
        if (mSeeAll != null)
            mSeeAll.setText(ports.size() > 4
                    ? (mShowAllServices ? "Ver menos"
                    : "Ver todos") : "");
        LinearLayout row = null;
        for (int i = 0; i < limit; i++) {
            if (i % 2 == 0) {
                row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                LinearLayout.LayoutParams rowParams =
                        new LinearLayout.LayoutParams(
                                LinearLayout.LayoutParams
                                        .MATCH_PARENT,
                                LinearLayout.LayoutParams
                                        .WRAP_CONTENT);
                rowParams.topMargin = i == 0 ? 0 : 8;
                row.setLayoutParams(rowParams);
                mServiceChips.addView(row);
            }
            TextView chip = new TextView(this);
            chip.setText("⬡ " + serviceLabel(ports.get(i)));
            chip.setTextColor(0xFFD7E8DA);
            chip.setTextSize(12);
            chip.setSingleLine(true);
            chip.setEllipsize(android.text.TextUtils
                    .TruncateAt.END);
            chip.setBackgroundResource(
                    R.drawable.bg_design04_chip);
            chip.setPadding(18, 10, 18, 10);
            LinearLayout.LayoutParams params =
                    new LinearLayout.LayoutParams(0,
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            1f);
            if (i % 2 == 1)
                params.leftMargin = 16;
            chip.setLayoutParams(params);
            row.addView(chip);
        }
        if (limit % 2 == 1 && row != null) {
            View spacer = new View(this);
            spacer.setLayoutParams(new LinearLayout.LayoutParams(
                    0, 1, 1f));
            row.addView(spacer);
        }
    }

    private String architectureOf(Target target) {
        StringBuilder haystack = new StringBuilder();
        if (target.getDeviceOS() != null)
            haystack.append(target.getDeviceOS()).append(' ');
        if (target.getDeviceType() != null)
            haystack.append(target.getDeviceType()).append(' ');
        for (Port port : target.getOpenPorts())
            if (port.haveVersion())
                haystack.append(port.getVersion()).append(' ');
        String text = haystack.toString().toLowerCase(Locale.ROOT);
        String[] tokens = {"x86_64", "amd64", "aarch64",
                "arm64", "armv7", "armhf", "i686", "i386",
                "mips64", "mips", "riscv64"};
        for (String token : tokens)
            if (text.contains(token))
                return token;
        return null;
    }

    /**
     * Rellena héroe y filas de la imagen 02 solo con evidencias
     * reales: SO/tipo del objetivo, MAC y fabricante OUI,
     * hostname/alias, TTL y ping medidos y servicios con
     * banner. La confianza es la suma de evidencias presentes
     * (SO 25, tipo 15, MAC 15, fabricante 10, hostname 10,
     * servicios hasta 15, TTL 10), nunca un número inventado.
     */
    private void refreshFingerprint() {
        if (!org.csploit.android.helpers.ThreadHelper
                .isOnMainThread()) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    refreshFingerprint();
                }
            });
            return;
        }
        Target target = System.getCurrentTarget();
        writeServices();
        if (target == null)
            return;
        String host = target.getCommandLineRepresentation();
        if (mHeaderSubtitle != null)
            mHeaderSubtitle.setText(target.toString()
                    + " • " + host);
        if (mTargetIp != null)
            mTargetIp.setText(host);
        List<Port> ports = sortedPorts(target);
        if (mOnlineChip != null && !mRunning)
            mOnlineChip.setText(!ports.isEmpty()
                    || mReplyTtl > 0 ? "● En línea"
                    : "● Sin confirmar");

        int confidence = 0;
        String os = target.getDeviceOS();
        if (os != null && !os.trim().isEmpty()) {
            confidence += os.contains("Estimación") ? 12 : 25;
            if (mDeviceOS != null)
                mDeviceOS.setText(os);
            if (mOsSub != null)
                mOsSub.setText(os.contains("Estimación")
                        ? "Estimación por TTL" : "Detectado");
        } else {
            if (mDeviceOS != null)
                mDeviceOS.setText("No detectado");
            if (mOsSub != null)
                mOsSub.setText("Sin evidencia todavía");
        }
        String type = target.getDeviceType();
        if (type != null && !type.trim().isEmpty())
            confidence += 15;
        if (mDeviceType != null)
            mDeviceType.setText(type == null
                    || type.trim().isEmpty()
                    ? "Tipo no detectado" : type);

        byte[] mac = target.getEndpoint() == null ? null
                : target.getEndpoint().getHardware();
        String macText = target.getEndpoint() == null ? ""
                : target.getEndpoint().getHardwareAsString();
        String vendor = System.getMacVendor(mac);
        if (macText != null && !macText.isEmpty())
            confidence += 15;
        if (vendor != null && !vendor.isEmpty())
            confidence += 10;
        if (mVendor != null)
            mVendor.setText(vendor == null || vendor.isEmpty()
                    ? "No detectado" : vendor);
        if (mMac != null)
            mMac.setText(macText == null || macText.isEmpty()
                    ? "No detectada" : macText);
        if (mMacSub != null)
            mMacSub.setText(vendor == null ? "" : vendor);

        String arch = architectureOf(target);
        if (mArch != null)
            mArch.setText(arch == null
                    ? "No detectada" : arch);
        if (mArchSub != null)
            mArchSub.setText(arch == null
                    ? "Sin evidencia en banners/SO"
                    : "En SO/banner real");

        String hostname = target.hasAlias() ? target.getAlias()
                : target.getHostname();
        if (hostname != null && !hostname.trim().isEmpty()
                && !hostname.equals(host))
            confidence += 10;
        if (mHostname != null)
            mHostname.setText(hostname == null
                    || hostname.trim().isEmpty()
                    ? "No resuelto" : hostname);
        if (mHostnameSub != null)
            mHostnameSub.setText(hostname == null
                    || hostname.trim().isEmpty()
                    ? "Sin resolver" : "Resuelto");

        if (mReplyTtl > 0)
            confidence += 10;
        String ttlGuess = PingTraceroute.osGuessFromTtl(mReplyTtl);
        if (mTtl != null)
            mTtl.setText(mReplyTtl > 0
                    ? mReplyTtl + " / " + (ttlGuess == null
                    ? "SO desconocido" : ttlGuess)
                    : "No medido");
        if (mTtlSub != null)
            mTtlSub.setText(mReplyTtl > 0
                    ? "Estimación, no certeza"
                    : "Pulsa REINICIAR FINGERPRINT");
        if (mTtlValue != null)
            mTtlValue.setText(mReplyTtl > 0
                    ? String.valueOf(mReplyTtl) : "—");
        if (mPing != null)
            mPing.setText(mPingMs >= 0
                    ? String.format(Locale.ROOT, "%.1f ms",
                    mPingMs) : "—");
        if (mPortsCount != null)
            mPortsCount.setText(String.valueOf(ports.size()));

        int servicePoints = 0;
        ArrayList<Float> spark = new ArrayList<>();
        for (Port port : ports) {
            boolean banner = port.haveVersion();
            servicePoints += banner ? 5 : 2;
            spark.add(banner ? 2f : 1f);
        }
        confidence += Math.min(15, servicePoints);
        confidence = Math.min(100, confidence);
        if (mConfidence != null)
            mConfidence.setText(confidence + "%");
        if (mConfidenceRing != null)
            mConfidenceRing.setPercent(confidence);
        if (mConfidenceLabel != null)
            mConfidenceLabel.setText(
                    "Confianza " + confidence + "%");
        if (mSpark != null) {
            mSpark.setBars(false);
            mSpark.setValues(spark);
        }
    }

    private void updateView() {
        refreshFingerprint();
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
                        PingTraceroute.Hop reply =
                                new PingTraceroute()
                                        .pingReply(host, 2);
                        if (reply != null) {
                            replyTtl[0] = reply.ttl;
                            mReplyTtl = reply.ttl;
                            mPingMs = reply.rttMs;
                        }
                        refreshFingerprint();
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
            refreshFingerprint();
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
            refreshFingerprint();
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
        refreshFingerprint();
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

        mStartButton = findViewById(R.id.inspectToggleButton);
        mToggleIcon =
                (ImageView) findViewById(R.id.inspectToggleIcon);
        if (mToggleIcon != null)
            mToggleIcon.setColorFilter(0xFF031507);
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
        mHeaderSubtitle = (TextView) findViewById(
                R.id.inspectHeaderSubtitle);
        mTargetIp =
                (TextView) findViewById(R.id.inspectTargetIp);
        mOnlineChip =
                (TextView) findViewById(R.id.inspectOnlineChip);
        mConfidenceRing = (ConfidenceRingView) findViewById(
                R.id.inspectConfidenceRing);
        mConfidence =
                (TextView) findViewById(R.id.inspectConfidence);
        mConfidenceLabel = (TextView) findViewById(
                R.id.inspectConfidenceLabel);
        mOsSub = (TextView) findViewById(R.id.inspectOsSub);
        mVendor = (TextView) findViewById(R.id.inspectVendor);
        mArch = (TextView) findViewById(R.id.inspectArch);
        mArchSub = (TextView) findViewById(R.id.inspectArchSub);
        mMac = (TextView) findViewById(R.id.inspectMac);
        mMacSub = (TextView) findViewById(R.id.inspectMacSub);
        mHostname =
                (TextView) findViewById(R.id.inspectHostname);
        mHostnameSub = (TextView) findViewById(
                R.id.inspectHostnameSub);
        mTtl = (TextView) findViewById(R.id.inspectTtl);
        mTtlSub = (TextView) findViewById(R.id.inspectTtlSub);
        mServiceChips = (LinearLayout) findViewById(
                R.id.inspectServiceChips);
        mSeeAll = (TextView) findViewById(R.id.inspectSeeAll);
        mSpark = (NetworkSparkView) findViewById(
                R.id.inspectSpark);
        mPing = (TextView) findViewById(R.id.inspectPing);
        mPortsCount =
                (TextView) findViewById(R.id.inspectPortsCount);
        mTtlValue =
                (TextView) findViewById(R.id.inspectTtlValue);
        View root = findViewById(R.id.inspectRoot);
        if (root != null)
            BottomNav.setup(this, root, BottomNav.TOOLS, null);
        View back = findViewById(R.id.inspectBack);
        if (back != null)
            back.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    onBackPressed();
                }
            });
        View menu = findViewById(R.id.inspectMenu);
        if (menu != null)
            menu.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    openOptionsMenu();
                }
            });
        if (mSeeAll != null)
            mSeeAll.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    mShowAllServices = !mShowAllServices;
                    writeServices();
                }
            });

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
        refreshFingerprint();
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
            refreshFingerprint();
        }

        @Override
        public void onDeviceFound(final String device) {
            target.setDeviceType(device);
            if (mLog != null)
                mLog.log("Tipo de dispositivo: " + device);
            refreshFingerprint();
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
