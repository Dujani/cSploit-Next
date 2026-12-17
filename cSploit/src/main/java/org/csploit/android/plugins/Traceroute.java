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

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageButton;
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
import org.csploit.android.gui.LiveLog;
import org.csploit.android.gui.TraceLatencyView;
import org.csploit.android.gui.TraceRouteMapView;
import org.csploit.android.net.PingTraceroute;
import org.csploit.android.net.Target;
import org.csploit.android.tools.NMap;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Locale;

/**
 * Trazar ruta funcional en los dos modos:
 *
 * <ul>
 *   <li>Root/daemon con nmap: traceroute de nmap, como siempre.</li>
 *   <li>Sin root (o solo Shizuku): ICMP echo con TTL creciente
 *   vía el ping del sistema ({@link PingTraceroute}), que no
 *   necesita privilegios. Los saltos que filtran ICMP salen
 *   como «sin respuesta» con el motivo, no como pantalla vacía.
 *   El traceroute UDP/TCP con sockets crudos sí requiere root:
 *   se dice en pantalla, no se finge.</li>
 * </ul>
 *
 * Saltos en columnas Salto | Dirección | Tiempo, progreso por
 * salto y registro en vivo de cada respuesta.
 */
public class Traceroute extends Plugin {

    /** Fila Salto | Dirección | Tiempo. */
    static final class HopRow {
        final int hop;
        String address;
        String detail;
        final String time;
        final float rttMs;

        HopRow(int hop, String address, String detail, String time,
               float rttMs) {
            this.hop = hop;
            this.address = address;
            this.detail = detail;
            this.time = time;
            this.rttMs = rttMs;
        }
    }

    private ImageButton mTraceImageButton = null;
    private TextView mToggleLabel = null;
    private ProgressBar mTraceProgress = null;
    private TextView mStatus = null;
    private TextView mPercent = null;
    private TextView mEmpty = null;
    private LiveLog mLog = null;
    private volatile boolean mRunning = false;
    private volatile boolean mUserCancelled = false;
    private final ArrayList<HopRow> mHops = new ArrayList<>();
    private LinearLayout mRows = null;
    private TraceRouteMapView mMap = null;
    private TraceLatencyView mLatency = null;
    private TextView mLatencyAverage = null;
    private boolean mExpanded = false;
    private long mStartedAt = 0L;
    private Receiver mTraceReceiver = null;
    private volatile PingTraceroute mPingTrace = null;
    private boolean resolveNames = false;
    private boolean mHasRun = false;

    public Traceroute() {
        super(R.string.trace, R.string.trace_desc,
                new Target.Type[]{Target.Type.ENDPOINT,
                        Target.Type.REMOTE},
                R.layout.plugin_traceroute,
                R.drawable.ic_hex_traceroute);
        mTraceReceiver = new Receiver();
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
            return "nmap con root/daemon";
        if (PrivilegeProvider.isShizukuActive())
            return "ICMP con TTL vía ping del sistema, sin root "
                    + "(Shizuku no da sockets crudos y no hacen "
                    + "falta para esta traza)";
        return "ICMP con TTL vía ping del sistema, sin root";
    }

    private void setStatState(String text) {
        TextView state = (TextView) findViewById(
                R.id.traceStatState);
        if (state != null)
            state.setText(text);
    }

    private void setStatus(final String text) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (mStatus != null)
                    mStatus.setText(text);
                refreshEmpty();
            }
        });
    }

    private void refreshEmpty() {
        if (mEmpty == null)
            return;
        if (!mHops.isEmpty()) {
            mEmpty.setVisibility(View.GONE);
            return;
        }
        mEmpty.setVisibility(View.VISIBLE);
        mEmpty.setText(mRunning
                ? "Trazando… aún no ha respondido ningún salto."
                : "Sin saltos todavía. Pulsa INICIAR TRAZA; cada "
                + "salto aparecerá en vivo con su tiempo.");
    }

    private void showIdleStatus() {
        refreshDesignStats();
        Target target = System.getCurrentTarget();
        String host = target == null ? "?"
                : target.getCommandLineRepresentation();
        setStatus("Objetivo: " + host + "\nModo: " + modeLabel()
                + "\nMáximo " + PingTraceroute.MAX_HOPS
                + " saltos. Sin root, un salto que filtre ICMP "
                + "saldrá «sin respuesta»; el traceroute UDP/TCP "
                + "con sockets crudos requiere root/daemon.");
    }

    private void setStartedUi() {
        mRunning = true;
        mUserCancelled = false;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                mHops.clear();
                mExpanded = false;
                mStartedAt = android.os.SystemClock.elapsedRealtime();
                rebuildRows();
                refreshDesignStats();
                if (mTraceProgress != null) {
                    mTraceProgress.setVisibility(View.VISIBLE);
                    mTraceProgress.setProgress(0);
                }
                if (mPercent != null)
                    mPercent.setText("0/" + PingTraceroute.MAX_HOPS);
                if (mTraceImageButton != null)
                    mTraceImageButton.setImageDrawable(
                            ContextCompat.getDrawable(
                                    Traceroute.this,
                                    R.drawable.ic_hex_stop));
                if (mToggleLabel != null)
                    mToggleLabel.setText("DETENER");
                setStatState("● Trazando");
                refreshEmpty();
            }
        });
    }

    private void setStoppedState(final String finalStatus) {
        mRunning = false;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (mTraceProgress != null)
                    mTraceProgress.setVisibility(View.INVISIBLE);
                if (mTraceImageButton != null)
                    mTraceImageButton.setImageDrawable(
                            ContextCompat.getDrawable(
                                    Traceroute.this,
                                    R.drawable.ic_hex_play));
                if (mToggleLabel != null)
                    mToggleLabel.setText("INICIAR TRAZA");
                setStatState(mHops.isEmpty() ? "● Listo" : "● Resuelto");
                refreshDesignStats();
                if (finalStatus != null && mStatus != null)
                    mStatus.setText(finalStatus);
                refreshEmpty();
            }
        });
    }

    private float parseRttMs(String time) {
        if (time == null)
            return -1f;
        try {
            String value = time.trim().split(" ")[0].replace(',', '.');
            float parsed = Float.parseFloat(value);
            return time.contains(" s") && !time.contains(" ms")
                    ? parsed * 1000f : parsed;
        } catch (Exception ignored) {
            return -1f;
        }
    }

    private HopRow makeRow(int hop, String address, String time) {
        String shown = address == null ? "* * *" : address;
        String detail = "Host intermedio";
        if (shown.startsWith("*")) {
            int open = shown.indexOf('(');
            int close = shown.lastIndexOf(')');
            detail = open >= 0 && close > open
                    ? shown.substring(open + 1, close) : "sin respuesta";
            shown = "* * *";
        } else if (shown.contains(" [") && shown.endsWith("]")) {
            int open = shown.lastIndexOf(" [");
            detail = shown.substring(0, open);
            shown = shown.substring(open + 2, shown.length() - 1);
        } else {
            Target target = System.getCurrentTarget();
            if (target != null && shown.equals(
                    target.getCommandLineRepresentation()))
                detail = "Destino";
            else {
                try {
                    if (System.getNetwork() != null
                            && System.getNetwork().haveGateway()
                            && shown.equals(System.getNetwork()
                                    .getGatewayAddress().getHostAddress()))
                        detail = "Router principal";
                } catch (Exception ignored) {
                }
            }
        }
        return new HopRow(hop, shown, detail, time, parseRttMs(time));
    }

    private void addHop(final int hop, final String address,
                        final String time) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                final HopRow row = makeRow(hop, address, time);
                mHops.add(row);
                rebuildRows();
                refreshDesignStats();
                if (mTraceProgress != null)
                    mTraceProgress.setProgress(hop);
                if (mPercent != null)
                    mPercent.setText(hop + "/"
                            + PingTraceroute.MAX_HOPS);
                refreshEmpty();
                if (resolveNames && row.address != null
                        && row.address.matches("[0-9.]+")) {
                    final String ip = row.address;
                    new Thread(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                String name = InetAddress.getByName(ip)
                                        .getCanonicalHostName();
                                if (name != null && !name.equals(ip)) {
                                    runOnUiThread(new Runnable() {
                                        @Override
                                        public void run() {
                                            row.detail = name;
                                            rebuildRows();
                                        }
                                    });
                                }
                            } catch (Exception ignored) {
                                // Sin nombre inverso: queda la IP.
                            }
                        }
                    }, "trace-resolve").start();
                }
            }
        });
    }

    /** Filas diseño: 4 visibles y «N saltos más» expandible. */
    private void rebuildRows() {
        if (mRows == null)
            return;
        mRows.removeAllViews();
        int visible = mExpanded || mRunning ? mHops.size()
                : Math.min(4, mHops.size());
        LayoutInflater inflater = LayoutInflater.from(this);
        for (int i = 0; i < visible; i++) {
            HopRow item = mHops.get(i);
            View row = inflater.inflate(R.layout.item_hop_row, mRows, false);
            ((TextView) row.findViewById(R.id.hopNumber))
                    .setText(String.valueOf(item.hop));
            ((TextView) row.findViewById(R.id.hopAddress))
                    .setText(item.address);
            ((TextView) row.findViewById(R.id.hopDetail))
                    .setText(item.detail);
            ((TextView) row.findViewById(R.id.hopTime))
                    .setText(item.time);
            mRows.addView(row);
        }
        if (!mExpanded && !mRunning && mHops.size() > 4) {
            TextView more = new TextView(this);
            int hidden = mHops.size() - 4;
            more.setText("5–" + mHops.size() + "   •••   "
                    + hidden + " salto(s) más   ⌄");
            more.setTextColor(0xFFB9D8C0);
            more.setTextSize(14);
            more.setGravity(android.view.Gravity.CENTER_VERTICAL);
            more.setPadding(12, 14, 12, 14);
            more.setClickable(true);
            more.setFocusable(true);
            more.setOnClickListener(v -> {
                mExpanded = true;
                rebuildRows();
            });
            mRows.addView(more);
        }
    }

    private void refreshDesignStats() {
        TextView hops = (TextView) findViewById(R.id.traceStatHops);
        if (hops != null)
            hops.setText(String.valueOf(mHops.size()));
        TextView ttl = (TextView) findViewById(R.id.traceStatTtl);
        if (ttl != null)
            ttl.setText(mHops.isEmpty()
                    ? String.valueOf(PingTraceroute.MAX_HOPS)
                    : String.valueOf(mHops.get(mHops.size() - 1).hop));
        TextView protocol = (TextView) findViewById(
                R.id.traceStatProtocol);
        if (protocol != null)
            protocol.setText(daemonNmapAvailable() ? "nmap" : "ICMP");
        TextView total = (TextView) findViewById(R.id.traceStatTime);
        if (total != null) {
            if (mStartedAt == 0L || mHops.isEmpty()) {
                total.setText("—");
            } else {
                long elapsed = android.os.SystemClock.elapsedRealtime()
                        - mStartedAt;
                total.setText(elapsed < 1000L ? elapsed + " ms"
                        : String.format(Locale.ROOT, "%.1f s",
                                elapsed / 1000f));
            }
        }
        if (mMap != null)
            mMap.setHopCount(mHops.size());
        ArrayList<Float> values = new ArrayList<>();
        float sum = 0f;
        int counted = 0;
        for (HopRow row : mHops) {
            values.add(row.rttMs);
            if (row.rttMs >= 0) {
                sum += row.rttMs;
                counted++;
            }
        }
        if (mLatency != null)
            mLatency.setValues(values);
        if (mLatencyAverage != null)
            mLatencyAverage.setText(counted == 0 ? "Ø —"
                    : String.format(Locale.ROOT, "Ø %.1f ms",
                            sum / counted));
        updateTargetHeader();
    }

    private void updateTargetHeader() {
        Target target = System.getCurrentTarget();
        String host = target == null ? "Sin destino"
                : target.getCommandLineRepresentation();
        String local = "Local";
        try {
            if (System.getNetwork() != null
                    && System.getNetwork().getLocalAddress() != null)
                local = System.getNetwork().getLocalAddress()
                        .getHostAddress();
        } catch (Exception ignored) {
        }
        TextView subtitle = (TextView) findViewById(
                R.id.traceHeaderSubtitle);
        if (subtitle != null)
            subtitle.setText(local + " → " + host);
        TextView name = (TextView) findViewById(R.id.traceTargetName);
        if (name != null)
            name.setText(target == null ? "Sin destino"
                    : target.toString());
        TextView address = (TextView) findViewById(
                R.id.traceTargetAddress);
        if (address != null)
            address.setText(host);
        TextView detail = (TextView) findViewById(
                R.id.traceTargetDetail);
        if (detail != null)
            detail.setText("Destino · " + host + " · "
                    + (daemonNmapAvailable() ? "nmap" : "ICMP"));
    }

    private void exportResults() {
        if (mHops.isEmpty()) {
            String msg = "Nada que exportar todavía: ejecuta primero "
                    + "la traza.";
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            if (mLog != null)
                mLog.log(msg);
            return;
        }
        Target target = System.getCurrentTarget();
        StringBuilder sb = new StringBuilder();
        sb.append("cSploit · Trazar ruta\nObjetivo: ")
                .append(target == null ? "?"
                        : target.getCommandLineRepresentation())
                .append("\nModo: ").append(modeLabel())
                .append("\n\nSALTO\tIP / HOST\tTIEMPO\n");
        for (HopRow row : mHops)
            sb.append(row.hop).append('\t').append(row.address)
                    .append(" (").append(row.detail).append(")\t")
                    .append(row.time).append('\n');
        Intent share = new Intent(Intent.ACTION_SEND);
        share.setType("text/plain");
        share.putExtra(Intent.EXTRA_SUBJECT, "Trazar ruta cSploit");
        share.putExtra(Intent.EXTRA_TEXT, sb.toString());
        try {
            startActivity(Intent.createChooser(share,
                    "Exportar resultados"));
            if (mLog != null)
                mLog.log("Resultados exportados (" + mHops.size()
                        + " saltos).");
        } catch (ActivityNotFoundException e) {
            AppLog.error("Sin aplicación para exportar", e);
            Toast.makeText(this, "Sin aplicación para compartir el "
                    + "informe.", Toast.LENGTH_LONG).show();
        }
    }

    private void showTraceMenu() {
        String[] items = {
                "Resolver nombres: " + (resolveNames ? "activado"
                        : "desactivado"),
                "Exportar resultados",
                mRunning ? "Detener traza" : "Iniciar traza"};
        new androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Trazar ruta")
                .setItems(items, (dialog, which) -> {
                    if (which == 0) {
                        resolveNames = !resolveNames;
                        if (mLog != null)
                            mLog.log("Resolver nombres: "
                                    + (resolveNames ? "activado"
                                            : "desactivado") + ".");
                    } else if (which == 1) {
                        exportResults();
                    } else if (mRunning) {
                        stopTrace();
                    } else {
                        startTrace();
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void startTrace() {
        if (mRunning)
            return;
        final Target target = System.getCurrentTarget();
        if (target == null) {
            String msg = "No hay objetivo seleccionado: vuelve a "
                    + "Dispositivos y elige uno antes de trazar.";
            setStatus(msg);
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            return;
        }
        mHasRun = true;
        setStartedUi();
        if (mLog != null) {
            mLog.clear();
            mLog.log("Trazar ruta a "
                    + target.getCommandLineRepresentation()
                    + " · modo " + modeLabel());
        }
        AppLog.log("TRAZA", "Trazar ruta iniciado contra "
                + target.getCommandLineRepresentation()
                + " · modo " + modeLabel());

        if (daemonNmapAvailable()) {
            try {
                mProcess = System.getTools().nmap.trace(target,
                        resolveNames, mTraceReceiver);
                setStatus("Trazando ruta a "
                        + target.getCommandLineRepresentation()
                        + " con nmap (root/daemon)…");
                return;
            } catch (ChildManager.ChildNotStartedException e) {
                String msg = "El daemon no pudo iniciar nmap; se "
                        + "continúa con ICMP/TTL sin root.";
                AppLog.error("Trazar ruta: " + msg, e);
                if (mLog != null)
                    mLog.log(msg);
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            }
        }
        startPingTrace(target);
    }

    private void startPingTrace(final Target target) {
        final String host = target.getCommandLineRepresentation();
        final PingTraceroute trace = new PingTraceroute();
        mPingTrace = trace;
        setStatus("Trazando ruta a " + host + " sin root (ICMP "
                + "con TTL 1…" + PingTraceroute.MAX_HOPS
                + ")… Pulsa detener para cancelar.");
        new Thread(new Runnable() {
            @Override
            public void run() {
                PingTraceroute.Result result = trace.trace(host, 1,
                        new PingTraceroute.Listener() {
                            @Override
                            public void onHop(
                                    PingTraceroute.Hop hop) {
                                String address = hop.address != null
                                        ? hop.address
                                        : "* * * ("
                                        + (hop.note == null
                                        ? "sin respuesta"
                                        : hop.note) + ")";
                                String time = hop.rttMs >= 0
                                        ? String.format(Locale.ROOT,
                                        "%.1f ms", hop.rttMs)
                                        : "—";
                                addHop(hop.ttl, address, time);
                                if (mLog != null)
                                    mLog.log("Salto " + hop.ttl
                                            + ": " + address
                                            + " · " + time
                                            + (hop.reached
                                            ? " · destino alcanzado"
                                            : ""));
                                setStatus("Trazando ruta a " + host
                                        + ": salto " + hop.ttl + "/"
                                        + PingTraceroute.MAX_HOPS
                                        + (hop.reached
                                        ? " · destino alcanzado."
                                        : "…"));
                            }
                        });
                mPingTrace = null;
                String summary;
                if (result.error != null) {
                    summary = "No se pudo trazar la ruta a " + host
                            + ": " + result.error + ".";
                    AppLog.error("Trazar ruta: " + summary);
                } else if (result.cancelled || mUserCancelled) {
                    summary = "Traza cancelada en el salto "
                            + result.hops + " hacia " + host + ".";
                    AppLog.log("TRAZA", summary);
                } else if (result.reached) {
                    summary = "Ruta completa a " + host + ": "
                            + result.hops + " salto(s), destino "
                            + "alcanzado.";
                    AppLog.result(summary);
                } else {
                    summary = "Traza terminada sin alcanzar " + host
                            + " en " + result.hops + " saltos. Los "
                            + "saltos «sin respuesta» filtran ICMP "
                            + "(habitual sin root); no significa "
                            + "que el destino esté caído.";
                    AppLog.result(summary);
                }
                if (mLog != null)
                    mLog.log(summary);
                setStoppedState(summary);
            }
        }, "ping-traceroute").start();
    }

    private void stopTrace() {
        mUserCancelled = true;
        PingTraceroute trace = mPingTrace;
        if (trace != null)
            trace.cancel();
        if (mProcess != null) {
            mProcess.kill();
            mProcess = null;
        }
        if (mLog != null)
            mLog.log("Detención pedida por el usuario…");
        if (trace == null)
            setStoppedState("Traza detenida. Los saltos ya "
                    + "recibidos quedan en la lista.");
        else
            setStatus("Deteniendo la traza…");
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

        mTraceImageButton =
                (ImageButton) findViewById(R.id.traceToggleButton);
        mToggleLabel = (TextView) findViewById(R.id.traceToggleLabel);
        mTraceProgress =
                (ProgressBar) findViewById(R.id.traceActivity);
        mStatus = (TextView) findViewById(R.id.traceStatus);
        mPercent = (TextView) findViewById(R.id.tracePercent);
        mEmpty = (TextView) findViewById(R.id.traceEmpty);
        mRows = (LinearLayout) findViewById(R.id.traceRows);
        mMap = (TraceRouteMapView) findViewById(R.id.traceMap);
        mLatency = (TraceLatencyView) findViewById(R.id.traceLatency);
        mLatencyAverage = (TextView) findViewById(
                R.id.traceLatencyAverage);
        mLog = new LiveLog(this);
        BottomNav.setup(this, findViewById(R.id.traceRoot),
                BottomNav.TOOLS, null);
        findViewById(R.id.traceBack).setOnClickListener(v -> onBackPressed());
        findViewById(R.id.traceMenu).setOnClickListener(v -> showTraceMenu());
        findViewById(R.id.traceExport).setOnClickListener(
                v -> exportResults());

        refreshDesignStats();
        View toggleContainer = findViewById(
                R.id.traceToggleContainer);
        if (toggleContainer != null)
            toggleContainer.setOnClickListener(
                    new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            if (mRunning)
                                stopTrace();
                            else
                                startTrace();
                        }
                    });

        mTraceImageButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (mRunning)
                    stopTrace();
                else
                    startTrace();
            }
        });

        rebuildRows();
        showIdleStatus();
        refreshEmpty();
        if (mLog != null)
            mLog.log("Listo. Modo: " + modeLabel() + ".");
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!mRunning && !mHasRun)
            showIdleStatus();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        MenuInflater inflater = getMenuInflater();
        inflater.inflate(R.menu.traceroute, menu);
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onPrepareOptionsMenu(Menu menu) {
        MenuItem item = menu.findItem(R.id.resolve_names);
        if (item != null)
            item.setChecked(resolveNames);
        return super.onPrepareOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        switch (item.getItemId()) {
            case R.id.resolve_names:
                resolveNames = !item.isChecked();
                item.setChecked(resolveNames);
                if (mLog != null)
                    mLog.log("Resolver nombres: "
                            + (resolveNames ? "activado"
                            : "desactivado") + ".");
                return true;
            default:
                return super.onOptionsItemSelected(item);
        }
    }

    @Override
    protected void onDestroy() {
        PingTraceroute trace = mPingTrace;
        if (trace != null)
            trace.cancel();
        if (mProcess != null) {
            mProcess.kill();
            mProcess = null;
        }
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (mRunning)
            stopTrace();
        super.onBackPressed();
        overridePendingTransition(R.anim.fadeout, R.anim.fadein);
    }

    /** Receptor del traceroute nmap del daemon (modo root). */
    private class Receiver extends NMap.TraceReceiver {
        @Override
        public void onStart(String commandLine) {
            super.onStart(commandLine);
            if (mLog != null)
                mLog.log("nmap en marcha (root/daemon): los "
                        + "saltos aparecerán en vivo.");
        }

        @Override
        public void onEnd(final int exitCode) {
            super.onEnd(exitCode);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    mProcess = null;
                    if (mUserCancelled) {
                        setStoppedState("Traza nmap detenida. Los "
                                + "saltos ya recibidos quedan en "
                                + "la lista.");
                        return;
                    }
                    if (exitCode == 0) {
                        String summary = "Ruta trazada con nmap: "
                                + mHops.size() + " salto(s).";
                        AppLog.result(summary);
                        if (mLog != null)
                            mLog.log(summary);
                        setStoppedState(summary);
                    } else {
                        String msg = "nmap terminó con código "
                                + exitCode + "; se reintenta sin "
                                + "root con ICMP/TTL.";
                        AppLog.error("Trazar ruta: " + msg);
                        if (mLog != null)
                            mLog.log(msg);
                        Target target = System.getCurrentTarget();
                        if (target != null)
                            startPingTrace(target);
                        else
                            setStoppedState(msg);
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
                        setStoppedState("Traza nmap detenida.");
                        return;
                    }
                    String msg = "El proceso nmap murió por la "
                            + "señal " + signal + "; se reintenta "
                            + "sin root con ICMP/TTL.";
                    AppLog.error("Trazar ruta: " + msg);
                    if (mLog != null)
                        mLog.log(msg);
                    Target target = System.getCurrentTarget();
                    if (target != null)
                        startPingTrace(target);
                    else
                        setStoppedState(msg);
                }
            });
        }

        private String formatTime(long usec) {
            if (usec <= 0)
                return "—";
            double ms = usec / 1000.0;
            if (ms >= 1000)
                return String.format(Locale.ROOT, "%.2f s",
                        ms / 1000.0);
            return String.format(Locale.ROOT, "%.1f ms", ms);
        }

        @Override
        public void onHop(final int hop, final long usec,
                          final String address, final String name) {
            String addr = name != null && !name.isEmpty()
                    ? name + " [" + address + "]" : address;
            if (usec <= 0)
                addr = addr + getString(R.string.untraced_hops);
            addHop(hop, addr, formatTime(usec));
            if (mLog != null)
                mLog.log("Salto " + hop + ": " + addr + " · "
                        + formatTime(usec));
        }
    }
}
