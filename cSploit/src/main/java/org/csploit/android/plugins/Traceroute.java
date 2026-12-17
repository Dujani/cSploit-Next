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
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.ImageButton;
import android.widget.ListView;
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
        final String time;

        HopRow(int hop, String address, String time) {
            this.hop = hop;
            this.address = address;
            this.time = time;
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
    private ArrayAdapter<HopRow> mListAdapter = null;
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
                : "Sin saltos todavía. Pulsa INICIAR TRAZADO; cada "
                + "salto aparecerá en vivo con su tiempo.");
    }

    private void showIdleStatus() {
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
                if (mListAdapter != null)
                    mListAdapter.notifyDataSetChanged();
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
                setStatState("● En curso");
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
                    mToggleLabel.setText("INICIAR TRAZADO");
                setStatState("● Listo");
                if (finalStatus != null && mStatus != null)
                    mStatus.setText(finalStatus);
                refreshEmpty();
            }
        });
    }

    private void addHop(final int hop, final String address,
                        final String time) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                final HopRow row = new HopRow(hop, address, time);
                mHops.add(row);
                if (mListAdapter != null)
                    mListAdapter.notifyDataSetChanged();
                if (mTraceProgress != null)
                    mTraceProgress.setProgress(hop);
                if (mPercent != null)
                    mPercent.setText(hop + "/"
                            + PingTraceroute.MAX_HOPS);
                refreshEmpty();
                if (resolveNames && address != null
                        && address.matches("[0-9.]+")) {
                    new Thread(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                String name = InetAddress
                                        .getByName(address)
                                        .getCanonicalHostName();
                                if (name != null
                                        && !name.equals(address)) {
                                    runOnUiThread(new Runnable() {
                                        @Override
                                        public void run() {
                                            row.address = name
                                                    + " [" + address
                                                    + "]";
                                            if (mListAdapter != null)
                                                mListAdapter
                                                        .notifyDataSetChanged();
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
        mLog = new LiveLog(this);

        // Estadísticas reales del diseño: saltos máximos y
        // protocolo según el modo que se va a usar de verdad.
        TextView statHops = (TextView) findViewById(
                R.id.traceStatHops);
        if (statHops != null)
            statHops.setText(String.valueOf(
                    PingTraceroute.MAX_HOPS));
        TextView statProtocol = (TextView) findViewById(
                R.id.traceStatProtocol);
        if (statProtocol != null)
            statProtocol.setText(daemonNmapAvailable()
                    ? "nmap" : "ICMP");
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

        ListView traceList =
                (ListView) findViewById(R.id.traceListView);
        mListAdapter = new HopAdapter();
        traceList.setAdapter(mListAdapter);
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

    /** Adaptador de filas Salto | Dirección | Tiempo. */
    private class HopAdapter extends ArrayAdapter<HopRow> {
        HopAdapter() {
            super(Traceroute.this, R.layout.item_hop_row, mHops);
        }

        @Override
        public View getView(int position, View convertView,
                            ViewGroup parent) {
            View row = convertView;
            if (row == null)
                row = LayoutInflater.from(getContext()).inflate(
                        R.layout.item_hop_row, parent, false);
            HopRow item = getItem(position);
            TextView number =
                    (TextView) row.findViewById(R.id.hopNumber);
            TextView address =
                    (TextView) row.findViewById(R.id.hopAddress);
            TextView time =
                    (TextView) row.findViewById(R.id.hopTime);
            if (item != null) {
                number.setText(String.valueOf(item.hop));
                address.setText(item.address);
                time.setText(item.time);
            }
            return row;
        }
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
