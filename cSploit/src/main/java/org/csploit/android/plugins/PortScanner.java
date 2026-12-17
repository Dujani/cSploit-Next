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
import android.net.Uri;
import android.os.Bundle;
import android.view.Menu;
import android.view.MenuInflater;
import android.view.LayoutInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.core.content.ContextCompat;

import org.csploit.android.R;
import org.csploit.android.core.ActivityLog;
import org.csploit.android.core.AppLog;
import org.csploit.android.core.ChildManager;
import org.csploit.android.core.Logger;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.gui.dialogs.ConfirmDialog;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.gui.dialogs.InputDialog;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.KnownServices;
import org.csploit.android.net.ServiceProbe;
import org.csploit.android.net.Network;
import org.csploit.android.net.Target;
import org.csploit.android.net.TcpConnectScanner;
import org.csploit.android.tools.NMap;

import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Escáner de puertos que funciona en los tres modos:
 *
 * <ul>
 *   <li>Root/daemon activo y handler nmap disponible: nmap SYN
 *   del core, como siempre (con parámetros personalizados si el
 *   usuario los activó).</li>
 *   <li>Normal o solo Shizuku: escaneo TCP connect propio
 *   ({@link TcpConnectScanner}) sobre los puertos comunes o los
 *   elegidos, con progreso real y cancelación. Shizuku (shell)
 *   no da red cruda ni su lista blanca permite lanzar nmap, así
 *   que no se finge un SYN: se dice en pantalla y se escanea en
 *   connect, que no necesita privilegios.</li>
 *   <li>Si el daemon falla al arrancar nmap («cannot start
 *   commands»), no queda pantalla vacía ni error en inglés: se
 *   registra en español en el registro de actividad y se cae al
 *   TCP connect propio.</li>
 * </ul>
 *
 * La pantalla nunca está vacía: estado con objetivo, modo y
 * puertos a probar desde que se abre, progreso determinado y
 * texto de «sin resultados todavía» hasta que haya puertos.
 */
public class PortScanner extends Plugin {
  /** Tarjeta de Herramientas: arrancar al abrir. */
  public static final String EXTRA_AUTO_START_SCAN =
          "PortScanner.EXTRA_AUTO_START_SCAN";
  /**
   * «Descubrir servicios» de Herramientas: lista cerrada de puertos
   * TCP a escanear (SMB, HTTP, FTP, DNS) en vez de los comunes.
   * Se valida puerto a puerto antes de usarla; nunca se pasa
   * texto libre a nmap por esta vía.
   */
  public static final String EXTRA_PRESET_PORTS =
          "PortScanner.EXTRA_PRESET_PORTS";

  private static final int CONNECT_TIMEOUT_MS = 900;
  private static final int CONNECT_PARALLELISM = 100;

  private TextView mTextDoc = null;
  private EditText mTextParameters = null;
  private TextView mStatus = null;
  private TextView mPercent = null;
  private TextView mToggleLabel = null;
  private LiveLog mLog = null;
  private TextView mEmpty = null;
  private View mScanImageButton = null;
  private View mPauseButton = null;
  private TextView mTargetName = null;
  private TextView mTargetIp = null;
  private TextView mMode = null;
  private TextView mRange = null;
  private TextView mTime = null;
  private TextView mThreads = null;
  private TextView mSummary = null;
  private TextView mLastResult = null;
  private long mScanStartedAt = 0;
  private ProgressBar mScanProgress = null;
  private volatile boolean mRunning = false;
  private final ArrayList<PortRow> mPortList = new ArrayList<>();
  private ArrayAdapter<PortRow> mListAdapter = null;
  private int mLastMilestone = 0;

  /** Fila Puerto | Servicio | Estado | Detalle (diseño 03). */
  static final class PortRow {
    final int port;
    final String protocol;
    String service;
    String banner;
    String state;

    PortRow(int port, String protocol, String service,
            String banner) {
      this(port, protocol, service, banner, "ABIERTO");
    }

    PortRow(int port, String protocol, String service,
            String banner, String state) {
      this.port = port;
      this.protocol = protocol;
      this.service = service;
      this.banner = banner;
      this.state = state;
    }
  }
  private Receiver mScanReceiver = null;
  private String mCustomPorts = null;
  private Menu mMenu = null;
  private static final String CUSTOM_PARAMETERS = "PortScanner.Prefs.CustomParameters";
  private static final String CUSTOM_PARAMETERS_TEXT = "PortScanner.Prefs.CustomParameters.Text";
  private SharedPreferences mPreferences = null;
  private final Map<Integer, String> urlFormats = new HashMap<>();
  private boolean mShowCustomParameters = false;
  private boolean mPresetPortsApplied = false;
  private volatile TcpConnectScanner mConnectScanner = null;
  private volatile boolean mUserCancelled = false;
  private boolean mHasRun = false;

  public PortScanner() {
    super(R.string.port_scanner, R.string.port_scanner_desc,
            new Target.Type[]{Target.Type.ENDPOINT, Target.Type.REMOTE},
            R.layout.plugin_portscanner, R.drawable.ic_hex_port_scanner);
    urlFormats.put(80, "http://%s/");
    urlFormats.put(443, "https://%s/");
    urlFormats.put(21, "ftp://%s");
    urlFormats.put(22, "ssh://%s");
    urlFormats.put(23, "telnet://%s/");
    urlFormats.put(0, "telnet://%s:%d/"); ///< default
  }

  // ----------------------------------------------------------------
  // Modo y textos de estado (siempre en español, nunca vacío)
  // ----------------------------------------------------------------

  /** true si el daemon root puede lanzar nmap ahora mismo. */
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
      return "nmap SYN con root/daemon";
    if (PrivilegeProvider.isShizukuActive())
      return "TCP connect propio (Shizuku activo, pero sin red "
              + "cruda ni permiso para lanzar nmap: no hace falta "
              + "para este escaneo)";
    return "TCP connect propio, sin root";
  }

  private List<Integer> portsToScan() {
    if (mCustomPorts != null) {
      try {
        return TcpConnectScanner.parsePorts(mCustomPorts);
      } catch (IllegalArgumentException e) {
        // Ya validado al elegirlos; si algo cambió, comunes.
        Logger.warning("puertos personalizados inválidos: "
                + e.getMessage());
      }
    }
    if (mShowCustomParameters && mTextParameters != null) {
      // Sin daemon solo se aplica la lista -p de los parámetros
      // personalizados; el resto de banderas de nmap se ignora
      // y se avisa en el estado al arrancar.
      List<Integer> fromParams = portsFromCustomParameters(
              mTextParameters.getText().toString());
      if (fromParams != null)
        return fromParams;
    }
    return TcpConnectScanner.topPorts();
  }

  /** Extrae «-p 80,443» / «-p80,443» validado, o null. */
  static List<Integer> portsFromCustomParameters(String params) {
    if (params == null)
      return null;
    String[] tokens = params.trim().split("\\s+");
    for (int i = 0; i < tokens.length; i++) {
      String list = null;
      if ("-p".equals(tokens[i]) && i + 1 < tokens.length)
        list = tokens[i + 1];
      else if (tokens[i].startsWith("-p") && tokens[i].length() > 2)
        list = tokens[i].substring(2);
      if (list != null) {
        try {
          return TcpConnectScanner.parsePorts(list);
        } catch (IllegalArgumentException e) {
          return null;
        }
      }
    }
    return null;
  }

  private void setStatus(final String text) {
    runOnUiThread(new Runnable() {
      @Override
      public void run() {
        if (mStatus != null)
          mStatus.setText(text);
        refreshEmptyText();
      }
    });
  }

  private void refreshEmptyText() {
    if (mEmpty == null)
      return;
    if (!mPortList.isEmpty()) {
      mEmpty.setVisibility(View.GONE);
      return;
    }
    mEmpty.setVisibility(View.VISIBLE);
    mEmpty.setText(mRunning
            ? "Escaneando… aún no se ha confirmado ningún puerto "
            + "abierto."
            : "Sin puertos abiertos confirmados todavía. Pulsa "
            + "el botón de inicio para escanear; puedes elegir "
            + "puertos concretos en el menú.");
  }

  private int plannedPortCount() {
    return daemonNmapAvailable() && mCustomPorts == null
            && !mShowCustomParameters
            ? 1000 : portsToScan().size();
  }

  private String rangeLabel() {
    if (mPresetPortsApplied)
      return "Servicios (" + portsToScan().size() + " puertos)";
    if (mCustomPorts != null)
      return "TCP " + mCustomPorts;
    if (daemonNmapAvailable() && !mShowCustomParameters)
      return "TCP 1-1000 (nmap)";
    return "TCP comunes (" + portsToScan().size() + ")";
  }

  /** Rellena tarjeta objetivo, Rango/Tiempo/Hilos y resumen. */
  private void refreshHeader() {
    runOnUiThread(new Runnable() {
      @Override
      public void run() {
        Target target = System.getCurrentTarget();
        String host = target == null ? "Sin objetivo"
                : target.getCommandLineRepresentation();
        String name = target == null ? "Sin objetivo"
                : target.toString();
        if (mTargetName != null)
          mTargetName.setText(mPresetPortsApplied
                  ? "Descubrir servicios" : name);
        if (mTargetIp != null)
          mTargetIp.setText(host);
        if (mMode != null)
          mMode.setText("Modo: " + modeLabel());
        if (mRange != null)
          mRange.setText(rangeLabel());
        if (mThreads != null)
          mThreads.setText(String.valueOf(CONNECT_PARALLELISM));
        if (mTime != null && !mRunning) {
          int count = plannedPortCount();
          long estimateSec = Math.max(1, (long) Math.ceil(
                  count / (double) CONNECT_PARALLELISM
                          * CONNECT_TIMEOUT_MS / 1000.0) + 1);
          mTime.setText("~" + estimateSec + " s");
        }
        refreshSummary();
        refreshLastResult();
      }
    });
  }

  private void refreshSummary() {
    if (mSummary == null)
      return;
    int open = 0, closed = 0, filtered = 0;
    for (PortRow row : mPortList) {
      if ("ABIERTO".equals(row.state)) open++;
      else if ("CERRADO".equals(row.state)) closed++;
      else if ("FILTRADO".equals(row.state)) filtered++;
    }
    mSummary.setText("● " + open + " abiertos    ● " + closed
            + " cerrados    ● " + filtered + " filtrados");
  }

  private void refreshLastResult() {
    if (mLastResult == null || mPreferences == null)
      return;
    long when = mPreferences.getLong(
            "PortScanner.Prefs.LastScanAt", 0);
    String detail = mPreferences.getString(
            "PortScanner.Prefs.LastScanDetail", null);
    if (when <= 0 || detail == null) {
      mLastResult.setText("Sin escaneos completados todavía "
              + "en esta pantalla.");
      return;
    }
    long minutes = Math.max(0,
            (java.lang.System.currentTimeMillis() - when) / 60000);
    String ago = minutes < 1 ? "ahora mismo"
            : minutes < 60 ? "hace " + minutes + " min"
            : "hace " + (minutes / 60) + " h";
    mLastResult.setText("Escaneo completado " + ago + " · "
            + detail);
  }

  private void showIdleStatus() {
    refreshHeader();
    setStatus("Listo para escanear");
    runOnUiThread(new Runnable() {
      @Override
      public void run() {
        if (mPercent != null)
          mPercent.setText("Puertos: 0 / " + plannedPortCount());
        if (mScanProgress != null)
          mScanProgress.setProgress(0);
      }
    });
  }

  // ----------------------------------------------------------------
  // Arranque / parada
  // ----------------------------------------------------------------

  private void setStoppedState(final String finalStatus) {
    mRunning = false;
    runOnUiThread(new Runnable() {
      @Override
      public void run() {
        if (mPauseButton != null)
          mPauseButton.setVisibility(View.INVISIBLE);
        if (mToggleLabel != null)
          mToggleLabel.setText(mPresetPortsApplied
                  ? "DESCUBRIR SERVICIOS" : "INICIAR ESCANEO");
        refreshSummary();
        refreshLastResult();
        if (finalStatus != null && mStatus != null)
          mStatus.setText(finalStatus);
        refreshEmptyText();
      }
    });
  }

  private void setStartedUi() {
    mRunning = true;
    mUserCancelled = false;
    runOnUiThread(new Runnable() {
      @Override
      public void run() {
        if (mScanProgress != null)
          mScanProgress.setProgress(0);
        if (mPauseButton != null)
          mPauseButton.setVisibility(View.VISIBLE);
        if (mPercent != null)
          mPercent.setText("Puertos: 0 / " + plannedPortCount());
        if (mToggleLabel != null)
          mToggleLabel.setText("DETENER ESCANEO");
        refreshEmptyText();
      }
    });
  }

  private void startScan() {
    if (mRunning)
      return;
    Target target = System.getCurrentTarget();
    if (target == null) {
      String msg = "No hay objetivo seleccionado: vuelve a "
              + "Dispositivos y elige uno antes de escanear.";
      AppLog.error("Escaneo de puertos sin objetivo");
      setStatus(msg);
      Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
      return;
    }
    mHasRun = true;
    mLastMilestone = 0;
    if (mLog != null) {
      mLog.clear();
      mLog.log((mPresetPortsApplied ? "Descubrir servicios"
              : "Escaneo de puertos") + " contra "
              + target.getCommandLineRepresentation()
              + " · modo " + modeLabel());
    }
    mPortList.clear();
    if (mListAdapter != null)
      mListAdapter.notifyDataSetChanged();
    mScanStartedAt = java.lang.System.currentTimeMillis();
    refreshHeader();
    saveCustomParameters();
    setStartedUi();
    AppLog.log("ESCANEO", "Escaneo de puertos iniciado contra "
            + target.getCommandLineRepresentation()
            + " · modo " + modeLabel());

    if (daemonNmapAvailable()) {
      try {
        if (mShowCustomParameters) {
          mProcess = System.getTools().nmap.customScan(target,
                  mScanReceiver,
                  mTextParameters.getText().toString());
        } else {
          mProcess = System.getTools().nmap.synScan(target,
                  mScanReceiver, mCustomPorts);
        }
        setStatus("Escaneando… (nmap SYN, root/daemon)");
        return;
      } catch (ChildManager.ChildNotStartedException e) {
        // Antes esto era «cannot start commands» y pantalla
        // vacía. Ahora: motivo en español en el registro y
        // caída al TCP connect propio, que no necesita daemon.
        String msg = "El daemon no pudo iniciar nmap; se continúa "
                + "con escaneo TCP connect propio, sin root.";
        if (mLog != null)
          mLog.log(msg);
        AppLog.error("Escaneo de puertos: " + msg, e);
        Logger.error(msg + " (" + e.getMessage() + ")");
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
      }
    }
    startConnectScan(target);
  }

  private void startConnectScan(final Target target) {
    final List<Integer> ports = portsToScan();
    final String host = target.getCommandLineRepresentation();
    final boolean customIgnored = mShowCustomParameters
            && mTextParameters != null
            && !mTextParameters.getText().toString().trim().isEmpty()
            && portsFromCustomParameters(
            mTextParameters.getText().toString()) == null;
    final TcpConnectScanner scanner = new TcpConnectScanner();
    mConnectScanner = scanner;
    setStatus("Escaneando… 0%");
    if (customIgnored && mLog != null)
      mLog.log("Los parámetros personalizados de nmap no se "
              + "aplican sin root/daemon; se usan los puertos "
              + "comunes.");
    new Thread(new Runnable() {
      @Override
      public void run() {
        try {
          TcpConnectScanner.Result result = scanner.scan(host,
                  ports, CONNECT_TIMEOUT_MS, CONNECT_PARALLELISM,
                  new TcpConnectScanner.Listener() {
                    @Override
                    public void onOpen(final int port) {
                      target.addOpenPort(port, Network.Protocol.TCP);
                      runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                          addPortEntry(port, "tcp");
                        }
                      });
                    }

                    @Override
                    public void onResult(final int port,
                                         final TcpConnectScanner.State state) {
                      runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                          addPortResult(port, state);
                        }
                      });
                    }

                    @Override
                    public void onProgress(final int done,
                                           final int total,
                                           final int openCount) {
                      runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                          if (mScanProgress != null && total > 0)
                            mScanProgress.setProgress(
                                    done * 100 / total);
                          if (mPercent != null && total > 0)
                            mPercent.setText("Puertos: " + done
                                    + " / " + total);
                          if (mTime != null) {
                            long elapsed = Math.max(0,
                                    (java.lang.System.currentTimeMillis()
                                    - mScanStartedAt) / 1000);
                            mTime.setText(elapsed + " s");
                          }
                          int milestone = total == 0 ? 0
                                  : (done * 100 / total) / 25 * 25;
                          if (milestone > mLastMilestone
                                  && milestone < 100) {
                            mLastMilestone = milestone;
                            if (mLog != null)
                              mLog.log("Progreso " + milestone
                                      + "%: " + done + "/" + total
                                      + " puertos, " + openCount
                                      + " abierto(s).");
                          }
                          if (mStatus != null && mRunning
                                  && total > 0)
                            mStatus.setText("Escaneando… "
                                    + (done * 100 / total) + "%");
                        }
                      });
                    }
                  });
          finishConnectScan(target, host, result);
        } catch (UnknownHostException e) {
          String msg = "No se pudo resolver el objetivo «" + host
                  + "»: comprueba la dirección y la conexión. "
                  + "No se ha escaneado nada.";
          AppLog.error("Escaneo de puertos: " + msg, e);
          if (mLog != null)
            mLog.log("Error: " + msg);
          ActivityLog.record(ActivityLog.Type.SCAN,
                  DeviceState.keyOf(target), 0);
          setStoppedState(msg);
        } catch (Exception e) {
          String msg = "El escaneo TCP connect falló: "
                  + (e.getMessage() == null
                  ? e.getClass().getSimpleName() : e.getMessage())
                  + ". Los puertos ya confirmados quedan en la "
                  + "lista.";
          AppLog.error("Escaneo de puertos: " + msg, e);
          setStoppedState(msg);
        } finally {
          mConnectScanner = null;
        }
      }
    }, "tcp-connect-scan").start();
  }

  private void finishConnectScan(Target target, String host,
                                 TcpConnectScanner.Result result) {
    String summary;
    if (result.cancelled || mUserCancelled) {
      summary = "Escaneo cancelado tras probar " + result.probed
              + "/" + result.total + " puertos en " + host + ": "
              + result.openPorts.size() + " abierto(s) confirmado(s) "
              + "antes de cancelar.";
      AppLog.log("ESCANEO", summary);
    } else {
      DeviceState.markPortScanCompleted(target);
      ActivityLog.record(ActivityLog.Type.SCAN,
              DeviceState.keyOf(target), result.openPorts.size());
      summary = "Escaneo TCP connect terminado en " + host + ": "
              + result.openPorts.size() + " puerto(s) abierto(s) de "
              + result.total + " probados (" + result.closed
              + " cerrado(s), " + result.noResponse
              + " sin respuesta/filtrado(s)"
              + (result.errors > 0
              ? ", " + result.errors + " error(es)" : "")
              + "). Sin root no se detectan UDP ni el sistema "
              + "operativo; para eso hace falta nmap con "
              + "root/daemon.";
      AppLog.result(summary);
    }
    if (mLog != null)
      mLog.log(summary);
    if (!result.cancelled && mPreferences != null) {
      mPreferences.edit()
              .putLong("PortScanner.Prefs.LastScanAt",
                      java.lang.System.currentTimeMillis())
              .putString("PortScanner.Prefs.LastScanDetail",
                      host + ": " + result.openPorts.size()
                              + " abierto(s), " + result.closed
                              + " cerrado(s), "
                              + result.noResponse
                              + " filtrado(s) de " + result.total
                              + " puertos")
              .apply();
    }
    final String finalStatus = result.cancelled
            ? "Escaneo cancelado"
            : "Escaneo completado · "
            + result.openPorts.size() + " abierto(s)";
    runOnUiThread(new Runnable() {
      @Override
      public void run() {
        if (mPercent != null)
          mPercent.setText("Puertos: " + result.probed
                  + " / " + result.total);
        if (mScanProgress != null && !result.cancelled)
          mScanProgress.setProgress(100);
      }
    });
    setStoppedState(finalStatus);
  }

  private void stopScan() {
    mUserCancelled = true;
    TcpConnectScanner scanner = mConnectScanner;
    if (scanner != null)
      scanner.cancel();
    if (mProcess != null) {
      mProcess.kill();
      mProcess = null;
    }
    saveCustomParameters();
    if (mLog != null)
      mLog.log("Detención pedida por el usuario…");
    AppLog.log("ESCANEO", "Escaneo de puertos detenido por el usuario");
    // El hilo del connect / el receptor de nmap pondrán el
    // resumen final; si no hay ninguno en marcha, estado claro ya.
    if (scanner == null)
      setStoppedState("Escaneo detenido. Los puertos ya "
              + "confirmados quedan en la lista.");
    else
      setStatus("Deteniendo el escaneo…");
  }

  // ----------------------------------------------------------------
  // Lista de resultados
  // ----------------------------------------------------------------

  /**
   * Nombre de servicio para la columna Servicio: banner real
   * primero, nombre conocido del puerto (FTP/HTTP/SSH…) después,
   * base de protocolos del core y, si nada, «Desconocido».
   */
  private String serviceName(int port, String banner) {
    String identified = KnownServices.identifyBanner(banner);
    if (identified != null)
      return identified;
    String known = KnownServices.nameForPort(port);
    if (known != null)
      return known;
    String resolved = System.getProtocolByPort(port);
    return resolved != null && !resolved.trim().isEmpty()
            ? resolved.trim().toUpperCase(java.util.Locale.ROOT)
            : "Desconocido";
  }

  /** Clave de servicio estilo nmap para Inspector/Vulnerabilidades. */
  private String serviceKey(int port, String banner) {
    String identified = KnownServices.identifyBanner(banner);
    if (identified != null)
      return identified.toLowerCase(java.util.Locale.ROOT);
    switch (port) {
      case 139: return "netbios-ssn";
      case 445: return "microsoft-ds";
      case 3389: return "ms-wbt-server";
      case 5432: return "postgresql";
      case 1433: return "ms-sql-s";
      case 5900: return "vnc";
      case 8080: case 8000: case 8008: case 8081: case 8888:
        return "http-proxy";
      case 8443: return "https-alt";
      default:
        String known = KnownServices.nameForPort(port);
        return known == null ? ""
                : known.toLowerCase(java.util.Locale.ROOT)
                        .split("/")[0].split(" ")[0];
    }
  }

  private void addPortEntry(final int port, String protocol) {
    final String proto = protocol == null ? "tcp"
            : protocol.toLowerCase(java.util.Locale.ROOT);
    PortRow existing = null;
    for (PortRow row : mPortList) {
      if (row.port == port && row.protocol.equals(proto)) {
        existing = row;
        break;
      }
    }
    if (existing == null) {
      final PortRow row = new PortRow(port, proto,
              serviceName(port, null), null);
      mPortList.add(row);
      Collections.sort(mPortList,
              new java.util.Comparator<PortRow>() {
                @Override
                public int compare(PortRow a, PortRow b) {
                  return Integer.compare(a.port, b.port);
                }
              });
      if (mListAdapter != null)
        mListAdapter.notifyDataSetChanged();
      if (mLog != null)
        mLog.log("Puerto abierto: " + port + "/" + proto
                + " · Abierto · " + row.service);
      // El servicio queda registrado en el objetivo para
      // Fingerprint y Vulnerabilidades, no solo en pantalla.
      Target target = System.getCurrentTarget();
      if (target != null)
        target.addOpenPort(new Target.Port(port,
                Network.Protocol.fromString(proto),
                serviceKey(port, null), ""));
      probeBannerAsync(row);
    }
    refreshEmptyText();
  }

  /**
   * Resultado de cada puerto probado en la tabla diseño 03:
   * ABIERTO (verde), CERRADO (gris) o FILTRADO (ámbar, sin
   * respuesta). Los abiertos ya los registra addPortEntry con
   * su banner; aquí solo se crea/actualiza la fila y el resumen.
   */
  private void addPortResult(int port,
                             TcpConnectScanner.State state) {
    String label;
    switch (state) {
      case OPEN: label = "ABIERTO"; break;
      case CLOSED: label = "CERRADO"; break;
      case FILTERED: label = "FILTRADO"; break;
      default: label = "ERROR"; break;
    }
    PortRow existing = null;
    for (PortRow row : mPortList) {
      if (row.port == port && "tcp".equals(row.protocol)) {
        existing = row;
        break;
      }
    }
    if (existing == null) {
      mPortList.add(new PortRow(port, "tcp",
              serviceName(port, null), null, label));
      Collections.sort(mPortList,
              new java.util.Comparator<PortRow>() {
                @Override
                public int compare(PortRow a, PortRow b) {
                  return Integer.compare(a.port, b.port);
                }
              });
    } else {
      existing.state = label;
    }
    if (mListAdapter != null)
      mListAdapter.notifyDataSetChanged();
    refreshSummary();
    refreshEmptyText();
  }

  /** Exportar: comparte la tabla real Puerto/Servicio/Estado/Detalle. */
  private void exportResults() {
    if (mPortList.isEmpty()) {
      String msg = "Nada que exportar todavía: ejecuta primero "
              + "el escaneo.";
      Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
      if (mLog != null)
        mLog.log(msg);
      return;
    }
    Target target = System.getCurrentTarget();
    StringBuilder sb = new StringBuilder();
    sb.append("cSploit · Escáner de puertos\nObjetivo: ")
            .append(target == null ? "?"
                    : target.getCommandLineRepresentation())
            .append("\nModo: ").append(modeLabel())
            .append("\n\nPUERTO\tSERVICIO\tESTADO\tDETALLE\n");
    for (PortRow row : mPortList) {
      sb.append(row.port).append('/').append(row.protocol)
              .append('\t').append(row.service)
              .append('\t').append(row.state)
              .append('\t')
              .append(row.banner == null ? "—" : row.banner)
              .append('\n');
    }
    if (mSummary != null)
      sb.append("\nResumen: ").append(mSummary.getText());
    Intent share = new Intent(Intent.ACTION_SEND);
    share.setType("text/plain");
    share.putExtra(Intent.EXTRA_SUBJECT,
            "Escaneo de puertos cSploit");
    share.putExtra(Intent.EXTRA_TEXT, sb.toString());
    try {
      startActivity(Intent.createChooser(share,
              "Exportar resultados"));
      if (mLog != null)
        mLog.log("Resultados exportados (" + mPortList.size()
                + " filas).");
    } catch (ActivityNotFoundException e) {
      AppLog.error("Sin aplicación para exportar", e);
      Toast.makeText(this, "Sin aplicación para compartir el "
              + "informe.", Toast.LENGTH_LONG).show();
    }
  }

  /**
   * Confirma el servicio con su banner real (sin root) y
   * actualiza la fila en vivo: p. ej. «SSH · OpenSSH_9.6» o
   * «HTTP · HTTP/1.1 200 OK · Server: Apache». Si no responde
   * banner, queda el nombre conocido del puerto.
   */
  private void probeBannerAsync(final PortRow row) {
    if (!"tcp".equals(row.protocol) || row.banner != null)
      return;
    final Target target = System.getCurrentTarget();
    if (target == null)
      return;
    final String host = target.getCommandLineRepresentation();
    new Thread(new Runnable() {
      @Override
      public void run() {
        final String banner = ServiceProbe.probeBanner(host,
                row.port, 800);
        if (banner == null)
          return;
        runOnUiThread(new Runnable() {
          @Override
          public void run() {
            row.banner = banner;
            row.service = serviceName(row.port, banner);
            if (mListAdapter != null)
              mListAdapter.notifyDataSetChanged();
            if (mLog != null)
              mLog.log("Banner " + row.port + "/" + row.protocol
                      + " (" + row.service + "): " + banner);
          }
        });
        target.addOpenPort(new Target.Port(row.port,
                Network.Protocol.TCP,
                serviceKey(row.port, banner), banner));
      }
    }, "service-probe-" + row.port).start();
  }

  private void createPortList() {
    mPortList.clear();
    Target target = System.getCurrentTarget();
    if (target == null)
      return;
    for (Target.Port p : target.getOpenPorts()) {
      String proto = p.getProtocol().toString()
              .toLowerCase(java.util.Locale.ROOT);
      boolean duplicate = false;
      for (PortRow row : mPortList) {
        if (row.port == p.getNumber()
                && row.protocol.equals(proto)) {
          duplicate = true;
          break;
        }
      }
      if (!duplicate) {
        String banner = p.getVersion() != null
                && !p.getVersion().isEmpty() ? p.getVersion() : null;
        mPortList.add(new PortRow(p.getNumber(), proto,
                serviceName(p.getNumber(), banner), banner));
      }
    }
    Collections.sort(mPortList,
            new java.util.Comparator<PortRow>() {
              @Override
              public int compare(PortRow a, PortRow b) {
                return Integer.compare(a.port, b.port);
              }
            });
  }

  /** Adaptador de filas Puerto | Servicio | Estado | Detalle. */
  private class PortRowAdapter extends ArrayAdapter<PortRow> {
    PortRowAdapter() {
      super(PortScanner.this, R.layout.item_port_row, mPortList);
    }

    @Override
    public View getView(int position, View convertView,
                        ViewGroup parent) {
      View row = convertView;
      if (row == null)
        row = LayoutInflater.from(getContext()).inflate(
                R.layout.item_port_row, parent, false);
      PortRow item = getItem(position);
      TextView number = (TextView) row.findViewById(R.id.portNumber);
      TextView state = (TextView) row.findViewById(R.id.portState);
      TextView service = (TextView) row.findViewById(R.id.portService);
      TextView detail = (TextView) row.findViewById(R.id.portDetail);
      if (item != null) {
        number.setText(String.valueOf(item.port));
        service.setText(item.service);
        state.setText(item.state);
        if ("ABIERTO".equals(item.state)) {
          state.setBackgroundResource(R.drawable.bg_chip_open_ui);
          state.setTextColor(ContextCompat.getColor(
                  getContext(), R.color.md_primary_dark));
        } else if ("FILTRADO".equals(item.state)) {
          state.setBackgroundResource(
                  R.drawable.bg_chip_filtered_ui);
          state.setTextColor(ContextCompat.getColor(
                  getContext(), R.color.md_warning));
        } else {
          state.setBackgroundResource(
                  R.drawable.bg_chip_closed_ui);
          state.setTextColor(ContextCompat.getColor(
                  getContext(), R.color.gray_text));
        }
        // Detalle diseño 03: versión real del banner
        // (OpenSSH 8.9); el banner completo queda en el
        // registro y en la exportación.
        detail.setText(item.banner == null ? "—"
                : KnownServices.versionDetail(item.banner));
      }
      return row;
    }
  }

  // ----------------------------------------------------------------
  // Ciclo de vida y menú
  // ----------------------------------------------------------------

  private void displayParametersField() {
    mTextDoc.setVisibility(View.VISIBLE);
    mTextParameters.setVisibility(View.VISIBLE);
    mTextParameters.setText(
            mPreferences.getString(CUSTOM_PARAMETERS_TEXT, ""));
    mShowCustomParameters = true;
    saveCustomParameters();
  }

  private void hideParametersField() {
    mShowCustomParameters = false;
    saveCustomParameters();
    mTextDoc.setVisibility(View.GONE);
    mTextParameters.setVisibility(View.GONE);
  }

  private void saveCustomParameters() {
    if (mPreferences == null || mTextParameters == null)
      return;
    SharedPreferences.Editor edit = mPreferences.edit();
    // Con preset («Descubrir servicios») el campo se oculta solo en
    // esta apertura: no se pisa la preferencia guardada del usuario.
    edit.putBoolean(CUSTOM_PARAMETERS, mPresetPortsApplied
            ? mPreferences.getBoolean(CUSTOM_PARAMETERS, false)
            : mShowCustomParameters);
    edit.putString(CUSTOM_PARAMETERS_TEXT,
            mTextParameters.getText().toString());
    edit.apply();
  }

  @Override
  public void onCreate(Bundle savedInstanceState) {
    SharedPreferences themePrefs = getSharedPreferences("THEME", 0);
    if (themePrefs.getBoolean("isDark", true))
      setTheme(R.style.DarkTheme);
    else
      setTheme(R.style.AppTheme);
    super.onCreate(savedInstanceState);

    mPreferences = System.getSettings();
    mTextDoc = (TextView) findViewById(R.id.scanDoc);
    mTextParameters = (EditText) findViewById(R.id.scanParameters);
    mStatus = (TextView) findViewById(R.id.scanStatus);
    mPercent = (TextView) findViewById(R.id.scanPercent);
    mToggleLabel = (TextView) findViewById(R.id.scanToggleLabel);
    mLog = new LiveLog(this);
    mEmpty = (TextView) findViewById(R.id.scanEmpty);
    mScanImageButton = findViewById(R.id.scanToggleButton);
    mPauseButton = findViewById(R.id.scanPauseButton);
    mTargetName = (TextView) findViewById(R.id.scanTargetName);
    mTargetIp = (TextView) findViewById(R.id.scanTargetIp);
    mMode = (TextView) findViewById(R.id.scanMode);
    mRange = (TextView) findViewById(R.id.scanRange);
    mTime = (TextView) findViewById(R.id.scanTime);
    mThreads = (TextView) findViewById(R.id.scanThreads);
    mSummary = (TextView) findViewById(R.id.scanSummary);
    mLastResult = (TextView) findViewById(R.id.scanLastResult);
    mScanProgress = (ProgressBar) findViewById(R.id.scanActivity);
    View exportButton = findViewById(R.id.scanExportButton);
    if (exportButton != null)
      exportButton.setOnClickListener(new View.OnClickListener() {
        @Override
        public void onClick(View v) {
          exportResults();
        }
      });
    if (mPauseButton != null)
      mPauseButton.setOnClickListener(new View.OnClickListener() {
        @Override
        public void onClick(View v) {
          if (mRunning)
            stopScan();
        }
      });

    mShowCustomParameters =
            mPreferences.getBoolean(CUSTOM_PARAMETERS, false);
    if (mShowCustomParameters)
      displayParametersField();
    else
      hideParametersField();

    mScanImageButton.setOnClickListener(new View.OnClickListener() {
      @Override
      public void onClick(View v) {
        if (mRunning)
          stopScan();
        else
          startScan();
      }
    });

    ListView scanList = (ListView) findViewById(R.id.scanListView);
    createPortList();

    final Target target = System.getCurrentTarget();
    if (target == null) {
      setStatus("No hay objetivo seleccionado: vuelve a "
              + "Dispositivos y elige uno antes de escanear.");
      mScanImageButton.setEnabled(false);
      refreshEmptyText();
      return;
    }
    final String cmdlineRep = target.getCommandLineRepresentation();
    mScanReceiver = new Receiver(target);
    mListAdapter = new PortRowAdapter();
    scanList.setAdapter(mListAdapter);
    scanList.setOnItemLongClickListener(
            new AdapterView.OnItemLongClickListener() {
              @Override
              public boolean onItemLongClick(AdapterView<?> parent,
                                             View view, int position,
                                             long id) {
                // El puerto sale de la fila pulsada, no de la
                // posición en otra lista: la lista se ordena.
                int portNumber = mPortList.get(position).port;
                int formatKey = urlFormats.containsKey(portNumber)
                        ? portNumber : 0;
                final String url = String.format(
                        urlFormats.get(formatKey), cmdlineRep,
                        portNumber);
                new ConfirmDialog("Abrir", "¿Abrir " + url + "?",
                        PortScanner.this,
                        new ConfirmDialog.ConfirmDialogListener() {
                          @Override
                          public void onConfirm() {
                            try {
                              startActivity(new Intent(
                                      Intent.ACTION_VIEW,
                                      Uri.parse(url)));
                            } catch (ActivityNotFoundException e) {
                              AppLog.error("Sin aplicación para "
                                      + "abrir " + url, e);
                              new ErrorDialog(
                                      getString(R.string.error),
                                      getString(R.string
                                              .no_activities_for_url),
                                      PortScanner.this).show();
                            }
                          }

                          @Override
                          public void onCancel() {
                          }
                        }).show();
                return true;
              }
            });
    showIdleStatus();
    refreshEmptyText();
  }

  /**
   * Valida y aplica la lista preset de puertos. Solo acepta
   * puertos 1-65535 separados por comas y la reconstruye
   * normalizada, para que ningún texto ajeno llegue a nmap.
   */
  private boolean applyPresetPorts(String preset) {
    if (preset == null)
      return false;
    try {
      List<Integer> ports = TcpConnectScanner.parsePorts(preset);
      StringBuilder normalized = new StringBuilder();
      for (int port : ports) {
        if (normalized.length() > 0)
          normalized.append(',');
        normalized.append(port);
      }
      mCustomPorts = normalized.toString();
    } catch (IllegalArgumentException e) {
      AppLog.error("Preset de puertos inválido: " + e.getMessage());
      return false;
    }
    mPresetPortsApplied = true;
    mShowCustomParameters = false;
    if (mTextDoc != null)
      mTextDoc.setVisibility(View.GONE);
    if (mTextParameters != null)
      mTextParameters.setVisibility(View.GONE);
    if (mMenu != null
            && mMenu.findItem(R.id.scanner_custom_parameters) != null)
      mMenu.findItem(R.id.scanner_custom_parameters).setChecked(false);
    return true;
  }

  @Override
  protected void onResume() {
    super.onResume();
    if (!mRunning && getIntent() != null
            && getIntent().getBooleanExtra(EXTRA_AUTO_START_SCAN,
            false)) {
      getIntent().removeExtra(EXTRA_AUTO_START_SCAN);
      String preset = getIntent().getStringExtra(EXTRA_PRESET_PORTS);
      getIntent().removeExtra(EXTRA_PRESET_PORTS);
      if (preset != null && !applyPresetPorts(preset)) {
        String msg = "La lista de puertos pedida no es válida; "
                + "no se escanea otra cosa en su lugar. Pulsa "
                + "inicio para el escaneo normal.";
        AppLog.error("Escaneo de puertos: " + msg);
        setStatus(msg);
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
        return;
      }
      startScan();
    } else if (!mRunning && !mHasRun) {
      // Solo antes del primer escaneo: después manda el
      // resumen del último, no el texto de reposo.
      showIdleStatus();
    }
  }

  @Override
  public boolean onCreateOptionsMenu(Menu menu) {
    MenuInflater inflater = getMenuInflater();
    inflater.inflate(R.menu.port_scanner, menu);
    mMenu = menu;
    mMenu.findItem(R.id.scanner_custom_parameters)
            .setChecked(mPreferences.getBoolean(CUSTOM_PARAMETERS,
                    false));
    return super.onCreateOptionsMenu(menu);
  }

  @Override
  public boolean onOptionsItemSelected(MenuItem item) {
    switch (item.getItemId()) {
      case R.id.scanner_custom_parameters:
        if (item.isChecked())
          hideParametersField();
        else
          displayParametersField();
        item.setChecked(!item.isChecked());
        if (!mRunning)
          showIdleStatus();
        return true;
      case R.id.select_ports:
        new InputDialog(getString(R.string.select_ports),
                "Puertos separados por comas o rangos, p. ej. "
                        + "80,443,8000-8010. Vacío = puertos comunes.",
                this, new InputDialog.InputDialogListener() {
          @Override
          public void onInputEntered(String input) {
            String trimmed = input == null ? "" : input.trim();
            if (trimmed.isEmpty()) {
              mCustomPorts = null;
              showIdleStatus();
              return;
            }
            try {
              List<Integer> ports =
                      TcpConnectScanner.parsePorts(trimmed);
              StringBuilder normalized = new StringBuilder();
              for (int port : ports) {
                if (normalized.length() > 0)
                  normalized.append(',');
                normalized.append(port);
              }
              mCustomPorts = normalized.toString();
              hideParametersField();
              if (mMenu != null)
                mMenu.findItem(R.id.scanner_custom_parameters)
                        .setChecked(false);
              showIdleStatus();
            } catch (IllegalArgumentException e) {
              String msg = "Lista de puertos no válida: "
                      + e.getMessage();
              AppLog.error("Escaneo de puertos: " + msg);
              new ErrorDialog(getString(R.string.error), msg,
                      PortScanner.this).show();
            }
          }
        }).show();
        return true;
      default:
        return super.onOptionsItemSelected(item);
    }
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
      stopScan();
    super.onBackPressed();
    overridePendingTransition(R.anim.fadeout, R.anim.fadein);
  }

  /** Receptor del nmap SYN del daemon (modo root). */
  private class Receiver extends NMap.SynScanReceiver {
    private final Target target;

    Receiver(Target target) {
      this.target = target;
    }

    @Override
    public void onStart(String commandLine) {
      super.onStart(commandLine);
      if (mLog != null)
        mLog.log("nmap SYN en marcha (root/daemon): los puertos "
                + "abiertos aparecerán en vivo.");
      setStatus("Escaneando… (nmap SYN, root/daemon)");
    }

    @Override
    public void onEnd(final int exitCode) {
      super.onEnd(exitCode);
      runOnUiThread(new Runnable() {
        @Override
        public void run() {
          mProcess = null;
          if (mUserCancelled) {
            setStoppedState("Escaneo nmap detenido. Los puertos "
                    + "ya confirmados quedan en la lista.");
            return;
          }
          if (exitCode == 0) {
            DeviceState.markPortScanCompleted(target);
            ActivityLog.record(ActivityLog.Type.SCAN,
                    DeviceState.keyOf(target),
                    target.getOpenPorts().size());
            String summary = "Escaneo nmap SYN terminado en "
                    + target.getCommandLineRepresentation() + ": "
                    + target.getOpenPorts().size()
                    + " puerto(s) abierto(s) en la lista.";
            AppLog.result(summary);
            if (mLog != null)
              mLog.log(summary);
            if (mPercent != null)
              mPercent.setText("Puertos: "
                      + plannedPortCount() + " / "
                      + plannedPortCount());
            if (mScanProgress != null)
              mScanProgress.setProgress(100);
            if (mPreferences != null)
              mPreferences.edit()
                      .putLong("PortScanner.Prefs.LastScanAt",
                              java.lang.System.currentTimeMillis())
                      .putString(
                              "PortScanner.Prefs.LastScanDetail",
                              target.getCommandLineRepresentation()
                                      + ": "
                                      + target.getOpenPorts().size()
                                      + " abierto(s) (nmap SYN)")
                      .apply();
            setStoppedState("Escaneo completado · "
                    + target.getOpenPorts().size()
                    + " abierto(s)");
          } else {
            // nmap del daemon falló: motivo en español y
            // segunda oportunidad en TCP connect, sin dejar la
            // pantalla vacía.
            String msg = "nmap terminó con código " + exitCode
                    + "; se reintenta en modo TCP connect propio, "
                    + "sin root.";
            AppLog.error("Escaneo de puertos: " + msg);
            Toast.makeText(PortScanner.this, msg,
                    Toast.LENGTH_LONG).show();
            setStatus(msg);
            startConnectScan(target);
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
            setStoppedState("Escaneo nmap detenido. Los puertos "
                    + "ya confirmados quedan en la lista.");
            return;
          }
          String msg = "El proceso nmap murió por la señal "
                  + signal + "; se reintenta en modo TCP connect "
                  + "propio, sin root.";
          AppLog.error("Escaneo de puertos: " + msg);
          setStatus(msg);
          startConnectScan(target);
        }
      });
    }

    @Override
    public void onPortFound(final int port, final String protocol) {
      target.addOpenPort(port, Network.Protocol.fromString(protocol));
      runOnUiThread(new Runnable() {
        @Override
        public void run() {
          addPortEntry(port, protocol);
        }
      });
    }
  }
}
