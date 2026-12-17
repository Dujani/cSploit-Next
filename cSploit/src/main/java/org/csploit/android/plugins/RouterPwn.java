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

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import org.csploit.android.R;
import org.csploit.android.core.AppLog;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.System;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.LiveLog;
import org.csploit.android.gui.dialogs.ErrorDialog;
import org.csploit.android.net.Endpoint;
import org.csploit.android.net.Network;
import org.csploit.android.net.Target;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;

import androidx.fragment.app.FragmentActivity;

/**
 * Panel Router diseño 04: datos reales del objetivo router
 * (IP, MAC, fabricante, Wi-Fi/señal si Android los da,
 * dispositivos detectados), comprobaciones de seguridad por
 * TCP real y cancelables (administración HTTP/HTTPS y
 * servicios inseguros Telnet/FTP/DNS/SSH/TR-069), resultado
 * con hallazgos y recomendaciones, panel del router,
 * RouterPwn web y exportación del informe. Lo que no se
 * puede medir sin credenciales (firmware, WPS, contraseña
 * por defecto, CPU/RAM) no se inventa ni se puntúa.
 */
public class RouterPwn extends Plugin {

  /** Una comprobación TCP real sobre el router. */
  private static final class Check {
    final int port;
    final String title;
    final String openDetail;
    final String openBadge;
    final int openColor;
    final String recommendation;

    Check(int port, String title, String openDetail,
          String openBadge, int openColor,
          String recommendation) {
      this.port = port;
      this.title = title;
      this.openDetail = openDetail;
      this.openBadge = openBadge;
      this.openColor = openColor;
      this.recommendation = recommendation;
    }
  }

  private static final Check[] CHECKS = new Check[]{
      new Check(80, "Administración web HTTP",
          "80/tcp abierto · panel sin cifrar", "REVISAR",
          0xFFFFB020,
          "Usa HTTPS para administrar el router y desactiva "
                  + "HTTP si el panel lo permite."),
      new Check(443, "Administración web HTTPS",
          "443/tcp abierto · panel cifrado", "CIFRADO",
          0xFF39FF6A,
          "Panel cifrado disponible: prefiérelo frente a HTTP."),
      new Check(23, "Telnet",
          "23/tcp abierto · texto plano", "CRÍTICO",
          0xFFFF5252,
          "Desactiva Telnet: viaja sin cifrar."),
      new Check(21, "FTP",
          "21/tcp abierto · texto plano", "ALTO",
          0xFFFF8A3D,
          "Desactiva FTP o sustitúyelo por SFTP/FTPS."),
      new Check(53, "DNS del router",
          "53/tcp abierto · resolvedor en LAN", "REVISAR",
          0xFFFFB020,
          "Comprueba que el DNS solo responde en tu LAN."),
      new Check(22, "SSH",
          "22/tcp abierto · administración remota", "REVISAR",
          0xFFFFB020,
          "SSH solo si lo usas, con clave y sin acceso WAN."),
      new Check(8080, "Administración alternativa",
          "8080/tcp abierto · panel alternativo", "REVISAR",
          0xFFFFB020,
          "Revisa qué servicio escucha en 8080 y ciérralo "
                  + "si no lo necesitas."),
      new Check(7547, "Gestión remota TR-069",
          "7547/tcp abierto · gestión del operador", "ALTO",
          0xFFFF8A3D,
          "TR-069 abierto: pregunta a tu operador o "
                  + "desactívalo si el panel lo permite."),
  };

  private Target mTarget;
  private LiveLog mLog;
  private volatile boolean mRunning = false;
  private volatile boolean mCancel = false;
  private final List<TextView> mCheckDetails =
      new ArrayList<TextView>();
  private final List<TextView> mCheckBadges =
      new ArrayList<TextView>();
  private final boolean[] mOpen = new boolean[CHECKS.length];
  private final boolean[] mDone = new boolean[CHECKS.length];

  public RouterPwn() {
    super(
      R.string.router_pwn,
      R.string.router_pwn_desc,

      new Target.Type[]{Target.Type.ENDPOINT},
      R.layout.plugin_router_pwn,
      R.drawable.ic_hex_router_pwn
    );
  }

  @Override
  public boolean isAllowedTarget(Target target) {
    return target.isRouter();
  }

  @Override
  public void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    BottomNav.setup(this, findViewById(R.id.routerRoot),
        BottomNav.TOOLS, null);
    mLog = new LiveLog(this);
    mTarget = System.getCurrentTarget();
    buildCheckRows();
    populate();
    findViewById(R.id.routerBack)
        .setOnClickListener(new View.OnClickListener() {
          @Override
          public void onClick(View v) {
            onBackPressed();
          }
        });
    findViewById(R.id.routerCheckButton)
        .setOnClickListener(new View.OnClickListener() {
          @Override
          public void onClick(View v) {
            if (mRunning) {
              mCancel = true;
              if (mLog != null)
                mLog.log("Deteniendo comprobaciones…");
            } else {
              runChecks();
            }
          }
        });
    findViewById(R.id.routerPanelButton)
        .setOnClickListener(new View.OnClickListener() {
          @Override
          public void onClick(View v) {
            openRouterPanel();
          }
        });
    findViewById(R.id.routerWebButton)
        .setOnClickListener(new View.OnClickListener() {
          @Override
          public void onClick(View v) {
            onActionClick(RouterPwn.this);
          }
        });
    findViewById(R.id.routerExportButton)
        .setOnClickListener(new View.OnClickListener() {
          @Override
          public void onClick(View v) {
            exportReport();
          }
        });
  }

  private String host() {
    return mTarget == null || mTarget.getAddress() == null
        ? "" : mTarget.getAddress().getHostAddress();
  }

  /** Héroe, tarjetas e Información con datos reales. */
  private void populate() {
    if (mTarget == null) {
      setText(R.id.routerName, "Sin objetivo");
      setText(R.id.routerVendor,
          "Elige el router en Dispositivos");
      setText(R.id.routerStateChip, "○ Sin objetivo");
      return;
    }
    Endpoint endpoint = mTarget.getEndpoint();
    String mac = endpoint == null ? ""
        : endpoint.getHardwareAsString();
    String vendor = endpoint == null ? null
        : System.getMacVendor(endpoint.getHardware());
    setText(R.id.routerHeaderSubtitle,
        "Router principal · " + host());
    setText(R.id.routerName, mTarget.hasAlias()
        ? mTarget.getAlias() : "Router principal");
    setText(R.id.routerVendor, vendor == null
        || vendor.trim().isEmpty()
        ? "Fabricante desconocido" : vendor.trim());
    setText(R.id.routerAddress, host());
    TextView chip = (TextView) findViewById(
        R.id.routerStateChip);
    chip.setText(mTarget.isConnected()
        ? "● En línea" : "○ Sin conexión detectada");
    chip.setTextColor(mTarget.isConnected()
        ? 0xFF39FF6A : 0xFFFFB020);

    // Wi-Fi/señal solo si Android los entrega de verdad.
    String ssid = null;
    int rssi = Integer.MIN_VALUE;
    try {
      Network network = System.getNetwork();
      if (network != null)
        ssid = network.getSSID();
      WifiManager wifi = (WifiManager) getApplicationContext()
          .getSystemService(Context.WIFI_SERVICE);
      WifiInfo info = wifi == null ? null
          : wifi.getConnectionInfo();
      if (info != null && info.getNetworkId() != -1)
        rssi = info.getRssi();
    } catch (Exception e) {
      AppLog.error("Leyendo Wi-Fi del panel Router", e);
    }
    setText(R.id.routerWifi, ssid == null || ssid.isEmpty()
        ? "Sin datos Wi-Fi" : ssid);
    if (rssi == Integer.MIN_VALUE) {
      setText(R.id.routerSignal, "—");
      setText(R.id.routerSignalLabel, "sin datos Wi-Fi");
    } else {
      setText(R.id.routerSignal, rssi + " dBm");
      setText(R.id.routerSignalLabel, rssi >= -50
          ? "Excelente" : rssi >= -65 ? "Buena"
          : rssi >= -75 ? "Regular" : "Débil");
    }

    int devices = 0;
    try {
      for (Target target : System.getTargets())
        if (target.getType() == Target.Type.ENDPOINT)
          devices++;
    } catch (Exception e) {
      AppLog.error("Contando dispositivos detectados", e);
    }
    setText(R.id.routerDevices, String.valueOf(devices));

    String os = mTarget.getDeviceOS();
    int knownPorts = mTarget.getOpenPorts().size();
    int exploits = mTarget.getExploits() == null ? 0
        : mTarget.getExploits().size();
    StringBuilder table = new StringBuilder();
    table.append("Nombre        ").append(mTarget.hasAlias()
        ? mTarget.getAlias() : "Router principal");
    table.append("\nIP / MAC      ").append(host());
    if (mac != null && !mac.isEmpty())
      table.append(" · ").append(mac);
    table.append("\nFabricante    ").append(vendor == null
        || vendor.trim().isEmpty()
        ? "Desconocido" : vendor.trim());
    table.append("\nPuerta enlace ")
        .append(mTarget.isRouter() ? "Sí" : "No");
    table.append("\nRed Wi-Fi     ").append(ssid == null
        || ssid.isEmpty() ? "Sin datos" : ssid);
    table.append("\nSistema       ").append(os == null
        || os.trim().isEmpty() ? "Desconocido" : os.trim());
    table.append("\nPuertos conoc.").append(' ')
        .append(knownPorts)
        .append(knownPorts == 0
            ? " (sin escaneo previo)" : "");
    table.append("\nHallazgos CVE ").append(exploits)
        .append(exploits == 0
            ? " (sin búsqueda previa)" : "");
    table.append("\nFirmware/WPS  No medible sin credenciales");
    setText(R.id.routerInfoTable, table.toString());
    if (mLog != null)
      mLog.log("Panel Router: " + host()
          + (mTarget.isRouter()
              ? " (puerta de enlace)" : ""));
  }

  private void setText(int id, String text) {
    TextView view = (TextView) findViewById(id);
    if (view != null)
      view.setText(text);
  }

  /** Filas de comprobación (Pendiente hasta medir). */
  private void buildCheckRows() {
    LinearLayout container = (LinearLayout) findViewById(
        R.id.routerChecks);
    container.removeAllViews();
    mCheckDetails.clear();
    mCheckBadges.clear();
    for (Check check : CHECKS) {
      LinearLayout row = new LinearLayout(this);
      row.setOrientation(LinearLayout.HORIZONTAL);
      row.setGravity(Gravity.CENTER_VERTICAL);
      row.setPadding(0, dp(8), 0, dp(8));

      LinearLayout texts = new LinearLayout(this);
      texts.setOrientation(LinearLayout.VERTICAL);
      texts.setLayoutParams(new LinearLayout.LayoutParams(
          0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
      TextView title = new TextView(this);
      title.setText(check.title);
      title.setTextColor(0xFFFFFFFF);
      title.setTextSize(14);
      title.setTypeface(null, Typeface.BOLD);
      TextView detail = new TextView(this);
      detail.setText(check.port + "/tcp · Pendiente");
      detail.setTextColor(0xFFB9D8C0);
      detail.setTextSize(12);
      texts.addView(title);
      texts.addView(detail);

      TextView badge = new TextView(this);
      badge.setText("PENDIENTE");
      badge.setTextColor(0xFFB9D8C0);
      badge.setTextSize(11);
      badge.setTypeface(null, Typeface.BOLD);
      badge.setBackgroundResource(R.drawable.bg_design04_chip);
      badge.setPadding(dp(9), dp(3), dp(9), dp(3));

      row.addView(texts);
      row.addView(badge);
      container.addView(row);
      mCheckDetails.add(detail);
      mCheckBadges.add(badge);
    }
  }

  private int dp(int value) {
    return Math.round(value * getResources()
        .getDisplayMetrics().density);
  }

  /** Comprobaciones TCP reales, secuenciales y cancelables. */
  private void runChecks() {
    if (mTarget == null || host().isEmpty()) {
      Toast.makeText(this,
          "Elige primero el router en Dispositivos.",
          Toast.LENGTH_LONG).show();
      return;
    }
    mRunning = true;
    mCancel = false;
    for (int i = 0; i < CHECKS.length; i++) {
      mOpen[i] = false;
      mDone[i] = false;
      mCheckDetails.get(i).setText(
          CHECKS[i].port + "/tcp · Pendiente");
      mCheckBadges.get(i).setText("PENDIENTE");
      mCheckBadges.get(i).setTextColor(0xFFB9D8C0);
    }
    setText(R.id.routerCheckLabel, "DETENER ESCANEO");
    setText(R.id.routerScanTitle, "Escaneo en curso…");
    setText(R.id.routerScanDetail,
        "Analizando puertos de " + host());
    AppLog.button("Panel Router: comprobaciones " + host());
    if (mLog != null)
      mLog.log("Comprobaciones TCP sobre " + host() + "…");
    final String host = host();
    new Thread(new Runnable() {
      @Override
      public void run() {
        for (int i = 0; i < CHECKS.length; i++) {
          if (mCancel)
            break;
          final int index = i;
          boolean open = tcpOpen(host, CHECKS[i].port);
          mOpen[i] = open;
          mDone[i] = true;
          if (mLog != null)
            mLog.log(CHECKS[i].port + "/tcp "
                + (open ? "abierto" : "cerrado/filtrado")
                + " · " + CHECKS[i].title);
          runOnUiThread(new Runnable() {
            @Override
            public void run() {
              showCheckResult(index);
              showProgress();
            }
          });
        }
        runOnUiThread(new Runnable() {
          @Override
          public void run() {
            mRunning = false;
            setText(R.id.routerCheckLabel,
                "Comprobaciones");
            setText(R.id.routerScanTitle, mCancel
                ? "Escaneo detenido"
                : "Comprobaciones terminadas");
            setText(R.id.routerScanDetail, mCancel
                ? "Resultado parcial con lo medido."
                : "Resultado con lo medido por TCP.");
            showProgress();
            showResult();
          }
        });
      }
    }, "router-checks").start();
  }

  private boolean tcpOpen(String host, int port) {
    Socket socket = new Socket();
    try {
      socket.connect(new InetSocketAddress(host, port), 1200);
      return true;
    } catch (IOException e) {
      return false;
    } finally {
      try {
        socket.close();
      } catch (IOException ignored) {
      }
    }
  }

  private void showCheckResult(int index) {
    Check check = CHECKS[index];
    if (mOpen[index]) {
      mCheckDetails.get(index).setText(check.openDetail);
      mCheckBadges.get(index).setText(check.openBadge);
      mCheckBadges.get(index).setTextColor(check.openColor);
    } else {
      mCheckDetails.get(index).setText(
          check.port + "/tcp cerrado o filtrado");
      mCheckBadges.get(index).setText("SEGURO");
      mCheckBadges.get(index).setTextColor(0xFF39FF6A);
    }
  }

  private int doneCount() {
    int done = 0;
    for (boolean value : mDone)
      if (value)
        done++;
    return done;
  }

  private void showProgress() {
    int done = doneCount();
    int percent = Math.round(100f * done / CHECKS.length);
    ProgressBar bar = (ProgressBar) findViewById(
        R.id.routerProgress);
    bar.setProgress(percent);
    setText(R.id.routerScanPercent, percent + "%");
    setText(R.id.routerProgressLabel,
        done + " / " + CHECKS.length + " comprobaciones");
  }

  /**
   * Resultado: índice = % de comprobaciones hechas sin
   * hallazgo (443 abierto no es hallazgo), conteos reales y
   * recomendaciones solo de lo medido abierto.
   */
  private void showResult() {
    int done = doneCount();
    if (done == 0)
      return;
    int findings = 0;
    int critical = 0;
    int review = 0;
    LinearLayout container = (LinearLayout) findViewById(
        R.id.routerFindings);
    container.removeAllViews();
    for (int i = 0; i < CHECKS.length; i++) {
      if (!mDone[i] || !mOpen[i]
          || CHECKS[i].port == 443)
        continue;
      findings++;
      if ("CRÍTICO".equals(CHECKS[i].openBadge)
          || "ALTO".equals(CHECKS[i].openBadge))
        critical++;
      else
        review++;
      container.addView(findingCard(CHECKS[i]));
    }
    if (findings == 0) {
      TextView empty = new TextView(this);
      empty.setText("Sin hallazgos en las comprobaciones "
          + "hechas. Firmware, WPS y contraseña no se "
          + "midieron: revísalos en el panel del router.");
      empty.setTextColor(0xFFB9D8C0);
      empty.setTextSize(13);
      empty.setBackgroundResource(R.drawable.bg_design04_card);
      empty.setPadding(dp(12), dp(12), dp(12), dp(12));
      container.addView(empty);
    }
    int score = Math.round(100f * (done - findings) / done);
    setText(R.id.routerScore, String.valueOf(score));
    setText(R.id.routerResultSummary, findings == 0
        ? "No se detectaron hallazgos en lo comprobado."
        : "Se detectaron " + findings + " hallazgos en "
                + done + " comprobaciones.");
    setText(R.id.routerResultCounts,
        "● Seguros " + (done - findings)
                + "   ● Revisar " + review
                + "   ● Críticos/altos " + critical);
    String result = "Panel Router " + host() + ": " + score
        + "/100 sin hallazgos (" + findings + " en " + done
        + " comprobaciones)";
    AppLog.result(result);
    if (mLog != null)
      mLog.log(result);
  }

  private View findingCard(Check check) {
    LinearLayout card = new LinearLayout(this);
    card.setOrientation(LinearLayout.VERTICAL);
    card.setBackgroundResource(R.drawable.bg_design04_card);
    card.setPadding(dp(12), dp(10), dp(12), dp(10));
    LinearLayout.LayoutParams params =
        new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT);
    params.topMargin = dp(8);
    card.setLayoutParams(params);

    LinearLayout header = new LinearLayout(this);
    header.setOrientation(LinearLayout.HORIZONTAL);
    header.setGravity(Gravity.CENTER_VERTICAL);
    TextView title = new TextView(this);
    title.setText(check.title + " · " + check.port + "/tcp");
    title.setTextColor(0xFFFFFFFF);
    title.setTextSize(14);
    title.setTypeface(null, Typeface.BOLD);
    title.setLayoutParams(new LinearLayout.LayoutParams(
        0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
    TextView badge = new TextView(this);
    badge.setText(check.openBadge);
    badge.setTextColor(check.openColor);
    badge.setTextSize(11);
    badge.setTypeface(null, Typeface.BOLD);
    badge.setBackgroundResource(R.drawable.bg_design04_chip);
    badge.setPadding(dp(9), dp(3), dp(9), dp(3));
    header.addView(title);
    header.addView(badge);

    TextView detail = new TextView(this);
    detail.setText(check.openDetail + "\n"
        + check.recommendation);
    detail.setTextColor(0xFFB9D8C0);
    detail.setTextSize(12);
    detail.setPadding(0, dp(5), 0, 0);

    card.addView(header);
    card.addView(detail);
    return card;
  }

  /** Panel real del router: HTTPS si se midió, si no HTTP. */
  private void openRouterPanel() {
    if (host().isEmpty()) {
      Toast.makeText(this,
          "Elige primero el router en Dispositivos.",
          Toast.LENGTH_LONG).show();
      return;
    }
    boolean https = mDone[1] && mOpen[1];
    String url = (https ? "https://" : "http://") + host() + "/";
    if (mLog != null)
      mLog.log("Abriendo panel del router: " + url);
    try {
      startActivity(new Intent(Intent.ACTION_VIEW,
          Uri.parse(url)));
    } catch (ActivityNotFoundException e) {
      System.errorLogging(e);
      Toast.makeText(this, R.string.no_activities_for_url,
          Toast.LENGTH_LONG).show();
    }
  }

  /** Informe de texto con solo datos medidos/conocidos. */
  private void exportReport() {
    StringBuilder report = new StringBuilder();
    report.append("Panel Router · ").append(host())
        .append('\n');
    TextView info = (TextView) findViewById(
        R.id.routerInfoTable);
    if (info != null)
      report.append(info.getText()).append("\n\n");
    report.append("Comprobaciones TCP:\n");
    for (int i = 0; i < CHECKS.length; i++) {
      report.append("- ").append(CHECKS[i].title)
          .append(" (").append(CHECKS[i].port).append("/tcp): ")
          .append(!mDone[i] ? "sin comprobar"
              : mOpen[i] ? CHECKS[i].openDetail
              : "cerrado o filtrado")
          .append('\n');
    }
    TextView summary = (TextView) findViewById(
        R.id.routerResultSummary);
    if (summary != null)
      report.append('\n').append(summary.getText())
          .append('\n');
    Intent send = new Intent(Intent.ACTION_SEND);
    send.setType("text/plain");
    send.putExtra(Intent.EXTRA_SUBJECT,
        "Panel Router " + host());
    send.putExtra(Intent.EXTRA_TEXT, report.toString());
    try {
      startActivity(Intent.createChooser(send,
          "Exportar informe"));
    } catch (ActivityNotFoundException e) {
      System.errorLogging(e);
      Toast.makeText(this, R.string.no_activities_for_url,
          Toast.LENGTH_LONG).show();
    }
  }

  @Override
  public void onBackPressed() {
    mCancel = true;
    super.onBackPressed();
    overridePendingTransition(R.anim.fadeout, R.anim.fadein);
  }

  @Override
  public void onActionClick(Context context) {
    if (context == null)
      return;
    try {
      String uri = "https://routerpwn.com/";
      Intent browser = new Intent(Intent.ACTION_VIEW,
          Uri.parse(uri));
      // Desde un contexto que no es actividad (p. ej. aplicación)
      // startActivity sin esta flag lanza AndroidRuntimeException
      // y cierra la app; con actividad se abre sobre la tarea actual
      // y al volver se regresa a cSploit.
      if (!(context instanceof Activity))
        browser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);

      context.startActivity(browser);
    } catch (ActivityNotFoundException | SecurityException e) {
      System.errorLogging(e);
      // Sin cast ciego: el diálogo exige FragmentActivity; con otro
      // contexto se avisa con Toast en vez de cerrar por ClassCast.
      if (context instanceof FragmentActivity)
        new ErrorDialog(context.getString(R.string.error),
            context.getString(R.string.no_activities_for_url),
            (FragmentActivity) context).show();
      else
        Toast.makeText(context, R.string.no_activities_for_url,
            Toast.LENGTH_LONG).show();
    }
  }
}
