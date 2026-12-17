package org.csploit.android.services;

import org.csploit.android.BuildConfig;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.view.MenuItem;

import org.csploit.android.R;
import org.csploit.android.core.ChildManager;
import org.csploit.android.core.Logger;
import org.csploit.android.core.MsfCredentials;
import org.csploit.android.core.System;
import org.csploit.android.net.metasploit.RPCClient;
import org.csploit.android.tools.MsfRpcd;

import java.io.IOException;

/**
 * The MSFRPC daemon manager
 */
public class MsfRpcdService extends NativeService implements MenuControllableService {

  public static final String STATUS_ACTION = BuildConfig.APPLICATION_ID + ".MsfRpcdService.action.STATUS";
  public static final String STATUS = "MsfRpcdService.data.STATUS";

  final String host, user;
  final int port;
  final boolean ssl;

  @Override
  public void onMenuClick(Activity activity, final MenuItem item) {
    if(isLocal()) {
      if(isRunning()) {
        stop();
      } else {
        start();
      }
    } else {
      if(isConnected()) {
        disconnect();
      } else {
        connect();
      }
    }

    activity.runOnUiThread(new Runnable() {
      @Override
      public void run() {
        buildMenuItem(item);
      }
    });
  }

  @Override
  public void buildMenuItem(MenuItem item) {
    item.setTitle(
            isLocal() ?
                    (isRunning() ? R.string.stop_msfrpcd : R.string.start_msfrpcd) :
                    (isConnected() ? R.string.connect_msf : R.string.disconnect_msf));
    item.setEnabled(isAvailable());
  }

  public enum Status {
    STARTING(R.string.rpcd_starting, R.color.selectable_blue),
    CONNECTED(R.string.connected_msf, R.color.green),
    DISCONNECTED(R.string.msfrpc_disconnected, R.color.purple),
    STOPPED(R.string.rpcd_stopped, R.color.purple),
    KILLED(R.string.msfrpcd_killed, R.color.purple),
    START_FAILED(R.string.msfrcd_start_failed, R.color.red),
    CONNECTION_FAILED(R.string.msf_connection_failed, R.color.red);

    private final int text;
    private final int color;

    Status(int text, int color) {
      this.text = text;
      this.color = color;
    }

    public boolean inProgress() {
      return text == R.string.rpcd_starting;
    }

    public boolean isError() {
      return color == R.color.red;
    }

    public int getText() {
      return text;
    }

    public int getColor() {
      return color;
    }
  }

  public MsfRpcdService(Context context) {
    SharedPreferences prefs = System.getSettings();

    host = prefs.getString("MSF_RPC_HOST", "127.0.0.1");
    String configuredUser = prefs.getString("MSF_RPC_USER", "msf");
    user = (configuredUser != null
            && configuredUser.matches("[A-Za-z0-9._-]{1,64}"))
            ? configuredUser : "msf";
    // Fase 2: la contraseña local ya no sale de preferencias ni tiene
    // valor por defecto (antes msf/msf): es aleatoria por instalación
    // en fichero 600 (MsfCredentials). Si quedaba el valor fijo antiguo
    // en preferencias, se borra. Una contraseña remota puesta por el
    // usuario se migra a fichero 600 en connect() y sale de prefs.
    if ("msf".equals(prefs.getString("MSF_RPC_PSWD", null)))
      prefs.edit().remove("MSF_RPC_PSWD").apply();
    port = System.MSF_RPC_PORT;
    // Fase 2: TLS siempre en local (msfrpcd genera su certificado
    // autofirmado y RPCClient solo lo acepta en loopback) y obligatorio
    // en remoto; sin TLS no se envía ninguna contraseña.
    ssl = true;

    this.context = context;
  }

  private boolean isLocal() {
    return "127.0.0.1".equals(host) || "::1".equals(host)
            || "localhost".equalsIgnoreCase(host);
  }

  /**
   * Fase 2: contraseña vigente sin guardarla en un campo ni en logs.
   * Local: aleatoria por instalación (fichero 600). Remota: la que el
   * usuario configuró, migrada de SharedPreferences a fichero 600; el
   * valor fijo antiguo se rechaza.
   */
  private String resolvePassword() throws IOException {
    if (isLocal())
      return MsfCredentials.getOrCreateLocalPassword(context);

    String stored = MsfCredentials.getRemotePassword(context);
    if (stored != null)
      return stored;

    SharedPreferences prefs = System.getSettings();
    String configured = prefs.getString("MSF_RPC_PSWD", null);
    if (configured == null || configured.length() == 0
            || "msf".equals(configured))
      throw new IOException(
              "remote msfrpcd requires a user-set password (no default)");
    MsfCredentials.storeRemotePassword(context, configured);
    prefs.edit().remove("MSF_RPC_PSWD").apply();
    return configured;
  }

  public boolean isAvailable() {
    return !isLocal() || (
              System.getLocalMsfVersion() != null &&
              System.getTools().msfrpcd.isEnabled() &&
              !System.isServiceRunning("org.csploit.android.services.UpdateService"));
  }

  @Override
  protected int getStopSignal() {
    return 2;
  }

  @Override
  public boolean start() {
    if(isConnected())
      return true;

    stop();

    if(!isLocal()) {
      return connect(false);
    }

    // Fase 2: en local nunca se intenta conectar a "una instancia
    // perdida" que ya escuche en el puerto: podría ser otro proceso
    // local esperando recibir nuestra contraseña en el login. Solo se
    // conecta tras el Ready de nuestro propio hijo (Receiver.onReady).
    // Si el puerto está ocupado, el hijo fallará y se reportará.
    try {
      // Asegura que el fichero 600 existe antes de pasar su ruta.
      MsfCredentials.getOrCreateLocalPassword(context);
      nativeProcess = System.getTools().msfrpcd.async(user,
              MsfCredentials.localPasswordFile(context).getAbsolutePath(),
              port, ssl, new Receiver());
      return true;
    } catch (IOException e) {
      Logger.error("cannot prepare msfrpcd password file: " + e.getMessage());
      sendIntent(STATUS_ACTION, STATUS, Status.START_FAILED);
    } catch (ChildManager.ChildNotStartedException e) {
      Logger.error(e.getMessage());
      sendIntent(STATUS_ACTION, STATUS, Status.START_FAILED);
    }
    return false;
  }

  /**
   * connect to this msfrpcd instance
   * @param silent quietly fail if true
   * @return true if connection succeeded, false otherwise
   */
  private boolean connect(boolean silent) {
    do {
      try {
        System.setMsfRpc(new RPCClient(host, user, resolvePassword(), port, ssl));
        Logger.info("successfully connected to MSF RPC Daemon ");
        sendIntent(STATUS_ACTION, STATUS, Status.CONNECTED);
        return true;
      } catch (Exception e) {
        Logger.warning(e.getClass().getName() + ": " + e.getMessage());
      }

      if(isRunning()) {
        try {
          Thread.sleep(1000);
        } catch (InterruptedException e) {
          stop();
        }
      }
    } while(isRunning() && !isConnected());

    if(!silent)
      sendIntent(STATUS_ACTION, STATUS, Status.CONNECTION_FAILED);

    return false;
  }

  /**
   * connect to this msfrpcd instance
   * @return true if connection succeeded, false otherwise
   */
  public boolean connect() {
    return connect(false);
  }

  public void disconnect() {
    System.setMsfRpc(null);
    if(!isLocal()) {
      sendIntent(STATUS_ACTION, STATUS, Status.DISCONNECTED);
    }
  }

  private boolean isConnected() {
    return System.getMsfRpc() != null && System.getMsfRpc().isConnected();
  }

  @Override
  public boolean stop() {
    disconnect();
    return super.stop();
  }

  private class Receiver extends MsfRpcd.MsfRpcdReceiver {
    @Override
    public void onReady() {
      connect();
    }

    @Override
    public void onStart(String cmd) {
      sendIntent(STATUS_ACTION, STATUS, Status.STARTING);
    }

    @Override
    public void onDeath(int signal) {
      if(!isConnected())
        disconnect();
      sendIntent(STATUS_ACTION, STATUS, Status.KILLED);
    }

    @Override
    public void onEnd(int exitValue) {
      if(!isConnected())
        disconnect();
      sendIntent(STATUS_ACTION, STATUS, Status.STOPPED);
    }
  }
}
