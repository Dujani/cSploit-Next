package org.csploit.android.services;

import org.csploit.android.BuildConfig;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.view.MenuItem;

import org.csploit.android.R;
import org.csploit.android.core.ChildManager;
import org.csploit.android.core.Logger;
import org.csploit.android.core.System;
import org.csploit.android.helpers.ThreadHelper;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.Endpoint;
import org.csploit.android.net.Network;
import org.csploit.android.net.Target;
import org.csploit.android.tools.NMap;
import org.csploit.android.tools.NetworkRadar.HostReceiver;

import java.net.InetAddress;

/**
 * network-radar process manager
 */
public class NetworkRadar extends NativeService implements MenuControllableService {
  public static final String NRDR_STOPPED = BuildConfig.APPLICATION_ID + ".NetworkRadar.action.STOPPED";
  public static final String NRDR_STARTED = BuildConfig.APPLICATION_ID + ".NetworkRadar.action.STARTED";
  public static final String NRDR_START_FAILED = BuildConfig.APPLICATION_ID + ".NetworkRadar.action.START_FAILED";

  private boolean autoScan = true;

  // Sesion de escaneo lanzada por el usuario (panel de Dispositivos
  // y estado en Red comparten este estado). El radar es un monitor
  // continuo: no «termina» solo. Si ya estaba corriendo como
  // descubrimiento de fondo antes de la sesion, Detener cierra la
  // sesion sin matar ese descubrimiento; si lo arranco la sesion,
  // Detener lo para.
  private boolean userScanActive = false;
  private boolean userScanConfirmed = false;
  private boolean radarWasRunningBeforeUserScan = false;
  private long userScanStartElapsed = 0L;
  private int userScanGeneration = 0;
  // true mientras start() reinicia el proceso: el fin del proceso
  // viejo no es una parada del descubrimiento ni cancela la sesion.
  private volatile boolean restarting = false;

  public NetworkRadar(Context context) {
    this.context = context;
  }

  public boolean start() {
    restarting = true;
    try {
      stop();
      nativeProcess = System.getTools().networkRadar
        .start(new Receiver());
      return true;
    } catch (ChildManager.ChildNotStartedException e) {
      Logger.error(e.getMessage());
      cancelUserScan();
      sendIntent(NRDR_START_FAILED);
    } finally {
      restarting = false;
    }
    return false;
  }

  /**
   * Abre la sesion de escaneo del usuario sin tocar todavia el
   * proceso: anota si el radar ya corria de fondo y desde cuando
   * cuenta el cronometro. Devuelve la generacion de la sesion para
   * startUserScan(). El arranque real se confirma con NRDR_STARTED
   * (Receiver.onStart) o se anuncia el fallo con
   * NRDR_START_FAILED; hasta entonces la sesion esta «iniciando»,
   * no escaneando.
   */
  public synchronized int beginUserScan() {
    if (userScanActive)
      return userScanGeneration;
    userScanActive = true;
    userScanConfirmed = isRunning();
    radarWasRunningBeforeUserScan = isRunning();
    userScanStartElapsed = SystemClock.elapsedRealtime();
    return ++userScanGeneration;
  }

  /**
   * Arranca el radar para la sesion indicada. Si Detener llego
   * antes (generacion caducada) no arranca nada; si llego durante
   * el arranque y el radar no corria de fondo, lo para al terminar
   * de arrancar. Llamar fuera del hilo principal.
   */
  public boolean startUserScan(int generation) {
    boolean wasRunning;
    synchronized (this) {
      if (!userScanActive || generation != userScanGeneration)
        return false;
      wasRunning = radarWasRunningBeforeUserScan;
    }
    boolean started = start();
    boolean stillActive;
    synchronized (this) {
      stillActive = userScanActive && generation == userScanGeneration;
    }
    if (started && !stillActive && !wasRunning)
      stop();
    return started;
  }

  /**
   * Cierra la sesion del usuario. Devuelve true si el descubrimiento
   * de fondo sigue activo (ya corria antes de la sesion y no se ha
   * tocado); si el radar lo arranco la sesion, lo detiene. Llamar
   * fuera del hilo principal: stop() espera al proceso y no debe
   * hacerse con el cerrojo tomado (onEnd lo necesita).
   */
  public boolean endUserScan() {
    boolean keepBackground;
    synchronized (this) {
      keepBackground = userScanActive
              && radarWasRunningBeforeUserScan && isRunning();
      userScanActive = false;
      userScanConfirmed = false;
      radarWasRunningBeforeUserScan = false;
      userScanGeneration++;
    }
    if (!keepBackground)
      stop();
    return keepBackground;
  }

  /** La sesion se cerro porque el radar paro o no pudo arrancar. */
  public synchronized void cancelUserScan() {
    userScanActive = false;
    userScanConfirmed = false;
    radarWasRunningBeforeUserScan = false;
    userScanGeneration++;
  }

  public synchronized boolean isUserScanActive() {
    return userScanActive;
  }

  /** true cuando el proceso radar confirmo que esta corriendo. */
  public synchronized boolean isUserScanConfirmed() {
    return userScanActive && userScanConfirmed && isRunning();
  }

  public synchronized boolean wasRadarRunningBeforeUserScan() {
    return radarWasRunningBeforeUserScan;
  }

  public synchronized long getUserScanStartElapsed() {
    return userScanStartElapsed;
  }

  @Override
  protected int getStopSignal() {
    return 2;
  }

  @Override
  public void onMenuClick(Activity activity, final MenuItem item) {
    if(isRunning()) {
      cancelUserScan();
      stop();
    } else {
      start();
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
    item.setTitle(isRunning() ? R.string.stop_monitor : R.string.start_monitor);
    item.setEnabled(System.getTools().networkRadar.isEnabled() && System.getNetwork() != null);
  }

  public void onAutoScanChanged() {
    autoScan = System.isCoreInitialized() && System.getSettings().getBoolean("PREF_AUTO_PORTSCAN", true);
    Logger.info("autoScan has been set to " + autoScan);
  }

  public boolean isAutoScanEnabled() {
    return autoScan;
  }

  public void onNewTargetFound(final Target target) {
    if(!autoScan || target.getType() == Target.Type.NETWORK)
      return;
    ThreadHelper.getSharedExecutor().execute(new Runnable() {
      @Override
      public void run() {
        try {
          System.getTools().nmap.synScan(target, new ScanReceiver(target));
        } catch (ChildManager.ChildNotStartedException e) {
          System.errorLogging(e);
        }
      }
    });
  }

  private class Receiver extends HostReceiver {

    @Override
    public void onHostFound(byte[] macAddress, InetAddress ipAddress, String name) {
      Target t;
      boolean notify = false;
      boolean justFound;

      t = System.getTargetByAddress(ipAddress);
      justFound = t == null;

      if(justFound) {
        t = new Target(ipAddress, macAddress);
        // Alias guardado por el usuario (por MAC) manda sobre el
        // nombre que anuncia la red; sin alias guardado, ese nombre.
        DeviceState.applyPersistentAlias(t);
        if (!t.hasAlias())
          t.setAlias(name);
        DeviceState.markSeen(t);
        System.addOrderedTarget(t);
        notify = true;
      } else {
        DeviceState.markSeen(t);
        DeviceState.applyPersistentAlias(t);
        if (!t.isConnected()) {
          t.setConneced(true);
          notify = true;
        }

        // El nombre de red no pisa un alias guardado por el usuario.
        if (name != null && !name.equals(t.getAlias())
                && DeviceState.persistentAlias(t) == null) {
          t.setAlias(name);
          notify = true;
        }

        //TODO: remove me ( and imports )
        Endpoint e = new Endpoint(ipAddress, macAddress);
        if(!e.equals(t.getEndpoint())) {
          Logger.warning(
                  String.format("target '%s' changed it's mac address from '%s' to '%s'",
                          t.toString(), t.getEndpoint().getHardwareAsString(), e.getHardwareAsString()));
        }
      }

      if(!notify)
        return;

      if(justFound) {
        System.notifyTargetListChanged();
      } else {
        System.notifyTargetListChanged(t);
      }
    }

    @Override
    public void onHostLost(InetAddress ipAddress) {
      Target t = System.getTargetByAddress(ipAddress);

      if(t != null && t.isConnected()) {
        t.setConneced(false);
        System.notifyTargetListChanged(t);
      }
    }

    @Override
    public void onStart(String cmd) {
      synchronized (NetworkRadar.this) {
        if (userScanActive)
          userScanConfirmed = true;
      }
      sendIntent(NRDR_STARTED);
      System.scanThemAll();
    }

    public void onEnd(int exitValue) {
      if (restarting)
        return;
      cancelUserScan();
      sendIntent(NRDR_STOPPED);
    }

    public void onDeath(int signal) {
      if (restarting)
        return;
      Logger.error("network-radar has been killed by signal #" + signal);
      cancelUserScan();
      sendIntent(NRDR_STOPPED);
    }
  }

  private class ScanReceiver extends NMap.SynScanReceiver {

    private final Target target;

    public ScanReceiver(Target target) {
      this.target = target;
    }

    @Override
    public void onPortFound(int port, String protocol) {
      target.addOpenPort(port, Network.Protocol.fromString(protocol));
    }

    @Override
    public void onEnd(int exitCode) {
      super.onEnd(exitCode);
      // Solo un fin limpio cuenta como «escaneado» (0 puertos
      // reales); un fallo deja el estado en «sin escanear».
      if (exitCode == 0)
        DeviceState.markPortScanCompleted(target);
    }
  }
}
