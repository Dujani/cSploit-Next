package org.csploit.android.net;

import android.content.SharedPreferences;
import android.os.SystemClock;

import org.csploit.android.core.ActivityLog;
import org.csploit.android.core.System;

import java.net.InetAddress;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Estado honesto de dispositivos compartido por Dispositivos, Red y
 * Herramientas: conteo de dispositivos reales, alias persistente por
 * MAC (o por host en remotos), escaneo de puertos completado y última
 * vez visto. Nada aquí inventa datos: todo sale del objetivo, de la
 * red actual o de preferencias escritas por acciones reales del
 * usuario/escáner.
 */
public final class DeviceState {

  private static final String ALIAS_PREFIX = "UI_ALIAS_";
  private static final String PORTSCAN_DONE_PREFIX = "UI_PORTSCAN_DONE_";

  /** Última vez visto (elapsedRealtime) por clave de objetivo. */
  private static final Map<String, Long> LAST_SEEN =
          new ConcurrentHashMap<String, Long>();

  private DeviceState() {
  }

  /**
   * Clave estable de un objetivo: MAC en endpoints con hardware,
   * host en remotos, IP como último recurso. null si no hay nada
   * estable (p. ej. la red).
   */
  public static String keyOf(Target target) {
    if (target == null)
      return null;
    if (target.getType() == Target.Type.ENDPOINT
            && target.getEndpoint() != null) {
      String mac = target.getEndpoint().getHardwareAsString();
      if (mac != null && !mac.isEmpty())
        return mac.toUpperCase(Locale.US);
      InetAddress address = target.getAddress();
      return address == null ? null : address.getHostAddress();
    }
    if (target.getType() == Target.Type.REMOTE) {
      String host = target.getHostname();
      if (host != null && !host.isEmpty())
        return host.toLowerCase(Locale.US);
      InetAddress address = target.getAddress();
      return address == null ? null : address.getHostAddress();
    }
    return null;
  }

  /** true si es la puerta de enlace actual. */
  public static boolean isGateway(Target target) {
    return target != null && target.isRouter();
  }

  /** true si es este teléfono (dirección local actual). */
  public static boolean isThisDevice(Target target) {
    if (target == null || target.getType() != Target.Type.ENDPOINT
            || target.getAddress() == null)
      return false;
    try {
      Network network = System.getNetwork();
      return network != null && network.getLocalAddress() != null
              && target.getAddress().equals(network.getLocalAddress());
    } catch (Exception e) {
      return false;
    }
  }

  /**
   * Dispositivo real de la red local a efectos de conteo: endpoint
   * conectado que no es la red, ni la puerta de enlace, ni este
   * teléfono, ni un objetivo perdido/desconectado. Los remotos no
   * cuentan como dispositivos de la red local.
   */
  public static boolean isRealDevice(Target target) {
    return target != null
            && target.getType() == Target.Type.ENDPOINT
            && target.isConnected()
            && !isGateway(target)
            && !isThisDevice(target);
  }

  /** Conteo de dispositivos reales (ver isRealDevice). */
  public static int countRealDevices(List<Target> targets) {
    int count = 0;
    if (targets != null)
      for (Target target : targets)
        if (isRealDevice(target))
          count++;
    return count;
  }

  // ------------------------------------------------------------------
  // Alias persistente (fuera de sesión, por MAC/host)
  // ------------------------------------------------------------------

  private static SharedPreferences settings() {
    try {
      return System.getSettings();
    } catch (Exception e) {
      return null;
    }
  }

  /** Alias guardado por el usuario para este objetivo, o null. */
  public static String persistentAlias(Target target) {
    String key = keyOf(target);
    SharedPreferences prefs = settings();
    if (key == null || prefs == null)
      return null;
    String alias = prefs.getString(ALIAS_PREFIX + key, null);
    return alias == null || alias.trim().isEmpty() ? null : alias.trim();
  }

  /**
   * Aplica el alias persistente si el objetivo no trae ya uno de
   * sesión. El alias de sesión (guardado en el fichero de sesión)
   * manda: no se pisa.
   */
  public static void applyPersistentAlias(Target target) {
    if (target == null || target.hasAlias())
      return;
    String alias = persistentAlias(target);
    if (alias != null)
      target.setAlias(alias);
  }

  /**
   * Guarda (o borra, si queda vacío) el alias del usuario para que
   * sobreviva a sesiones y reinicios. La red no tiene clave estable
   * y su alias sigue siendo solo de sesión.
   */
  public static void savePersistentAlias(Target target, String alias) {
    String key = keyOf(target);
    SharedPreferences prefs = settings();
    if (key == null || prefs == null)
      return;
    SharedPreferences.Editor editor = prefs.edit();
    if (alias == null || alias.trim().isEmpty())
      editor.remove(ALIAS_PREFIX + key);
    else
      editor.putString(ALIAS_PREFIX + key, alias.trim());
    editor.apply();
  }

  // ------------------------------------------------------------------
  // Escaneo de puertos completado («0 puertos» frente a «sin escanear»)
  // ------------------------------------------------------------------

  /** Marca que un escaneo de puertos de este objetivo terminó bien. */
  public static void markPortScanCompleted(Target target) {
    if (target == null)
      return;
    target.setPortScanCompleted(true);
    String key = keyOf(target);
    SharedPreferences prefs = settings();
    if (key != null && prefs != null)
      prefs.edit()
              .putLong(PORTSCAN_DONE_PREFIX + key,
                      java.lang.java.lang.System.currentTimeMillis())
              .apply();
    ActivityLog.record(ActivityLog.Type.SCAN, key,
            target.getOpenPorts().size());
    System.notifyTargetListChanged(target);
  }

  /** Cuando termino el ultimo escaneo de puertos guardado, o 0. */
  public static long lastPortScanTimestamp(Target target) {
    String key = keyOf(target);
    SharedPreferences prefs = settings();
    if (key == null || prefs == null)
      return 0L;
    return prefs.getLong(PORTSCAN_DONE_PREFIX + key, 0L);
  }

  /**
   * true solo si consta un escaneo de puertos completado (en esta
   * sesión o guardado) o si ya hay puertos abiertos detectados, lo
   * que implica que hubo escaneo. En caso contrario el estado
   * honesto es «sin escanear», no «0 puertos».
   */
  public static boolean hasCompletedPortScan(Target target) {
    if (target == null)
      return false;
    if (target.isPortScanCompleted() || target.hasOpenPorts())
      return true;
    String key = keyOf(target);
    SharedPreferences prefs = settings();
    return key != null && prefs != null
            && prefs.getLong(PORTSCAN_DONE_PREFIX + key, 0L) > 0L;
  }

  // ------------------------------------------------------------------
  // Última vez visto (refresco de «En línea»)
  // ------------------------------------------------------------------

  /** Registra que el radar acaba de ver este objetivo. */
  public static void markSeen(Target target) {
    String key = keyOf(target);
    if (key != null)
      LAST_SEEN.put(key, SystemClock.elapsedRealtime());
  }

  /** elapsedRealtime de la última vez visto, o 0 si no consta. */
  public static long lastSeenElapsed(Target target) {
    String key = keyOf(target);
    if (key == null)
      return 0L;
    Long seen = LAST_SEEN.get(key);
    return seen == null ? 0L : seen.longValue();
  }
}
