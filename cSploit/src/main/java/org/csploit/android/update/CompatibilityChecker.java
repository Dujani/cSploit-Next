package org.csploit.android.update;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Decide qué actualizaciones del manifiesto firmado son
 * compatibles con lo instalado. Java puro, testeable.
 *
 * <p>Reglas:</p>
 * <ul>
 *   <li>Solo se ofrece un componente si su versión es más nueva
 *   que la instalada (o no hay instalada) y está activado.</li>
 *   <li>Es compatible si todas sus restricciones se cumplen con
 *   la versión efectiva de cada otro componente: la nueva si ese
 *   otro también se actualiza de forma compatible, si no la
 *   instalada. Se resuelve por punto fijo, así una cadena
 *   msf&rarr;ruby se evalúa en conjunto.</li>
 *   <li>Si hay versión más nueva pero incompatible, se informa
 *   sin ofrecer instalación. Igual con {@code latest_version}
 *   marcado no compatible (p. ej. Ruby 4.x frente al MSF
 *   empaquetado).</li>
 * </ul>
 */
public final class CompatibilityChecker {

  public enum Status {
    COMPATIBLE_UPDATE,
    INCOMPATIBLE_NEWER,
    UP_TO_DATE,
    DISABLED
  }

  public static final class Decision {
    public final String componentId;
    public final String currentVersion;
    public final String offeredVersion;
    public final Status status;
    /** Motivo legible cuando es incompatible; null si no aplica. */
    public final String reason;
    public final ReleaseManifest.Component component;

    Decision(String componentId, String currentVersion,
             String offeredVersion, Status status, String reason,
             ReleaseManifest.Component component) {
      this.componentId = componentId;
      this.currentVersion = currentVersion;
      this.offeredVersion = offeredVersion;
      this.status = status;
      this.reason = reason;
      this.component = component;
    }
  }

  /** Perfil del dispositivo para compatibilidad abi/api/app. */
  public static final class DeviceProfile {
    public final String abi;
    public final int apiLevel;
    public final String apkVersion;

    public DeviceProfile(String abi, int apiLevel, String apkVersion) {
      this.abi = abi;
      this.apiLevel = apiLevel;
      this.apkVersion = apkVersion;
    }
  }

  private CompatibilityChecker() {
  }

  /** Motivo de incompatibilidad con el dispositivo, o null. */
  static String deviceIncompatibility(
          ReleaseManifest.Component component, DeviceProfile device) {
    if (device == null)
      return null;
    if (component.abi != null && device.abi != null
            && !component.abi.equals(device.abi))
      return component.id + " " + component.version + " es para "
              + component.abi + " y el dispositivo es " + device.abi;
    if (device.apiLevel < component.minApi)
      return component.id + " " + component.version
              + " exige Android API >= " + component.minApi
              + " (dispositivo: " + device.apiLevel + ")";
    if (device.apiLevel > component.maxApi)
      return component.id + " " + component.version
              + " exige Android API <= " + component.maxApi
              + " (dispositivo: " + device.apiLevel + ")";
    if (component.handlerAbi != null
            && !ComponentRegistry.SUPPORTED_HANDLER_ABI
                    .equals(component.handlerAbi))
      return component.id + " " + component.version
              + " usa interfaz de handler " + component.handlerAbi
              + " y esta app soporta "
              + ComponentRegistry.SUPPORTED_HANDLER_ABI
              + ": requiere APK nueva";
    return null;
  }

  /**
   * @param currentVersions versiones instaladas por componente
   *                        (valor null o ausente = no instalado)
   * @param manifest        manifiesto ya verificado
   * @param enabled         componentes activados en ajustes
   */
  public static List<Decision> evaluate(
          Map<String, String> currentVersions,
          ReleaseManifest manifest, Set<String> enabled) {
    return evaluate(currentVersions, manifest, enabled, null);
  }

  public static List<Decision> evaluate(
          Map<String, String> currentVersions,
          ReleaseManifest manifest, Set<String> enabled,
          DeviceProfile device) {
    List<Decision> decisions = new ArrayList<Decision>();
    if (manifest == null)
      return decisions;

    // Candidatos: más nuevos que lo instalado y activados.
    Map<String, ReleaseManifest.Component> candidates =
            new LinkedHashMap<String, ReleaseManifest.Component>();
    for (ReleaseManifest.Component component : manifest.all()) {
      if (enabled != null && !enabled.contains(component.id))
        continue;
      String current = currentVersions == null
              ? null : currentVersions.get(component.id);
      if (current == null
              || VersionCompare.isNewer(component.version, current))
        candidates.put(component.id, component);
    }

    // Punto fijo: retirar candidatos cuyas restricciones no se
    // cumplen con las versiones efectivas restantes.
    Map<String, String> incompatibleReasons =
            new LinkedHashMap<String, String>();
    boolean changed = true;
    while (changed) {
      changed = false;
      List<String> toRemove = new ArrayList<String>();
      for (ReleaseManifest.Component candidate
              : candidates.values()) {
        String reason = deviceIncompatibility(candidate, device);
        if (reason == null && !isConsumable(candidate.id))
          // Activarlo no cambiaría la ejecución (ver
          // ComponentRegistry.Info.consumable): se informa como
          // no compatible con el motivo, no se instala fingiendo.
          reason = candidate.id + " " + candidate.version
                  + " aún no lo consume la app"
                  + " (requiere APK/core nuevo)";
        if (reason == null)
          reason = firstUnmetRequirement(candidate,
                  currentVersions, candidates);
        if (reason != null) {
          toRemove.add(candidate.id);
          incompatibleReasons.put(candidate.id, reason);
        }
      }
      for (String id : toRemove) {
        candidates.remove(id);
        changed = true;
      }
    }

    for (ReleaseManifest.Component component : manifest.all()) {
      String current = currentVersions == null
              ? null : currentVersions.get(component.id);
      if (enabled != null && !enabled.contains(component.id)) {
        decisions.add(new Decision(component.id, current,
                component.version, Status.DISABLED, null, component));
        continue;
      }
      if (candidates.containsKey(component.id)) {
        decisions.add(new Decision(component.id, current,
                component.version, Status.COMPATIBLE_UPDATE, null,
                component));
      } else if (incompatibleReasons.containsKey(component.id)) {
        decisions.add(new Decision(component.id, current,
                component.version, Status.INCOMPATIBLE_NEWER,
                incompatibleReasons.get(component.id), component));
      } else if (component.latestVersion != null
              && !component.latestCompatible
              && (current == null || VersionCompare.isNewer(
                      component.latestVersion, current))
              && VersionCompare.isNewer(component.latestVersion,
                      component.version)) {
        // Hay algo más nuevo que lo ofrecido, pero aún no
        // compatible: avisar sin instalar.
        String reason = component.latestReason != null
                ? component.latestReason
                : "aún no compatible con el resto de componentes";
        decisions.add(new Decision(component.id, current,
                component.latestVersion, Status.INCOMPATIBLE_NEWER,
                reason, component));
      } else {
        decisions.add(new Decision(component.id, current,
                component.version, Status.UP_TO_DATE, null, component));
      }
    }
    return decisions;
  }

  private static boolean isConsumable(String id) {
    ComponentRegistry.Info info = ComponentRegistry.get(id);
    return info != null && info.consumable;
  }

  private static String firstUnmetRequirement(
          ReleaseManifest.Component candidate,
          Map<String, String> currentVersions,
          Map<String, ReleaseManifest.Component> candidates) {
    for (Map.Entry<String, String> requirement
            : candidate.requires.entrySet()) {
      String otherId = requirement.getKey();
      String constraint = requirement.getValue();
      String effective;
      ReleaseManifest.Component otherCandidate =
              candidates.get(otherId);
      if (otherCandidate != null)
        effective = otherCandidate.version;
      else
        effective = currentVersions == null
                ? null : currentVersions.get(otherId);
      if (effective == null
              || !VersionCompare.satisfies(effective, constraint)) {
        String reason = candidate.id + " " + candidate.version
                + " requiere " + otherId + " " + constraint
                + " (efectivo: "
                + (effective == null ? "no instalado" : effective)
                + ")";
        if ("apk".equals(otherId))
          reason += ": requiere APK nueva";
        return reason;
      }
    }
    return null;
  }

  public static List<Decision> compatible(List<Decision> decisions) {
    List<Decision> result = new ArrayList<Decision>();
    for (Decision decision : decisions)
      if (decision.status == Status.COMPATIBLE_UPDATE)
        result.add(decision);
    return result;
  }

  public static List<Decision> incompatible(List<Decision> decisions) {
    List<Decision> result = new ArrayList<Decision>();
    for (Decision decision : decisions)
      if (decision.status == Status.INCOMPATIBLE_NEWER)
        result.add(decision);
    return result;
  }
}
