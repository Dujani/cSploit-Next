package org.csploit.android.update;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/**
 * Versión instalada real de cada componente del registro, leída
 * de donde el dato existe en disco. Antes casi todas las tarjetas
 * decían «Desconocido» porque solo se miraba el puntero
 * {@code components/<id>/current}, que no existe hasta que se
 * actualiza ese componente por separado.
 *
 * <p>Fuentes, de más a menos específica:</p>
 * <ol>
 *   <li>APK: versión de la app; core: su {@code VERSION}.</li>
 *   <li>Puntero {@code components/<id>/current} (componente
 *   actualizado y activado) y marcador del overlay aplicado en
 *   filesDir.</li>
 *   <li>{@code VERSION} en la ruta real del core
 *   ({@code tools/<id>/VERSION}: herramientas, ruby y msf); para
 *   ruby/msf, la ruta heredada configurada solo como reserva,
 *   para que un {@code VERSION} viejo no tape el overlay nuevo
 *   y se reofrezca la misma actualización en bucle.</li>
 *   <li>Manifiesto local del core si existe
 *   ({@code VERSIONS}, {@code components-versions.txt} o
 *   {@code tools/VERSIONS}, líneas {@code id=versión} o
 *   {@code id versión}): es donde el core puede declarar las
 *   versiones de daemon, handlers, librerías y datos que trae.</li>
 * </ol>
 *
 * <p>Si ninguna fuente tiene el dato, el componente no aparece en
 * el mapa y la UI dice «Desconocido» de verdad.</p>
 *
 * <p>Solo java.io: testeable en JVM.</p>
 */
public final class InstalledVersions {

  private InstalledVersions() {
  }

  public static Map<String, String> readAll(File filesDir,
                                            File rubyDir,
                                            File msfDir,
                                            String apkVersion) {
    Map<String, String> versions = new HashMap<String, String>();
    if (filesDir == null)
      return versions;
    put(versions, "apk", apkVersion);
    String coreVersion = readFirstLine(new File(filesDir, "VERSION"));
    if (coreVersion == null
            && new File(filesDir, "cSploitd").isFile()) {
      // Core instalado por componentes: no hay paquete "core"
      // que escriba filesDir/VERSION; la versión es la del
      // daemon aplicado (marcador) o activado (puntero).
      coreVersion = readFirstLine(new File(filesDir,
              ComponentOverlay.markerName("daemon")));
      if (coreVersion == null)
        coreVersion = readFirstLine(new File(filesDir,
                "components/daemon/current"));
    }
    put(versions, "core", coreVersion);

    ComponentInstaller installer = new ComponentInstaller(
            new File(filesDir, "components"));
    // Ruby/MSF del core viven en tools/<id> (overlay "."); la
    // ruta heredada (filesDir/ruby|msf o la configurada) solo
    // rellena si no hay puntero/marcador/VERSION del core.
    put(versions, "ruby", runtimeVersion(filesDir, installer,
            "ruby", rubyDir));
    put(versions, "msf", runtimeVersion(filesDir, installer,
            "msf", msfDir));
    for (ComponentRegistry.Info info : ComponentRegistry.all()) {
      if (versions.containsKey(info.id))
        continue;
      String version = installer.installedVersion(info.id);
      if (version == null && info.overlayTarget != null) {
        File target = ".".equals(info.overlayTarget) ? filesDir
                : new File(filesDir, info.overlayTarget);
        version = readFirstLine(new File(target,
                ComponentOverlay.markerName(info.id)));
        if (version == null
                && info.kind == ComponentRegistry.Kind.TOOL)
          // La herramienta vive en tools/<id> aunque su overlay
          // sea "."; filesDir/VERSION es la del core, no la suya.
          version = readFirstLine(new File(filesDir,
                  "tools/" + info.id + "/VERSION"));
      }
      put(versions, info.id, version);
    }

    // Manifiesto local del core: solo rellena huecos.
    String[] localManifests = new String[]{"VERSIONS",
            "components-versions.txt", "tools/VERSIONS"};
    for (String name : localManifests) {
      Map<String, String> declared =
              parseLocalManifest(new File(filesDir, name));
      for (Map.Entry<String, String> entry : declared.entrySet())
        if (!versions.containsKey(entry.getKey()))
          put(versions, entry.getKey(), entry.getValue());
    }
    return versions;
  }

  private static String runtimeVersion(File filesDir,
                                       ComponentInstaller installer,
                                       String id, File legacyDir) {
    String version = installer.installedVersion(id);
    if (version == null)
      version = readFirstLine(new File(filesDir,
              ComponentOverlay.markerName(id)));
    if (version == null)
      version = readFirstLine(new File(filesDir,
              "tools/" + id + "/VERSION"));
    if (version == null && legacyDir != null)
      version = readFirstLine(new File(legacyDir, "VERSION"));
    return version;
  }

  /** Parsea líneas {@code id=versión} / {@code id versión}. */
  static Map<String, String> parseLocalManifest(File file) {
    Map<String, String> result = new HashMap<String, String>();
    if (file == null || !file.isFile())
      return result;
    try {
      BufferedReader reader = new BufferedReader(new FileReader(file));
      try {
        String line;
        while ((line = reader.readLine()) != null) {
          line = line.trim();
          if (line.length() == 0 || line.startsWith("#"))
            continue;
          String id;
          String version;
          int equals = line.indexOf('=');
          if (equals > 0) {
            id = line.substring(0, equals).trim();
            version = line.substring(equals + 1).trim();
          } else {
            String[] parts = line.split("\\s+", 2);
            if (parts.length != 2)
              continue;
            id = parts[0].trim();
            version = parts[1].trim();
          }
          if (ComponentRegistry.isKnown(id)
                  && VersionCompare.isValid(version))
            result.put(id, version);
        }
      } finally {
        reader.close();
      }
    } catch (IOException e) {
      // Manifiesto local ilegible: se ignora, no se inventa nada.
    }
    return result;
  }

  private static void put(Map<String, String> versions, String id,
                          String version) {
    if (version != null && version.trim().length() > 0)
      versions.put(id, version.trim());
  }

  private static String readFirstLine(File file) {
    return ComponentOverlay.readFirstLine(file);
  }
}
