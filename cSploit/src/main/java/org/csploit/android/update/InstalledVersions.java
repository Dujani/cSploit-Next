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
 *   <li>APK: versión de la app; core/ruby/msf: su {@code VERSION}.</li>
 *   <li>Puntero {@code components/<id>/current} (componente
 *   actualizado y activado).</li>
 *   <li>Marcador del overlay aplicado en el destino real
 *   ({@code tools/<herramienta>}).</li>
 *   <li>{@code VERSION} dentro del destino real de la herramienta
 *   (lo que trae el core).</li>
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
    put(versions, "core", readFirstLine(new File(filesDir, "VERSION")));
    if (rubyDir != null)
      put(versions, "ruby",
              readFirstLine(new File(rubyDir, "VERSION")));
    if (msfDir != null)
      put(versions, "msf", readFirstLine(new File(msfDir, "VERSION")));

    ComponentInstaller installer = new ComponentInstaller(
            new File(filesDir, "components"));
    for (ComponentRegistry.Info info : ComponentRegistry.all()) {
      if (versions.containsKey(info.id))
        continue;
      String version = installer.installedVersion(info.id);
      if (version == null && info.overlayTarget != null) {
        File target = new File(filesDir, info.overlayTarget);
        version = readFirstLine(new File(target,
                ComponentOverlay.markerName(info.id)));
        if (version == null && info.kind == ComponentRegistry.Kind.TOOL)
          version = readFirstLine(new File(target, "VERSION"));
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
