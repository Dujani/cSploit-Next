package org.csploit.android.update;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Configuración de parseo de un handler, incluida en su paquete
 * actualizable ({@code handler.conf}): así una herramienta nueva
 * se adapta actualizando su handler y sus patrones, sin tocar
 * código de la app ni recompilar el APK.
 *
 * <p>Formato clave=valor:</p>
 * <pre>
 * handler_abi=1
 * tool=nmap
 * tool_version=&gt;=7.90,&lt;8.0
 * pattern.host=^Host: (\S+)
 * pattern.port=^(\d+)/(tcp|udp)\s+open
 * </pre>
 *
 * <p>Solo se acepta si {@code handler_abi} coincide con la
 * interfaz que la app sabe cargar y todos los patrones compilan.</p>
 */
public final class HandlerConfig {

  public final String handlerAbi;
  public final String tool;
  public final String toolVersionConstraint;
  public final Map<String, Pattern> patterns;

  private HandlerConfig(String handlerAbi, String tool,
                        String toolVersionConstraint,
                        Map<String, Pattern> patterns) {
    this.handlerAbi = handlerAbi;
    this.tool = tool;
    this.toolVersionConstraint = toolVersionConstraint;
    this.patterns = patterns;
  }

  /** Parsea; null si es inválido o la ABI no es soportada. */
  public static HandlerConfig parse(String text) {
    if (text == null || text.length() > 65536)
      return null;
    String abi = null;
    String tool = null;
    String toolVersion = null;
    Map<String, Pattern> patterns =
            new LinkedHashMap<String, Pattern>();
    for (String rawLine : text.split("\n")) {
      String line = rawLine.trim();
      if (line.length() == 0 || line.startsWith("#"))
        continue;
      int equals = line.indexOf('=');
      if (equals <= 0)
        return null;
      String key = line.substring(0, equals).trim();
      String value = line.substring(equals + 1).trim();
      if ("handler_abi".equals(key)) {
        abi = value;
      } else if ("tool".equals(key)) {
        tool = value;
      } else if ("tool_version".equals(key)) {
        toolVersion = value;
      } else if (key.startsWith("pattern.")) {
        String name = key.substring("pattern.".length());
        if (!name.matches("[a-z0-9_]{1,64}") || value.length() > 1024)
          return null;
        try {
          if (patterns.put(name, Pattern.compile(value)) != null)
            return null;
        } catch (PatternSyntaxException e) {
          return null;
        }
      } else {
        return null;
      }
    }
    if (!ComponentRegistry.SUPPORTED_HANDLER_ABI.equals(abi)
            || tool == null || !ComponentRegistry.isKnown(tool)
            || patterns.isEmpty())
      return null;
    return new HandlerConfig(abi, tool, toolVersion, patterns);
  }

  /** true si esta configuración sirve para esa versión de herramienta. */
  public boolean supportsToolVersion(String version) {
    return toolVersionConstraint == null
            || VersionCompare.satisfies(version, toolVersionConstraint);
  }
}
