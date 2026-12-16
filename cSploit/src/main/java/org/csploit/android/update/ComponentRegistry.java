package org.csploit.android.update;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Registro de TODO lo actualizable/descargable que usa la app:
 * APK, core completo, cada pieza dentro del core (daemon,
 * handlers, herramientas y librerías), Ruby, MSF, gemas y
 * fuentes de datos. Java puro, testeable.
 *
 * <p>Cada componente se instala versionado en su propio
 * directorio {@code components/<id>/<versión>} con un puntero
 * {@code current} intercambiado atómicamente, así se actualiza
 * sin recompilar el APK y se puede revertir (rollback) si el
 * arranque o el handshake fallan.</p>
 */
public final class ComponentRegistry {

  public enum Kind {
    APK, CORE, DAEMON, HANDLER, TOOL, LIBRARY, RUNTIME, DATA_SOURCE
  }

  public static final class Info {
    public final String id;
    public final String displayName;
    public final Kind kind;
    /** Directorio relativo a filesDir donde vive el componente. */
    public final String installDir;
    /** true si tras actualizar hay que comprobar arranque/handshake. */
    public final boolean needsHealthCheck;
    /** Interfaz/ABI de handler que la app sabe cargar (handlers). */
    public final String handlerAbi;

    Info(String id, String displayName, Kind kind, String installDir,
         boolean needsHealthCheck, String handlerAbi) {
      this.id = id;
      this.displayName = displayName;
      this.kind = kind;
      this.installDir = installDir;
      this.needsHealthCheck = needsHealthCheck;
      this.handlerAbi = handlerAbi;
    }
  }

  /** ABI de handler soportada por esta versión de la app. */
  public static final String SUPPORTED_HANDLER_ABI = "1";

  private static final Map<String, Info> REGISTRY =
          new LinkedHashMap<String, Info>();

  private static void add(String id, String name, Kind kind,
                          boolean healthCheck) {
    REGISTRY.put(id, new Info(id, name, kind, "components/" + id,
            healthCheck, kind == Kind.HANDLER
                    ? SUPPORTED_HANDLER_ABI : null));
  }

  static {
    add("apk", "Aplicación (APK)", Kind.APK, false);
    add("core", "Core completo", Kind.CORE, true);
    add("daemon", "Daemon cSploitd", Kind.DAEMON, true);
    // Handlers: uno por herramienta, con su configuración de
    // parseo en el paquete (handler.json) e interfaz versionada.
    String[] tools = new String[]{"nmap", "hydra", "ettercap",
            "tcpdump", "arpspoof", "network-radar", "fusemounts",
            "msfrpcd"};
    for (String tool : tools)
      add("handler-" + tool, "Handler " + tool, Kind.HANDLER, true);
    // Herramientas dentro del core.
    add("nmap", "Nmap", Kind.TOOL, false);
    add("hydra", "Hydra", Kind.TOOL, false);
    add("ettercap", "Ettercap", Kind.TOOL, false);
    add("tcpdump", "Tcpdump", Kind.TOOL, false);
    add("arpspoof", "Arpspoof", Kind.TOOL, false);
    add("network-radar", "Network Radar", Kind.TOOL, true);
    add("fusemounts", "Fusemounts", Kind.TOOL, false);
    // Runtime y framework.
    add("ruby", "Ruby", Kind.RUNTIME, true);
    add("msf", "Metasploit Framework", Kind.RUNTIME, true);
    add("gems", "Gemas de Ruby/MSF", Kind.RUNTIME, true);
    // Librerías del core.
    String[] libraries = new String[]{"openssl", "libpcap", "libnet",
            "libssh", "curl", "pcre2", "libxml2", "sqlite", "zlib",
            "expat", "c-ares", "libyaml", "ncurses", "readline",
            "libidn2", "mariadb-connector", "freetds", "neon",
            "libedit", "libtommath", "apr", "apr-util", "openldap",
            "libpq", "unixodbc", "subversion", "libxslt"};
    for (String library : libraries)
      add(library, library, Kind.LIBRARY, false);
    // Fuentes de datos descargables.
    add("data-exploitdb", "Datos Exploit-DB", Kind.DATA_SOURCE, false);
    add("data-cve", "Datos CVE", Kind.DATA_SOURCE, false);
    add("data-rapid7", "Datos Rapid7", Kind.DATA_SOURCE, false);
    add("data-routerpwn", "Datos RouterPwn", Kind.DATA_SOURCE, false);
    add("data-nmap", "Datos Nmap (servicios/MAC/scripts)",
            Kind.DATA_SOURCE, false);
    add("data-ettercap", "Datos Ettercap", Kind.DATA_SOURCE, false);
    add("data-wifi-keygens", "Datos keygens WiFi",
            Kind.DATA_SOURCE, false);
  }

  private ComponentRegistry() {
  }

  public static Info get(String id) {
    return id == null ? null : REGISTRY.get(id);
  }

  public static boolean isKnown(String id) {
    return get(id) != null;
  }

  public static List<Info> all() {
    return new ArrayList<Info>(REGISTRY.values());
  }

  public static List<String> ids() {
    return new ArrayList<String>(REGISTRY.keySet());
  }
}
