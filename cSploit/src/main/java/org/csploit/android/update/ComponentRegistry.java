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
    // displayName es solo el nombre propio/de reserva: el texto
    // visible localizado lo resuelve ComponentNames por id/kind,
    // sin tocar ids ni claves del manifiesto.
    add("apk", "Application (APK)", Kind.APK, false);
    add("core", "Full core", Kind.CORE, true);
    add("daemon", "cSploitd daemon", Kind.DAEMON, true);
    // Handlers: uno por herramienta, con su configuración de
    // parseo en el paquete (handler.json) e interfaz versionada.
    String[] tools = new String[]{"nmap", "hydra", "ettercap",
            "tcpdump", "arpspoof", "network-radar", "fusemounts",
            "msfrpcd"};
    for (String tool : tools)
      add("handler-" + tool, tool + " handler", Kind.HANDLER, true);
    // Herramientas dentro del core.
    add("nmap", "Nmap", Kind.TOOL, false);
    add("hydra", "Hydra", Kind.TOOL, false);
    add("ettercap", "Ettercap", Kind.TOOL, false);
    add("tcpdump", "Tcpdump", Kind.TOOL, false);
    add("arpspoof", "Arpspoof", Kind.TOOL, false);
    add("network-radar", "Network radar", Kind.TOOL, true);
    add("fusemounts", "Fusemounts", Kind.TOOL, false);
    // Runtime y framework.
    add("ruby", "Ruby", Kind.RUNTIME, true);
    add("msf", "Metasploit Framework", Kind.RUNTIME, true);
    add("gems", "Ruby/MSF gems", Kind.RUNTIME, true);
    // Librerías del core.
    // id -> nombre propio visible (el id no cambia).
    String[][] libraries = new String[][]{
            {"openssl", "OpenSSL"}, {"libpcap", "libpcap"},
            {"libnet", "libnet"}, {"libssh", "libssh"},
            {"curl", "curl"}, {"pcre2", "PCRE2"},
            {"libxml2", "libxml2"}, {"sqlite", "SQLite"},
            {"zlib", "zlib"}, {"expat", "Expat"},
            {"c-ares", "c-ares"}, {"libyaml", "libyaml"},
            {"ncurses", "ncurses"}, {"readline", "Readline"},
            {"libidn2", "libidn2"},
            {"mariadb-connector", "MariaDB Connector"},
            {"freetds", "FreeTDS"}, {"neon", "neon"},
            {"libedit", "libedit"}, {"libtommath", "libtommath"},
            {"apr", "APR"}, {"apr-util", "APR-util"},
            {"openldap", "OpenLDAP"}, {"libpq", "libpq"},
            {"unixodbc", "unixODBC"}, {"subversion", "Subversion"},
            {"libxslt", "libxslt"}};
    for (String[] library : libraries)
      add(library[0], library[1], Kind.LIBRARY, false);
    // Fuentes de datos descargables.
    add("data-exploitdb", "Exploit-DB data", Kind.DATA_SOURCE, false);
    add("data-cve", "CVE data", Kind.DATA_SOURCE, false);
    add("data-rapid7", "Rapid7 data", Kind.DATA_SOURCE, false);
    add("data-routerpwn", "RouterPwn data", Kind.DATA_SOURCE, false);
    add("data-nmap", "Nmap data (services/MAC/scripts)",
            Kind.DATA_SOURCE, false);
    add("data-ettercap", "Ettercap data", Kind.DATA_SOURCE, false);
    add("data-wifi-keygens", "WiFi key generator data",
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
