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
    /**
     * true si la ejecución consume de verdad la versión activada:
     * apk/core/ruby/msf se instalan en su ruta real y las
     * herramientas (y datos nmap/ettercap) se aplican como overlay
     * sobre {@code tools/<herramienta>} (ver ComponentOverlay).
     * El resto (daemon, handlers, librerías, gemas y demás fuentes
     * de datos) aún no puede consumirse: el daemon carga handlers y
     * librerías desde el core con una disposición que no está en
     * este repo y las fuentes de datos se consultan en línea.
     * Esos componentes se marcan no compatibles con ese motivo:
     * no se descargan ni se activan fingiendo una actualización.
     */
    public final boolean consumable;
    /**
     * Directorio relativo a filesDir sobre el que se aplica el
     * overlay del componente activado, o null si se instala
     * directamente en su ruta real o si no es consumible.
     */
    public final String overlayTarget;

    Info(String id, String displayName, Kind kind, String installDir,
         boolean needsHealthCheck, String handlerAbi,
         boolean consumable, String overlayTarget) {
      this.id = id;
      this.displayName = displayName;
      this.kind = kind;
      this.installDir = installDir;
      this.needsHealthCheck = needsHealthCheck;
      this.handlerAbi = handlerAbi;
      this.consumable = consumable;
      this.overlayTarget = overlayTarget;
    }
  }

  /** ABI de handler soportada por esta versión de la app. */
  public static final String SUPPORTED_HANDLER_ABI = "1";

  private static final Map<String, Info> REGISTRY =
          new LinkedHashMap<String, Info>();

  private static void add(String id, String name, Kind kind,
                          boolean healthCheck) {
    add(id, name, kind, healthCheck, false, null);
  }

  private static void add(String id, String name, Kind kind,
                          boolean healthCheck, boolean consumable,
                          String overlayTarget) {
    REGISTRY.put(id, new Info(id, name, kind, "components/" + id,
            healthCheck, kind == Kind.HANDLER
                    ? SUPPORTED_HANDLER_ABI : null,
            consumable, overlayTarget));
  }

  /** Herramienta del core: se consume como overlay en tools/<id>. */
  private static void addTool(String id, String name, Kind kind,
                              boolean healthCheck) {
    add(id, name, kind, healthCheck, true, "tools/" + id);
  }

  static {
    add("apk", "Aplicación (APK)", Kind.APK, false, true, null);
    add("core", "Core completo", Kind.CORE, true, true, null);
    add("daemon", "Daemon cSploitd", Kind.DAEMON, true);
    // Handlers: uno por herramienta, con su configuración de
    // parseo en el paquete (handler.json) e interfaz versionada.
    String[] tools = new String[]{"nmap", "hydra", "ettercap",
            "tcpdump", "arpspoof", "network-radar", "fusemounts",
            "msfrpcd"};
    for (String tool : tools)
      add("handler-" + tool, "Handler " + tool, Kind.HANDLER, true);
    // Herramientas dentro del core.
    addTool("nmap", "Nmap", Kind.TOOL, false);
    addTool("hydra", "Hydra", Kind.TOOL, false);
    addTool("ettercap", "Ettercap", Kind.TOOL, false);
    addTool("tcpdump", "Tcpdump", Kind.TOOL, false);
    addTool("arpspoof", "Arpspoof", Kind.TOOL, false);
    addTool("network-radar", "Network Radar", Kind.TOOL, true);
    addTool("fusemounts", "Fusemounts", Kind.TOOL, false);
    // Runtime y framework.
    add("ruby", "Ruby", Kind.RUNTIME, true, true, null);
    add("msf", "Metasploit Framework", Kind.RUNTIME, true, true, null);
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
    // Datos que la app/daemon leen de disco: overlay sobre la
    // carpeta real de la herramienta.
    add("data-nmap", "Datos Nmap (servicios/MAC/scripts)",
            Kind.DATA_SOURCE, false, true, "tools/nmap");
    add("data-ettercap", "Datos Ettercap", Kind.DATA_SOURCE, false,
            true, "tools/ettercap/share");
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
