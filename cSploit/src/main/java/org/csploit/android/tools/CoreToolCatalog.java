package org.csploit.android.tools;

import org.csploit.android.update.ComponentRegistry;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Catálogo completo de herramientas del core (release
 * core-v2.0.1), tal como consta en {@link ComponentRegistry}:
 * las herramientas de {@code tools/<id>/}, Ruby, Metasploit y el
 * handler msfrpcd. No se inventa ninguna: sslstrip no viene en
 * el core y consta como tal, y dnsspoof no es un binario aparte
 * sino el plugin dns_spoof de ettercap que ya usa MitM.
 *
 * <p>Cada entrada sabe cómo se lanza de verdad (módulo existente,
 * comando del daemon o servicio interno sin pantalla propia) y
 * qué exige (instalada, root). {@link #evaluate} decide el
 * estado visible con el motivo real en español; la UI no finge
 * que algo puede correr si falta el componente o el privilegio.
 * Java puro salvo el registro: testeable en JVM.</p>
 */
public final class CoreToolCatalog {

    /** Cómo se ejecuta la herramienta cuando está lista. */
    public enum Launch {
        /** Módulo/plugin existente de la app. */
        PLUGIN,
        /** Comando fijo por el daemon (handler raw, allowlist). */
        DAEMON_COMMAND,
        /** Servicio interno del daemon, sin pantalla propia. */
        INTERNAL,
        /** No viene en el core: no hay nada que lanzar. */
        NOT_IN_CORE
    }

    /** Estado visible de una herramienta para este objetivo. */
    public enum State {
        READY,
        NOT_INSTALLED,
        REQUIRES_ROOT,
        NO_PLUGIN_FOR_TARGET,
        INTERNAL_ONLY,
        NOT_IN_CORE
    }

    /** Categoría del catálogo (chips de la imagen Core). */
    public enum Category {
        RED("Red"), ANALISIS("Análisis"),
        EXPLOTACION("Explotación"), UTILIDADES("Utilidades");

        public final String label;

        Category(String label) {
            this.label = label;
        }
    }

    /** Filtro de estado del catálogo (chips de la imagen). */
    public enum Filter {
        TODOS, INSTALADAS, LISTAS, NO_INSTALADAS
    }

    public static final class Entry {
        public final String id;
        public final String name;
        public final String description;
        public final Category category;
        /** Id en ComponentRegistry, o null si no es componente. */
        public final String componentId;
        /** Requiere root real (red cruda o daemon). */
        public final boolean requiresRoot;
        public final Launch launch;
        /** Clase simple del plugin, si launch == PLUGIN. */
        public final String pluginClassName;
        /** Comando fijo del daemon, si launch == DAEMON_COMMAND. */
        public final String daemonCommand;
        /** Motivo/explicación extra en español, o null. */
        public final String note;

        Entry(String id, String name, String description,
              Category category,
              String componentId, boolean requiresRoot, Launch launch,
              String pluginClassName, String daemonCommand,
              String note) {
            this.id = id;
            this.name = name;
            this.description = description;
            this.category = category;
            this.componentId = componentId;
            this.requiresRoot = requiresRoot;
            this.launch = launch;
            this.pluginClassName = pluginClassName;
            this.daemonCommand = daemonCommand;
            this.note = note;
        }
    }

    /** Estado evaluado con su motivo visible en español. */
    public static final class Status {
        public final State state;
        public final String reason;

        Status(State state, String reason) {
            this.state = state;
            this.reason = reason;
        }

        public boolean isReady() {
            return state == State.READY;
        }
    }

    private static final List<Entry> ENTRIES = build();

    private CoreToolCatalog() {
    }

    public static List<Entry> all() {
        return Collections.unmodifiableList(ENTRIES);
    }

    public static Entry byId(String id) {
        if (id == null)
            return null;
        for (Entry entry : ENTRIES)
            if (entry.id.equals(id))
                return entry;
        return null;
    }

    private static List<Entry> build() {
        List<Entry> list = new ArrayList<Entry>();
        list.add(new Entry("nmap", "Nmap",
                "Escaneo de puertos y servicios del objetivo.",
                Category.RED, "nmap", false, Launch.PLUGIN, "PortScanner", null,
                "Sin root escanea en modo TCP connect propio; con "
                        + "root/daemon usa nmap SYN del core."));
        list.add(new Entry("hydra", "Hydra",
                "Descifrador de inicios de sesión en red.",
                Category.EXPLOTACION, "hydra", true, Launch.PLUGIN, "LoginCracker", null,
                "Se ejecuta por el daemon del core."));
        list.add(new Entry("ettercap", "Ettercap",
                "MitM en LAN: ARP spoofing, sniffing y filtros.",
                Category.RED, "ettercap", true, Launch.PLUGIN, "MITM", null,
                "Red cruda: exige root (CAP_NET_RAW/CAP_NET_ADMIN); "
                        + "Shizuku (shell) no basta."));
        list.add(new Entry("dnsspoof", "DNS spoofing (ettercap)",
                "Respuestas DNS falsas vía el plugin dns_spoof de "
                        + "ettercap, dentro de MitM.",
                Category.RED, "ettercap", true, Launch.PLUGIN, "MITM", null,
                "No es un binario aparte en el core: es una función "
                        + "de ettercap y exige root igual que MitM."));
        list.add(new Entry("tcpdump", "tcpdump",
                "Captura de paquetes (sniffer de MitM).",
                Category.ANALISIS, "tcpdump", true, Launch.PLUGIN, "MITM", null,
                "Capturar en la interfaz exige root; Shizuku "
                        + "(shell) no da CAP_NET_RAW."));
        list.add(new Entry("arpspoof", "arpspoof",
                "Envenenamiento ARP para MitM en la LAN.",
                Category.RED, "arpspoof", true, Launch.PLUGIN, "MITM", null,
                "Red cruda: exige root (CAP_NET_RAW/CAP_NET_ADMIN)."));
        list.add(new Entry("ruby", "Ruby",
                "Intérprete Ruby del core (base de Metasploit).",
                Category.UTILIDADES, "ruby", true, Launch.DAEMON_COMMAND, null, "ruby -v",
                "Se comprueba ejecutando «ruby -v» por el daemon "
                        + "(handler raw, allowlist)."));
        list.add(new Entry("msf", "Metasploit (msfconsole)",
                "Framework de explotación: sesiones y consola.",
                Category.EXPLOTACION, "msf", true, Launch.PLUGIN, "Sessions", null,
                "La consola del core se usa desde Sesiones/"
                        + "Consola remota, con el daemon root."));
        list.add(new Entry("msfrpcd", "msfrpcd",
                "Servicio RPC de Metasploit que usa la app.",
                Category.EXPLOTACION, "handler-msfrpcd", true, Launch.INTERNAL, null, null,
                "Servicio interno: lo arranca la app cuando un "
                        + "módulo de Metasploit lo necesita; no tiene "
                        + "pantalla propia."));
        // network-radar/fusemounts: el core publica sus handlers
        // (handler-network-radar/handler-fusemounts, en
        // Actualizaciones) pero NO los binarios
        // tools/network-radar/network-radar ni
        // tools/fusemounts/fusemounts: no se ofrecen como
        // herramientas descargables que no existen.
        list.add(new Entry("network-radar", "Network radar",
                "Descubrimiento de dispositivos en la red local.",
                Category.RED, null, true, Launch.NOT_IN_CORE, null, null,
                "No viene en el core core-v2.0.1: solo consta su "
                        + "handler (handler-network-radar en "
                        + "Actualizaciones), sin el binario "
                        + "tools/network-radar. El escaneo de red "
                        + "de la app no depende de este binario."));
        list.add(new Entry("fusemounts", "Fusemounts",
                "Detección de montajes FUSE para ejecutar el core.",
                Category.UTILIDADES, null, true, Launch.NOT_IN_CORE, null, null,
                "No viene en el core core-v2.0.1: solo consta su "
                        + "handler (handler-fusemounts en "
                        + "Actualizaciones), sin el binario "
                        + "tools/fusemounts."));
        list.add(new Entry("sslstrip", "sslstrip",
                "No viene en el core core-v2.0.1.",
                Category.ANALISIS, null, true, Launch.NOT_IN_CORE, null, null,
                "No consta en el registro de componentes del core "
                        + "ni como binario: no se ofrece como si "
                        + "existiera. Si se publica como componente, "
                        + "aparecerá en Actualizaciones."));
        return list;
    }

    /**
     * Estado real para mostrar y decidir el clic. El orden de
     * motivos es: no existe en el core → no instalada → falta
     * root → sin módulo para este objetivo → interna → lista.
     * Así el botón que se ofrece (Actualizaciones/Ajustes) es el
     * que de verdad desbloquea el siguiente paso.
     */
    public static Status evaluate(Entry entry, boolean installed,
                                  boolean rootActive,
                                  boolean pluginAvailable) {
        if (entry == null)
            return new Status(State.NOT_IN_CORE,
                    "Herramienta desconocida.");
        if (entry.launch == Launch.NOT_IN_CORE)
            return new Status(State.NOT_IN_CORE, entry.note);
        // Nmap es la excepción: sin componente y sin root el
        // escáner sigue funcionando en TCP connect propio, así
        // que no se bloquea pidiendo instalar nada.
        if ("nmap".equals(entry.id)) {
            if (!pluginAvailable)
                return new Status(State.NO_PLUGIN_FOR_TARGET,
                        "Su módulo no admite este tipo de objetivo.");
            if (installed && rootActive)
                return new Status(State.READY,
                        "Instalado y con root: escaneo SYN con "
                                + "nmap del core.");
            if (!installed)
                return new Status(State.READY,
                        "Componente nmap no instalado: el escaneo "
                                + "funciona en modo TCP connect "
                                + "propio, sin root. Instálalo en "
                                + "Actualizaciones para nmap SYN "
                                + "con root.");
            return new Status(State.READY,
                    "Instalado sin root activo: escaneo TCP "
                            + "connect propio; nmap SYN exige "
                            + "root/daemon.");
        }
        if (!installed)
            return new Status(State.NOT_INSTALLED,
                    "No instalada: falta el componente «"
                            + entry.componentId + "» del core. "
                            + "Instálalo desde Actualizaciones.");
        if (entry.requiresRoot && !rootActive)
            return new Status(State.REQUIRES_ROOT,
                    "Instalada, pero requiere root/daemon activo"
                            + (entry.note != null
                            ? ": " + entry.note
                            : ". Actívalo en Ajustes."));
        if (entry.launch == Launch.INTERNAL)
            return new Status(State.INTERNAL_ONLY, entry.note);
        if (entry.launch == Launch.PLUGIN && !pluginAvailable)
            return new Status(State.NO_PLUGIN_FOR_TARGET,
                    "Instalada, pero su módulo no admite este tipo "
                            + "de objetivo.");
        return new Status(State.READY,
                entry.note != null ? entry.note : "Lista para usar.");
    }

    /** Búsqueda del catálogo: nombre, descripción, id y categoría. */
    public static boolean matchesSearch(Entry entry, String query) {
        if (entry == null)
            return false;
        if (query == null || query.trim().isEmpty())
            return true;
        String q = query.trim().toLowerCase(java.util.Locale.ROOT);
        return entry.name.toLowerCase(java.util.Locale.ROOT).contains(q)
                || entry.description.toLowerCase(
                        java.util.Locale.ROOT).contains(q)
                || entry.id.contains(q)
                || entry.category.label.toLowerCase(
                        java.util.Locale.ROOT).contains(q);
    }

    /** Filtro de estado con datos reales ya evaluados. */
    public static boolean matchesFilter(Entry entry, Filter filter,
                                        boolean installed,
                                        Status status) {
        if (entry == null || filter == null
                || filter == Filter.TODOS)
            return entry != null;
        switch (filter) {
            case INSTALADAS:
                return installed;
            case LISTAS:
                return status != null && status.isReady();
            case NO_INSTALADAS:
                return !installed;
            default:
                return true;
        }
    }

    /**
     * Componentes del registro que el catálogo cubre: sirve para
     * que un test avise si el core añade una herramienta y el
     * catálogo se queda corto.
     */
    public static List<String> coveredComponentIds() {
        List<String> ids = new ArrayList<String>();
        for (Entry entry : ENTRIES)
            if (entry.componentId != null
                    && !ids.contains(entry.componentId))
                ids.add(entry.componentId);
        return ids;
    }

    /** true si el id consta en el registro real del core. */
    public static boolean isRealComponent(String componentId) {
        return componentId != null
                && ComponentRegistry.isKnown(componentId);
    }
}
