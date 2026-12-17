package org.csploit.android.tools

import org.csploit.android.update.ComponentRegistry
import java.util.ArrayList
import java.util.Collections
import java.util.Locale

/**
 * Catálogo completo de herramientas del core (release
 * core-v2.0.1), tal como consta en [ComponentRegistry]:
 * las herramientas de `tools/<id>/`, Ruby, Metasploit y el
 * handler msfrpcd. No se inventa ninguna: sslstrip no viene en
 * el core y consta como tal, y dnsspoof no es un binario aparte
 * sino el plugin dns_spoof de ettercap que ya usa MitM.
 *
 * Cada entrada sabe cómo se lanza de verdad (módulo existente,
 * comando del daemon o servicio interno sin pantalla propia) y
 * qué exige (instalada, root). [evaluate] decide el
 * estado visible con el motivo real en español; la UI no finge
 * que algo puede correr si falta el componente o el privilegio.
 * Java puro salvo el registro: testeable en JVM.
 */
class CoreToolCatalog private constructor() {

    /** Cómo se ejecuta la herramienta cuando está lista. */
    enum class Launch {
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
    enum class State {
        READY,
        NOT_INSTALLED,
        REQUIRES_ROOT,
        NO_PLUGIN_FOR_TARGET,
        INTERNAL_ONLY,
        NOT_IN_CORE
    }

    /** Categoría del catálogo (chips de la imagen Core). */
    enum class Category(@JvmField val label: String) {
        RED("Red"), ANALISIS("Análisis"),
        EXPLOTACION("Explotación"), UTILIDADES("Utilidades")
    }

    /** Filtro de estado del catálogo (chips de la imagen). */
    enum class Filter {
        TODOS, INSTALADAS, LISTAS, NO_INSTALADAS
    }

    class Entry internal constructor(
        @JvmField val id: String,
        @JvmField val name: String,
        @JvmField val description: String,
        @JvmField val category: Category,
        /** Id en ComponentRegistry, o null si no es componente. */
        @JvmField val componentId: String?,
        /** Requiere root real (red cruda o daemon). */
        @JvmField val requiresRoot: Boolean,
        @JvmField val launch: Launch,
        /** Clase simple del plugin, si launch == PLUGIN. */
        @JvmField val pluginClassName: String?,
        /** Comando fijo del daemon, si launch == DAEMON_COMMAND. */
        @JvmField val daemonCommand: String?,
        /** Motivo/explicación extra en español, o null. */
        @JvmField val note: String?
    )

    /** Estado evaluado con su motivo visible en español. */
    class Status internal constructor(
        @JvmField val state: State,
        @JvmField val reason: String?
    ) {
        fun isReady(): Boolean {
            return state == State.READY
        }
    }

    companion object {
        private val ENTRIES: MutableList<Entry> = build()

        @JvmStatic
        fun all(): MutableList<Entry> {
            return Collections.unmodifiableList(ENTRIES)
        }

        @JvmStatic
        fun byId(id: String?): Entry? {
            if (id == null)
                return null
            for (entry in ENTRIES)
                if (entry.id == id)
                    return entry
            return null
        }

        private fun build(): MutableList<Entry> {
            val list = ArrayList<Entry>()
            list.add(
                Entry(
                    "nmap", "Nmap",
                    "Escaneo de puertos y servicios del objetivo.",
                    Category.RED, "nmap", false, Launch.PLUGIN, "PortScanner", null,
                    "Sin root escanea en modo TCP connect propio; con " +
                            "root/daemon usa nmap SYN del core."
                )
            )
            list.add(
                Entry(
                    "hydra", "Hydra",
                    "Descifrador de inicios de sesión en red.",
                    Category.EXPLOTACION, "hydra", true, Launch.PLUGIN, "LoginCracker", null,
                    "Se ejecuta por el daemon del core."
                )
            )
            list.add(
                Entry(
                    "ettercap", "Ettercap",
                    "MitM en LAN: ARP spoofing, sniffing y filtros.",
                    Category.RED, "ettercap", true, Launch.PLUGIN, "MITM", null,
                    "Red cruda: exige root (CAP_NET_RAW/CAP_NET_ADMIN); " +
                            "Shizuku (shell) no basta."
                )
            )
            list.add(
                Entry(
                    "dnsspoof", "DNS spoofing (ettercap)",
                    "Respuestas DNS falsas vía el plugin dns_spoof de " +
                            "ettercap, dentro de MitM.",
                    Category.RED, "ettercap", true, Launch.PLUGIN, "MITM", null,
                    "No es un binario aparte en el core: es una función " +
                            "de ettercap y exige root igual que MitM."
                )
            )
            list.add(
                Entry(
                    "tcpdump", "tcpdump",
                    "Captura de paquetes (sniffer de MitM).",
                    Category.ANALISIS, "tcpdump", true, Launch.PLUGIN, "MITM", null,
                    "Capturar en la interfaz exige root; Shizuku " +
                            "(shell) no da CAP_NET_RAW."
                )
            )
            list.add(
                Entry(
                    "arpspoof", "arpspoof",
                    "Envenenamiento ARP para MitM en la LAN.",
                    Category.RED, "arpspoof", true, Launch.PLUGIN, "MITM", null,
                    "Red cruda: exige root (CAP_NET_RAW/CAP_NET_ADMIN)."
                )
            )
            list.add(
                Entry(
                    "ruby", "Ruby",
                    "Intérprete Ruby del core (base de Metasploit).",
                    Category.UTILIDADES, "ruby", true, Launch.DAEMON_COMMAND, null, "ruby -v",
                    "Se comprueba ejecutando «ruby -v» por el daemon " +
                            "(handler raw, allowlist)."
                )
            )
            list.add(
                Entry(
                    "msf", "Metasploit (msfconsole)",
                    "Framework de explotación: sesiones y consola.",
                    Category.EXPLOTACION, "msf", true, Launch.PLUGIN, "Sessions", null,
                    "La consola del core se usa desde Sesiones/" +
                            "Consola remota, con el daemon root."
                )
            )
            list.add(
                Entry(
                    "msfrpcd", "msfrpcd",
                    "Servicio RPC de Metasploit que usa la app.",
                    Category.EXPLOTACION, "handler-msfrpcd", true, Launch.INTERNAL, null, null,
                    "Servicio interno: lo arranca la app cuando un " +
                            "módulo de Metasploit lo necesita; no tiene " +
                            "pantalla propia."
                )
            )
            // network-radar/fusemounts: el core publica sus handlers
            // (handler-network-radar/handler-fusemounts, en
            // Actualizaciones) pero NO los binarios
            // tools/network-radar/network-radar ni
            // tools/fusemounts/fusemounts: no se ofrecen como
            // herramientas descargables que no existen.
            list.add(
                Entry(
                    "network-radar", "Network radar",
                    "Descubrimiento de dispositivos en la red local.",
                    Category.RED, null, true, Launch.NOT_IN_CORE, null, null,
                    "No viene en el core core-v2.0.1: solo consta su " +
                            "handler (handler-network-radar en " +
                            "Actualizaciones), sin el binario " +
                            "tools/network-radar. El escaneo de red " +
                            "de la app no depende de este binario."
                )
            )
            list.add(
                Entry(
                    "fusemounts", "Fusemounts",
                    "Detección de montajes FUSE para ejecutar el core.",
                    Category.UTILIDADES, null, true, Launch.NOT_IN_CORE, null, null,
                    "No viene en el core core-v2.0.1: solo consta su " +
                            "handler (handler-fusemounts en " +
                            "Actualizaciones), sin el binario " +
                            "tools/fusemounts."
                )
            )
            list.add(
                Entry(
                    "sslstrip", "sslstrip",
                    "No viene en el core core-v2.0.1.",
                    Category.ANALISIS, null, true, Launch.NOT_IN_CORE, null, null,
                    "No consta en el registro de componentes del core " +
                            "ni como binario: no se ofrece como si " +
                            "existiera. Si se publica como componente, " +
                            "aparecerá en Actualizaciones."
                )
            )
            return list
        }

        /**
         * Estado real para mostrar y decidir el clic. El orden de
         * motivos es: no existe en el core → no instalada → falta
         * root → sin módulo para este objetivo → interna → lista.
         * Así el botón que se ofrece (Actualizaciones/Ajustes) es el
         * que de verdad desbloquea el siguiente paso.
         */
        @JvmStatic
        fun evaluate(
            entry: Entry?, installed: Boolean,
            rootActive: Boolean,
            pluginAvailable: Boolean
        ): Status {
            if (entry == null)
                return Status(
                    State.NOT_IN_CORE,
                    "Herramienta desconocida."
                )
            if (entry.launch == Launch.NOT_IN_CORE)
                return Status(State.NOT_IN_CORE, entry.note)
            // Nmap es la excepción: sin componente y sin root el
            // escáner sigue funcionando en TCP connect propio, así
            // que no se bloquea pidiendo instalar nada.
            if ("nmap" == entry.id) {
                if (!pluginAvailable)
                    return Status(
                        State.NO_PLUGIN_FOR_TARGET,
                        "Su módulo no admite este tipo de objetivo."
                    )
                if (installed && rootActive)
                    return Status(
                        State.READY,
                        "Instalado y con root: escaneo SYN con " +
                                "nmap del core."
                    )
                if (!installed)
                    return Status(
                        State.READY,
                        "Componente nmap no instalado: el escaneo " +
                                "funciona en modo TCP connect " +
                                "propio, sin root. Instálalo en " +
                                "Actualizaciones para nmap SYN " +
                                "con root."
                    )
                return Status(
                    State.READY,
                    "Instalado sin root activo: escaneo TCP " +
                            "connect propio; nmap SYN exige " +
                            "root/daemon."
                )
            }
            if (!installed)
                return Status(
                    State.NOT_INSTALLED,
                    "No instalada: falta el componente «" +
                            entry.componentId + "» del core. " +
                            "Instálalo desde Actualizaciones."
                )
            if (entry.requiresRoot && !rootActive)
                return Status(
                    State.REQUIRES_ROOT,
                    "Instalada, pero requiere root/daemon activo" +
                            if (entry.note != null)
                                ": " + entry.note
                            else ". Actívalo en Ajustes."
                )
            if (entry.launch == Launch.INTERNAL)
                return Status(State.INTERNAL_ONLY, entry.note)
            if (entry.launch == Launch.PLUGIN && !pluginAvailable)
                return Status(
                    State.NO_PLUGIN_FOR_TARGET,
                    "Instalada, pero su módulo no admite este tipo " +
                            "de objetivo."
                )
            return Status(
                State.READY,
                entry.note ?: "Lista para usar."
            )
        }

        /** Búsqueda del catálogo: nombre, descripción, id y categoría. */
        @JvmStatic
        fun matchesSearch(entry: Entry?, query: String?): Boolean {
            if (entry == null)
                return false
            if (query == null || query.trim().isEmpty())
                return true
            val q = query.trim().lowercase(Locale.ROOT)
            return entry.name.lowercase(Locale.ROOT).contains(q) ||
                    entry.description.lowercase(Locale.ROOT).contains(q) ||
                    entry.id.contains(q) ||
                    entry.category.label.lowercase(Locale.ROOT).contains(q)
        }

        /** Filtro de estado con datos reales ya evaluados. */
        @JvmStatic
        fun matchesFilter(
            entry: Entry?, filter: Filter?,
            installed: Boolean,
            status: Status?
        ): Boolean {
            if (entry == null || filter == null ||
                filter == Filter.TODOS
            )
                return entry != null
            return when (filter) {
                Filter.INSTALADAS -> installed
                Filter.LISTAS -> status != null && status.isReady()
                Filter.NO_INSTALADAS -> !installed
                else -> true
            }
        }

        /**
         * Componentes del registro que el catálogo cubre: sirve para
         * que un test avise si el core añade una herramienta y el
         * catálogo se queda corto.
         */
        @JvmStatic
        fun coveredComponentIds(): MutableList<String> {
            val ids = ArrayList<String>()
            for (entry in ENTRIES)
                if (entry.componentId != null &&
                    !ids.contains(entry.componentId)
                )
                    ids.add(entry.componentId)
            return ids
        }

        /** true si el id consta en el registro real del core. */
        @JvmStatic
        fun isRealComponent(componentId: String?): Boolean {
            return componentId != null &&
                    ComponentRegistry.isKnown(componentId)
        }
    }
}
