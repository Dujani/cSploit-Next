package org.csploit.android.update

import java.util.ArrayList
import java.util.LinkedHashMap

/**
 * Registro de TODO lo actualizable/descargable que usa la app:
 * APK, core completo, cada pieza dentro del core (daemon,
 * handlers, herramientas y librerías en conjunto), Ruby, MSF,
 * gemas y datos de nmap/ettercap. Java puro, testeable.
 *
 * Regla (core-v2.0.1): todo lo listado aquí está publicado y
 * firmado en el manifiesto de la release (26 componentes) y la
 * app lo consume de verdad. Lo que no puede existir como
 * paquete consumible no se lista: las librerías sueltas viajan
 * en conjunto en `libraries` (son .a estáticas, no se
 * cargan en ejecución por separado), el id heredado
 * `gems` lo sustituyen `msf-gems{,-pure}`, las
 * fuentes en línea (Exploit-DB/CVE/Rapid7/RouterPwn/keygens)
 * se consultan por red y no tienen paquete local que aplicar,
 * y los binarios `tools/network-radar` y
 * `tools/fusemounts` no vienen en el core (solo sus
 * handlers, que sí están listados y publicados).
 *
 * Cada componente se instala versionado en su propio
 * directorio `components/<id>/<versión>` con un puntero
 * `current` intercambiado atómicamente, así se actualiza
 * sin recompilar el APK y se puede revertir (rollback) si el
 * arranque o el handshake fallan.
 */
object ComponentRegistry {

    enum class Kind {
        APK, CORE, DAEMON, CLIENT, HANDLER, TOOL, LIBRARY, RUNTIME,
        DATA_SOURCE
    }

    class Info internal constructor(
        @JvmField val id: String,
        @JvmField val displayName: String,
        @JvmField val kind: Kind,
        /** Directorio relativo a filesDir donde vive el componente. */
        @JvmField val installDir: String,
        /** true si tras actualizar hay que comprobar arranque/handshake. */
        @JvmField val needsHealthCheck: Boolean,
        /** Interfaz/ABI de handler que la app sabe cargar (handlers). */
        @JvmField val handlerAbi: String?,
        /**
         * true si la ejecución consume de verdad la versión activada.
         * Los paquetes del core (core-v2.0.1) ya vienen con la
         * disposición de `filesDir`: `cSploitd` en la raíz,
         * `handlers/ (archivos .so)`, `lib/` (cliente y librerías) y
         * `tools/<herramienta>/` (herramientas, ruby, msf y
         * gemas). Por eso daemon, cliente, handlers, herramientas,
         * librerías, ruby, msf y gemas se aplican como overlay sobre
         * `"."` (= filesDir, ver ComponentOverlay), no sobre
         * `tools/<id>`: eso anidaría `tools/nmap/tools/nmap`.
         * Todo lo registrado es consumible: si algo no se puede
         * aplicar en ejecución, no entra en el registro (ver arriba).
         */
        @JvmField val consumable: Boolean,
        /**
         * Directorio relativo a filesDir sobre el que se aplica el
         * overlay del componente activado, o null si se instala
         * directamente en su ruta real o si no es consumible.
         */
        @JvmField val overlayTarget: String?
    )

    /**
     * ABI de handler soportada por esta versión de la app: la del
     * core actual (`CSPLOIT_HANDLER_ABI_VERSION=2` en
     * handler_abi.h / HANDLER_ABI=2 al empaquetar). Con "1" los
     * handler-* 2.0 salían no compatibles aunque se consumieran.
     */
    const val SUPPORTED_HANDLER_ABI: String = "2"

    private val REGISTRY: MutableMap<String, Info> =
        LinkedHashMap<String, Info>()

    private fun add(
        id: String, name: String, kind: Kind,
        healthCheck: Boolean
    ) {
        add(id, name, kind, healthCheck, false, null)
    }

    private fun add(
        id: String, name: String, kind: Kind,
        healthCheck: Boolean, consumable: Boolean,
        overlayTarget: String?
    ) {
        REGISTRY[id] = Info(
            id, name, kind, "components/" + id,
            healthCheck, if (kind == Kind.HANDLER)
                SUPPORTED_HANDLER_ABI else null,
            consumable, overlayTarget
        )
    }

    /**
     * Pieza del core con disposición filesDir: el paquete ya trae
     * su ruta real (cSploitd, handlers/ (archivos .so), lib/, tools/<id>/),
     * así que el overlay va sobre "." (= filesDir).
     */
    private fun addCorePiece(
        id: String, name: String,
        kind: Kind, healthCheck: Boolean
    ) {
        add(id, name, kind, healthCheck, true, ".")
    }

    init {
        // displayName es solo el nombre propio/de reserva: el texto
        // visible localizado lo resuelve ComponentNames por id/kind,
        // sin tocar ids ni claves del manifiesto.
        add("apk", "Application (APK)", Kind.APK, false, true, null)
        add("core", "Full core", Kind.CORE, true, true, null)
        // Daemon (cSploitd en la raíz de filesDir) y cliente JNI
        // (lib/libcSploitClient.so): overlay sobre filesDir.
        addCorePiece("daemon", "cSploitd daemon", Kind.DAEMON, true)
        addCorePiece("client", "cSploit client", Kind.CLIENT, true)
        // Handlers: uno por .so en handlers/ (los de cSploitHandlers,
        // incluidos blind y raw), con interfaz versionada.
        val tools = arrayOf(
            "nmap", "hydra", "ettercap",
            "tcpdump", "arpspoof", "network-radar", "fusemounts",
            "msfrpcd", "blind", "raw"
        )
        for (tool in tools)
            addCorePiece(
                "handler-" + tool, tool + " handler",
                Kind.HANDLER, true
            )
        // Herramientas dentro del core: el paquete trae tools/<id>/.
        addCorePiece("nmap", "Nmap", Kind.TOOL, false)
        addCorePiece("hydra", "Hydra", Kind.TOOL, false)
        addCorePiece("ettercap", "Ettercap", Kind.TOOL, false)
        addCorePiece("tcpdump", "Tcpdump", Kind.TOOL, false)
        addCorePiece("arpspoof", "Arpspoof", Kind.TOOL, false)
        // Sin tools/network-radar ni tools/fusemounts: el core no
        // compila esos binarios (solo sus handlers, arriba); no se
        // listan como descargables porque no existen en la release.
        // Runtime y framework: tools/ruby, tools/msf y las gemas
        // precompiladas tools/msf-gems{,-pure}; compatibles en
        // conjunto vía requires del manifiesto (ver
        // CompatibilityChecker: se evalúan con la versión efectiva
        // de cada uno, no uno a uno contra lo viejo).
        addCorePiece("ruby", "Ruby", Kind.RUNTIME, true)
        addCorePiece("msf", "Metasploit Framework", Kind.RUNTIME, true)
        addCorePiece(
            "msf-gems", "MSF gems (native)", Kind.RUNTIME,
            true
        )
        addCorePiece(
            "msf-gems-pure", "MSF gems (pure)", Kind.RUNTIME,
            true
        )
        // Librerías base en conjunto: el paquete trae lib/ e include/.
        // No hay ids por librería: son .a estáticas enlazadas en las
        // herramientas, no piezas cargables por separado.
        addCorePiece(
            "libraries", "Core libraries", Kind.LIBRARY,
            false
        )
        // Datos que la app/daemon leen de disco: overlay sobre la
        // carpeta real de la herramienta. Publicados en core-v2.0.1
        // desde los propios paquetes nmap/ettercap del core
        // (share/nmap: services/MAC/scripts; share/ettercap).
        add(
            "data-nmap", "Nmap data (services/MAC/scripts)",
            Kind.DATA_SOURCE, false, true, "tools/nmap"
        )
        add(
            "data-ettercap", "Ettercap data", Kind.DATA_SOURCE, false,
            true, "tools/ettercap/share"
        )
    }

    @JvmStatic
    fun get(id: String?): Info? {
        return if (id == null) null else REGISTRY[id]
    }

    @JvmStatic
    fun isKnown(id: String?): Boolean {
        return get(id) != null
    }

    @JvmStatic
    fun all(): List<Info> {
        return ArrayList<Info>(REGISTRY.values)
    }

    @JvmStatic
    fun ids(): List<String> {
        return ArrayList<String>(REGISTRY.keys)
    }
}
