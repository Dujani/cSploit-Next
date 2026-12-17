package org.csploit.android.update

import java.util.LinkedHashMap
import java.util.regex.Pattern
import java.util.regex.PatternSyntaxException

/**
 * Configuración de parseo de un handler, incluida en su paquete
 * actualizable (`handler.conf`): así una herramienta nueva
 * se adapta actualizando su handler y sus patrones, sin tocar
 * código de la app ni recompilar el APK.
 *
 * Formato clave=valor:
 * ```
 * handler_abi=2
 * tool=nmap
 * tool_version=>=7.90,<8.0
 * pattern.host=^Host: (\S+)
 * pattern.port=^(\d+)/(tcp|udp)\s+open
 * ```
 *
 * Solo se acepta si `handler_abi` coincide con la
 * interfaz que la app sabe cargar y todos los patrones compilan.
 */
class HandlerConfig private constructor(
    @JvmField val handlerAbi: String?,
    @JvmField val tool: String?,
    @JvmField val toolVersionConstraint: String?,
    @JvmField val patterns: Map<String, Pattern>
) {

    /** true si esta configuración sirve para esa versión de herramienta. */
    fun supportsToolVersion(version: String?): Boolean {
        return toolVersionConstraint == null
            || VersionCompare.satisfies(version, toolVersionConstraint)
    }

    companion object {
        /** Parsea; null si es inválido o la ABI no es soportada. */
        @JvmStatic
        fun parse(text: String?): HandlerConfig? {
            if (text == null || text.length > 65536)
                return null
            var abi: String? = null
            var tool: String? = null
            var toolVersion: String? = null
            val patterns = LinkedHashMap<String, Pattern>()
            for (rawLine in Pattern.compile("\n").split(text)) {
                val line = rawLine.trim()
                if (line.isEmpty() || line.startsWith("#"))
                    continue
                val equals = line.indexOf('=')
                if (equals <= 0)
                    return null
                val key = line.substring(0, equals).trim()
                val value = line.substring(equals + 1).trim()
                if ("handler_abi" == key) {
                    abi = value
                } else if ("tool" == key) {
                    tool = value
                } else if ("tool_version" == key) {
                    toolVersion = value
                } else if (key.startsWith("pattern.")) {
                    val name = key.substring("pattern.".length)
                    if (!name.matches(Regex("[a-z0-9_]{1,64}"))
                        || value.length > 1024
                    )
                        return null
                    try {
                        if (patterns.put(name, Pattern.compile(value))
                            != null
                        )
                            return null
                    } catch (e: PatternSyntaxException) {
                        return null
                    }
                } else {
                    return null
                }
            }
            if (ComponentRegistry.SUPPORTED_HANDLER_ABI != abi
                || tool == null || !ComponentRegistry.isKnown(tool)
                || patterns.isEmpty()
            )
                return null
            return HandlerConfig(abi, tool, toolVersion, patterns)
        }
    }
}
