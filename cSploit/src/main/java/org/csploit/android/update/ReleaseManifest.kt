package org.csploit.android.update

import java.util.ArrayList
import java.util.LinkedHashMap
import java.util.Locale
import java.util.regex.Pattern

/**
 * Manifiesto de release firmado con Ed25519: qué componentes hay
 * (apk, core, ruby, msf), su versión, URL, SHA-256, tamaño y
 * restricciones de compatibilidad entre ellos.
 *
 * Formato texto UTF-8, una clave por línea:
 * ```
 * csploit-release-manifest-v1
 * apk.version=2.0.0
 * apk.url=https://github.com/Dujani/cSploit-Next/releases/download/v2.0.0/cSploit-2.0.0.apk
 * apk.sha256=<64 hex>
 * apk.size=<bytes>
 * core.version=2.0.0
 * core.url=https://.../core.tar.xz
 * core.sha256=<64 hex>
 * core.size=<bytes>
 * core.requires.apk=>=2.0.0
 * ruby.version=3.4.1
 * ruby.url=https://.../ruby.tar.xz
 * ruby.sha256=<64 hex>
 * ruby.size=<bytes>
 * ruby.compatible_msf=>=6.4,<8.0
 * ruby.latest_version=4.0.1
 * ruby.latest_compatible=false
 * ruby.latest_reason=Ruby 4.x aún no es compatible con el Metasploit empaquetado
 * msf.version=6.4.0
 * msf.url=https://.../msf.tar.xz
 * msf.sha256=<64 hex>
 * msf.size=<bytes>
 * msf.requires.ruby=>=3.3,<4.0
 * signature=<128 hex: firma Ed25519 de todo lo anterior>
 * ```
 *
 * `<componente>.requires.<otro>` y
 * `<componente>.compatible_<otro>` expresan la misma idea:
 * la versión efectiva de `<otro>` debe cumplir la
 * restricción para que este componente sea compatible.
 *
 * `latest_version` permite anunciar una versión más
 * nueva que la ofrecida pero aún incompatible, para avisar en
 * pantalla sin instalarla.
 *
 * La firma usa la misma clave pública fijada que
 * [UpdateManifest]. Sin clave real configurada, ningún
 * manifiesto verifica y la app lo indica sin romperse.
 */
class ReleaseManifest private constructor(
    private val components: Map<String, Component>
) {

    class Component internal constructor(
        @JvmField val id: String,
        @JvmField val version: String,
        @JvmField val url: String,
        @JvmField val sha256: String,
        @JvmField val size: Long,
        /** Restricciones sobre otros componentes: id -> restricción. */
        @JvmField val requires: Map<String, String>,
        /** Versión más nueva conocida aunque no sea la ofrecida. */
        @JvmField val latestVersion: String?,
        @JvmField val latestCompatible: Boolean,
        @JvmField val latestReason: String?,
        /** ABI exigida (arm64-v8a...) o null si vale cualquiera. */
        @JvmField val abi: String?,
        @JvmField val minApi: Int,
        @JvmField val maxApi: Int,
        /** ABI de interfaz de handler exigida, si aplica. */
        @JvmField val handlerAbi: String?,
        /** Notas de cambios firmadas (<id>.changelog) o null. */
        @JvmField val changelog: String?
    )

    fun get(id: String?): Component? {
        return if (id == null) null else components[id]
    }

    fun all(): List<Component> {
        return ArrayList<Component>(components.values)
    }

    companion object {
        const val HEADER: String = "csploit-release-manifest-v1"
        private const val MAX_MANIFEST_BYTES = 65536

        /** Componentes conocidos: todo el registro actualizable. */
        @JvmField
        val COMPONENTS: Array<String> =
            ComponentRegistry.ids().toTypedArray()

        @JvmStatic
        fun isKnownComponent(id: String?): Boolean {
            return ComponentRegistry.isKnown(id)
        }

        /**
         * Parsea y verifica la firma. Devuelve null ante cualquier
         * problema: el llamante no debe ofrecer actualizaciones en
         * ese caso, solo informar del estado.
         */
        @JvmStatic
        fun parseAndVerify(manifestBytes: ByteArray?): ReleaseManifest? {
            if (manifestBytes == null || manifestBytes.isEmpty()
                || manifestBytes.size > MAX_MANIFEST_BYTES
            )
                return null
            val publicKey = UpdateManifest.parseHex(
                UpdateManifest.UPDATE_PUBLIC_KEY_HEX, 32
            ) ?: return null
            return parseAndVerify(manifestBytes, publicKey)
        }

        /** Variante con clave explícita, para tests. */
        @JvmStatic
        fun parseAndVerify(
            manifestBytes: ByteArray?,
            publicKey: ByteArray?
        ): ReleaseManifest? {
            if (manifestBytes == null || publicKey == null
                || manifestBytes.size > MAX_MANIFEST_BYTES
            )
                return null
            val text = String(manifestBytes, Charsets.UTF_8)
            val signatureStart = text.lastIndexOf("\nsignature=")
            if (signatureStart < 0)
                return null
            val signedPart = text.substring(0, signatureStart + 1)
            val signatureLine = text.substring(signatureStart + 1).trim()
            if (!signatureLine.startsWith("signature="))
                return null
            val signature = UpdateManifest.parseHex(
                signatureLine.substring("signature=".length).trim(), 64
            ) ?: return null
            val signedBytes = signedPart.toByteArray(Charsets.UTF_8)
            if (!Ed25519.verify(publicKey, signedBytes, signature))
                return null
            return parseSigned(signedPart)
        }

        /** Parsea el contenido ya verificado. Null si es inválido. */
        @JvmStatic
        fun parseSigned(signedPart: String): ReleaseManifest? {
            val lines = Pattern.compile("\n").split(signedPart)
            if (lines.size < 2 || HEADER != lines[0].trim())
                return null
            val fields = LinkedHashMap<String, String>()
            for (i in 1 until lines.size) {
                val line = lines[i].trim()
                if (line.isEmpty() || line.startsWith("#"))
                    continue
                val equals = line.indexOf('=')
                if (equals <= 0)
                    return null
                val key = line.substring(0, equals).trim()
                val value = line.substring(equals + 1).trim()
                if (!key.matches(Regex("[a-z0-9_.-]{1,96}"))
                    || value.length > 512
                )
                    return null
                if (fields.put(key, value) != null)
                    return null
            }

            val result =
                LinkedHashMap<String, Component>()
            for (id in COMPONENTS) {
                val version = fields[id + ".version"] ?: continue
                val url = fields[id + ".url"]
                val sha256 = fields[id + ".sha256"]
                val sizeText = fields[id + ".size"]
                if (!VersionCompare.isValid(version) || url == null
                    || sha256 == null || sizeText == null
                )
                    return null
                if (!url.startsWith("https://") || url.length > 512
                    || url.indexOf(' ') >= 0
                )
                    return null
                if (UpdateManifest.parseHex(sha256, 32) == null)
                    return null
                val size: Long
                try {
                    size = sizeText.toLong()
                } catch (e: NumberFormatException) {
                    return null
                }
                if (size <= 0)
                    return null

                val requires =
                    LinkedHashMap<String, String>()
                for (entry in fields.entries) {
                    val key = entry.key
                    var other: String? = null
                    if (key.startsWith(id + ".requires."))
                        other = key.substring((id + ".requires.").length)
                    else if (key.startsWith(id + ".compatible_"))
                        other = key.substring((id + ".compatible_").length)
                    if (other == null)
                        continue
                    if (!isKnownComponent(other) || other == id)
                        return null
                    if (requires.put(other, entry.value) != null)
                        return null
                }

                val latestVersion = fields[id + ".latest_version"]
                if (latestVersion != null
                    && !VersionCompare.isValid(latestVersion)
                )
                    return null
                val latestCompatibleText =
                    fields[id + ".latest_compatible"]
                val latestCompatible = latestCompatibleText == null
                    || "true".equals(latestCompatibleText, ignoreCase = true)
                val latestReason = fields[id + ".latest_reason"]

                val abi = fields[id + ".abi"]
                if (abi != null && !abi.matches(Regex("[A-Za-z0-9_-]{1,32}")))
                    return null
                val minApi = parseApi(fields[id + ".min_api"], 0)
                val maxApi = parseApi(
                    fields[id + ".max_api"],
                    Int.MAX_VALUE
                )
                if (minApi < 0 || maxApi < minApi)
                    return null
                val handlerAbi = fields[id + ".handler_abi"]
                val changelog = fields[id + ".changelog"]
                result[id] = Component(
                    id, version, url,
                    sha256.lowercase(Locale.US), size, requires,
                    latestVersion, latestCompatible, latestReason,
                    abi, minApi, maxApi, handlerAbi, changelog
                )
            }
            if (result.isEmpty())
                return null
            return ReleaseManifest(result)
        }

        private fun parseApi(text: String?, fallback: Int): Int {
            if (text == null)
                return fallback
            return try {
                val value = text.toInt()
                if (value >= 0) value else -1
            } catch (e: NumberFormatException) {
                -1
            }
        }
    }
}
