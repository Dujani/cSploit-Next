package org.csploit.android.update

import java.util.HashMap
import java.util.Locale
import java.util.regex.Pattern

/**
 * Fase 2: manifiesto de actualización firmado con Ed25519.
 *
 * Formato (texto UTF-8, una clave por línea, ver
 * docs/GENERAR-CLAVE-ACTUALIZACIONES.md):
 * ```
 * csploit-update-manifest-v1
 * name=core.tar.xz
 * version=1.2.3
 * sha256=<64 hex minúscula del archivo descargado>
 * size=<bytes>
 * signature=<128 hex minúscula: firma Ed25519 de todo lo anterior>
 * ```
 *
 * La firma cubre exactamente los bytes anteriores a la línea
 * `signature=` (incluido el salto de línea previo). La app solo
 * instala/extrae una actualización si: el manifiesto verifica con la
 * clave pública fijada en el código, el nombre y la versión coinciden
 * con la actualización pedida, y el SHA-256 del archivo descargado a
 * almacenamiento privado coincide con el del manifiesto. MD5/SHA-1 ya
 * no autentican nada.
 */
class UpdateManifest private constructor(
    @JvmField val name: String,
    @JvmField val version: String,
    @JvmField val sha256: String,
    @JvmField val size: Long
) {

    companion object {
        /**
         * Clave pública Ed25519 de Dujani (32 bytes en hex minúscula),
         * generada en su Termux según docs/GENERAR-CLAVE-ACTUALIZACIONES.md.
         * Solo verifica firmas; la privada nunca va en la app ni en el repo.
         */
        const val UPDATE_PUBLIC_KEY_HEX: String =
            "986f369bd51378999c0d32cf98c635cbd3246012c72ba45b3e5f0a5d3be30da6"

        private const val HEADER = "csploit-update-manifest-v1"
        private const val MAX_MANIFEST_BYTES = 8192

        /** true si la clave pública real ya fue fijada en el código. */
        @JvmStatic
        fun isPublicKeyConfigured(): Boolean {
            return parseHex(UPDATE_PUBLIC_KEY_HEX, 32) != null
        }

        /**
         * Parsea y verifica un manifiesto. Devuelve null ante cualquier
         * problema (formato, firma, clave sin configurar): el llamante debe
         * rechazar la actualización en ese caso.
         */
        @JvmStatic
        fun parseAndVerify(manifestBytes: ByteArray?): UpdateManifest? {
            if (manifestBytes == null || manifestBytes.isEmpty()
                || manifestBytes.size > MAX_MANIFEST_BYTES
            )
                return null

            val publicKey = parseHex(UPDATE_PUBLIC_KEY_HEX, 32)
                ?: return null

            val text = String(manifestBytes, Charsets.UTF_8)

            val signatureStart = text.lastIndexOf("\nsignature=")
            if (signatureStart < 0)
                return null
            val signedPart = text.substring(0, signatureStart + 1)
            val signatureLine = text.substring(signatureStart + 1).trim()
            if (!signatureLine.startsWith("signature="))
                return null
            val signature = parseHex(
                signatureLine.substring("signature=".length).trim(), 64
            ) ?: return null

            val signedBytes = signedPart.toByteArray(Charsets.UTF_8)
            if (!Ed25519.verify(publicKey, signedBytes, signature))
                return null

            val lines = Pattern.compile("\n").split(signedPart)
            if (lines.size < 2 || HEADER != lines[0].trim())
                return null

            val fields = HashMap<String, String>()
            for (i in 1 until lines.size) {
                val line = lines[i].trim()
                if (line.isEmpty())
                    continue
                val equals = line.indexOf('=')
                if (equals <= 0)
                    return null
                val key = line.substring(0, equals).trim()
                val value = line.substring(equals + 1).trim()
                if (fields.put(key, value) != null)
                    return null
            }

            val name = fields["name"]
            val version = fields["version"]
            val sha256 = fields["sha256"]
            val sizeText = fields["size"]
            if (name == null || version == null || sha256 == null
                || sizeText == null
            )
                return null
            if (!name.matches(Regex("[A-Za-z0-9._-]{1,128}"))
                || name.contains("..")
            )
                return null
            if (!version.matches(Regex("[A-Za-z0-9._+\\-]{1,64}")))
                return null
            if (parseHex(sha256, 32) == null)
                return null

            val size: Long
            try {
                size = sizeText.toLong()
            } catch (e: NumberFormatException) {
                return null
            }
            if (size <= 0)
                return null

            return UpdateManifest(
                name, version,
                sha256.lowercase(Locale.US), size
            )
        }

        /** Hex minúscula/mayúscula de exactamente [expectedBytes], o null. */
        @JvmStatic
        fun parseHex(hex: String?, expectedBytes: Int): ByteArray? {
            if (hex == null || hex.length != expectedBytes * 2)
                return null
            val result = ByteArray(expectedBytes)
            for (i in 0 until expectedBytes) {
                val high = Character.digit(hex[i * 2], 16)
                val low = Character.digit(hex[i * 2 + 1], 16)
                if (high < 0 || low < 0)
                    return null
                result[i] = ((high shl 4) or low).toByte()
            }
            return result
        }
    }
}
