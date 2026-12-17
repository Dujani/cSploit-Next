package org.csploit.android.net

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.regex.Pattern

/**
 * Sonda de banner sin root: conecta por TCP corriente, escucha
 * el saludo del servicio (FTP/SSH/SMTP/POP3/IMAP/VNC…) y, si el
 * puerto parece HTTP o no saludó nadie, pide un HEAD mínimo
 * para leer la línea de estado y el encabezado Server. Solo se
 * devuelve texto real recibido, saneado y recortado; si no
 * responde nada, null (no se inventa versión).
 */
class ServiceProbe private constructor() {

    companion object {
        private const val MAX_BANNER_CHARS = 160

        /**
         * Banner del servicio en host:port, o null si no respondió.
         * Bloquea como mucho ~2×timeoutMs: llamar fuera del hilo UI.
         */
        @JvmStatic
        fun probeBanner(host: String?, port: Int, timeoutMs: Int): String? {
            val socket = Socket()
            try {
                socket.connect(InetSocketAddress(host, port), timeoutMs)
                socket.soTimeout = Math.max(250, timeoutMs)
                val `in`: InputStream = socket.getInputStream()

                var greeting: String? = null
                if (KnownServices.greetsFirst(port) ||
                    !KnownServices.looksHttpPort(port)
                ) {
                    greeting = readAvailable(`in`, timeoutMs)
                    if (greeting != null &&
                        KnownServices.identifyBanner(greeting) != null
                    )
                        return sanitize(greeting)
                }
                if (KnownServices.looksHttpPort(port) || greeting == null) {
                    val out: OutputStream = socket.getOutputStream()
                    out.write(
                        ("HEAD / HTTP/1.0\r\nHost: " + host +
                                "\r\nConnection: close\r\n\r\n")
                            .toByteArray(StandardCharsets.US_ASCII)
                    )
                    out.flush()
                    val http = readAvailable(`in`, timeoutMs)
                    if (http != null) {
                        val server = headerValue(http, "Server")
                        val first = firstLine(http)
                        return sanitize(
                            if (server != null)
                                first + " · Server: " + server else first
                        )
                    }
                }
                return if (greeting == null) null else sanitize(greeting)
            } catch (e: IOException) {
                return null
            } finally {
                try {
                    socket.close()
                } catch (ignored: IOException) {
                    // Cierre al terminar la sonda.
                }
            }
        }

        private fun readAvailable(`in`: InputStream, timeoutMs: Int): String? {
            val buffer = ByteArray(1024)
            val sb = StringBuilder()
            try {
                var read = `in`.read(buffer)
                if (read <= 0)
                    return null
                sb.append(String(buffer, 0, read, StandardCharsets.ISO_8859_1))
                // Segunda lectura corta solo si ya hay datos: recoge
                // el Server de HTTP sin esperar de más.
                while (sb.length < 2048 && `in`.available() > 0) {
                    read = `in`.read(buffer)
                    if (read <= 0)
                        break
                    sb.append(String(buffer, 0, read, StandardCharsets.ISO_8859_1))
                }
            } catch (e: IOException) {
                // Tiempo agotado sin saludo: se devuelve lo que haya.
            }
            val text = sb.toString().trim()
            return if (text.isEmpty()) null else text
        }

        // Package-private en Java; público en Kotlin para que los tests
        // Java del mismo paquete sigan accediendo (internal mangla el nombre).
        @JvmStatic
        fun headerValue(http: String?, name: String?): String? {
            if (http == null)
                return null
            for (line in Pattern.compile("\r?\n").split(http)) {
                val colon = line.indexOf(':')
                if (colon > 0 && line.substring(0, colon).trim()
                        .equals(name, ignoreCase = true)
                ) {
                    val value = line.substring(colon + 1).trim()
                    return if (value.isEmpty()) null else value
                }
            }
            return null
        }

        @JvmStatic
        fun firstLine(text: String?): String? {
            if (text == null)
                return null
            val line = Pattern.compile("\r?\n").split(text, 2)[0].trim()
            return if (line.isEmpty()) null else line
        }

        /** Una línea imprimible y corta, segura para la interfaz. */
        @JvmStatic
        fun sanitize(banner: String?): String? {
            if (banner == null)
                return null
            val line = firstLine(banner) ?: return null
            val sb = StringBuilder()
            var i = 0
            while (i < line.length && sb.length < MAX_BANNER_CHARS) {
                val c = line[i]
                sb.append(if (c.code >= 32 && c.code < 127) c else ' ')
                i++
            }
            val clean = sb.toString().trim().replace("\\s+".toRegex(), " ")
            return if (clean.isEmpty()) null else clean
        }
    }
}
