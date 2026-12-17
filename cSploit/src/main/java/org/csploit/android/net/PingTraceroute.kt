package org.csploit.android.net

import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.regex.Matcher
import java.util.regex.Pattern

/**
 * Trazar ruta sin root: ICMP echo con TTL creciente usando el
 * ping del sistema ({@code /system/bin/ping -t <ttl>}), que no
 * necesita privilegios. Cada router que descarta el paquete por
 * TTL agotado responde «Time to live exceeded» y se revela; el
 * destino responde al echo y cierra la ruta.
 *
 * <p>Límites honestos: algunos saltos filtran ICMP y salen como
 * «sin respuesta» (no es un fallo de la app), y el traceroute
 * UDP/TCP con sockets crudos sí requiere root/daemon (eso lo
 * hace nmap cuando el daemon está activo). Java puro salvo el
 * proceso ping: el parseo es testeable en JVM.</p>
 */
class PingTraceroute {

    /** Un salto de la ruta (address null = sin respuesta). */
    class Hop internal constructor(
        @JvmField val ttl: Int,
        @JvmField val address: String?,
        /** Milisegundos medidos, o -1 si no se midió. */
        @JvmField val rttMs: Double,
        /** true si quien respondió es el destino final. */
        @JvmField val reached: Boolean,
        /** Motivo si no hubo respuesta útil, o null. */
        @JvmField val note: String?
    )

    interface Listener {
        fun onHop(hop: Hop?)
    }

    /** Resultado agregado de la traza. */
    class Result internal constructor(
        @JvmField val reached: Boolean,
        @JvmField val hops: Int,
        @JvmField val cancelled: Boolean,
        /** Error que impidió trazar (sin ping, host inválido…). */
        @JvmField val error: String?
    )

    @Volatile
    private var cancelled: Boolean = false
    @Volatile
    private var current: Process? = null

    fun cancel() {
        cancelled = true
        val process: Process? = current
        if (process != null)
            process.destroy()
    }

    fun isCancelled(): Boolean {
        return cancelled
    }

    /**
     * Traza bloqueando el hilo llamante (fuera del hilo UI),
     * avisando cada salto en cuanto se conoce.
     */
    fun trace(host: String?, timeoutSec: Int, listener: Listener?): Result {
        if (host == null || host.trim().isEmpty())
            return Result(false, 0, false, "objetivo vacío")
        val target = host.trim()
        val wait = Math.max(1, Math.min(3, timeoutSec))
        var reached = false
        var hop = 0
        var ttl = 1
        while (ttl <= MAX_HOPS && !cancelled) {
            hop = ttl
            val result: Hop
            try {
                result = probeHop(target, ttl, wait)
            } catch (e: IOException) {
                return Result(
                    false, hop - 1, cancelled,
                    "no se pudo ejecutar el ping del sistema (" +
                            e.message + "); sin root no " +
                            "hay otra vía ICMP en Android"
                )
            }
            if (listener != null)
                listener.onHop(result)
            if (result.reached) {
                reached = true
                break
            }
            if (result.note != null &&
                result.note.contains("inalcanzable")
            )
                break
            ttl++
        }
        return Result(reached, hop, cancelled, null)
    }

    @Throws(IOException::class)
    private fun probeHop(host: String, ttl: Int, waitSec: Int): Hop {
        val started = System.nanoTime()
        var output = runPing(
            arrayOf(
                "-c", "1",
                "-W", waitSec.toString(),
                "-t", ttl.toString(), host
            )
        )
        val lower = output.lowercase(java.util.Locale.ROOT)
        if (!cancelled && (lower.contains("unknown option") ||
                    lower.contains("invalid option") ||
                    lower.contains("usage:"))
        ) {
            // ping sin -W (variantes toybox): plazo total con -w.
            output = runPing(
                arrayOf(
                    "-c", "1",
                    "-w", (waitSec + 1).toString(),
                    "-t", ttl.toString(), host
                )
            )
        }
        val elapsedMs =
            (System.nanoTime() - started) / 1_000_000.0
        return parseHop(ttl, output, elapsedMs)
    }

    @Throws(IOException::class)
    private fun runPing(args: Array<String>): String {
        val ping = if (java.io.File("/system/bin/ping").exists())
            "/system/bin/ping" else "ping"
        val command = Array(args.size + 1) { "" }
        command[0] = ping
        System.arraycopy(args, 0, command, 1, args.size)
        val builder = ProcessBuilder(*command)
        builder.redirectErrorStream(true)
        val process = builder.start()
        current = process
        val output = StringBuilder()
        try {
            BufferedReader(
                InputStreamReader(
                    process.inputStream,
                    StandardCharsets.UTF_8
                )
            ).use { reader ->
                var line: String? = reader.readLine()
                while (line != null) {
                    output.append(line).append('\n')
                    if (cancelled)
                        process.destroy()
                    line = reader.readLine()
                }
            }
        } finally {
            current = null
        }
        try {
            process.waitFor()
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            cancel()
        }
        return output.toString()
    }

    /**
     * TTL de la respuesta a un ping normal al destino, o -1 si
     * no responde ICMP. Pista para estimar el SO sin root.
     */
    /**
     * Respuesta a un ping normal: Hop con ttl = TTL de la
     * respuesta y rttMs = tiempo real que imprimió ping, o null
     * si no respondió ICMP. Para la Huella de red de
     * Fingerprint (Ping / Puertos / TTL de la imagen).
     */
    fun pingReply(host: String, timeoutSec: Int): Hop? {
        try {
            val output = runPing(
                arrayOf(
                    "-c", "1",
                    "-W", Math.max(1, timeoutSec).toString(),
                    host.trim()
                )
            )
            val hop = parsePingReply(output)
            if (hop != null)
                return hop
            val lower = output.lowercase(java.util.Locale.ROOT)
            if (lower.contains("unknown option") ||
                lower.contains("invalid option") ||
                lower.contains("usage:")
            )
                return parsePingReply(
                    runPing(
                        arrayOf(
                            "-c", "1",
                            "-w", (timeoutSec + 1).toString(),
                            host.trim()
                        )
                    )
                )
            return null
        } catch (e: Exception) {
            return null
        }
    }

    fun pingReplyTtl(host: String, timeoutSec: Int): Int {
        try {
            val output = runPing(
                arrayOf(
                    "-c", "1",
                    "-W", Math.max(1, timeoutSec).toString(),
                    host.trim()
                )
            )
            val ttl = parseReplyTtl(output)
            if (ttl > 0)
                return ttl
            val lower = output.lowercase(java.util.Locale.ROOT)
            if (lower.contains("unknown option") ||
                lower.contains("invalid option") ||
                lower.contains("usage:")
            )
                return parseReplyTtl(
                    runPing(
                        arrayOf(
                            "-c", "1",
                            "-w", (timeoutSec + 1).toString(),
                            host.trim()
                        )
                    )
                )
            return -1
        } catch (e: Exception) {
            return -1
        }
    }

    companion object {
        @JvmField
        val MAX_HOPS: Int = 30

        private val EXCEEDED: Pattern = Pattern.compile(
            "(?i)from\\s+([0-9a-fA-F.:]+).*time to live exceeded"
        )
        private val REPLY: Pattern = Pattern.compile(
            "(?i)bytes from\\s+([0-9a-fA-F.:]+).*time[=<]([0-9.]+)\\s*ms"
        )
        private val UNREACHABLE: Pattern = Pattern.compile(
            "(?i)from\\s+([0-9a-fA-F.:]+).*(destination.*unreachable" +
                    "|administratively prohibited)"
        )
        private val TTL_VALUE: Pattern = Pattern.compile(
            "(?i)\\bttl=(\\d+)"
        )

        /** Parseo puro de la respuesta ping (RTT y TTL reales). */
        @JvmStatic
        fun parsePingReply(output: String?): Hop? {
            if (output == null)
                return null
            val reply: Matcher = REPLY.matcher(output)
            if (!reply.find())
                return null
            var addr = reply.group(1)!!
            if (addr.endsWith(":"))
                addr = addr.substring(0, addr.length - 1)
            return Hop(
                parseReplyTtl(output), addr,
                parseDouble(reply.group(2), -1.0), true, null
            )
        }

        /**
         * Interpreta la salida de un ping con TTL dado. Público y
         * puro para probarlo con salidas reales de toybox/iputils.
         */
        @JvmStatic
        fun parseHop(ttl: Int, output: String?, elapsedMs: Double): Hop {
            if (output == null || output.trim().isEmpty())
                return Hop(ttl, null, -1.0, false, "sin respuesta")
            val reply: Matcher = REPLY.matcher(output)
            if (reply.find()) {
                val rtt = parseDouble(reply.group(2), elapsedMs)
                var addr = reply.group(1)!!
                if (addr.endsWith(":")) addr = addr.substring(0, addr.length - 1)
                return Hop(ttl, addr, rtt, true, null)
            }
            val exceeded: Matcher = EXCEEDED.matcher(output)
            if (exceeded.find())
                return Hop(
                    ttl, exceeded.group(1), elapsedMs,
                    false, null
                )
            val unreachable: Matcher = UNREACHABLE.matcher(output)
            if (unreachable.find())
                return Hop(
                    ttl, unreachable.group(1), elapsedMs,
                    false, "destino inalcanzable desde este salto"
                )
            val lower = output.lowercase(java.util.Locale.ROOT)
            if (lower.contains("unknown host") ||
                lower.contains("name or service not known") ||
                lower.contains("bad address")
            )
                return Hop(
                    ttl, null, -1.0, false,
                    "no se pudo resolver el objetivo"
                )
            return Hop(ttl, null, -1.0, false, "sin respuesta")
        }

        /** TTL de una respuesta ping (para estimar el SO), o -1. */
        @JvmStatic
        fun parseReplyTtl(output: String?): Int {
            if (output == null)
                return -1
            val matcher: Matcher = TTL_VALUE.matcher(output)
            if (!matcher.find())
                return -1
            return try {
                Integer.parseInt(matcher.group(1))
            } catch (e: NumberFormatException) {
                -1
            }
        }

        /**
         * Estimación de familia de SO por TTL inicial probable.
         * Es una pista, no una certeza: se etiqueta como estimación.
         */
        @JvmStatic
        fun osGuessFromTtl(ttl: Int): String? {
            if (ttl <= 0)
                return null
            if (ttl <= 64)
                return "Linux/Android/macOS (TTL inicial probable 64)"
            if (ttl <= 128)
                return "Windows (TTL inicial probable 128)"
            return "equipo de red / Unix (TTL inicial probable 255)"
        }

        private fun parseDouble(text: String?, fallback: Double): Double {
            return try {
                java.lang.Double.parseDouble(text)
            } catch (e: Exception) {
                fallback
            }
        }
    }
}
