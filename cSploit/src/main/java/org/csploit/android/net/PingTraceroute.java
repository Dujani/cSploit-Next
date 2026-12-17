package org.csploit.android.net;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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
public final class PingTraceroute {

    public static final int MAX_HOPS = 30;

    /** Un salto de la ruta (address null = sin respuesta). */
    public static final class Hop {
        public final int ttl;
        public final String address;
        /** Milisegundos medidos, o -1 si no se midió. */
        public final double rttMs;
        /** true si quien respondió es el destino final. */
        public final boolean reached;
        /** Motivo si no hubo respuesta útil, o null. */
        public final String note;

        Hop(int ttl, String address, double rttMs,
            boolean reached, String note) {
            this.ttl = ttl;
            this.address = address;
            this.rttMs = rttMs;
            this.reached = reached;
            this.note = note;
        }
    }

    public interface Listener {
        void onHop(Hop hop);
    }

    /** Resultado agregado de la traza. */
    public static final class Result {
        public final boolean reached;
        public final int hops;
        public final boolean cancelled;
        /** Error que impidió trazar (sin ping, host inválido…). */
        public final String error;

        Result(boolean reached, int hops, boolean cancelled,
               String error) {
            this.reached = reached;
            this.hops = hops;
            this.cancelled = cancelled;
            this.error = error;
        }
    }

    private static final Pattern EXCEEDED = Pattern.compile(
            "(?i)from\\s+([0-9a-fA-F.:]+).*time to live exceeded");
    private static final Pattern REPLY = Pattern.compile(
            "(?i)bytes from\\s+([0-9a-fA-F.:]+).*time[=<]([0-9.]+)\\s*ms");
    private static final Pattern UNREACHABLE = Pattern.compile(
            "(?i)from\\s+([0-9a-fA-F.:]+).*(destination.*unreachable"
                    + "|administratively prohibited)");
    private static final Pattern TTL_VALUE = Pattern.compile(
            "(?i)\\bttl=(\\d+)");

    private volatile boolean cancelled = false;
    private volatile Process current = null;

    public void cancel() {
        cancelled = true;
        Process process = current;
        if (process != null)
            process.destroy();
    }

    public boolean isCancelled() {
        return cancelled;
    }

    /**
     * Traza bloqueando el hilo llamante (fuera del hilo UI),
     * avisando cada salto en cuanto se conoce.
     */
    public Result trace(String host, int timeoutSec,
                        Listener listener) {
        if (host == null || host.trim().isEmpty())
            return new Result(false, 0, false, "objetivo vacío");
        String target = host.trim();
        int wait = Math.max(1, Math.min(3, timeoutSec));
        boolean reached = false;
        int hop = 0;
        for (int ttl = 1; ttl <= MAX_HOPS && !cancelled; ttl++) {
            hop = ttl;
            Hop result;
            try {
                result = probeHop(target, ttl, wait);
            } catch (IOException e) {
                return new Result(false, hop - 1, cancelled,
                        "no se pudo ejecutar el ping del sistema ("
                                + e.getMessage() + "); sin root no "
                                + "hay otra vía ICMP en Android");
            }
            if (listener != null)
                listener.onHop(result);
            if (result.reached) {
                reached = true;
                break;
            }
            if (result.note != null
                    && result.note.contains("inalcanzable"))
                break;
        }
        return new Result(reached, hop, cancelled, null);
    }

    private Hop probeHop(String host, int ttl, int waitSec)
            throws IOException {
        long started = System.nanoTime();
        String output = runPing(new String[]{"-c", "1",
                "-W", String.valueOf(waitSec),
                "-t", String.valueOf(ttl), host});
        String lower = output.toLowerCase(java.util.Locale.ROOT);
        if (!cancelled && (lower.contains("unknown option")
                || lower.contains("invalid option")
                || lower.contains("usage:"))) {
            // ping sin -W (variantes toybox): plazo total con -w.
            output = runPing(new String[]{"-c", "1",
                    "-w", String.valueOf(waitSec + 1),
                    "-t", String.valueOf(ttl), host});
        }
        double elapsedMs =
                (System.nanoTime() - started) / 1_000_000.0;
        return parseHop(ttl, output, elapsedMs);
    }

    private String runPing(String[] args) throws IOException {
        String ping = new java.io.File("/system/bin/ping").exists()
                ? "/system/bin/ping" : "ping";
        String[] command = new String[args.length + 1];
        command[0] = ping;
        System.arraycopy(args, 0, command, 1, args.length);
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        current = process;
        StringBuilder output = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(),
                        StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append('\n');
                if (cancelled)
                    process.destroy();
            }
        } finally {
            current = null;
        }
        try {
            process.waitFor();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cancel();
        }
        return output.toString();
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
    public Hop pingReply(String host, int timeoutSec) {
        try {
            String output = runPing(new String[]{"-c", "1",
                    "-W", String.valueOf(Math.max(1, timeoutSec)),
                    host.trim()});
            Hop hop = parsePingReply(output);
            if (hop != null)
                return hop;
            String lower = output.toLowerCase(java.util.Locale.ROOT);
            if (lower.contains("unknown option")
                    || lower.contains("invalid option")
                    || lower.contains("usage:"))
                return parsePingReply(runPing(new String[]{"-c", "1",
                        "-w", String.valueOf(timeoutSec + 1),
                        host.trim()}));
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    /** Parseo puro de la respuesta ping (RTT y TTL reales). */
    public static Hop parsePingReply(String output) {
        if (output == null)
            return null;
        Matcher reply = REPLY.matcher(output);
        if (!reply.find())
            return null;
        String addr = reply.group(1);
        if (addr.endsWith(":"))
            addr = addr.substring(0, addr.length() - 1);
        return new Hop(parseReplyTtl(output), addr,
                parseDouble(reply.group(2), -1), true, null);
    }

    public int pingReplyTtl(String host, int timeoutSec) {
        try {
            String output = runPing(new String[]{"-c", "1",
                    "-W", String.valueOf(Math.max(1, timeoutSec)),
                    host.trim()});
            int ttl = parseReplyTtl(output);
            if (ttl > 0)
                return ttl;
            String lower = output.toLowerCase(java.util.Locale.ROOT);
            if (lower.contains("unknown option")
                    || lower.contains("invalid option")
                    || lower.contains("usage:"))
                return parseReplyTtl(runPing(new String[]{"-c", "1",
                        "-w", String.valueOf(timeoutSec + 1),
                        host.trim()}));
            return -1;
        } catch (Exception e) {
            return -1;
        }
    }

    /**
     * Interpreta la salida de un ping con TTL dado. Público y
     * puro para probarlo con salidas reales de toybox/iputils.
     */
    public static Hop parseHop(int ttl, String output,
                               double elapsedMs) {
        if (output == null || output.trim().isEmpty())
            return new Hop(ttl, null, -1, false, "sin respuesta");
        Matcher reply = REPLY.matcher(output);
        if (reply.find()) {
            double rtt = parseDouble(reply.group(2), elapsedMs);
            String addr = reply.group(1);
            if (addr.endsWith(":")) addr = addr.substring(0, addr.length() - 1);
            return new Hop(ttl, addr, rtt, true, null);
        }
        Matcher exceeded = EXCEEDED.matcher(output);
        if (exceeded.find())
            return new Hop(ttl, exceeded.group(1), elapsedMs,
                    false, null);
        Matcher unreachable = UNREACHABLE.matcher(output);
        if (unreachable.find())
            return new Hop(ttl, unreachable.group(1), elapsedMs,
                    false, "destino inalcanzable desde este salto");
        String lower = output.toLowerCase(java.util.Locale.ROOT);
        if (lower.contains("unknown host")
                || lower.contains("name or service not known")
                || lower.contains("bad address"))
            return new Hop(ttl, null, -1, false,
                    "no se pudo resolver el objetivo");
        return new Hop(ttl, null, -1, false, "sin respuesta");
    }

    /** TTL de una respuesta ping (para estimar el SO), o -1. */
    public static int parseReplyTtl(String output) {
        if (output == null)
            return -1;
        Matcher matcher = TTL_VALUE.matcher(output);
        if (!matcher.find())
            return -1;
        try {
            return Integer.parseInt(matcher.group(1));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * Estimación de familia de SO por TTL inicial probable.
     * Es una pista, no una certeza: se etiqueta como estimación.
     */
    public static String osGuessFromTtl(int ttl) {
        if (ttl <= 0)
            return null;
        if (ttl <= 64)
            return "Linux/Android/macOS (TTL inicial probable 64)";
        if (ttl <= 128)
            return "Windows (TTL inicial probable 128)";
        return "equipo de red / Unix (TTL inicial probable 255)";
    }

    private static double parseDouble(String text, double fallback) {
        try {
            return Double.parseDouble(text);
        } catch (Exception e) {
            return fallback;
        }
    }
}
