package org.csploit.android.net;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Sonda de banner sin root: conecta por TCP corriente, escucha
 * el saludo del servicio (FTP/SSH/SMTP/POP3/IMAP/VNC…) y, si el
 * puerto parece HTTP o no saludó nadie, pide un HEAD mínimo
 * para leer la línea de estado y el encabezado Server. Solo se
 * devuelve texto real recibido, saneado y recortado; si no
 * responde nada, null (no se inventa versión).
 */
public final class ServiceProbe {

    private static final int MAX_BANNER_CHARS = 160;

    private ServiceProbe() {
    }

    /**
     * Banner del servicio en host:port, o null si no respondió.
     * Bloquea como mucho ~2×timeoutMs: llamar fuera del hilo UI.
     */
    public static String probeBanner(String host, int port,
                                     int timeoutMs) {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port),
                    timeoutMs);
            socket.setSoTimeout(Math.max(250, timeoutMs));
            InputStream in = socket.getInputStream();

            String greeting = null;
            if (KnownServices.greetsFirst(port)
                    || !KnownServices.looksHttpPort(port)) {
                greeting = readAvailable(in, timeoutMs);
                if (greeting != null
                        && KnownServices.identifyBanner(greeting) != null)
                    return sanitize(greeting);
            }
            if (KnownServices.looksHttpPort(port) || greeting == null) {
                OutputStream out = socket.getOutputStream();
                out.write(("HEAD / HTTP/1.0\r\nHost: " + host
                        + "\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String http = readAvailable(in, timeoutMs);
                if (http != null) {
                    String server = headerValue(http, "Server");
                    String first = firstLine(http);
                    return sanitize(server != null
                            ? first + " · Server: " + server : first);
                }
            }
            return greeting == null ? null : sanitize(greeting);
        } catch (IOException e) {
            return null;
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Cierre al terminar la sonda.
            }
        }
    }

    private static String readAvailable(InputStream in, int timeoutMs) {
        byte[] buffer = new byte[1024];
        StringBuilder sb = new StringBuilder();
        try {
            int read = in.read(buffer);
            if (read <= 0)
                return null;
            sb.append(new String(buffer, 0, read,
                    StandardCharsets.ISO_8859_1));
            // Segunda lectura corta solo si ya hay datos: recoge
            // el Server de HTTP sin esperar de más.
            while (sb.length() < 2048 && in.available() > 0) {
                read = in.read(buffer);
                if (read <= 0)
                    break;
                sb.append(new String(buffer, 0, read,
                        StandardCharsets.ISO_8859_1));
            }
        } catch (IOException e) {
            // Tiempo agotado sin saludo: se devuelve lo que haya.
        }
        String text = sb.toString().trim();
        return text.isEmpty() ? null : text;
    }

    static String headerValue(String http, String name) {
        if (http == null)
            return null;
        for (String line : http.split("\r?\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim()
                    .equalsIgnoreCase(name)) {
                String value = line.substring(colon + 1).trim();
                return value.isEmpty() ? null : value;
            }
        }
        return null;
    }

    static String firstLine(String text) {
        if (text == null)
            return null;
        String line = text.split("\r?\n", 2)[0].trim();
        return line.isEmpty() ? null : line;
    }

    /** Una línea imprimible y corta, segura para la interfaz. */
    static String sanitize(String banner) {
        if (banner == null)
            return null;
        String line = firstLine(banner);
        if (line == null)
            return null;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < line.length()
                && sb.length() < MAX_BANNER_CHARS; i++) {
            char c = line.charAt(i);
            sb.append(c >= 32 && c < 127 ? c : ' ');
        }
        String clean = sb.toString().trim().replaceAll("\\s+", " ");
        return clean.isEmpty() ? null : clean;
    }
}
