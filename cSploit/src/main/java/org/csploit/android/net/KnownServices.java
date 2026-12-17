package org.csploit.android.net;

import java.util.HashMap;
import java.util.Map;

/**
 * Nombre conocido del servicio habitual de un puerto TCP y
 * reconocimiento por banner real. Java puro, sin Android: la
 * columna «Servicio» del escáner nunca queda como un número
 * pelado si el puerto es conocido, y si el banner dice otra
 * cosa (p. ej. SSH en el 2222 o HTTP en el 8000) manda el
 * banner, que es lo que el servicio respondió de verdad.
 */
public final class KnownServices {

    private static final Map<Integer, String> BY_PORT =
            new HashMap<Integer, String>();

    static {
        put(20, "FTP-DATA"); put(21, "FTP"); put(22, "SSH");
        put(23, "Telnet"); put(25, "SMTP"); put(37, "TIME");
        put(49, "TACACS"); put(53, "DNS"); put(69, "TFTP");
        put(79, "Finger"); put(80, "HTTP"); put(81, "HTTP-ALT");
        put(82, "HTTP-ALT"); put(88, "Kerberos");
        put(106, "POP3-ALT"); put(110, "POP3"); put(111, "RPCbind");
        put(113, "Ident"); put(119, "NNTP"); put(123, "NTP");
        put(135, "MS-RPC"); put(139, "NetBIOS/SMB");
        put(143, "IMAP"); put(179, "BGP"); put(199, "SNMP-ALT");
        put(389, "LDAP"); put(427, "SLP"); put(443, "HTTPS");
        put(445, "SMB"); put(465, "SMTPS"); put(514, "Shell/RSH");
        put(515, "LPD/Impresión"); put(548, "AFP");
        put(554, "RTSP"); put(587, "SMTP-Submission");
        put(631, "IPP/CUPS"); put(636, "LDAPS"); put(646, "LDP");
        put(873, "Rsync"); put(990, "FTPS"); put(993, "IMAPS");
        put(995, "POP3S"); put(1025, "RPC-ALT");
        put(1080, "SOCKS"); put(1194, "OpenVPN");
        put(1433, "MSSQL"); put(1434, "MSSQL-Monitor");
        put(1521, "Oracle DB"); put(1720, "H.323");
        put(1723, "PPTP"); put(1883, "MQTT"); put(1900, "UPnP/SSDP");
        put(2049, "NFS"); put(2121, "FTP-ALT"); put(2222, "SSH-ALT");
        put(2375, "Docker"); put(2376, "Docker-TLS");
        put(3128, "HTTP-Proxy"); put(3268, "LDAP-GC");
        put(3269, "LDAPS-GC"); put(3306, "MySQL");
        put(3389, "RDP"); put(4444, "Metasploit/ALT");
        put(5000, "UPnP/ALT"); put(5060, "SIP"); put(5061, "SIP-TLS");
        put(5222, "XMPP"); put(5357, "WSDAPI");
        put(5432, "PostgreSQL"); put(5555, "ADB");
        put(5601, "Kibana"); put(5631, "pcAnywhere");
        put(5672, "AMQP/RabbitMQ"); put(5800, "VNC-HTTP");
        put(5900, "VNC"); put(5985, "WinRM"); put(5986, "WinRM-TLS");
        put(6379, "Redis"); put(6667, "IRC"); put(7001, "WebLogic");
        put(7070, "RealServer/ALT"); put(8000, "HTTP-ALT");
        put(8008, "HTTP-ALT"); put(8009, "AJP");
        put(8080, "HTTP-Proxy/ALT"); put(8081, "HTTP-ALT");
        put(8086, "InfluxDB"); put(8088, "HTTP-ALT");
        put(8090, "HTTP-ALT"); put(8181, "HTTP-ALT");
        put(8333, "Bitcoin"); put(8443, "HTTPS-ALT");
        put(8888, "HTTP-ALT"); put(9000, "HTTP-ALT/PHP-FPM");
        put(9090, "HTTP-ALT"); put(9100, "JetDirect/Impresión");
        put(9200, "Elasticsearch"); put(9418, "Git");
        put(10000, "Webmin"); put(11211, "Memcached");
        put(27017, "MongoDB"); put(32400, "Plex");
        put(49152, "RPC/UPnP"); put(62078, "iPhone-Sync");
    }

    private KnownServices() {
    }

    private static void put(int port, String name) {
        BY_PORT.put(port, name);
    }

    /** Nombre habitual del puerto, o null si no es conocido. */
    public static String nameForPort(int port) {
        return BY_PORT.get(port);
    }

    /**
     * Nombre para mostrar: banner reconocido primero, después el
     * habitual del puerto, y si ninguno, «Desconocido» (nunca se
     * inventa un servicio).
     */
    public static String displayName(int port, String banner) {
        String fromBanner = identifyBanner(banner);
        if (fromBanner != null)
            return fromBanner;
        String known = nameForPort(port);
        return known != null ? known : "Desconocido";
    }

    /**
     * Reconoce el servicio por su banner real. Devuelve null si
     * el banner no identifica nada con seguridad.
     */
    public static String identifyBanner(String banner) {
        if (banner == null)
            return null;
        String b = banner.trim();
        if (b.isEmpty())
            return null;
        String upper = b.toUpperCase(java.util.Locale.ROOT);
        if (upper.startsWith("SSH-"))
            return "SSH";
        if (upper.startsWith("HTTP/"))
            return "HTTP";
        if (upper.contains("FTP") && (upper.startsWith("220")
                || upper.contains("FTP SERVER")
                || upper.contains("FILEZILLA")
                || upper.contains("VSFTPD")
                || upper.contains("PROFTPD")))
            return "FTP";
        if (upper.startsWith("220") && (upper.contains("SMTP")
                || upper.contains("ESMTP") || upper.contains("MAIL")))
            return "SMTP";
        if (upper.startsWith("+OK"))
            return "POP3";
        if (upper.startsWith("* OK") && upper.contains("IMAP"))
            return "IMAP";
        if (upper.contains("MYSQL") || upper.contains("MARIADB"))
            return "MySQL";
        if (upper.startsWith("RFB "))
            return "VNC";
        if (upper.contains("TELNET"))
            return "Telnet";
        return null;
    }

    /**
     * Detalle de versión real para la columna Detalle del
     * escáner (diseño 03: «OpenSSH 8.9», «vsftpd 3.0.5»,
     * «Apache 2.4.52», «nginx 1.24»), extraído del banner que
     * el servicio respondió de verdad. Sin banner o sin
     * producto/versión reconocible se devuelve el banner tal
     * cual; nunca se inventa una versión.
     */
    public static String versionDetail(String banner) {
        if (banner == null)
            return null;
        String b = banner.trim();
        if (b.isEmpty())
            return null;
        String[][] patterns = new String[][]{
                {"OpenSSH[_ ]([0-9]+(?:\\.[0-9]+)*)", "OpenSSH"},
                {"(?i)vsftpd[ /]([0-9]+(?:\\.[0-9]+)*)", "vsftpd"},
                {"(?i)ProFTPD[ /]([0-9]+(?:\\.[0-9]+)*)",
                        "ProFTPD"},
                {"(?i)FileZilla Server[ /]([0-9]+(?:\\.[0-9]+)*)",
                        "FileZilla Server"},
                {"(?i)Apache[ /]([0-9]+(?:\\.[0-9]+)*)", "Apache"},
                {"(?i)nginx[ /]([0-9]+(?:\\.[0-9]+)*)", "nginx"},
                {"(?i)Microsoft-IIS[ /]([0-9]+(?:\\.[0-9]+)*)",
                        "Microsoft-IIS"},
                {"(?i)lighttpd[ /]([0-9]+(?:\\.[0-9]+)*)",
                        "lighttpd"},
                {"(?i)Exim[ /]([0-9]+(?:\\.[0-9]+)*)", "Exim"},
                {"(?i)MariaDB[ /-]([0-9]+(?:\\.[0-9]+)*)",
                        "MariaDB"},
                {"(?i)MySQL[ /-]([0-9]+(?:\\.[0-9]+)*)", "MySQL"},
        };
        for (String[] pattern : patterns) {
            java.util.regex.Matcher matcher =
                    java.util.regex.Pattern.compile(pattern[0])
                            .matcher(b);
            if (matcher.find())
                return pattern[1] + " " + matcher.group(1);
        }
        // Server: thttpd (sin versión: se muestra el producto
        // real, no toda la línea de estado HTTP).
        java.util.regex.Matcher server =
                java.util.regex.Pattern.compile(
                        "(?i)Server:\\s*([A-Za-z][A-Za-z0-9_.-]*)")
                        .matcher(b);
        if (server.find())
            return server.group(1);
        // Genérico producto/versión (Server: X/1.2.3).
        java.util.regex.Matcher generic =
                java.util.regex.Pattern.compile(
                        "([A-Za-z][A-Za-z0-9_.-]*)/"
                                + "([0-9]+(?:\\.[0-9]+)+)")
                        .matcher(b);
        if (generic.find()
                && !"HTTP".equalsIgnoreCase(generic.group(1)))
            return generic.group(1) + " " + generic.group(2);
        return b;
    }

    /** true si conviene sondear con una petición HTTP HEAD. */
    public static boolean looksHttpPort(int port) {
        String name = nameForPort(port);
        return name != null && (name.startsWith("HTTP")
                || name.contains("Webmin") || name.contains("Kibana")
                || name.contains("Elasticsearch")
                || name.contains("Plex"));
    }

    /** true si el servicio suele saludar primero (banner). */
    public static boolean greetsFirst(int port) {
        switch (port) {
            case 21: case 22: case 23: case 25: case 110:
            case 143: case 465: case 587: case 993: case 995:
            case 2121: case 2222: case 3306: case 5900:
                return true;
            default:
                return false;
        }
    }
}
