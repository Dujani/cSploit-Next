package org.csploit.android.terminal;

import org.csploit.android.terminal.DistroCatalog.Family;
import org.csploit.android.terminal.DistroCatalog.Variant;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Catalogo de herramientas de terminal: distribucion recomendada,
 * paquete en cada familia, dependencias y nivel de privilegio real.
 *
 * Privilegio honesto: las herramientas de red cruda (captura,
 * inyeccion, ARP) exigen root de verdad (CAP_NET_RAW/CAP_NET_ADMIN);
 * en modo normal o Shizuku (shell, uid 2000) Android no lo permite y
 * la UI lo marca no compatible con el motivo, sin prometerlo.
 * Donde ya existe un modulo real de cSploit (core root) se indica,
 * sin romper ni duplicar esos modulos.
 */
public final class ToolCatalog {

    /** Nivel de privilegio que la herramienta necesita de verdad. */
    public enum Privilege {
        /** Funciona como usuario normal (sockets TCP/UDP corrientes). */
        NORMAL,
        /** Red cruda: root obligatorio (CAP_NET_RAW/CAP_NET_ADMIN). */
        ROOT_RAW
    }

    public static final class Tool {
        public final String id;
        public final String name;
        public final String description;
        /** Binarios que delatan que ya esta instalada en el rootfs. */
        public final String[] binaries;
        /** Paquete por familia; ausente = no consta en sus repos. */
        public final Map<Family, String> packages;
        /**
         * Si no es null, el paquete solo existe en estas
         * distribuciones (p. ej. metasploit-framework solo en Kali).
         */
        public final String[] onlyDistros;
        public final String recommendedDistroId;
        public final Variant recommendedVariant;
        /** Motivo de la recomendacion de tamano, en espanol. */
        public final String variantReason;
        public final Privilege privilege;
        /** Dependencias destacadas, en espanol. */
        public final String dependencies;
        /** Modulo real ya existente en cSploit, o null. */
        public final String existingModule;
        /** Comando de ejemplo editable en la terminal. */
        public final String exampleCommand;
        /** Aviso honesto extra o null. */
        public final String warning;

        Tool(String id, String name, String description,
             String[] binaries, Map<Family, String> packages,
             String[] onlyDistros, String recommendedDistroId,
             Variant recommendedVariant, String variantReason,
             Privilege privilege, String dependencies,
             String existingModule, String exampleCommand,
             String warning) {
            this.id = id;
            this.name = name;
            this.description = description;
            this.binaries = binaries;
            this.packages = packages;
            this.onlyDistros = onlyDistros;
            this.recommendedDistroId = recommendedDistroId;
            this.recommendedVariant = recommendedVariant;
            this.variantReason = variantReason;
            this.privilege = privilege;
            this.dependencies = dependencies;
            this.existingModule = existingModule;
            this.exampleCommand = exampleCommand;
            this.warning = warning;
        }

        /** Paquete para una distribucion concreta, o null. */
        public String packageFor(DistroCatalog.Distro distro) {
            if (distro == null)
                return null;
            if (onlyDistros != null) {
                boolean allowed = false;
                for (String id : onlyDistros)
                    if (id.equals(distro.id))
                        allowed = true;
                if (!allowed)
                    return null;
            }
            return packages.get(distro.family);
        }

        /** Compatible con una distribucion ya instalada. */
        public boolean compatibleWith(DistroCatalog.Distro distro) {
            return packageFor(distro) != null;
        }
    }

    private static Map<Family, String> pkgs(Object... pairs) {
        Map<Family, String> map = new EnumMap<Family, String>(Family.class);
        for (int i = 0; i + 1 < pairs.length; i += 2)
            map.put((Family) pairs[i], (String) pairs[i + 1]);
        return map;
    }

    private static String[] arr(String... values) {
        return values;
    }

    private static final List<Tool> TOOLS = build();

    private ToolCatalog() {
    }

    public static List<Tool> all() {
        return Collections.unmodifiableList(TOOLS);
    }

    public static Tool byId(String id) {
        if (id == null)
            return null;
        for (Tool tool : TOOLS)
            if (tool.id.equals(id))
                return tool;
        return null;
    }

    private static List<Tool> build() {
        List<Tool> list = new ArrayList<Tool>();

        list.add(new Tool(
                "nmap", "Nmap",
                "Descubrimiento de hosts y escaneo de puertos/servicios.",
                arr("nmap"),
                pkgs(Family.APT, "nmap", Family.APK, "nmap",
                        Family.PACMAN, "nmap", Family.DNF, "nmap",
                        Family.ZYPPER, "nmap", Family.XBPS, "nmap",
                        Family.EMERGE, "net-analyzer/nmap"),
                null, "kali", Variant.MINIMA,
                "Ligera: el paquete y sus librerías caben en la Mínima.",
                Privilege.NORMAL,
                "libpcap, libssh2, lua; el gestor las resuelve solo.",
                "Escaneo de puertos / Inspector (core) ya usan Nmap "
                        + "con root para escaneo SYN.",
                "nmap -sV 192.168.1.1",
                "Sin root solo escaneo connect (-sT); SYN (-sS) y "
                        + "detección de SO (-O) exigen root."));

        list.add(new Tool(
                "hydra", "Hydra",
                "Fuerza bruta de inicios de sesión en red (SSH, FTP, HTTP…).",
                arr("hydra"),
                pkgs(Family.APT, "hydra", Family.APK, "hydra",
                        Family.PACMAN, "hydra", Family.DNF, "hydra",
                        Family.ZYPPER, "hydra", Family.XBPS, "hydra",
                        Family.EMERGE, "net-analyzer/hydra"),
                null, "kali", Variant.MAXIMA,
                "Muchas dependencias de protocolos: mejor la Máxima, "
                        + "que ya trae el conjunto de red.",
                Privilege.NORMAL,
                "OpenSSL, libssh, librerías de cada protocolo.",
                "Descifrador de inicios de sesión (core) ya usa Hydra "
                        + "con root.",
                "hydra -l usuario -P /usr/share/wordlists/rockyou.txt "
                        + "ssh://192.168.1.1",
                null));

        list.add(new Tool(
                "tcpdump", "tcpdump",
                "Captura de paquetes en la interfaz de red.",
                arr("tcpdump"),
                pkgs(Family.APT, "tcpdump", Family.APK, "tcpdump",
                        Family.PACMAN, "tcpdump", Family.DNF, "tcpdump",
                        Family.ZYPPER, "tcpdump", Family.XBPS, "tcpdump",
                        Family.EMERGE, "net-analyzer/tcpdump"),
                null, "kali", Variant.MINIMA,
                "Ligera: un solo binario con libpcap, basta la Mínima.",
                Privilege.ROOT_RAW,
                "libpcap.",
                "MITM (core) ya captura con tcpdump/ettercap con root.",
                "tcpdump -i wlan0 -n host 192.168.1.1",
                null));

        list.add(new Tool(
                "ettercap", "Ettercap",
                "MITM: ARP spoofing, sniffing y filtros en LAN.",
                arr("ettercap"),
                pkgs(Family.APT, "ettercap-text-only",
                        Family.PACMAN, "ettercap", Family.DNF, "ettercap",
                        Family.ZYPPER, "ettercap", Family.XBPS, "ettercap",
                        Family.EMERGE, "net-analyzer/ettercap"),
                null, "kali", Variant.MAXIMA,
                "Muchas dependencias (libnet, libpcap, plugins): mejor "
                        + "la Máxima.",
                Privilege.ROOT_RAW,
                "libnet, libpcap, libcurl, plugins de protocolo.",
                "MITM (core) ya usa ettercap con root.",
                "ettercap -T -M arp:remote /192.168.1.1// /192.168.1.10//",
                null));

        list.add(new Tool(
                "metasploit", "Metasploit Framework",
                "Suite de explotación: msfconsole, payloads y sesiones.",
                arr("msfconsole"),
                pkgs(Family.APT, "metasploit-framework"),
                arr("kali", "parrot"), "kali", Variant.ULTRA,
                "Suite pesada (Ruby + cientos de módulos): la Ultra de "
                        + "Kali ya lo trae instalado.",
                Privilege.NORMAL,
                "Ruby, PostgreSQL opcional, librerías nativas; varios "
                        + "cientos de MiB.",
                "Consola remota / Sesiones (core) ya usan Metasploit "
                        + "con root.",
                "msfconsole -q",
                "Solo está en los repositorios de Kali (y Parrot); en "
                        + "otras distribuciones no consta como paquete."));

        list.add(new Tool(
                "sqlmap", "sqlmap",
                "Detección y explotación automática de inyección SQL.",
                arr("sqlmap"),
                pkgs(Family.APT, "sqlmap", Family.PACMAN, "sqlmap",
                        Family.DNF, "sqlmap", Family.ZYPPER, "sqlmap",
                        Family.XBPS, "sqlmap"),
                null, "kali", Variant.MINIMA,
                "Ligera: Python y poco más, basta la Mínima.",
                Privilege.NORMAL,
                "Python 3.",
                null,
                "sqlmap -u \"http://192.168.1.1/item?id=1\" --batch",
                "En Alpine/Gentoo no consta paquete: se puede instalar "
                        + "con pip dentro de la distribución."));

        list.add(new Tool(
                "nikto", "Nikto",
                "Escáner de vulnerabilidades de servidores web.",
                arr("nikto"),
                pkgs(Family.APT, "nikto", Family.PACMAN, "nikto",
                        Family.DNF, "nikto", Family.ZYPPER, "nikto",
                        Family.XBPS, "nikto"),
                null, "kali", Variant.MINIMA,
                "Ligera: Perl y su base de comprobaciones, basta la "
                        + "Mínima.",
                Privilege.NORMAL,
                "Perl, OpenSSL.",
                "Vulnerabilidades (core) cubre parte de este trabajo.",
                "nikto -h http://192.168.1.1",
                null));

        list.add(new Tool(
                "gobuster", "Gobuster",
                "Fuerza bruta de directorios, DNS y vhosts web.",
                arr("gobuster"),
                pkgs(Family.APT, "gobuster", Family.APK, "gobuster",
                        Family.PACMAN, "gobuster", Family.XBPS, "gobuster"),
                null, "kali", Variant.MINIMA,
                "Ligera: un binario Go, basta la Mínima.",
                Privilege.NORMAL,
                "Ninguna destacada (binario Go). Necesita un diccionario.",
                null,
                "gobuster dir -u http://192.168.1.1 "
                        + "-w /usr/share/wordlists/dirb/common.txt",
                null));

        list.add(new Tool(
                "john", "John the Ripper",
                "Crackeo de hashes y contraseñas fuera de línea.",
                arr("john"),
                pkgs(Family.APT, "john", Family.APK, "john",
                        Family.PACMAN, "john", Family.DNF, "john",
                        Family.ZYPPER, "john", Family.XBPS, "john",
                        Family.EMERGE, "app-crypt/johntheripper"),
                null, "arch", Variant.MAXIMA,
                "Muchas dependencias y formatos: mejor la Máxima con el "
                        + "conjunto de herramientas.",
                Privilege.NORMAL,
                "OpenSSL; el rendimiento manda la CPU del teléfono.",
                null,
                "john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt",
                "En el teléfono crackea despacio: sirve para hashes "
                        + "rápidos o diccionarios pequeños."));

        list.add(new Tool(
                "hashcat", "hashcat",
                "Crackeo de hashes acelerado (GPU/CPU con OpenCL).",
                arr("hashcat"),
                pkgs(Family.APT, "hashcat", Family.PACMAN, "hashcat",
                        Family.DNF, "hashcat", Family.ZYPPER, "hashcat",
                        Family.XBPS, "hashcat"),
                null, "blackarch", Variant.ULTRA,
                "Suite pesada con sus reglas y kernels: se recomienda "
                        + "la Ultra.",
                Privilege.NORMAL,
                "OpenCL; sin GPU usable en Android rinde como CPU.",
                null,
                "hashcat -m 0 hashes.txt /usr/share/wordlists/rockyou.txt",
                "BlackArch no es instalable todavía (sin rootfs ARM64); "
                        + "Arch o Kali ya instaladas sirven igual. En "
                        + "Android la GPU no suele estar disponible para "
                        + "OpenCL: rendimiento limitado."));

        list.add(new Tool(
                "tshark", "TShark (Wireshark CLI)",
                "Análisis de capturas pcap y captura en terminal.",
                arr("tshark"),
                pkgs(Family.APT, "tshark", Family.PACMAN, "wireshark-cli",
                        Family.DNF, "wireshark-cli",
                        Family.ZYPPER, "wireshark",
                        Family.XBPS, "wireshark",
                        Family.EMERGE, "net-analyzer/wireshark"),
                null, "ubuntu", Variant.MAXIMA,
                "Muchas dependencias de disección de protocolos: mejor "
                        + "la Máxima.",
                Privilege.NORMAL,
                "libpcap, librerías de Wireshark.",
                null,
                "tshark -r captura.pcap -Y http",
                "Analizar capturas no necesita root; capturar en vivo "
                        + "sí (red cruda)."));

        list.add(new Tool(
                "masscan", "MASSCAN",
                "Escaneo de puertos masivo y muy rápido.",
                arr("masscan"),
                pkgs(Family.APT, "masscan", Family.APK, "masscan",
                        Family.PACMAN, "masscan", Family.DNF, "masscan",
                        Family.ZYPPER, "masscan", Family.XBPS, "masscan"),
                null, "kali", Variant.MINIMA,
                "Ligera: un binario, basta la Mínima.",
                Privilege.ROOT_RAW,
                "Su propia pila TCP/IP: necesita socket crudo.",
                null,
                "masscan 192.168.1.0/24 -p80,443 --rate=1000",
                null));

        list.add(new Tool(
                "aircrack", "Aircrack-ng",
                "Auditoría Wi-Fi: captura y crackeo WPA/WEP.",
                arr("aircrack-ng"),
                pkgs(Family.APT, "aircrack-ng", Family.APK, "aircrack-ng",
                        Family.PACMAN, "aircrack-ng",
                        Family.DNF, "aircrack-ng",
                        Family.ZYPPER, "aircrack-ng",
                        Family.XBPS, "aircrack-ng",
                        Family.EMERGE, "net-wireless/aircrack-ng"),
                null, "kali", Variant.MAXIMA,
                "Muchas dependencias y utilidades Wi-Fi: mejor la Máxima.",
                Privilege.ROOT_RAW,
                "libpcap, libnl; modo monitor del adaptador Wi-Fi.",
                null,
                "aircrack-ng -w /usr/share/wordlists/rockyou.txt captura.cap",
                "Crackear un .cap no necesita root; capturar con modo "
                        + "monitor en Android casi nunca está disponible, "
                        + "ni con root, por el driver Wi-Fi."));

        list.add(new Tool(
                "netcat", "Netcat",
                "Conexiones TCP/UDP manuales, listeners y banner grabbing.",
                arr("nc", "ncat", "netcat"),
                pkgs(Family.APT, "netcat-openbsd",
                        Family.APK, "netcat-openbsd",
                        Family.PACMAN, "openbsd-netcat",
                        Family.DNF, "nmap-ncat",
                        Family.ZYPPER, "netcat-openbsd",
                        Family.XBPS, "netcat",
                        Family.EMERGE, "net-analyzer/netcat"),
                null, "alpine", Variant.MINIMA,
                "Ligera: en Alpine ocupa casi nada, basta la Mínima.",
                Privilege.NORMAL,
                "Ninguna destacada.",
                null,
                "nc -vz 192.168.1.1 22",
                null));

        list.add(new Tool(
                "python3", "Python 3",
                "Intérprete y pip para scripts y herramientas propias.",
                arr("python3"),
                pkgs(Family.APT, "python3", Family.APK, "python3",
                        Family.PACMAN, "python", Family.DNF, "python3",
                        Family.ZYPPER, "python3", Family.XBPS, "python3",
                        Family.EMERGE, "dev-lang/python"),
                null, "ubuntu", Variant.MINIMA,
                "Ligera para empezar: intérprete base en la Mínima y pip "
                        + "instala solo lo que pidas.",
                Privilege.NORMAL,
                "pip y módulos según el script.",
                null,
                "python3 --version",
                null));

        list.add(new Tool(
                "traceroute", "Traceroute",
                "Ruta y saltos hasta el objetivo.",
                arr("traceroute"),
                pkgs(Family.APT, "traceroute", Family.APK, "traceroute",
                        Family.PACMAN, "traceroute", Family.DNF, "traceroute",
                        Family.ZYPPER, "traceroute", Family.XBPS, "traceroute",
                        Family.EMERGE, "net-analyzer/traceroute"),
                null, "kali", Variant.MINIMA,
                "Ligera: basta la Mínima.",
                Privilege.NORMAL,
                "Ninguna destacada.",
                "Trazar ruta ya funciona en la app sin root por ping/TTL.",
                "traceroute 192.168.1.1",
                "Algunos saltos pueden no responder y salir como *."));

        list.add(new Tool(
                "curl", "curl",
                "Peticiones HTTP/HTTPS y cabeceras del objetivo.",
                arr("curl"),
                pkgs(Family.APT, "curl", Family.APK, "curl",
                        Family.PACMAN, "curl", Family.DNF, "curl",
                        Family.ZYPPER, "curl", Family.XBPS, "curl",
                        Family.EMERGE, "net-misc/curl"),
                null, "alpine", Variant.MINIMA,
                "Ligera: en Alpine ocupa casi nada, basta la Mínima.",
                Privilege.NORMAL,
                "OpenSSL y certificados CA.",
                null,
                "curl -I http://192.168.1.1",
                null));

        list.add(new Tool(
                "ruby", "Ruby",
                "Intérprete Ruby para scripts y Metasploit.",
                arr("ruby"),
                pkgs(Family.APT, "ruby", Family.APK, "ruby",
                        Family.PACMAN, "ruby", Family.DNF, "ruby",
                        Family.ZYPPER, "ruby", Family.XBPS, "ruby",
                        Family.EMERGE, "dev-lang/ruby"),
                null, "kali", Variant.MAXIMA,
                "Varias dependencias: mejor la Máxima.",
                Privilege.NORMAL,
                "Librerías nativas y gemas según el script.",
                "El core ya trae Ruby para Metasploit con root/daemon.",
                "ruby -v",
                null));

        list.add(new Tool(
                "hping3", "hping3",
                "Paquetes TCP/UDP/ICMP a medida para pruebas de red.",
                arr("hping3"),
                pkgs(Family.APT, "hping3", Family.PACMAN, "hping",
                        Family.DNF, "hping3", Family.ZYPPER, "hping",
                        Family.XBPS, "hping3",
                        Family.EMERGE, "net-analyzer/hping"),
                null, "kali", Variant.MINIMA,
                "Ligera: basta la Mínima.",
                Privilege.ROOT_RAW,
                "libpcap y socket crudo.",
                "Forjador de paquetes ya existe en la app con root.",
                "hping3 -S -p 80 192.168.1.1",
                "Socket crudo: exige root; Shizuku no basta."));

        return list;
    }
}
