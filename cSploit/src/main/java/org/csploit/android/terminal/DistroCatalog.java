package org.csploit.android.terminal;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Catalogo de distribuciones para la Terminal integrada.
 *
 * Solo se marca instalable una distribucion cuando existe un rootfs
 * ARM64 oficial con URL estable (directa o resoluble desde el listado
 * oficial del proyecto). Las URLs se verificaron el 2026-12-16 contra
 * los servidores oficiales; ver docs/TERMINAL-DISTRIBUCIONES.md.
 * Parrot, BlackArch y Debian no publican hoy un rootfs ARM64 oficial
 * estable (ISO/UTM, ISO x86_64 + repo sobre Arch ARM e imagen cloud
 * de disco, respectivamente) y quedan marcadas como no instalables
 * todavia, con el motivo, en vez de inventar una URL.
 *
 * Los tamanos son aproximados (descarga) y se etiquetan como tales
 * en la UI; el tamano real se comprueba durante la descarga.
 */
public final class DistroCatalog {

    /** Familia de gestor de paquetes. */
    public enum Family {
        APT("apt"), APK("apk"), PACMAN("pacman"), DNF("dnf"),
        ZYPPER("zypper"), XBPS("xbps"), EMERGE("emerge");

        public final String manager;

        Family(String manager) {
            this.manager = manager;
        }
    }

    /** Tamano de instalacion elegido por el usuario. */
    public enum Variant {
        MINIMA("minima", "Mínima"),
        MAXIMA("maxima", "Máxima"),
        ULTRA("ultra", "Ultra");

        public final String id;
        public final String label;

        Variant(String id, String label) {
            this.id = id;
            this.label = label;
        }

        public static Variant fromId(String id) {
            for (Variant variant : values())
                if (variant.id.equals(id))
                    return variant;
            return MINIMA;
        }
    }

    /** Formato del archivo rootfs descargado. */
    public enum ArchiveKind {TAR_GZ, TAR_XZ, OCI_TAR_XZ}

    public static final class Distro {
        public final String id;
        public final String name;
        public final Family family;
        /** Que es y para que sirve, en espanol. */
        public final String description;
        /** Funciones destacadas, en espanol. */
        public final String features;
        /** Descarga aproximada del rootfs base, en MiB. 0 si no aplica. */
        public final int baseDownloadMb;
        public final boolean installable;
        /** Motivo si no es instalable todavia; null si lo es. */
        public final String notInstallableReason;
        /**
         * URL directa estable del rootfs, o null si hay que resolverla
         * desde {@link #listingUrl} con {@link #listingPattern} (el
         * nombre de archivo lleva version/fecha y cambia).
         */
        public final String directUrl;
        public final String listingUrl;
        /** Regex del nombre de archivo dentro del listado oficial. */
        public final String listingPattern;
        public final ArchiveKind archiveKind;
        /**
         * URL alternativa para la variante Ultra cuando el proyecto
         * publica un rootfs completo distinto (Kali full, Fedora
         * base). Null si Ultra = base + paquetes.
         */
        public final String ultraDirectUrl;
        public final String ultraListingPattern;
        public final int ultraDownloadMb;
        /** Paquetes extra aproximados de Maxima/Ultra y su descarga. */
        public final String[] maximaPackages;
        public final int maximaExtraMb;
        public final String[] ultraPackages;
        public final int ultraExtraMb;
        /** Aviso honesto extra (compilar en Gentoo, etc.) o null. */
        public final String warning;

        Distro(String id, String name, Family family, String description,
               String features, int baseDownloadMb, boolean installable,
               String notInstallableReason, String directUrl,
               String listingUrl, String listingPattern,
               ArchiveKind archiveKind, String ultraDirectUrl,
               String ultraListingPattern, int ultraDownloadMb,
               String[] maximaPackages, int maximaExtraMb,
               String[] ultraPackages, int ultraExtraMb, String warning) {
            this.id = id;
            this.name = name;
            this.family = family;
            this.description = description;
            this.features = features;
            this.baseDownloadMb = baseDownloadMb;
            this.installable = installable;
            this.notInstallableReason = notInstallableReason;
            this.directUrl = directUrl;
            this.listingUrl = listingUrl;
            this.listingPattern = listingPattern;
            this.archiveKind = archiveKind;
            this.ultraDirectUrl = ultraDirectUrl;
            this.ultraListingPattern = ultraListingPattern;
            this.ultraDownloadMb = ultraDownloadMb;
            this.maximaPackages = maximaPackages;
            this.maximaExtraMb = maximaExtraMb;
            this.ultraPackages = ultraPackages;
            this.ultraExtraMb = ultraExtraMb;
            this.warning = warning;
        }

        /** Descarga aproximada total para una variante, en MiB. */
        public int approxDownloadMb(Variant variant) {
            if (!installable)
                return 0;
            switch (variant) {
                case MAXIMA:
                    return baseDownloadMb + maximaExtraMb;
                case ULTRA:
                    if (ultraDownloadMb > 0)
                        return ultraDownloadMb + ultraExtraMb;
                    return baseDownloadMb + ultraExtraMb;
                default:
                    return baseDownloadMb;
            }
        }

        /** Paquetes que se instalan tras el rootfs segun variante. */
        public String[] extraPackages(Variant variant) {
            if (variant == Variant.MAXIMA)
                return maximaPackages;
            if (variant == Variant.ULTRA)
                return ultraPackages;
            return new String[0];
        }
    }

    private static String[] pkgs(String... names) {
        return names;
    }

    private static final List<Distro> DISTROS = build();

    private DistroCatalog() {
    }

    public static List<Distro> all() {
        return Collections.unmodifiableList(DISTROS);
    }

    public static Distro byId(String id) {
        if (id == null)
            return null;
        for (Distro distro : DISTROS)
            if (distro.id.equals(id))
                return distro;
        return null;
    }

    private static List<Distro> build() {
        List<Distro> list = new ArrayList<Distro>();

        // Kali NetHunter rootfs oficial (kali.download, carpeta
        // current): minimal ~131 MiB, full ~1,6 GiB (verificado en el
        // listado oficial old.kali.org el 2026-12-16; kali.download no
        // respondio desde el entorno de desarrollo, la URL es la que
        // usa el instalador oficial de NetHunter).
        list.add(new Distro(
                "kali", "Kali Linux", Family.APT,
                "Distribución de seguridad ofensiva de OffSec, base Debian.",
                "Suite de pentesting: Metasploit, Hydra, sqlmap, Nmap y "
                        + "miles de herramientas en sus repositorios.",
                131, true, null,
                "https://kali.download/nethunter-images/current/rootfs/"
                        + "kali-nethunter-rootfs-minimal-arm64.tar.xz",
                null, null, ArchiveKind.TAR_XZ,
                "https://kali.download/nethunter-images/current/rootfs/"
                        + "kali-nethunter-rootfs-full-arm64.tar.xz",
                null, 1638,
                pkgs("kali-tools-top10"), 600,
                pkgs(), 0, null));

        // Parrot: en el espejo oficial deb.parrot.sh/parrot/iso/7.5/
        // solo hay ISO/UTM arm64 y un tar core riscv64; sin rootfs
        // ARM64 oficial estable (verificado 2026-12-16).
        list.add(new Distro(
                "parrot", "Parrot OS", Family.APT,
                "Distribución de seguridad y privacidad base Debian.",
                "Herramientas de pentesting, forense y anonimato (Tor, "
                        + "AnonSurf) con escritorio ligero.",
                0, false,
                "Parrot solo publica ISO y UTM ARM64 oficiales, sin "
                        + "rootfs ARM64 estable que se pueda instalar "
                        + "aquí todavía. Una Kali o Ubuntu ya instalada "
                        + "sirve para las mismas herramientas APT.",
                null, null, null, ArchiveKind.TAR_XZ,
                null, null, 0, pkgs(), 0, pkgs(), 0, null));

        // BlackArch: ISOs x86_64; en ARM la via oficial es Arch Linux
        // ARM + su repositorio con strap.sh (blackarch.org/downloads).
        list.add(new Distro(
                "blackarch", "BlackArch", Family.PACMAN,
                "Distribución de pentesting base Arch con miles de "
                        + "herramientas.",
                "Repositorio enorme de herramientas de seguridad para "
                        + "pacman, organizado por categorías.",
                0, false,
                "BlackArch no publica rootfs ARM64: sus ISO son x86_64 "
                        + "y en ARM la vía oficial es Arch Linux ARM más "
                        + "su repositorio (strap.sh). Instala Arch y "
                        + "añade el repositorio desde la terminal.",
                null, null, null, ArchiveKind.TAR_GZ,
                null, null, 0, pkgs(), 0, pkgs(), 0, null));

        // Ubuntu Base oficial (cdimage.ubuntu.com), nombre con
        // version: se resuelve el mas nuevo del listado 24.04.
        list.add(new Distro(
                "ubuntu", "Ubuntu", Family.APT,
                "Base mínima oficial de Ubuntu 24.04 LTS.",
                "APT con los repositorios completos de Ubuntu: red, "
                        + "desarrollo y herramientas de seguridad.",
                30, true, null, null,
                "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/",
                "ubuntu-base-[0-9.]+-base-arm64\\.tar\\.gz",
                ArchiveKind.TAR_GZ, null, null, 0,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "tshark",
                        "netcat-openbsd", "python3", "python3-pip", "git",
                        "curl", "wget", "dnsutils", "iputils-ping",
                        "net-tools", "iproute2"), 350,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "tshark",
                        "netcat-openbsd", "python3", "python3-pip", "git",
                        "curl", "wget", "dnsutils", "iputils-ping",
                        "net-tools", "iproute2", "john", "hashcat",
                        "aircrack-ng", "ettercap-text-only", "tcpdump",
                        "masscan", "gobuster", "build-essential"), 900,
                null));

        // Debian: cloud.debian.org publica imagenes de disco (tar con
        // disk.raw) y Docker OCI; sin rootfs tarball ARM64 oficial.
        list.add(new Distro(
                "debian", "Debian", Family.APT,
                "La base estable de Kali, Parrot y Ubuntu.",
                "APT con el archivo de paquetes más grande: red, "
                        + "servidores y seguridad.",
                0, false,
                "Debian no publica un rootfs ARM64 oficial estable "
                        + "(solo imágenes cloud de disco y contenedor "
                        + "OCI). Kali o Ubuntu ya instaladas cubren las "
                        + "mismas herramientas APT.",
                null, null, null, ArchiveKind.TAR_XZ,
                null, null, 0, pkgs(), 0, pkgs(), 0, null));

        // Arch Linux ARM oficial: tarball aarch64 latest (~829 MiB).
        list.add(new Distro(
                "arch", "Arch Linux ARM", Family.PACMAN,
                "Arch rolling para ARM64, mínimo y siempre al día.",
                "pacman con paquetes muy recientes; base ideal para el "
                        + "repositorio de BlackArch.",
                829, true, null,
                "http://os.archlinuxarm.org/os/ArchLinuxARM-aarch64-latest.tar.gz",
                null, null, ArchiveKind.TAR_GZ, null, null, 0,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark-cli",
                        "openbsd-netcat", "python", "git", "base-devel",
                        "curl", "wget", "bind", "iputils", "iproute2"), 450,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark-cli",
                        "openbsd-netcat", "python", "git", "base-devel",
                        "curl", "wget", "bind", "iputils", "iproute2",
                        "john", "hashcat", "aircrack-ng", "ettercap",
                        "tcpdump", "masscan", "gobuster"), 1000,
                "La descarga base ya es grande (~829 MiB): usa Wi-Fi."));

        // Manjaro ARM rootfs oficial (github.com/manjaro-arm/rootfs),
        // asset latest estable (~212 MiB).
        list.add(new Distro(
                "manjaro", "Manjaro ARM", Family.PACMAN,
                "Arch con capas de facilidad, edición ARM oficial.",
                "pacman con ramas de paquetes probados y herramientas "
                        + "propias de Manjaro.",
                212, true, null,
                "https://github.com/manjaro-arm/rootfs/releases/latest/"
                        + "download/Manjaro-ARM-aarch64-latest.tar.gz",
                null, null, ArchiveKind.TAR_GZ, null, null, 0,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark-cli",
                        "openbsd-netcat", "python", "git", "curl", "wget",
                        "iputils", "iproute2"), 450,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark-cli",
                        "openbsd-netcat", "python", "git", "curl", "wget",
                        "iputils", "iproute2", "john", "hashcat",
                        "aircrack-ng", "ettercap", "tcpdump", "masscan",
                        "gobuster"), 1000, null));

        // Fedora: solo imagen contenedor OCI aarch64 oficial
        // (dl.fedoraproject.org, 43): Minimal ~51 MiB, Base ~66 MiB.
        // Se extraen las capas OCI del tar.
        list.add(new Distro(
                "fedora", "Fedora", Family.DNF,
                "Fedora 43, la distribución comunitaria de Red Hat.",
                "dnf con paquetes recientes y buen soporte de red y "
                        + "desarrollo.",
                51, true, null, null,
                "https://dl.fedoraproject.org/pub/fedora/linux/releases/"
                        + "43/Container/aarch64/images/",
                "Fedora-Container-Base-Generic-Minimal-[0-9.]+\\.aarch64\\.oci\\.tar\\.xz",
                ArchiveKind.OCI_TAR_XZ, null,
                "Fedora-Container-Base-Generic-[0-9.]+\\.aarch64\\.oci\\.tar\\.xz",
                66,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark-cli",
                        "nmap-ncat", "python3", "git", "curl", "wget",
                        "bind-utils", "iputils", "iproute"), 400,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark-cli",
                        "nmap-ncat", "python3", "git", "curl", "wget",
                        "bind-utils", "iputils", "iproute", "john",
                        "hashcat", "aircrack-ng", "ettercap", "tcpdump",
                        "masscan"), 950,
                "Fedora solo publica imagen contenedor OCI ARM64; se "
                        + "extraen sus capas como rootfs."));

        // openSUSE Tumbleweed JeOS rootfs oficial (~1,17 GiB).
        list.add(new Distro(
                "opensuse", "openSUSE Tumbleweed", Family.ZYPPER,
                "openSUSE rolling, edición JeOS (Just enough OS).",
                "zypper con snapshots y paquetes muy recientes.",
                1171, true, null,
                "https://download.opensuse.org/ports/aarch64/tumbleweed/"
                        + "appliances/openSUSE-Tumbleweed-ARM-JeOS.aarch64-"
                        + "rootfs.aarch64.tar.xz",
                null, null, ArchiveKind.TAR_XZ, null, null, 0,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark",
                        "netcat-openbsd", "python3", "git", "curl", "wget",
                        "bind-utils", "iputils", "iproute2"), 400,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark",
                        "netcat-openbsd", "python3", "git", "curl", "wget",
                        "bind-utils", "iputils", "iproute2", "john",
                        "hashcat", "aircrack-ng", "ettercap", "tcpdump"),
                900,
                "El rootfs JeOS oficial ya pesa ~1,2 GiB: usa Wi-Fi."));

        // Alpine minirootfs oficial, nombre con version: se resuelve
        // el mas nuevo de latest-stable (~4 MiB).
        list.add(new Distro(
                "alpine", "Alpine Linux", Family.APK,
                "La más ligera: musl + BusyBox, pensada para contenedores.",
                "apk rapidísimo y base diminuta; ideal para herramientas "
                        + "sueltas sin cargar el teléfono.",
                4, true, null, null,
                "https://dl-cdn.alpinelinux.org/alpine/latest-stable/"
                        + "releases/aarch64/",
                "alpine-minirootfs-[0-9.]+-aarch64\\.tar\\.gz",
                ArchiveKind.TAR_GZ, null, null, 0,
                pkgs("nmap", "curl", "wget", "git", "python3", "py3-pip",
                        "bind-tools", "iproute2", "netcat-openbsd",
                        "tcpdump", "bash"), 120,
                pkgs("nmap", "curl", "wget", "git", "python3", "py3-pip",
                        "bind-tools", "iproute2", "netcat-openbsd",
                        "tcpdump", "bash", "john", "aircrack-ng",
                        "masscan", "build-base"), 350, null));

        // Void ROOTFS oficial aarch64 (glibc), nombre con fecha.
        list.add(new Distro(
                "void", "Void Linux", Family.XBPS,
                "Independiente, con runit y gestor propio (XBPS).",
                "xbps rápido y paquetes rolling sin systemd.",
                46, true, null, null,
                "https://repo-default.voidlinux.org/live/current/",
                "void-aarch64-ROOTFS-[0-9]+\\.tar\\.xz",
                ArchiveKind.TAR_XZ, null, null, 0,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark",
                        "netcat", "python3", "git", "curl", "wget",
                        "bind-utils", "iputils", "iproute2"), 400,
                pkgs("nmap", "hydra", "sqlmap", "nikto", "wireshark",
                        "netcat", "python3", "git", "curl", "wget",
                        "bind-utils", "iputils", "iproute2", "john",
                        "hashcat", "aircrack-ng", "ettercap", "tcpdump",
                        "masscan"), 900, null));

        // Gentoo stage3 arm64 oficial, nombre con fecha/hora.
        list.add(new Distro(
                "gentoo", "Gentoo", Family.EMERGE,
                "Compila todo desde fuente con Portage, a tu medida.",
                "emerge con USE flags: control total, a cambio de "
                        + "compilar cada paquete.",
                247, true, null, null,
                "https://distfiles.gentoo.org/releases/arm64/autobuilds/"
                        + "current-stage3-arm64-openrc/",
                "stage3-arm64-openrc-[0-9TZ]+\\.tar\\.xz",
                ArchiveKind.TAR_XZ, null, null, 0,
                pkgs("net-analyzer/nmap", "net-analyzer/hydra",
                        "dev-lang/python", "dev-vcs/git", "net-misc/curl",
                        "net-misc/wget", "sys-apps/iproute2"), 300,
                pkgs("net-analyzer/nmap", "net-analyzer/hydra",
                        "dev-lang/python", "dev-vcs/git", "net-misc/curl",
                        "net-misc/wget", "sys-apps/iproute2",
                        "net-analyzer/tcpdump", "app-crypt/johntheripper",
                        "net-wireless/aircrack-ng"), 700,
                "Gentoo compila desde fuente: instalar paquetes puede "
                        + "tardar horas y calentar el teléfono."));

        return list;
    }

    /**
     * Comando del gestor de paquetes para instalar solo los paquetes
     * pedidos (actualizando indices donde hace falta). Se ejecuta
     * dentro de la distribucion; nunca se finge su resultado.
     */
    public static String installCommand(Family family, String[] packages) {
        StringBuilder joined = new StringBuilder();
        for (String pkg : packages) {
            if (joined.length() > 0)
                joined.append(' ');
            joined.append(pkg);
        }
        switch (family) {
            case APT:
                return "export DEBIAN_FRONTEND=noninteractive; "
                        + "apt-get update && apt-get install -y " + joined;
            case APK:
                return "apk add --no-cache " + joined;
            case PACMAN:
                return "pacman -Sy --noconfirm " + joined;
            case DNF:
                return "dnf install -y " + joined;
            case ZYPPER:
                return "zypper --non-interactive refresh && "
                        + "zypper --non-interactive install " + joined;
            case XBPS:
                return "xbps-install -Sy " + joined;
            case EMERGE:
                return "emerge --ask=n " + joined;
            default:
                return "";
        }
    }

    /** Comando de búsqueda del gestor de la distribución. */
    public static String searchCommand(Family family, String query) {
        String safe = query == null ? ""
                : query.replaceAll("[^A-Za-z0-9._+\\-]", "");
        switch (family) {
            case APT:
                return "apt-cache search " + safe;
            case APK:
                return "apk search " + safe;
            case PACMAN:
                return "pacman -Ss " + safe;
            case DNF:
                return "dnf search " + safe;
            case ZYPPER:
                return "zypper search " + safe;
            case XBPS:
                return "xbps-query -Rs " + safe;
            case EMERGE:
                return "emerge --search " + safe;
            default:
                return "";
        }
    }

    /** Comando para actualizar solo los indices del gestor. */
    public static String updateIndexCommand(Family family) {
        switch (family) {
            case APT:
                return "apt-get update";
            case APK:
                return "apk update";
            case PACMAN:
                return "pacman -Sy";
            case DNF:
                return "dnf makecache";
            case ZYPPER:
                return "zypper --non-interactive refresh";
            case XBPS:
                return "xbps-install -S";
            case EMERGE:
                return "emerge --sync";
            default:
                return "";
        }
    }

    /**
     * Preparacion inicial del gestor cuando el rootfs la necesita
     * (claves de pacman en Arch/Manjaro, repos community en Alpine).
     * Null si no hace falta nada especial.
     */
    public static String prepareCommand(Distro distro) {
        if (distro == null)
            return null;
        if ("arch".equals(distro.id))
            return "pacman-key --init && "
                    + "pacman-key --populate archlinuxarm";
        if ("manjaro".equals(distro.id))
            return "pacman-key --init && "
                    + "pacman-key --populate archlinuxarm manjaro-arm "
                    + "|| pacman-key --populate";
        if ("alpine".equals(distro.id))
            return "sed -i 's|^#\\(.*/community\\)|\\1|' "
                    + "/etc/apk/repositories; apk update";
        return null;
    }
}
