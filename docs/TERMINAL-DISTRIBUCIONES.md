# Terminal integrada con distribuciones

Apartado **Terminal** en Herramientas (aprobado por Dujani el
2026-12-16). Entrada manual: comandos libres en el shell de Android
o dentro de una distribución instalada, gestor de paquetes de la
distribución (apt/apk/pacman/dnf/zypper/xbps/emerge según
corresponda) y cualquier otra herramienta que el usuario instale con
sus propios comandos (p. ej. scripts de instalación por curl que él
pida). La app no descarga ni ejecuta scripts por su cuenta sin que
él lo pida: solo ejecuta lo que él escribe y las instalaciones que
él confirma.

## Cómo funciona

- Consola con salida en vivo (stdout/stderr), entrada de comando
  (con proceso en marcha, la línea va a su stdin), botón Detener
  que mata el proceso y scroll. Procesos reales con `ProcessBuilder`.
- Primera ejecución de una herramienta (o al abrir Terminal sin
  ninguna distribución): lista de 12 distribuciones con tamaño
  aproximado y funciones, recomendada marcada según la herramienta
  y tamaños Mínima/Máxima/Ultra con recomendación y motivo
  (ligera → Mínima, muchas dependencias → Máxima, suite pesada →
  Ultra). Con Mínima, al ejecutar una herramienta se instala solo
  el paquete necesario.
- Varias distribuciones a la vez, cada una aislada en
  `filesDir/distros/<distro>-<variante>`. Si la herramienta es
  compatible con una ya instalada, aviso «Se usará X, ya instalada,
  por ser compatible» y no se descarga nada; si falta la
  herramienta, se instala solo su paquete con el gestor.
- Instalación real: descarga del rootfs ARM64 oficial con progreso,
  verificación de tamaño contra el servidor, SHA-256 calculado y
  mostrado, extracción tar.gz/tar.xz/capas OCI con rechazo de rutas
  que escapen del rootfs. Los nodos de dispositivo que sin root no
  se pueden crear se cuentan y se dicen.
- Compatibilidad honesta por modo Root/Shizuku/normal
  (`PrivilegeProvider`): herramientas de red cruda (tcpdump,
  ettercap, masscan, captura Wi-Fi) se marcan no compatibles en
  modo normal/Shizuku con el motivo (CAP_NET_RAW/CAP_NET_ADMIN;
  Shizuku corre como shell y no lo da).

## Entrar en la distribución: límite honesto

El APK **no incluye proot todavía**. Sin proot, entrar en una
distribución exige root activo (chroot con montajes proc/dev/sys,
resolv.conf mínimo y salida real). Si algún día el core trae proot
en `nativeLibraryDir` (o el usuario deja uno en `filesDir/bin`), la
terminal lo detecta y lo usa. Sin proot ni root, la UI lo dice y la
terminal ejecuta en el shell de Android: no se finge que corre
dentro de la distribución, y el gestor de paquetes queda pendiente
hasta poder entrar (los paquetes del tamaño elegido se guardan como
pendientes en el marcador de instalación).

Nota W^X: con targetSdk 34 Android impide ejecutar binarios desde
`filesDir`; por eso proot tiene que venir dentro del APK como
librería nativa, no descargarse suelto.

## adb dentro de la Terminal

No hay binario adb de Google en el rootfs ni en el APK. El comando
`adb` lo atiende un puente (`AdbBridge`) sobre la infraestructura
ya existente de la rama: `AdbWirelessManager` (libadb-android,
depuración inalámbrica emparejada/autorizada) y `AdbUsbClient`
propio (USB/OTG), misma clave de `AdbKeyStore`. Funciona en el
shell de Android y dentro de una distribución, porque la terminal
intercepta el comando antes de lanzarlo al proceso; dentro del
rootfs se deja además un shim informativo en
`/usr/local/bin/adb`. Subcomandos: `devices`, `pair`,
`connect`, `usb`, `disconnect`, `shell`, `push`, `pull`,
`version`, `help`, con `-s <serie>` para elegir aparato. Solo
aparatos emparejados/autorizados por la persona.

## Rootfs verificados (2026-12-16, servidores oficiales)

Instalables (9):

| Distribución | Fuente oficial | Tamaño verificado |
|---|---|---|
| Kali | `kali.download/nethunter-images/current/rootfs/kali-nethunter-rootfs-{minimal,full}-arm64.tar.xz` (listado oficial old.kali.org; kali.download no respondió desde el entorno de desarrollo) | minimal 131 MiB, full 1,6 GiB |
| Ubuntu | `cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/` (se resuelve el más nuevo) | ≈30 MiB |
| Arch Linux ARM | `os.archlinuxarm.org/os/ArchLinuxARM-aarch64-latest.tar.gz` | 829 MiB |
| Manjaro ARM | `github.com/manjaro-arm/rootfs/releases/latest/download/Manjaro-ARM-aarch64-latest.tar.gz` | 212 MiB |
| Fedora | `dl.fedoraproject.org/pub/fedora/linux/releases/43/Container/aarch64/images/` imagen OCI (se extraen las capas) | Minimal 51 MiB, Base 66 MiB |
| openSUSE | `download.opensuse.org/ports/aarch64/tumbleweed/appliances/openSUSE-Tumbleweed-ARM-JeOS.aarch64-rootfs.aarch64.tar.xz` | 1,17 GiB |
| Alpine | `dl-cdn.alpinelinux.org/alpine/latest-stable/releases/aarch64/` minirootfs (se resuelve el más nuevo) | ≈4 MiB |
| Void | `repo-default.voidlinux.org/live/current/` ROOTFS aarch64 (se resuelve por fecha) | 46 MiB |
| Gentoo | `distfiles.gentoo.org/releases/arm64/autobuilds/current-stage3-arm64-openrc/` stage3 (se resuelve el más nuevo) | 247 MiB |

No instalables todavía (3), marcadas en la UI con el motivo:

- **Parrot OS**: en el espejo oficial `deb.parrot.sh/parrot/iso/7.5/`
  solo hay ISO/UTM ARM64 (y un tar core riscv64); sin rootfs ARM64
  oficial estable.
- **BlackArch**: ISO x86_64; en ARM la vía oficial es Arch Linux ARM
  más su repositorio (`strap.sh`). Se instala Arch y se añade el
  repositorio desde la terminal.
- **Debian**: `cloud.debian.org` publica imágenes cloud de disco
  (tar con disk.raw) y contenedor OCI; sin rootfs tarball ARM64
  oficial estable. Kali/Ubuntu cubren las herramientas APT.

## Pendiente

- Empaquetar proot ARM64 en el APK (core moderno) para entrar sin
  root.
- Comprobación de Dujani en su RedMagic: instalar una distribución
  pequeña (Alpine/Ubuntu), entrar con root si lo tiene activo,
  gestor de paquetes, herramienta compatible reutilizando instalada
  y `adb devices`/`adb shell` con un aparato autorizado.
