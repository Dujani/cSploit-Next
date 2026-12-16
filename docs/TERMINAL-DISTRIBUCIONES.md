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

## Detección automática del modo al abrir Terminal

Al abrir Terminal se detecta el mejor modo disponible y se avisa
en pantalla; el usuario no elige el modo de entrada:

- **Root activo** → «Root detectado: se entrará con chroot,
  privilegios reales.» chroot ya viene en el sistema, no se
  descarga; es el único modo compatible con herramientas de red
  cruda.
- **Solo Shizuku** → «Sin root, con Shizuku: se entrará con proot
  y privilegios de shell.»
- **Normal** → «Modo normal: se entrará con proot, sin
  privilegios.»

La distribución se descarga igual en los tres modos; proot va
dentro del APK. Si el APK salió sin proot y no hay root, se dice
y la terminal ejecuta en el shell de Android.

## Entrar en la distribución: proot en el APK

proot **viene dentro del APK** como librería nativa
(`libproot.so` + `libproot-loader.so` en `nativeLibraryDir`): la
tarea Gradle `fetchProotArm64` lo descarga en compilación del
repositorio oficial de Termux (`packages.termux.dev`, termux-main
aarch64), verificando el SHA-256 de cada .deb contra el índice
Packages, y reescribe los DT_NEEDED versionados (p. ej.
`libtalloc.so.2` -> `libtalloc.so`). Así se entra en las
distribuciones **sin root**: proot finge ser root (ptrace) y su
loader mapea los binarios sin execve sobre datos de la app.

Nota W^X: con targetSdk 34 Android impide ejecutar binarios desde
`filesDir`; por eso proot viaja en el APK y no se descarga suelto.
Si la compilación no tuvo red, el APK sale sin proot, la UI lo
dice y queda root activo (chroot) o el shell de Android: no se
finge que corre dentro de la distribución.

Qué es proot: una herramienta que usa ptrace para interceptar las
llamadas al sistema de un proceso y hacerle creer que una carpeta
es la raíz `/` (chroot sin root), con enlaces de /dev, /proc y
/sys. No es una máquina virtual ni da privilegios reales: red
cruda y modo monitor siguen necesitando root de verdad.

## Repositorios de Termux

La terminal es compatible con el repositorio oficial de Termux:
`termux update` descarga el índice aarch64, `termux search`,
`termux install <paquete>` (o `pkg install`) resuelve
dependencias, verifica SHA-256 contra el índice y extrae el .deb
en el prefijo propio `filesDir/termux/usr` (los paquetes vienen
compilados para `/data/data/com.termux/files/usr`; los enlaces y
shebangs se reescriben al prefijo propio). `termux run <comando>`
ejecuta lo instalado enlazando con proot el prefijo propio sobre
el oficial, para que rutas y librerías cuadren. Sin proot ni
root, instalar funciona pero ejecutar puede fallar por W^X; el
error real se muestra. Solo repositorio oficial termux-main
estable; root/x11/game/science quedan fuera por ahora.

## Idiomas de la aplicación

Recursos `values-*` verificados el 2026-12-16: inglés base
(821 cadenas) y 16 traducciones: árabe, checo, alemán, griego,
español, finés, francés, croata, italiano, neerlandés, noruego,
polaco, portugués, ruso, turco y chino simplificado. Ninguna
está al 100 %: neerlandés/portugués/ruso/checo casi completas
(faltan 8-14), español 689/821 (faltan 133, caen a inglés),
griego y francés las más incompletas (531 y 539). Los textos
nuevos de la Terminal están escritos en español en el código, no
en recursos: esa pantalla se ve en español en cualquier idioma
del sistema hasta que se extraigan a strings.xml.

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

- Push y CI de la rama (sin credenciales en este frente): la CI
  compila con red, así que ahí se verifica que fetchProotArm64
  empaqueta proot y que todo compila.
- Comprobación de Dujani en su RedMagic: instalar una distribución
  pequeña (Alpine/Ubuntu), entrar con root si lo tiene activo,
  gestor de paquetes, herramienta compatible reutilizando instalada
  y `adb devices`/`adb shell` con un aparato autorizado.
