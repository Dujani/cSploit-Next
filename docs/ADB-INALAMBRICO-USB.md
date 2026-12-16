# Depuración inalámbrica y conexión USB (bloque G)

Tarjetas «Depuración inalámbrica» y «Conexión USB» en Herramientas,
tras los seis módulos de la imagen (visibles en Herramientas /
«Ver todos»), con pantalla de opciones propia
(`AdbToolsActivity`, mismo diseño Material 3 oscuro verde/cian).

## Elección de librería

- **libadb-android** (MuntashirAkon) `3.1.0`, vía JitPack
  (`com.github.MuntashirAkon:libadb-android:3.1.0`, repositorio
  declarado en `settings.gradle`). Es la opción que cubre el
  emparejamiento inalámbrico de Android 11+ con código de 6 dígitos
  (TLS 1.3 + SPAKE2) y el servicio shell. Licencia dual
  Apache-2.0/GPL-3.0; se usa bajo Apache-2.0.
- **spake2-java** (LGPL-3.0): llega como dependencia transitiva de
  libadb-android; no se declara coordenada propia porque su
  artefacto publicado no está verificado en Maven Central y fijar
  una coordenada inventada rompería la CI. Si la transitiva no
  resolviera, el emparejamiento fallaría con error visible y habría
  que declarar la coordenada que publique su documentación oficial.
- **Conscrypt** `org.conscrypt:conscrypt-android:2.5.3` (Maven
  Central, Apache-2.0): proveedor TLS 1.3 en Android antiguos.
- Descartadas: **dadb** y **adblib** no hacen emparejamiento TLS
  (solo TCP clásico con autenticación RSA), así que no cubren la
  depuración inalámbrica moderna.
- Mantenimiento: libadb-android es el cliente ADB usado por
  App Manager/LADB; versión fijada conocida buena (3.1.0), sin
  rangos dinámicos.

## USB

libadb-android no cubre USB, así que el transporte USB es un
cliente ADB mínimo propio (`adb/AdbUsbClient.java`) sobre
`UsbManager` host/OTG: interfaz ADB (255/66/1), permiso USB,
handshake CNXN/AUTH RSA y shell por OPEN/WRTE/OKAY/CLSE. Además se
detecta anclaje USB/adaptador de red (interfaz usb/rndis/eth con
IPv4) y se puede escanear su puerta de enlace.

## Clave ADB

RSA-2048 generada en el dispositivo la primera vez y guardada solo
en el almacenamiento privado (`filesDir/adb`), con certificado
autofirmado X.509 construido en DER en `adb/AdbKeyStore.java`
(sin sun-security-android). La misma clave sirve para inalámbrico
y USB. Ninguna clave va en el repositorio.

## Qué hace cada pantalla

- Inalámbrica: IP/host (precargado con el objetivo actual si lo
  hay), puerto de conexión, puerto y código de emparejamiento de
  6 dígitos, emparejar, conectar (también puerto ya emparejado o
  5555 clásico), desconectar, información real por `getprop`,
  shell con salida real y escaneo TCP de puertos comunes contra
  ese aparato; si el host es el objetivo actual se ofrece además
  el escáner de puertos existente. Errores visibles: timeout,
  rechazo (puertos de emparejamiento/conexión confundidos), código
  incorrecto/caducado y clave no autorizada.
- USB: lista de aparatos con interfaz ADB, pedir permiso,
  conectar (aceptar el diálogo de autorización en el otro aparato
  si la clave es nueva; espera hasta 60 s), información real,
  shell, desconectar y detección/escaneo de anclaje USB. Sin
  aparato o sin permiso se dice tal cual.

## Parcial declarado

- Sin Java en la VM de desarrollo: revisión manual, XML y
  referencias verificadas por script; la compilación real y la
  resolución de dependencias quedan para la CI.
- La API de libadb-android usada es la pública documentada
  (`AdbConnectionManager` con `getPrivateKey`/`getCertificate`/
  `getDeviceName`, `pair`, `connect`, `openStream`, `disconnect`,
  `isConnected`); si la 3.1.0 difiriera, la CI lo señalará en
  compilación, no en silencio.
- El 5555 clásico depende de que adbd del otro aparato lo tenga
  abierto; si exige TLS y no está emparejado, el error se muestra.
- El escaneo propio es de puertos comunes (12), no los 1000 del
  escáner existente; este solo encaja cuando el host es el
  objetivo actual, y entonces se ofrece.
- Anclaje USB: la puerta de enlace se estima como `.1` de la
  subred de la interfaz; si el adaptador usa otra, el escaneo
  puede no encontrar nada (se declara en pantalla el resultado).
- Nada probado contra un aparato real en esta pasada (sin adb
  contra ningún dispositivo por instrucción expresa).
