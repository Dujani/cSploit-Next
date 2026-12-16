# Clave de firma de actualizaciones (Ed25519)

Desde la Fase 2, cSploit solo instala/extrae una actualización si trae un
**manifiesto firmado con Ed25519** y el SHA-256 del archivo descargado
coincide con el manifiesto. La clave pública va fijada en el código
(`UpdateManifest.UPDATE_PUBLIC_KEY_HEX`, hoy con el placeholder
`TODO-DUJANI-...`); mientras siga el placeholder, la app rechaza todas
las actualizaciones. Eso es intencionado: mejor ninguna actualización
que una sin autenticar.

La clave privada **nunca** va en el repositorio, en el APK ni en el
teléfono: solo en tu máquina de publicación (y su copia de seguridad
fuera de línea).

## 1. Generar el par de claves (una sola vez)

Con OpenSSL 1.1.1+:

```sh
# Clave privada (guárdala fuera del repo, con permisos 600)
openssl genpkey -algorithm ED25519 -out csploit-update-signing.key
chmod 600 csploit-update-signing.key

# Clave pública cruda en hex (32 bytes = 64 caracteres hex)
openssl pkey -in csploit-update-signing.key -pubout -outform DER \
  | tail -c 32 | xxd -p -c 64
```

Alternativa con Python (`pip install cryptography` en tu máquina, no en
el repo):

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

key = Ed25519PrivateKey.generate()
open("csploit-update-signing.key", "wb").write(key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))
print(key.public_key().public_bytes(
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw).hex())
```

## 2. Fijar la clave pública en la app

Sustituye el placeholder en
`cSploit/src/main/java/org/csploit/android/update/UpdateManifest.java`:

```java
public static final String UPDATE_PUBLIC_KEY_HEX = "<64 hex de la clave pública>";
```

y publica una versión de la app con esa clave. A partir de ahí, esa
versión solo aceptará actualizaciones firmadas con tu clave privada.
Si pierdes la privada, tendrás que publicar una app nueva con otra
clave pública (los usuarios tendrían que instalarla a mano).

## 3. Formato del manifiesto

Por cada asset de una release (`core.tar.xz`, `msf.tar.xz`,
`ruby.tar.xz`, `cSploit-<versión>.apk`) se publica junto a él un asset
hermano `<nombre>.manifest` (la app lo pide como `<url del asset>.manifest`):

```text
csploit-update-manifest-v1
name=core.tar.xz
version=1.2.3
sha256=<64 hex minúscula del archivo>
size=<tamaño en bytes>
signature=<128 hex minúscula>
```

- `name` debe ser exactamente el nombre del asset que la app espera
  (`core.tar.xz`, `msf.tar.xz`, `ruby.tar.xz` o `cSploit-<versión>.apk`).
- `version` debe coincidir con la versión de la release que la app
  detectó.
- La firma Ed25519 cubre **exactamente los bytes anteriores a la línea
  `signature=`**, incluido el salto de línea que precede a esa línea.
  Es decir, se firma este bloque (con su `\n` final):

```text
csploit-update-manifest-v1
name=core.tar.xz
version=1.2.3
sha256=...
size=...
```

## 4. Firmar un manifiesto al publicar

```sh
#!/bin/sh
# uso: firmar.sh <archivo> <versión>
set -eu
FILE="$1"; VERSION="$2"; NAME="$(basename "$FILE")"
SHA="$(sha256sum "$FILE" | cut -d' ' -f1)"
SIZE="$(stat -c%s "$FILE")"
BODY="$(printf 'csploit-update-manifest-v1\nname=%s\nversion=%s\nsha256=%s\nsize=%s\n' \
        "$NAME" "$VERSION" "$SHA" "$SIZE")"
printf '%s' "$BODY" > /tmp/manifest.body
openssl pkeyutl -sign -inkey csploit-update-signing.key -rawin \
  -in /tmp/manifest.body -out /tmp/manifest.sig
SIG="$(xxd -p -c 256 /tmp/manifest.sig)"
printf '%ssignature=%s\n' "$BODY" "$SIG" > "$FILE.manifest"
```

Sube `$FILE.manifest` como asset de la misma release, con ese nombre
exacto (`core.tar.xz.manifest`, etc.).

## 5. Qué comprueba la app (UpdateService)

1. Descarga el manifiesto por https desde un host GitHub permitido
   (misma allowlist que el archivo, redirecciones validadas).
2. Verifica la firma Ed25519 contra la clave pública fijada.
3. Comprueba que `name` y `version` coinciden con la actualización.
4. Descarga el archivo a una ruta privada aleatoria
   (`filesDir/updates/<aleatorio>-<nombre>`), nunca reutiliza un
   archivo ya presente ni nada del almacenamiento compartido.
5. Comprueba `size` y SHA-256 contra el manifiesto antes de extraer
   o entregar el APK al instalador.

## 4. Manifiesto de release con compatibilidad

Además del manifiesto por asset, cada release publica
`release-manifest.txt` firmado con la misma clave. La app lo
consulta al abrir y cada 6 h: si hay componentes más nuevos y
compatibles entre sí (apk/core/ruby/msf) muestra «Actualización
compatible disponible» con actual -> nueva; si hay una versión
más nueva pero incompatible (p. ej. Ruby 4.x frente al
Metasploit empaquetado) avisa sin instalarla.

```text
csploit-release-manifest-v1
apk.version=2.0.0
apk.url=https://github.com/Dujani/cSploit-Next/releases/download/v2.0.0/cSploit-2.0.0.apk
apk.sha256=<64 hex>
apk.size=<bytes>
core.version=2.0.0
core.url=https://.../core.tar.xz
core.sha256=<64 hex>
core.size=<bytes>
core.requires.apk=>=2.0.0
ruby.version=3.4.1
ruby.url=https://.../ruby.tar.xz
ruby.sha256=<64 hex>
ruby.size=<bytes>
ruby.compatible_msf=>=6.4,<8.0
ruby.latest_version=4.0.1
ruby.latest_compatible=false
ruby.latest_reason=Ruby 4.x aún no es compatible con el Metasploit empaquetado
msf.version=6.4.0
msf.url=https://.../msf.tar.xz
msf.sha256=<64 hex>
msf.size=<bytes>
msf.requires.ruby=>=3.3,<4.0
signature=<128 hex>
```

- `<componente>.requires.<otro>` y
  `<componente>.compatible_<otro>`: la versión efectiva del otro
  (la nueva si también se actualiza compatible, si no la
  instalada) debe cumplir la restricción (`>=3.3,<4.0`, `3.3.x`).
- `latest_version` + `latest_compatible=false` + `latest_reason`
  anuncia una versión más nueva aún incompatible: solo aviso.
- La firma cubre los bytes anteriores a `signature=`, igual que
  el manifiesto por asset. Sin clave real fijada en la app o sin
  manifiesto publicado, la app no ofrece nada por esta vía y lo
  indica en el registro; nunca instala sin firma verificada.
- En ajustes: aviso de incompatibles y auto-descarga de
  compatibles (desactivada por defecto) se pueden activar o
  desactivar.

## 5. Registro completo de componentes

El manifiesto puede declarar cualquier componente del registro
(`ComponentRegistry`): `apk`, `core`, `daemon`, handlers
(`handler-nmap`, `handler-hydra`, ...), herramientas (`nmap`,
`hydra`, `ettercap`, `tcpdump`, ...), `ruby`, `msf`, `gems`,
librerías (`openssl`, `libpcap`, ...) y fuentes de datos
(`data-exploitdb`, `data-cve`, `data-nmap`, ...). Por componente:
`version`, `url`, `sha256`, `size` y opcionalmente `abi`,
`min_api`, `max_api`, `handler_abi`, `requires.<otro>`,
`compatible_<otro>`, `latest_version`, `latest_compatible`,
`latest_reason` y `changelog` (notas de cambios que muestra
«Ver cambios»).

La app lista cada actualización marcando **COMPATIBLE**
(instalable) o **NO COMPATIBLE** (solo aviso, con motivo: abi,
API de Android, interfaz de handler o dependencia, incluido
«requiere APK nueva»).

Instalación sin recompilar el APK, solo de lo que la ejecución
consume de verdad (`consumable` en `ComponentRegistry`):
`apk`/`core`/`ruby`/`msf` se instalan en su ruta real; las
herramientas (`nmap`, `hydra`, ...) y los datos de nmap/ettercap
se descargan verificados por firma y SHA-256 a staging, se
activan en `components/<id>/<versión>` intercambiando el puntero
`current` atómicamente y se aplican como overlay archivo a
archivo sobre `tools/<herramienta>` (con backup de los archivos
del core reemplazados). Si la aplicación del overlay o la salud
falla, se revierte overlay y puntero a la versión anterior o al
core original. Al actualizar el core, los overlays activados se
reaplican al arrancar.

El resto del registro (daemon, handlers, librerías, gemas y
demás fuentes de datos) aún **no** puede consumirse: el daemon
carga handlers y librerías desde el core con una disposición que
no está en este repo y esas fuentes se consultan en línea. Se
marcan NO COMPATIBLE con el motivo «aún no lo consume la app
(requiere APK/core nuevo)» y no se descargan ni activan fingiendo
una actualización. Cuando el core/daemon exponga esa disposición,
se marcan consumibles en el registro y pasan a instalarse igual.

Versiones instaladas: la app lee `VERSION` de core/ruby/msf, el
puntero `current`, el marcador del overlay, el `VERSION` de cada
herramienta en `tools/<herramienta>` y, si el core lo trae, un
manifiesto local `VERSIONS` (o `components-versions.txt` /
`tools/VERSIONS`) con líneas `id=versión` para daemon, handlers,
librerías y datos. Sin ese archivo, esos componentes muestran
«Desconocido» de verdad.

Handlers: el formato `handler.conf` (`handler_abi`, `tool`,
`tool_version`, patrones `pattern.<nombre>=<regex>`) sigue
definido y validado en código, pero hasta que el daemon consuma
handlers actualizados no se ofrece su instalación.
