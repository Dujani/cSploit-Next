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
