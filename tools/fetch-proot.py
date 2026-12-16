#!/usr/bin/env python3
"""Empaqueta proot ARM64 dentro del APK desde el repo oficial Termux.

Descarga el indice Packages de packages.termux.dev (termux-main,
aarch64), localiza proot y sus dependencias directas de libreria
(libtalloc y afines), verifica el SHA-256 de cada .deb contra el
indice, extrae los binarios y los deja como librerias nativas:

  libproot.so         <- usr/bin/proot
  libproot-loader.so  <- usr/libexec/proot/loader
  lib<dep>.so         <- usr/lib/lib<dep>.so.* (DT_NEEDED reescrito)

Motivo: con targetSdk 34 Android (W^X) impide ejecutar binarios
desde filesDir; proot tiene que vivir en nativeLibraryDir, que si
es ejecutable. El loader de proot mapea los binarios de la
distribucion sin execve sobre datos de la app.

Si la red no esta disponible, avisa y sale con 0 sin generar nada:
la compilacion continua y la terminal dice que el APK no incluye
proot (root/chroot o shell de Android), sin fingirlo.
"""
import hashlib
import io
import lzma
import os
import sys
import tarfile
import urllib.request

REPO = "https://packages.termux.dev/apt/termux-main"
INDEX = REPO + "/dists/stable/main/binary-aarch64/Packages"
PREFIX = "data/data/com.termux/files/usr/"


def fetch(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "cSploit-Next fetch-proot"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def parse_index(text):
    packages = {}
    current = {}
    for line in text.splitlines():
        if not line.strip():
            if "Package" in current:
                packages[current["Package"]] = current
            current = {}
            continue
        if line[0] in " \t" or ":" not in line:
            continue
        field, value = line.split(":", 1)
        current[field.strip()] = value.strip()
    if "Package" in current:
        packages[current["Package"]] = current
    return packages


def deb_data(deb_bytes):
    if deb_bytes[:8] != b"!<arch>\n":
        raise ValueError("no es un .deb")
    offset = 8
    while offset + 60 <= len(deb_bytes):
        name = deb_bytes[offset:offset + 16].decode().strip()
        size = int(deb_bytes[offset + 48:offset + 58].decode().strip())
        start = offset + 60
        if name.startswith("data.tar"):
            raw = deb_bytes[start:start + size]
            if name.endswith(".xz"):
                raw = lzma.decompress(raw)
            return tarfile.open(fileobj=io.BytesIO(raw))
        offset = start + size + (size % 2)
    raise ValueError("deb sin data.tar")


def extract_member(tar, wanted):
    for member in tar.getmembers():
        name = member.name
        while name.startswith("./"):
            name = name[2:]
        if name == wanted and member.isfile():
            return tar.extractfile(member).read()
    return None


def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    try:
        index = parse_index(fetch(INDEX).decode("utf-8", "replace"))
    except Exception as exc:  # sin red: no romper la compilacion
        print("fetch-proot: sin indice Termux (%s); APK sin proot"
              % exc)
        return 0
    if "proot" not in index:
        print("fetch-proot: proot no esta en el indice; APK sin proot")
        return 0

    # proot + dependencias de libreria directas (lib*).
    wanted = ["proot"]
    depends = index["proot"].get("Depends", "")
    for part in depends.split(","):
        name = part.split("|")[0].strip().split(" ")[0].split("(")[0]
        if name.startswith("lib") and name in index:
            wanted.append(name)

    renames = {}  # nombre DT_NEEDED original -> nombre en el APK
    staged = {}
    for pkg in wanted:
        info = index[pkg]
        try:
            deb = fetch(REPO + "/" + info["Filename"])
        except Exception as exc:
            print("fetch-proot: no se pudo bajar %s (%s); APK sin"
                  " proot" % (pkg, exc))
            return 0
        digest = hashlib.sha256(deb).hexdigest()
        if info.get("SHA256") and digest != info["SHA256"].lower():
            print("fetch-proot: SHA-256 no coincide en %s; APK sin"
                  " proot" % pkg)
            return 0
        tar = deb_data(deb)
        if pkg == "proot":
            binary = extract_member(tar, PREFIX + "bin/proot")
            loader = extract_member(
                tar, PREFIX + "libexec/proot/loader")
            if binary is None or loader is None:
                print("fetch-proot: el deb de proot no trae binario"
                      " o loader; APK sin proot")
                return 0
            staged["libproot.so"] = binary
            staged["libproot-loader.so"] = loader
        else:
            for member in tar.getmembers():
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                base = os.path.basename(name)
                if (name.startswith(PREFIX + "lib/")
                        and base.startswith("lib")
                        and ".so" in base and member.isfile()):
                    apk_name = base.split(".so")[0] + ".so"
                    if base != apk_name:
                        renames[base] = apk_name
                    staged[apk_name] = tar.extractfile(member).read()
                    break

    # Reescribir DT_NEEDED versionados (libtalloc.so.2 -> libtalloc.so)
    # acortando la cadena con NUL: el nombre nuevo es mas corto.
    for apk_name, data in list(staged.items()):
        patched = bytearray(data)
        for original, replacement in renames.items():
            needle = original.encode() + b"\x00"
            repl = replacement.encode() + b"\x00" * (
                len(needle) - len(replacement))
            patched = patched.replace(needle, repl)
        staged[apk_name] = bytes(patched)

    for apk_name, data in staged.items():
        path = os.path.join(out_dir, apk_name)
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, 0o755)
        print("fetch-proot: %s (%d bytes)" % (apk_name, len(data)))
    print("fetch-proot: proot %s empaquetado desde Termux oficial"
          % index["proot"].get("Version", "?"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
