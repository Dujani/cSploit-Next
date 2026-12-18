#!/usr/bin/env python3
"""Localiza un dispositivo real tocable en la jerarquía UI.

Uso:
  tap_target.py window_dump.xml            -> imprime "x y"
  tap_target.py --check-tools window_dump.xml -> exit 0 si la
      pantalla de Herramientas está abierta de verdad.

Herramientas (ActionActivity) exige un objetivo actual: sin
él muestra un diálogo de aviso y no hay pantalla que
capturar. En el emulador CI se toca la primera fila de
dispositivo real de Dispositivos (nodo clicable cuyo texto
contiene una IPv4; el héroe de red no es clicable y los
botones de escaneo no contienen IP). Si no hay dispositivo
visible, no se inventa ninguno: se omite la captura.
"""
import re
import sys
import xml.etree.ElementTree as ET

IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
BOUNDS = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
TOOLS_TEXTS = {
    "Tools", "Herramientas", "Modules", "Módulos",
    "Services", "Servicios",
}


def texts(node):
    out = []
    for child in node.iter():
        text = (child.get("text") or "").strip()
        if text:
            out.append(text)
    return out


def find_tap(root):
    best = None
    for node in root.iter():
        if node.get("clickable") != "true":
            continue
        node_texts = texts(node)
        if not any(IPV4.search(t) for t in node_texts):
            continue
        match = BOUNDS.match(node.get("bounds") or "")
        if not match:
            continue
        x1, y1, x2, y2 = (int(v) for v in match.groups())
        if x2 - x1 < 200 or y2 - y1 < 80:
            continue
        area = (x2 - x1) * (y2 - y1)
        if best is None or area < best[0]:
            best = (area, (x1 + x2) // 2, (y1 + y2) // 2)
    if best is None:
        return None
    return best[1], best[2]


def main():
    args = sys.argv[1:]
    check_tools = "--check-tools" in args
    args = [a for a in args if a != "--check-tools"]
    if len(args) != 1:
        return 2
    try:
        root = ET.parse(args[0]).getroot()
    except Exception:
        return 1
    if check_tools:
        found = set(texts(root)) & TOOLS_TEXTS
        # Pestañas + sección: al menos dos textos de la
        # pantalla real, no un diálogo de aviso.
        return 0 if len(found) >= 2 else 1
    tap = find_tap(root)
    if tap is None:
        return 1
    print(tap[0], tap[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
