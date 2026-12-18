# Distribución por pantalla (diseños 1–13)

Reconstrucción estructural por diseño, no solo de color:
cada diseño declara en `CSploitTheme.kt` un `LayoutSpec`
(columnas, orden héroe/buscador/filtros y orientación de
tarjeta por pantalla) y las pantallas lo consumen. Cambiar
de diseño en Ajustes > Temas > Diseños cambia la
distribución de Dispositivos, Red, Herramientas y Ajustes
en vivo, con los mismos datos reales, los mismos toques y
el icono/nombre aprobados intactos (la marca va sola en su
fila en los 13 diseños, sin nada junto a ella).

## Manifiesto

- `LayoutBlock` = `HERO` / `SEARCH` / `FILTERS`.
- `CardOrientation` = icono a la izquierda / icono a la
  derecha / vertical (baldosa: icono arriba, textos debajo).
- `ScreenLayout(columns, order, orientation)` por pantalla;
  `LayoutSpec(design, devices, network, tools, settings)`.
- `CSploitLayouts.all` (13) y `CSploitLayouts.forDesign(n)`
  (fuera de rango → diseño 3 principal).
- Acceso: `CSploitDesign.layout`, `CSploitDesign.layoutFor(n)`
  y `CSploitTokens.Layout`. Margen lateral, hueco entre
  tarjetas y hueco de sección salen de la paleta del diseño
  (`ScreenPadding` / `ItemGap` / `SectionGap`).

Qué es el «héroe» en cada pantalla (bloque que se reordena
junto a buscador y filtros; cabecera de marca/título y
navegación quedan fijos):

| Pantalla | Héroe | Buscador | Filtros |
|---|---|---|---|
| Dispositivos | Tarjeta de red + acciones rápidas (Escanear / WiFi) | Buscar dispositivo | Chips de tipo |
| Red | Tarjeta de red actual | Buscar red WiFi | Chips Todas/Abiertas/Seguras/5 GHz |
| Herramientas | Acciones rápidas + héroe cSploit Core + estadísticas | Buscar herramienta | Chips Todos/Instaladas/Listas/No instaladas |
| Ajustes | — (sin buscador ni filtros; no se inventan) | — | — |

En Herramientas la tarjeta de dispositivo y las pestañas
Servicios/Herramientas quedan fijas arriba (son el contexto
del objetivo, no un bloque reordenable). En Ajustes la
distribución se aplica al selector de diseños (columnas y
orientación de su tarjeta), al margen lateral de `CfgScreen`
y al hueco entre secciones.

## Tabla diseño × pantalla

Celda = columnas · orden (H héroe, B buscador, F filtros) ·
orientación (← icono izquierda, → icono derecha, ▦ baldosa
vertical). Ajustes no tiene orden (—).

| Diseño | Dispositivos | Red | Herramientas | Ajustes |
|---|---|---|---|---|
| 1 riel | 1 · H>B>F · → | 2 · H>B>F · ▦ | 2 · H>B>F · ▦ | 1 · — · ← |
| 2 muelle azul | 1 · H>B>F · ← | 2 · B>F>H · ▦ | 2 · B>F>H · ▦ | 2 · — · ▦ |
| 3 principal magenta | 1 · H>F>B · → | 2 · H>B>F · ▦ | 2 · B>F>H · ← | 1 · — · ← |
| 4 riel | 1 · B>H>F · ← | 1 · B>F>H · ← | 1 · H>B>F · ← | 1 · — · → |
| 5 muelle | 2 · B>F>H · ▦ | 2 · H>B>F · ▦ | 2 · B>H>F · ▦ | 2 · — · ▦ |
| 6 muelle | 1 · H>B>F · ← | 2 · B>H>F · ▦ | 2 · H>F>B · ← | 1 · — · ← |
| 7 muelle | 2 · H>F>B · ▦ | 1 · H>B>F · → | 1 · B>F>H · → | 1 · — · → |
| 8 riel compacto | 1 · B>F>H · ← | 2 · B>F>H · ▦ | 2 · B>F>H · ▦ | 1 · — · ← |
| 9 muelle amplio | 1 · H>B>F · → | 2 · H>F>B · ▦ | 2 · H>B>F · ▦ | 2 · — · ▦ |
| 10 muelle | 2 · F>B>H · ▦ | 2 · F>B>H · ▦ | 2 · F>B>H · ▦ | 1 · — · ← |
| 11 muelle amplio | 1 · B>H>F · → | 1 · B>H>F · → | 1 · H>B>F · → | 1 · — · → |
| 12 riel | 1 · H>F>B · ← | 1 · F>B>H · ← | 1 · F>B>H · ← | 1 · — · ← |
| 13 muelle rosa | 2 · H>B>F · ▦ | 2 · H>B>F · ▦ | 2 · B>F>H · ▦ | 2 · — · ▦ |

El diseño 3 conserva exactamente la distribución que cada
pantalla ya tenía (columnas, orden y orientación), para no
regresar el diseño principal; lo verifica
`LayoutSpecTest.testDesign3PreservesPreviousDistribution`.
Dos columnas solo van con baldosa vertical en Dispositivos,
Red y Ajustes (una fila horizontal a media pantalla
recortaría datos reales); Herramientas admite fila en dos
columnas porque ya funcionaba así. En Servicios, con dos
columnas la tarjeta de puerto va en baldosa vertical por
legibilidad aunque la orientación del diseño sea horizontal;
a una columna sigue el lado del icono del diseño.

## Dónde se consume

- Dispositivos (`MainFragment.DevicesScreen`): orden de
  bloques, lista agrupada por tipo en 1 o 2 columnas
  (mismo índice de toque y selección larga) y orientación
  de `TargetRow`.
- Red (`WifiScannerFragment.NetworkScreen`): orden de
  bloques, `LazyVerticalGrid` con las columnas del diseño
  y orientación de `NetworkRow` (barras de señal, banda/
  canal/dBm, seguridad y BSSID reales en las tres).
- Herramientas (`ActionFragment.ToolsSection` /
  `ServicesSection`): orden de bloques, módulos agrupados
  por categoría y servicios en las columnas del diseño, y
  orientación de `ModuleCard` y de la tarjeta de puerto.
- Ajustes (`SettingsCompose.CfgScreen` +
  `SettingsUiActivity.DesignSelector`): margen del diseño,
  hueco de sección y selector de diseños en columnas con
  su orientación (miniatura, textos y marca de activo).

Ninguna pantalla cambió datos, acciones ni navegación:
solo se reordenan bloques existentes y se reparte la
misma tarjeta en columnas/orientación. El core C no se
tocó.

## Capturas CI y comparación por pantalla

`visual-precision.yml` + `tools/precision/capture.sh`
capturan en el emulador KVM (clon pruebas, nunca el
teléfono) Dispositivos, Red y Ajustes de los 13 diseños, y
ahora también Herramientas cuando es viable: esa pantalla
exige un objetivo actual real, así que el script toca la
primera fila de dispositivo visible en Dispositivos
(`tools/precision/tap_target.py`, nodo clicable con IPv4) y
solo captura `herramientas-disenoN.png` si la pantalla abre
de verdad (pestañas Herramientas/Servicios en la jerarquía).
Sin dispositivo visible en el emulador se omite y se
declara en el log; no se captura el diálogo de aviso como
si fuera la pantalla ni se inventa un objetivo.

La comparación (`tools/precision/compare.py`, SSIM/PSNR/
MAE/RMSE/ΔE LAB por regiones + superposición y diferencia)
se ejecuta por cada pantalla disponible contra la
referencia del diseño: `comparacion-disenoN` (Dispositivos,
nombre histórico), `comparacion-red-disenoN`,
`comparacion-ajustes-disenoN` y
`comparacion-herramientas-disenoN`, cada una con su
`metricas.json`.

## Límites honestos

- Diseños 1–3: distribución desde el forense de
  `PRECISION-VISUAL.md` (riel/muelle, héroe, tarjetas).
  Diseños 4–13: las referencias del ZIP son láminas de
  presentación con varias pantallas y marcas ajenas, sin
  un marco único medible (`DISENOS-10-FUTURISTAS.md`); su
  distribución es una reconstrucción coherente con la
  navegación (riel/muelle), el radio y la densidad medidos
  de píxeles, no una medición píxel a píxel de columnas u
  orden. No se afirma coincidencia 1:1 ni 100 %.
- La referencia de comparación es un mockup/lámina con
  otra marca y datos de ejemplo; la app conserva marca
  aprobada y datos reales. Las métricas de Red, Ajustes y
  Herramientas contra esa misma referencia miden distancia
  de contenido + distribución, no fidelidad de esa pantalla
  contra una referencia propia (no existe). La clase A–E
  seguirá saliendo baja por contenido, como ya consta en
  `PRECISION-VISUAL.md`; se reporta la medición real de
  cada corrida CI, sin maquillarla.
- Sin captura CI de esta distribución todavía: las cifras
  SSIM/PSNR/ΔE por pantalla quedan pendientes de la corrida
  que lance el cierre (push/CI). En local solo consta la
  compilación Kotlin de la app (`compileNormalDebugKotlin`
  en verde); la prueba unitaria del manifiesto
  (`LayoutSpecTest`) queda añadida pero sin ejecutar en
  esta máquina (el worker daemon de Gradle no conecta por
  socket local), así que su verde también es de CI. La
  comprobación visual en el RedMagic
  (columnas legibles, orden y orientación por diseño)
  también queda pendiente de Dujani.
- En pantallas estrechas con riel lateral, dos columnas
  dejan baldosas de ~140 dp: los textos se elipsan a una
  línea como antes (nombre, dirección, descripción), sin
  ocultar el chip de estado ni de puertos. Si en el
  dispositivo real alguna baldosa recorta de más, el ajuste
  es bajar ese diseño a una columna en el manifiesto, no
  tocar la pantalla.
