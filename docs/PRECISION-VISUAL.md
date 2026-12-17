# Precisión visual 1–15 (medición real, sin afirmar 100%)

Referencias (1008×2240): opción 1 `baf10242` (riel lateral
cian→violeta), opción 2 `46a7553e` (muelle azul/cian/violeta),
opción 3 `73952acf` (muelle magenta→naranja, principal).
Capturas solo en emulador CI (`visual-precision.yml`, clon
`org.csploit.android.pruebas`); nunca en el teléfono de
Dujani sin orden expresa. Datos de ejemplo solo en la
comparación (la app real usa datos reales; en el emulador
sin red los estados vacíos son los reales de ese entorno).

## 1. HEX extraídos de píxeles (medidos)
Dominantes cuantizados y acentos saturados (PIL/numpy):
- Op.1: media `#0D1A40`; dominantes `#000010` 21,0%,
  `#000020` 15,6%, `#001020` 10,9%; acentos 9,3% de píxeles,
  mediana `#2F52BC`, p90 `#5FACED`; muestras: fondo
  `#000618`, héroe `#011E39→#101049`, seleccionado
  `#3C5BE9`, CTA `#6D8BEC`.
- Op.2: media `#0E1A3F`; dominantes `#000010` 28,8%,
  `#000020` 15,1%; acentos 12,6%, mediana `#1F3B9B`,
  p90 `#6296E8`; muestras: fondo `#010518`, héroe der.
  `#1C1569`, centro `#5668BD`, icono `#209EE3`.
- Op.3: media `#1D111D`; dominantes `#000010` 35,8%,
  `#000000` 25,3%, `#100010` 6,9%; acentos 3,4%, mediana
  `#AF394C`, p90 `#F29C92`; muestras: tarjeta destacada
  `#3B0628`, centro `#87193A`.
Tokens aplicados (extremos de degradado, no medias):
op.1 `#22D3EE→#8B5CF6` sobre `#050A1E`; op.2
`#38BDF8→#8B5CF6` sobre `#040818`; op.3
`#FF2D78→#FF8A1E` sobre `#060612`.

## 2. Mapa geométrico (fracciones del mockup)
Marco de pantalla ≈ x 8,5–91,5%, y 4,2–95,8% (recorte de
comparación). Dentro: cabecera 0–12%, héroe 12–34%,
contenido 34–88%, navegación 88–100% (regiones del
comparador). Op.1: riel flotante izquierdo ≈17% ancho.
Op.2/3: muelle inferior con botón central elevado ≈68dp.
Tarjetas: radio 24/22/20dp por diseño; héroe y destacada
con borde degradado 1,5dp.

## 3–5. Degradados, sombras/luz, materiales
Degradado diagonal acento→secundario en héroe, botón
central, CTA y seleccionado; vertical cenital en tarjetas
(highest→surface→low); borde degradado acento→contorno→
secundario (bisel). Sombra proyectada 8–18dp con tinte del
acento (brillo), luz cenital por degradado. Material:
superficie oscura translúcida aparente (sin blur real de
fondo en Compose sin librería; se simula con degradado +
borde luminoso: diferencia documentada).

## 6–7. Tipografía e iconografía (licencia)
La fuente de las imágenes no es identificable con certeza
ni consta su licencia: sustituto = tipografía del sistema
Android (Roboto) con la escala del manifiesto (títulos
28/20sp negrita, cuerpo 15/13, etiquetas 11sp tracking).
Diferencia: métricas y formas de glifo distintas.
Iconos de las imágenes tampoco identificables/licenciados:
sustituto = iconografía propia existente de la app
(`ic_ui_*`/`ic_hex_*`) e icono/nombre aprobados intactos.
Diferencia: trazo y metáfora no idénticos a la imagen.

## 8–13. Captura, superposición, SSIM/PSNR/LAB/regiones
`tools/precision/compare.py` recorta la referencia,
redimensiona la captura CI 1:1 a ese tamaño y calcula
SSIM por bloques, PSNR, ΔE CIE76 LAB (media/mediana/p90),
métricas por región y genera `superposicion.png` (50%) y
`diferencia.png` (×3). Las cifras reales de cada corrida
se reportan en el informe de entrega; no son comparables
al 100% porque la referencia es un mockup con otra marca
(RedGuard/Red doméstica), otros datos y otra densidad:
la diferencia de contenido impide SSIM≈1 aunque el
lenguaje visual coincida.

## 14. Estados completos
Normal, presionado (escala 0,98), seleccionado, desha-
bilitado (alfa), cargando (indicador), error y vacío
(panel con acción real) en el motor único de componentes.

## 15. Bucle de corrección
Captura CI → métricas por región → ajuste de tokens/
geometría → nueva captura. Se minimiza la diferencia
medible; no se afirma cero diferencia ni 100% si las
mediciones no lo demuestran.

## Análisis forense por imagen
- Op.1 (baf10242): riel flotante izquierdo con destino
  activo en degradado cian→violeta; héroe con anillo de
  puntuación derecha; 2 tarjetas de estadística; acciones
  rápidas 4 baldosas; CTA inferior degradado ancho.
  Implementado: riel, héroe con icono derecha + stats,
  acciones rápidas, CTA primario degradado.
- Op.2 (46a7553e): muelle inferior, centro radar elevado,
  activo píldora cian/violeta; héroe azul con anillo;
  accesos circulares; filas de dispositivo icono izquierdo.
  Implementado: muelle, héroe, tarjetas/filas 2 col y
  lista agrupada (icono derecha en Dispositivos: diferencia
  deliberada del rediseño estructural previo).
- Op.3 (73952acf): muelle magenta→naranja, activo con
  subrayado degradado; héroe magenta con escudo/puntuación;
  buscador+filtro cuadrado; destacada ancha + tarjetas
  2 col icono izquierdo. Implementado tal cual en lenguaje
  visual; contenido real de cSploit, no RedGuard.

## Clasificación de fidelidad A–E (por medición)
A: SSIM ≥0,95 y ΔE medio ≤3 · B: ≥0,85 y ≤6 ·
C: ≥0,70 y ≤10 · D: ≥0,50 y ≤16 · E: por debajo.
La clase se asigna solo con captura CI comparada; sin
captura comparable no se asigna clase ni se afirma A/100%.

## Medición real (emulador CI, corrida 50186687113)
Capturas 1080×2400 del clon pruebas, comparadas 1:1
(837×2051) contra el recorte de cada referencia.
Iteración 1 (con diálogos de permiso): SSIM 0,28/0,23/0,28.
Iteración 2 (sin diálogos): mejora medible en las tres.

| Diseño | SSIM | PSNR dB | ΔE medio | ΔE mediana | Clase |
|---|---|---|---|---|---|
| 1 riel | 0,3422 | 11,82 | 27,56 | 19,98 | E |
| 2 muelle azul | 0,2612 | 11,42 | 27,79 | 19,45 | E |
| 3 muelle magenta | 0,3129 | 12,58 | 22,05 | 14,95 | E |

Regiones (SSIM/PSNR/ΔE): diseño 3 cabecera
0,388/12,60/14,9 · héroe 0,286/12,17/26,7 · contenido
0,304/12,64/22,7 · navegación 0,392/13,11/17,9.
Diseño 1: 0,453/11,89/23,6 · 0,270/11,23/29,8 ·
0,345/12,21/25,4 · 0,420/11,29/37,3.
Diseño 2: 0,286/11,26/22,9 · 0,224/10,57/34,0 ·
0,252/11,60/27,9 · 0,350/12,61/20,7.
Clase E en las tres: la referencia es un mockup con otra
marca, textos y datos de ejemplo; la app real conserva
marca aprobada, funciones y datos reales, así que la
coincidencia píxel a píxel no puede acercarse a A sin
falsificar contenido. Artefactos CI: capturas de
Dispositivos/Red/Ajustes por diseño + superposición,
diferencia y metricas.json por diseño.
