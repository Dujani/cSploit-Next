# Clonación v4 — Prompt Maestro de Clonación Real

Regla de trabajo para todo cambio visual de cSploit: **medir antes de
codificar**. Ningún color, radio, luz o material se inventa de memoria:
se mide de las imágenes de referencia, se codifica en componentes
modulares y se valida contra la referencia. Si algo no se pudo medir,
se declara como no medido; nunca se afirma perfección no demostrada.

## 1. Fuente de medición

- Inventario: `~/workspace/csploit-audit/inventario-clonacion-v4.md`
  (fuera del repositorio; las imágenes viven en
  `~/workspace/imagine_media`).
- 55 imágenes WebP de cSploit de 240 totales (185 excluidas por ser de
  MicMask, Crypto Alert AI o SoundStickerStudio), clasificadas por
  nombre/slug + verificación visual en hojas de contacto.
- Colores medidos de píxeles con PIL 10.2.0, imagen completa sin
  recorte: dominantes por imagen (median-cut de 6, top 4 con %),
  paleta global agrupada en 16 niveles/canal y acentos saturados
  (máx−mín > 80 y máx > 110) agrupados en 8 niveles/canal.
- Dimensiones: 1408×1760 (39), 2288×1088 (6), 1152×2048 (3),
  2240×1120 (3), 2048×1152 (1), 1600×1600 (1), 2128×1120 (1),
  976×2192 (1).
- Pantallas cubiertas: Dispositivos/Red local, Red, Herramientas,
  Escáner de puertos, Trazar ruta, Terminal/Consola remota,
  Fingerprint, Vulnerabilidades, IA/Modelos, Actualizaciones/Core/
  Catálogo, Ajustes, Depuración inalámbrica, Conexión USB, Router/
  comprobaciones, Paquetes, Descifrador de inicios de sesión, logo/
  icono principal e iconos por apartado. Individuales recientes:
  Ajustes, Red y Dispositivos futuristas. **Sin lámina individual
  dedicada: Registro/Informes e IA** (solo dentro de láminas
  multi-pantalla); su clonación queda menos medida que el resto.

### Límites de la medición (declarados)

- Casi todo son **láminas multi-pantalla (mockups), no capturas 1:1**:
  los valores y textos dentro son de ejemplo, no datos reales, y el
  fondo negro exterior de las láminas infla el negro en los %.
- La paleta global usa centros de grupo de 16 niveles/canal: un HEX
  global como `#081828` es el centro del grupo, no necesariamente un
  píxel exacto de una pantalla.
- El inventario mide color y dimensiones; **no mide** radios de
  esquina, grosores de borde, elevaciones/sombras, tamaños de letra
  ni geometría de componentes. Esos valores de esta entrega son una
  escala coherente elegida, no una medición, y quedan pendientes de
  validación visual.

## 2. Paleta medida vs. tokens implementados

Paleta global medida (top): `#080808` 48.2 % · `#081818` 11.4 % ·
`#080818` 8.7 % · `#081828` 6.0 % · `#081808` 5.0 % · `#082828`
1.3 % · `#082808` 1.1 % · `#F8F8F8` 0.7 %.

Acentos saturados medidos: `#6FF34B` 0.21 % · `#54F049` 0.12 % ·
`#91F36E` 0.11 % · `#8AF74E` 0.10 % · `#31D091` 0.09 % ·
`#2FCCAE` 0.08 % · `#ACF48E` 0.08 % · `#2ECDCE` 0.06 % ·
`#4DD3AE` 0.06 % · `#4CD290` 0.06 %. Es decir: en las láminas el
acento saturado es **verde → verde-cian**; no aparecen violeta ni
magenta entre los acentos saturados principales.

Tokens implementados en `CSploitTokens`
(`ui/compose/CSploitTheme.kt`), única fuente de verdad; `PluginColors`
(plugins) y los `Cfg*` (ajustes) solo aliasan estos tokens:

| Token | HEX | Referencia medida más cercana | ΔRGB | Distancia RGB |
|---|---|---|---|---|
| Background | `#05070F` | `#080818` (global 8.7 %) | (−3,−1,−9) | 9.5 |
| Background | `#05070F` | `#000201` (Ajustes indiv. 23.5 %) | (+5,+5,+14) | 15.7 |
| Background | `#05070F` | `#040B07` (Red indiv. 39.4 %) | (+1,−4,+8) | 9.0 |
| Background | `#05070F` | `#070B0B` (Dispositivos indiv. 22.2 %) | (−2,−4,+4) | 6.0 |
| Surface | `#0B1220` | `#081828` (global 6.0 %) | (+3,−6,−8) | 10.4 |
| CardTop/SurfaceElevated | `#101E33` | `#081828` | (+8,+6,+11) | 14.9 |
| SurfaceVariant | `#14213A` | `#081828` | (+12,+9,+18) | 23.4 |
| PrimaryContainer/IconBg | `#0B3316` | `#0D2F19` (Dispositivos indiv. 18.8 %) | (−2,+4,−3) | 5.4 |
| OnSurface | `#F2F7FF` | `#F8F8F8` (global 0.7 %) | (−6,−1,+7) | 9.3 |
| Phosphor (verde) | `#39FF6A` | `#54F049` (acento 0.12 %) | (−27,+15,+33) | 45.2 |
| Phosphor (verde) | `#39FF6A` | `#6FF34B` (acento 0.21 %) | (−54,+12,+31) | 63.4 |
| Cyan | `#22D3EE` | `#2ECDCE` (acento 0.06 %) | (−12,+6,+32) | 34.7 |

Diferencias medidas, sin maquillar:

1. **Fondo y superficies**: cercanos a lo medido (distancia RGB
   6–15), pero sistemáticamente **más azules y algo más claros** que
   el casi-negro verdoso de las láminas individuales recientes
   (Ajustes `#000201`, Red `#040B07`). Es la paleta indicada para
   esta entrega (fondo `#05070F`); la desviación queda registrada,
   no oculta.
2. **Verde fosforescente**: `#39FF6A` es más cian/azulado que el
   verde lima medido (`#6FF34B`, `#54F049`); distancia 45–63, la
   mayor de la tabla. El verde de marca aprobado `#35FF0A` no se
   tocó (icono y nombre intactos).
3. **Cian** `#22D3EE`: próximo al cian medido `#2ECDCE` (34.7),
   más azul que el verde-cian dominante `#31D091`.
4. **Violeta `#A78BFA`, magenta `#F472B6` y ámbar `#FFB020`**: no
   figuran entre los acentos saturados medidos principales; entran
   por la paleta indicada (degradado verde → cian → violeta, magenta/
   ámbar semánticos) y se usan en minoría (borde multicolor, extremo
   de degradados, estados), no como superficie dominante. Aumentan
   la divergencia frente a las láminas medidas; si se quiere
   fidelidad estricta a píxel, son lo primero a revisar.
5. Antes de esta entrega plugins y ajustes usaban fondo `#020604`
   (verde casi negro, más próximo a `#000201`/`#040B07` medidos) y
   bordes solo verdes. La unificación a `#05070F` gana coherencia
   entre pantallas a cambio de alejarse un poco del negro verdoso
   medido en esas láminas concretas.

## 3. Luz, materiales, tipografía, iconos y etiquetas

- **Luz/material (relieve real, `Modifier.csploitRelief`)**: sombra
  coloreada (ambiental cian, foco fosforescente), degradado de
  superficie diagonal, highlight cenital (blanco 16 % → 4 % →
  transparente al 45 % de la altura) y sombra inferior (negro
  22 %), borde multicolor verde → cian → violeta de 1 dp. Elevación
  por componente: tarjeta 10 dp, botón primario 8 dp, control 5–7 dp,
  chip 4 dp, barra inferior 12 dp. No medido en el inventario:
  pendiente de contraste visual contra lámina.
- **Radios coherentes** (escala única, no medida): pequeño 8 dp,
  chip 12 dp, control 14 dp, tarjeta 18 dp, barra superior 24 dp;
  las `Shapes` de Material usan la misma escala.
- **Tipografía**: sin cambios en esta entrega (familia por defecto
  de Material 3 y tamaños existentes). El inventario no mide letra;
  afirmar que coincide con las láminas sería inventarlo.
- **Iconos**: sin cambios. Icono y nombre aprobados intactos
  (hexágono blanco abierto con C y extremos verde fosforescente,
  `c` fosforescente, `Sploit` blanco, punto de la i fosforescente,
  completo sin recorte); las láminas de iconos del inventario son
  propuestas, no sustituyen al aprobado.
- **Etiquetas**: sin cambios de texto. Las etiquetas de las láminas
  son de ejemplo del mockup; las reales de la app se conservan
  exactas y ningún dato de ejemplo se ha copiado a la interfaz.

## 4. Componentes modulares (dónde vive cada pieza)

- `ui/compose/CSploitTheme.kt`: `CSploitTokens` (colores, radios,
  degradados, highlight) + `csploitRelief` + tema y marca.
- `ui/compose/CSploitUi.kt`: tarjeta, chips, buscador, botones,
  icono de dispositivo, divisor y gráfica; sus colores públicos
  (`Phosphor`, `AccentCyan`, …) aliasan tokens.
- `ui/compose/CSploitBottomNav.kt`: barra inferior principal.
- `ui/compose/SettingsCompose.kt`: piezas `Cfg*` de ajustes/
  herramienta (tarjeta, chips, botones, filas, barra, registro);
  `CfgPhosphor`, `CfgDesignBg`, etc. aliasan tokens.
- `plugins/ComposePluginUi.kt`: piezas de plugins; `PluginColors`
  aliasa tokens (añade `Cyan`/`Violet`/`Magenta`;
  `PhosphorBright`/`PhosphorEnd` aliasan los extremos del acento).
- En estos archivos ya no quedan literales `Color(0x…)` ni radios
  numéricos fuera de `CSploitTheme.kt`: todo pasa por tokens.
- Funciones, acciones, navegación y datos: sin cambios (solo
  presentación). Verificado en el diff: ninguna firma, `Intent`,
  drawable ni texto modificado; solo helpers visuales nuevos.

## 5. Validación visual SSIM/PSNR

**En esta entrega SSIM/PSNR no es medible y no se afirma**: no hay
captura 1:1 de la app con el mismo tamaño, contenido y datos que una
lámina (son mockups multi-pantalla con datos de ejemplo), y no se
instaló nada en el dispositivo. Un número calculado contra una
lámina recortada y reescalada mediría el mockup, no la fidelidad.

Protocolo cuando haya captura comparable (clon de pruebas autorizado
o captura del usuario en su RedMagic):

1. Capturar la pantalla real a la resolución del dispositivo, con
   datos reales o estado vacío declarado; nunca datos de ejemplo.
2. Recortar de la lámina el panel de esa pantalla y reescalarlo al
   tamaño de la captura (registrar factor y recorte).
3. Enmascarar zonas dinámicas (hora, IPs, conteos, resultados) en
   ambas imágenes con la misma máscara.
4. Calcular PSNR y SSIM por pantalla y anotarlos aquí con fecha,
   lámina de referencia, captura usada y máscara. Sin umbral mágico:
   se reporta el número y las diferencias visibles restantes.
5. Repetir tras cada ajuste de tokens; un cambio que empeore la
   métrica se revierte o se justifica por escrito en este documento.

## 6. Procedimiento para el siguiente cambio visual

1. Actualizar el inventario si hay imágenes nuevas (medir píxeles,
   no estimar a ojo) y anotar pantallas sin lámina individual.
2. Extraer de la lámina: HEX dominantes y acentos, y —si la lámina
   lo permite— geometría (radios, bordes, espaciados) y letra.
3. Codificar solo en tokens/componentes modulares; nada de literales
   sueltos en pantallas, nada de captura como fondo.
4. Compilar ambas variantes (`normal` y `pruebas`) y registrar el
   resultado real, incluidos avisos.
5. Validar visualmente (SSIM/PSNR si es medible según §5; si no,
   decirlo) y actualizar la tabla de diferencias de §2.
6. No declarar «perfecto» ni «sin errores» lo solo compilado: la
   comprobación en el dispositivo del usuario es la evidencia que
   manda.
