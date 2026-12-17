# Rediseño Material 3 oscuro (desde cero)

Sustituye el lenguaje visual anterior (degradados neón
verde→cian→violeta en cada tarjeta, borde tricolor, relieve
con luz cenital y barra inferior pegada a los bordes) por
una interfaz Material 3 oscura sobria. No es solo color:
cambian el acomodo y la jerarquía de las piezas compartidas
y de las pantallas principales y de herramientas. Se
conservan todas las opciones, herramientas, funciones y
datos reales, el core nativo en C intacto y el icono/nombre
aprobados completos, sin nada junto a la marca.

## Lenguaje visual

- Superficies tonales planas en escalera
  (`background < surfaceContainerLow < surfaceContainer <
  surfaceContainerHigh < surfaceContainerHighest`), neutras
  azuladas, con borde `outlineVariant` de 1dp y sombra
  neutra mínima. Sin degradados ni bordes de colores.
- Acentos combinados sobrios: verde atenuado principal,
  cian informativo, violeta de tipo de dispositivo,
  ámbar/magenta solo para aviso. El verde exacto de la «c»
  aprobada (`PhosphorBrand`) no cambia.
- Geometría: tarjetas radio 24, controles 16, chips y
  buscador píldora, navegación flotante radio 28.
- Tipografía con escala propia: títulos 28/24/20 con
  tracking cerrado, etiqueta de sección en mayúsculas con
  tracking abierto, cuerpo 15/13.
- Ritmo único: margen de pantalla 20dp, separación de
  sección 24dp, de elementos 12dp.

## Acomodo y jerarquía

- La marca (lockup aprobado completo, 160×44dp) va sola en
  su fila en todas las cabeceras; volver, menú y demás
  acciones viven en la fila siguiente, nunca junto a ella.
- Cada pantalla abre con etiqueta de sección + título
  grande + subtítulo, con las acciones a la derecha de esa
  fila.
- Las estadísticas dejan de ser columnas con divisores
  verticales dentro de una tarjeta: son baldosas tonales
  separadas (`CSploitStatTile`).
- Las secciones internas abren con barra de acento corta +
  título (`CSploitSectionHeader`).
- Navegación inferior flotante única para toda la app
  (principal, plugins, ajustes, Terminal e IA): píldora
  tonal despegada de los bordes, destino seleccionado con
  indicador de contenedor primario y botón central de
  escaneo sólido elevado que solo gira/pulsa con escaneo
  real confirmado. Las tres barras duplicadas anteriores
  (plugins, ajustes, Terminal/IA) delegan en ella con las
  mismas acciones.
- Pestañas de Herramientas como control segmentado píldora;
  en Herramientas el buscador y los filtros van antes que
  la tarjeta del core y las estadísticas.
- Listas agrupadas en tarjetas planas; en Dispositivos el
  chip de puertos pasa bajo la descripción y a la derecha
  queda solo el estado.
- Diálogos y menús con contenedor tonal alto y radio
  28/20; consola plana sobre `ConsoleBg` con texto
  `onSurface`.

## Piezas compartidas

`CSploitTheme` (tokens, esquema oscuro/claro completo con
`surfaceContainer*`, tipografía y formas), `CSploitUi`
(cabecera de pantalla, encabezado de sección, baldosa de
estadística, tarjeta, chip píldora, buscador píldora,
botones sólido/tonal, icono de dispositivo tonal),
`CSploitBottomNav`, `ComposeMenu`, `SettingsCompose`
(piezas `Cfg*` delegando en las compartidas) y
`ComposePluginUi` (cabecera de herramienta con acciones
arriba y título grande debajo, tarjetas, campos, consola).

La paleta XML (`colors.xml`/`style.xml`) queda alineada
para diálogos y ventanas clásicas.
