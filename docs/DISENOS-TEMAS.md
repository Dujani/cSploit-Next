# Diseños (Ajustes > Temas > Diseños)

Selector funcional con 3 diseños fieles a las imágenes de
referencia; se aplica completo a toda la app y persiste en
`THEME/design` (defecto: opción 3, referencia principal).

| Opción | Imagen | Navegación | Degradado | Acomodo |
|---|---|---|---|---|
| 1 | baf10242 | Riel lateral flotante izquierdo | Cian → violeta | Héroe, acciones rápidas, tarjetas |
| 2 | 46a7553e | Muelle inferior, escaneo central | Azul/cian → violeta | Héroe, accesos circulares, filas |
| 3 | 73952acf | Muelle inferior, escaneo central | Magenta → naranja | Héroe, buscador+filtro, tarjetas 2 col |

## Manifiesto / motor único
- Tokens únicos por tema en `CSploitTheme.kt`
  (`CSploitDesign` + paletas 1/2/3): fondo, superficies,
  acentos, contenedores, contornos, radios y degradados.
- Un solo motor de componentes (`CSploitUi`,
  `CSploitBottomNav`/`CSploitNavScaffold`, `SettingsCompose`)
  consume los tokens; ningún color propio por pantalla.
- Icono/nombre aprobados intactos en los 3 diseños
  (hexágono C verde fosforescente/blanco, c verde,
  Sploit blanco, punto de la i verde).

## Estados completos
Normal, presionado (escala), seleccionado (degradado +
subrayado/chip), deshabilitado (alfa), cargando
(indicador en botón/panel), error (borde/panel) y vacío
(panel con acción real) en el motor de componentes.

## Adaptación
Sin deformar: pesos flexibles, cuadrículas de columnas
fijas con tarjetas fluidas, áreas seguras
(`navigationBars`) en navegación y radios por diseño.
Validación: CI verde en cada cambio (compilación, lint y
pruebas unitarias del workflow).
