# Migración a Kotlin y Jetpack Compose

Objetivo de Dujani: app 100 % Kotlin + Jetpack Compose, sin Java en la
app; solo queda core nativo C donde sea necesario (daemon, handlers y
herramientas del core, en sus repositorios).

## Estado medido al iniciar

- 241 archivos Java en `cSploit/src/main/java` (~64.348 líneas).
- 19 archivos Java de pruebas unitarias.
- Interfaz en vistas XML/Java; core nativo C fuera de este módulo.

## Fases verificables

1. Infraestructura Kotlin 2.0.21 + Compose BOM, tema diseño 03 y marca
   aprobada como composables. Pantallas pequeñas primero (Registro,
   Informes guardados y actividades contenedoras), CI verde en cada fase.
2. Pantallas principales en Compose: Dispositivos, Red, Herramientas,
   Ajustes, Actualizaciones, Terminal e IA, clonando los diseños elegidos
   y conservando funciones/datos reales. Los fragmentos Java se retiran
   al sustituir cada pantalla; `AndroidView` solo como puente temporal.
3. Módulos y herramientas abiertos en Compose (escáner, trazar ruta,
   consola remota, MitM, PacketForger, ADB/USB y catálogo core).
4. Lógica por paquetes a Kotlin: `update`, `net`, `wifi`, `plugins`,
   `terminal`, `ai`, `adb`, `usb`, `core`, `gui` y servicios, conservando
   API pública durante la transición (`@JvmStatic`/`@JvmField` solo
   mientras queden llamantes Java).
5. Pruebas unitarias a Kotlin, retirada de layouts XML sustituidos,
   comprobación final: cero `.java` en la app, CI verde (tests, lint,
   normal + clon), APK firmada y auditoría del clon.

Ninguna fase se declara completa sin CI verde; lo no migrado se lista
como Java restante, sin fingir el 100 %.

## Estado tras fases 2-5 (2026-12-17)

- Comentario anidado de SavedReportsActivity corregido.
- Cero archivos `.java` en `cSploit/src` (app y tests): 261 `.kt`.
  Core nativo C intacto en sus repositorios.
- Compilación Kotlin local verificada: `compileNormalDebugKotlin`
  BUILD SUCCESSFUL. La compilación Java generada (BuildConfig/AIDL),
  tests, lint y APK se verifican en CI (worker de Gradle local sin
  loopback en esta máquina).
- Compose: infraestructura, tema diseño 03, Registro e Informes
  guardados en Compose; actividades contenedoras con Compose +
  AndroidView. El resto de pantallas conserva sus layouts XML
  inflados desde Kotlin (diseños elegidos intactos); pasar cada
  layout a composables puros queda como trabajo posterior sin
  Java restante.

## Compose puro (2026-12-17, continuación)

- Todas las pantallas a composables: Dispositivos, Red, Herramientas,
  Ajustes, Actualizaciones, Terminal, IA, ADB/USB, detalle de
  herramienta, plugins (escáner, descubrir, fingerprint,
  vulnerabilidades, trazar ruta, RouterPwn, sesiones, LoginCracker,
  PacketForger, MitM y subpantallas), consola, selector de carpeta,
  editor de archivo y diálogos.
- Cero referencias `R.layout` en código y retirados los 51 layouts
  XML de `res/layout`.
- AndroidView solo donde no hay equivalente Compose: TerminalView
  (EditText con prompt/historial), WebView del hijacker y el
  contenedor de fragmentos de las actividades principales.
- Menús de ActionBar/ActionMode siguen en XML de menú.
