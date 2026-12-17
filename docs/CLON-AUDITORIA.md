# Clon de auditoría «cSploit PRUEBAS»

Variante de pruebas instalable **en paralelo** a la app normal, para
auditar con ADB que todas las funciones y herramientas estén 100 %
funcionales sin tocar los datos, ajustes ni descargas de la app real.
Mismo código y mismas funciones: solo cambia la identidad de la app.

## Identidad separada

| | Normal (`normal`) | Clon (`pruebas`) |
|---|---|---|
| `applicationId` | `org.csploit.android` | `org.csploit.android.pruebas` |
| Nombre visible | cSploit | **cSploit PRUEBAS** |
| `versionName` | `1.7.0-unstable` | `1.7.0-unstable-pruebas` |
| Datos/ajustes/descargas | `/data/data/org.csploit.android` | `/data/data/org.csploit.android.pruebas` |
| FileProvider | `org.csploit.android.fileprovider` | `org.csploit.android.pruebas.fileprovider` |
| Provider Shizuku | `org.csploit.android.shizuku` | `org.csploit.android.pruebas.shizuku` |
| Permiso interno (signature) | `org.csploit.android.permission.INTERNAL` | `org.csploit.android.pruebas.permission.INTERNAL` |
| Acciones internas (USB, notificaciones, actualizaciones, radar, MSF) | prefijo `org.csploit.android.` | prefijo `org.csploit.android.pruebas.` |

Cómo se consigue sin romper la variante normal:

- Dimensión de sabores `variante` en `cSploit/build.gradle`: `normal`
  (por defecto, sin cambios) y `pruebas` (solo `applicationId` y sufijo
  de versión).
- El nombre «cSploit PRUEBAS» vive en
  `cSploit/src/pruebas/res/values/strings.xml` (`app_name` y
  `title_activity_main`); la normal sigue diciendo «cSploit».
- Autoridades y permiso del manifiesto usan `${applicationId}` y las
  constantes Java usan `BuildConfig.APPLICATION_ID`: en la variante
  normal el valor resultante es **idéntico** al que había antes, así que
  no hay migración ni ruptura; en el clon todo queda separado y no hay
  conflicto de instalación (ni de permiso signature ni de autoridades)
  aunque las dos apps convivan y estén firmadas con claves distintas.
- Shizuku ya derivaba su provider de `${applicationId}` y el
  `UserService` del nombre de paquete en tiempo de ejecución: el clon
  pide su propio permiso en Shizuku, independiente del de la normal.
- Claves del Keystore, preferencias y ficheros privados viven en el
  directorio de datos de cada `applicationId`: separados por Android.

## Compilar todo de una vez

Requiere JDK 17 y Android SDK (platform 34, build-tools 34.0.0), igual
que la CI (`.github/workflows/android-ci.yml`), que ya compila ambas
variantes en cada push a `fix/**`:

```bash
./gradlew --no-daemon \
  :cSploit:testNormalDebugUnitTest :cSploit:testPruebasDebugUnitTest \
  :cSploit:lintNormalDebug :cSploit:lintPruebasDebug \
  :cSploit:assembleNormalDebug :cSploit:assemblePruebasDebug
```

APK resultantes (debug, firmadas con la clave debug de quien compila):

- Normal: `cSploit/build/outputs/apk/normal/debug/cSploit-normal-debug.apk`
- Clon: `cSploit/build/outputs/apk/pruebas/debug/cSploit-pruebas-debug.apk`

Solo el clon:

```bash
./gradlew --no-daemon :cSploit:assemblePruebasDebug
```

## Auditar con ADB

```bash
adb install -r cSploit/build/outputs/apk/pruebas/debug/cSploit-pruebas-debug.apk
adb shell am start -n org.csploit.android.pruebas/org.csploit.android.MainActivity
adb shell dumpsys package org.csploit.android.pruebas | head -n 40
adb logcat --pid=$(adb shell pidof -s org.csploit.android.pruebas)
```

La actividad principal sigue siendo `org.csploit.android.MainActivity`
(el paquete de código no cambia; cambia el `applicationId`).

Desinstalar el clon sin tocar la normal:

```bash
adb uninstall org.csploit.android.pruebas
```

## Notas honestas

- El clon es debug/depurable a propósito para la auditoría; no es una
  release ni se publica como actualización de la app normal.
- Al ser otro `applicationId`, el clon empieza de cero: hay que darle
  sus permisos (ubicación/WiFi, notificaciones, Shizuku, root si aplica)
  y descargará su propio core/componentes en su directorio privado.
- Las herramientas que exigen root/Shizuku/red real se confirman solo
  probándolas en el dispositivo; compilar el clon no las certifica.
