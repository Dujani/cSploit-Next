#!/usr/bin/env bash
set -e
adb install -r cSploit/build/outputs/apk/pruebas/debug/*.apk
adb root || true
adb wait-for-device
sleep 3
mkdir -p screenshots
adb shell pm grant org.csploit.android.pruebas android.permission.POST_NOTIFICATIONS || true
adb shell pm grant org.csploit.android.pruebas android.permission.ACCESS_FINE_LOCATION || true
adb shell pm grant org.csploit.android.pruebas android.permission.NEARBY_WIFI_DEVICES || true
# Primer arranque: crea el directorio de datos del clon.
adb shell am start -n org.csploit.android.pruebas/org.csploit.android.MainActivity
sleep 10
adb shell am force-stop org.csploit.android.pruebas
for d in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23; do
  adb shell am force-stop org.csploit.android.pruebas
  printf '%s' "<?xml version='1.0' encoding='utf-8' standalone='yes' ?><map><boolean name=\"isDark\" value=\"true\" /><int name=\"design\" value=\"$d\" /></map>" > /tmp/THEME.xml
  adb push /tmp/THEME.xml /data/local/tmp/THEME.xml
  adb shell "run-as org.csploit.android.pruebas cp /data/local/tmp/THEME.xml /data/data/org.csploit.android.pruebas/shared_prefs/THEME.xml"
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.MainActivity
  sleep 10
  # Cierra el aviso de version incompatible si aparece (OK).
  adb shell input tap 930 1920 || true
  sleep 3
  adb exec-out screencap -p > screenshots/dispositivos-diseno$d.png
  # Herramientas exige un objetivo actual real: se toca la
  # primera fila de dispositivo visible en Dispositivos y
  # solo se captura si la pantalla abre de verdad (pestañas
  # Herramientas/Servicios). Sin dispositivo en el emulador
  # se omite y se declara, no se captura el diálogo de aviso
  # como si fuera la pantalla.
  adb shell uiautomator dump /sdcard/window_dump.xml >/dev/null 2>&1 || true
  adb pull /sdcard/window_dump.xml /tmp/window_dump.xml >/dev/null 2>&1 || true
  TAP=$(python3 tools/precision/tap_target.py /tmp/window_dump.xml 2>/dev/null || true)
  if [ -n "$TAP" ]; then
    adb shell input tap $TAP || true
    sleep 8
    adb shell uiautomator dump /sdcard/window_dump.xml >/dev/null 2>&1 || true
    adb pull /sdcard/window_dump.xml /tmp/window_dump.xml >/dev/null 2>&1 || true
    if python3 tools/precision/tap_target.py --check-tools /tmp/window_dump.xml; then
      adb exec-out screencap -p > screenshots/herramientas-diseno$d.png
    else
      echo "herramientas-diseno$d: omitida, la pantalla no abrio tras tocar el dispositivo"
    fi
  else
    echo "herramientas-diseno$d: omitida, sin dispositivo visible en el emulador"
  fi
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.SettingsUiActivity
  sleep 6
  adb exec-out screencap -p > screenshots/ajustes-diseno$d.png
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.WifiScannerActivity
  sleep 8
  adb exec-out screencap -p > screenshots/red-diseno$d.png
done
ls -lh screenshots
