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
for d in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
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
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.SettingsUiActivity
  sleep 6
  adb exec-out screencap -p > screenshots/ajustes-diseno$d.png
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.WifiScannerActivity
  sleep 8
  adb exec-out screencap -p > screenshots/red-diseno$d.png
done
ls -lh screenshots
