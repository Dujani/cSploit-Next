#!/usr/bin/env bash
set -e
adb install -r cSploit/build/outputs/apk/pruebas/debug/*.apk
mkdir -p screenshots
for d in 1 2 3; do
  adb shell am force-stop org.csploit.android.pruebas
  printf '%s' "<?xml version='1.0' encoding='utf-8' standalone='yes' ?><map><boolean name=\"isDark\" value=\"true\" /><int name=\"design\" value=\"$d\" /></map>" > /tmp/THEME.xml
  adb push /tmp/THEME.xml /data/local/tmp/THEME.xml
  adb shell "run-as org.csploit.android.pruebas mkdir -p shared_prefs && cp /data/local/tmp/THEME.xml shared_prefs/THEME.xml"
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.MainActivity
  sleep 12
  adb exec-out screencap -p > screenshots/dispositivos-diseno$d.png
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.SettingsUiActivity
  sleep 6
  adb exec-out screencap -p > screenshots/ajustes-diseno$d.png
  adb shell am start -n org.csploit.android.pruebas/org.csploit.android.WifiScannerActivity
  sleep 8
  adb exec-out screencap -p > screenshots/red-diseno$d.png
done
ls -lh screenshots
