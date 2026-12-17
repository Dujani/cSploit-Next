package org.csploit.android.core;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Lista blanca del UserService de Shizuku: cerrada y sin shell. */
public class ShizukuShellServiceTest {

    @Test
    public void allowsBoundedDiagnostics() {
        assertTrue(ShizukuShellService.isAllowed(new String[]{"id"}));
        assertTrue(ShizukuShellService.isAllowed(
                new String[]{"ip", "route"}));
        assertTrue(ShizukuShellService.isAllowed(
                new String[]{"ip", "route", "show", "dev", "wlan0"}));
        assertTrue(ShizukuShellService.isAllowed(
                new String[]{"ip", "neigh", "show"}));
        assertTrue(ShizukuShellService.isAllowed(
                new String[]{"dumpsys", "wifi"}));
        assertTrue(ShizukuShellService.isAllowed(
                new String[]{"dumpsys", "connectivity"}));
        assertTrue(ShizukuShellService.isAllowed(new String[]{
                "ping", "-c", "3", "-W", "2", "192.168.1.1"}));
        // Escaneo WiFi como shell, fuera de la cuota de la app.
        assertTrue(ShizukuShellService.isAllowed(
                new String[]{"cmd", "wifi", "start-scan"}));
    }

    @Test
    public void rejectsEverythingElse() {
        assertFalse(ShizukuShellService.isAllowed(null));
        assertFalse(ShizukuShellService.isAllowed(new String[]{}));
        assertFalse(ShizukuShellService.isAllowed(
                new String[]{"sh", "-c", "id"}));
        assertFalse(ShizukuShellService.isAllowed(
                new String[]{"ip", "route", "add", "default"}));
        assertFalse(ShizukuShellService.isAllowed(
                new String[]{"ip", "link", "set", "wlan0", "down"}));
        assertFalse(ShizukuShellService.isAllowed(
                new String[]{"dumpsys", "battery"}));
        assertFalse(ShizukuShellService.isAllowed(new String[]{
                "ping", "-c", "99", "-W", "2", "192.168.1.1"}));
        assertFalse(ShizukuShellService.isAllowed(new String[]{
                "ping", "-c", "3", "-W", "2", "-f"}));
        assertFalse(ShizukuShellService.isAllowed(new String[]{
                "ip", "route", "show", "dev", "wlan0;id"}));
        assertFalse(ShizukuShellService.isAllowed(
                new String[]{"cmd", "wifi", "set-wifi-enabled", "disabled"}));
        assertFalse(ShizukuShellService.isAllowed(
                new String[]{"cmd", "wifi", "start-scan", "extra"}));
        assertFalse(ShizukuShellService.isAllowed(
                new String[]{"cmd", "connectivity", "airplane-mode", "enable"}));
    }
}
