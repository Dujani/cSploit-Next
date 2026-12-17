package org.csploit.android.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

import org.junit.Test

/** Lista blanca del UserService de Shizuku: cerrada y sin shell. */
class ShizukuShellServiceTest {

    @Test
    fun allowsBoundedDiagnostics() {
        assertTrue(ShizukuShellService.isAllowed(arrayOf("id")))
        assertTrue(ShizukuShellService.isAllowed(
                arrayOf("ip", "route")))
        assertTrue(ShizukuShellService.isAllowed(
                arrayOf("ip", "route", "show", "dev", "wlan0")))
        assertTrue(ShizukuShellService.isAllowed(
                arrayOf("ip", "neigh", "show")))
        assertTrue(ShizukuShellService.isAllowed(
                arrayOf("dumpsys", "wifi")))
        assertTrue(ShizukuShellService.isAllowed(
                arrayOf("dumpsys", "connectivity")))
        assertTrue(ShizukuShellService.isAllowed(arrayOf(
                "ping", "-c", "3", "-W", "2", "192.168.1.1")))
        // Escaneo WiFi como shell, fuera de la cuota de la app.
        assertTrue(ShizukuShellService.isAllowed(
                arrayOf("cmd", "wifi", "start-scan")))
    }

    @Test
    fun rejectsEverythingElse() {
        assertFalse(ShizukuShellService.isAllowed(null))
        assertFalse(ShizukuShellService.isAllowed(arrayOf()))
        assertFalse(ShizukuShellService.isAllowed(
                arrayOf("sh", "-c", "id")))
        assertFalse(ShizukuShellService.isAllowed(
                arrayOf("ip", "route", "add", "default")))
        assertFalse(ShizukuShellService.isAllowed(
                arrayOf("ip", "link", "set", "wlan0", "down")))
        assertFalse(ShizukuShellService.isAllowed(
                arrayOf("dumpsys", "battery")))
        assertFalse(ShizukuShellService.isAllowed(arrayOf(
                "ping", "-c", "99", "-W", "2", "192.168.1.1")))
        assertFalse(ShizukuShellService.isAllowed(arrayOf(
                "ping", "-c", "3", "-W", "2", "-f")))
        assertFalse(ShizukuShellService.isAllowed(arrayOf(
                "ip", "route", "show", "dev", "wlan0;id")))
        assertFalse(ShizukuShellService.isAllowed(
                arrayOf("cmd", "wifi", "set-wifi-enabled", "disabled")))
        assertFalse(ShizukuShellService.isAllowed(
                arrayOf("cmd", "wifi", "start-scan", "extra")))
        assertFalse(ShizukuShellService.isAllowed(
                arrayOf("cmd", "connectivity", "airplane-mode", "enable")))
    }
}
