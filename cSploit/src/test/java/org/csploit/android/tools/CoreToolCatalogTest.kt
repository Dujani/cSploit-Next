package org.csploit.android.tools

import junit.framework.TestCase

import org.csploit.android.update.ComponentRegistry

import java.util.List

/**
 * Catálogo de herramientas del core: cubre las herramientas y
 * runtimes reales del registro, no inventa sslstrip, dnsspoof
 * consta como función de ettercap y cada estado lleva su
 * motivo real (no instalada / requiere root / interna).
 */
class CoreToolCatalogTest : TestCase() {

    fun testCatalogCoversRealCoreTools() {
        val expected = arrayOf("nmap", "hydra", "ettercap",
                "dnsspoof", "tcpdump", "arpspoof", "ruby", "msf",
                "msfrpcd", "network-radar", "fusemounts")
        for (id in expected)
            assertNotNull(id, CoreToolCatalog.byId(id))

        // Toda herramienta/runtime del registro está cubierta.
        val covered: List<String> = CoreToolCatalog.coveredComponentIds()
        for (info in ComponentRegistry.all()) {
            if (info.kind == ComponentRegistry.Kind.TOOL
                    || (info.kind == ComponentRegistry.Kind.RUNTIME
                    && ("ruby".equals(info.id)
                    || "msf".equals(info.id))))
                assertTrue(info.id + " sin cubrir",
                        covered.contains(info.id))
        }
        // Y ningún componente citado es inventado.
        for (componentId in covered)
            assertTrue(componentId,
                    CoreToolCatalog.isRealComponent(componentId))
    }

    fun testSslstripIsHonestlyNotInCore() {
        val entry = CoreToolCatalog.byId("sslstrip")
        assertNotNull(entry)
        assertEquals(CoreToolCatalog.Launch.NOT_IN_CORE, entry!!.launch)
        val status = CoreToolCatalog.evaluate(
                entry, true, true, true)
        assertEquals(CoreToolCatalog.State.NOT_IN_CORE, status.state)
        assertTrue(status.reason!!.contains("No consta"))
    }

    fun testDnsspoofIsEttercapFunction() {
        val entry = CoreToolCatalog.byId("dnsspoof")
        assertEquals("ettercap", entry!!.componentId)
        assertEquals("MITM", entry!!.pluginClassName)
        assertTrue(entry!!.requiresRoot)
    }

    fun testNmapReadyWithoutInstallOrRoot() {
        val nmap = CoreToolCatalog.byId("nmap")
        val status = CoreToolCatalog.evaluate(
                nmap, false, false, true)
        assertTrue(status.isReady())
        assertTrue(status.reason!!.contains("TCP connect"))
        assertTrue(CoreToolCatalog.evaluate(nmap, true, true, true)
                .reason!!.contains("SYN"))
    }

    fun testBlockedReasonsInOrder() {
        val ettercap = CoreToolCatalog.byId("ettercap")
        assertEquals(CoreToolCatalog.State.NOT_INSTALLED,
                CoreToolCatalog.evaluate(ettercap, false, false, true)
                        .state)
        val root = CoreToolCatalog.evaluate(
                ettercap, true, false, true)
        assertEquals(CoreToolCatalog.State.REQUIRES_ROOT, root.state)
        assertTrue(root.reason!!.contains("root"))
        assertTrue(CoreToolCatalog.evaluate(ettercap, true, true,
                true).isReady())
        assertEquals(CoreToolCatalog.State.NO_PLUGIN_FOR_TARGET,
                CoreToolCatalog.evaluate(ettercap, true, true, false)
                        .state)
    }

    fun testInternalToolsExplainThemselves() {
        val status = CoreToolCatalog.evaluate(
                CoreToolCatalog.byId("msfrpcd"), true, true, false)
        assertEquals(CoreToolCatalog.State.INTERNAL_ONLY,
                status.state)
        assertTrue(status.reason!!.length > 20)
    }

    fun testRadarAndFusemountsHonestlyNotInCore() {
        // Solo constan sus handlers; los binarios no vienen en
        // el core y no se ofrecen como descargables.
        for (id in arrayOf("network-radar",
                "fusemounts")) {
            val entry = CoreToolCatalog.byId(id)
            assertNotNull(id, entry)
            assertNull(id, entry!!.componentId)
            val status = CoreToolCatalog.evaluate(
                    entry, true, true, true)
            assertEquals(id, CoreToolCatalog.State.NOT_IN_CORE,
                    status.state)
            assertTrue(id, status.reason!!.contains("handler-"))
        }
        assertTrue(ComponentRegistry.isKnown(
                "handler-network-radar"))
        assertTrue(ComponentRegistry.isKnown("handler-fusemounts"))
    }

    fun testCategoriesSearchAndFilters() {
        for (entry in CoreToolCatalog.all())
            assertNotNull(entry.id, entry.category)
        assertEquals(CoreToolCatalog.Category.RED,
                CoreToolCatalog.byId("nmap")!!.category)
        assertEquals(CoreToolCatalog.Category.EXPLOTACION,
                CoreToolCatalog.byId("msf")!!.category)
        assertTrue(CoreToolCatalog.matchesSearch(
                CoreToolCatalog.byId("nmap"), "escaneo"))
        assertTrue(CoreToolCatalog.matchesSearch(
                CoreToolCatalog.byId("tcpdump"), "análisis"))
        assertFalse(CoreToolCatalog.matchesSearch(
                CoreToolCatalog.byId("nmap"), "hydra"))
        val ettercap = CoreToolCatalog.byId("ettercap")
        val notInstalled = CoreToolCatalog.evaluate(ettercap, false,
                        false, true)
        assertTrue(CoreToolCatalog.matchesFilter(ettercap,
                CoreToolCatalog.Filter.NO_INSTALADAS, false,
                notInstalled))
        assertFalse(CoreToolCatalog.matchesFilter(ettercap,
                CoreToolCatalog.Filter.LISTAS, false,
                notInstalled))
        assertTrue(CoreToolCatalog.matchesFilter(ettercap,
                CoreToolCatalog.Filter.TODOS, false,
                notInstalled))
    }

    fun testRubyRunsFixedDaemonCommand() {
        val ruby = CoreToolCatalog.byId("ruby")
        assertEquals(CoreToolCatalog.Launch.DAEMON_COMMAND,
                ruby!!.launch)
        assertEquals("ruby -v", ruby.daemonCommand)
    }
}
