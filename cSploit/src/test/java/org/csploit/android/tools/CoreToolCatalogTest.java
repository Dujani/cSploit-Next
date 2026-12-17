package org.csploit.android.tools;

import junit.framework.TestCase;

import org.csploit.android.update.ComponentRegistry;

import java.util.List;

/**
 * Catálogo de herramientas del core: cubre las herramientas y
 * runtimes reales del registro, no inventa sslstrip, dnsspoof
 * consta como función de ettercap y cada estado lleva su
 * motivo real (no instalada / requiere root / interna).
 */
public class CoreToolCatalogTest extends TestCase {

    public void testCatalogCoversRealCoreTools() {
        String[] expected = {"nmap", "hydra", "ettercap",
                "dnsspoof", "tcpdump", "arpspoof", "ruby", "msf",
                "msfrpcd", "network-radar", "fusemounts"};
        for (String id : expected)
            assertNotNull(id, CoreToolCatalog.byId(id));

        // Toda herramienta/runtime del registro está cubierta.
        List<String> covered = CoreToolCatalog.coveredComponentIds();
        for (ComponentRegistry.Info info : ComponentRegistry.all()) {
            if (info.kind == ComponentRegistry.Kind.TOOL
                    || (info.kind == ComponentRegistry.Kind.RUNTIME
                    && ("ruby".equals(info.id)
                    || "msf".equals(info.id))))
                assertTrue(info.id + " sin cubrir",
                        covered.contains(info.id));
        }
        // Y ningún componente citado es inventado.
        for (String componentId : covered)
            assertTrue(componentId,
                    CoreToolCatalog.isRealComponent(componentId));
    }

    public void testSslstripIsHonestlyNotInCore() {
        CoreToolCatalog.Entry entry = CoreToolCatalog.byId("sslstrip");
        assertNotNull(entry);
        assertEquals(CoreToolCatalog.Launch.NOT_IN_CORE, entry.launch);
        CoreToolCatalog.Status status = CoreToolCatalog.evaluate(
                entry, true, true, true);
        assertEquals(CoreToolCatalog.State.NOT_IN_CORE, status.state);
        assertTrue(status.reason.contains("No consta"));
    }

    public void testDnsspoofIsEttercapFunction() {
        CoreToolCatalog.Entry entry = CoreToolCatalog.byId("dnsspoof");
        assertEquals("ettercap", entry.componentId);
        assertEquals("MITM", entry.pluginClassName);
        assertTrue(entry.requiresRoot);
    }

    public void testNmapReadyWithoutInstallOrRoot() {
        CoreToolCatalog.Entry nmap = CoreToolCatalog.byId("nmap");
        CoreToolCatalog.Status status = CoreToolCatalog.evaluate(
                nmap, false, false, true);
        assertTrue(status.isReady());
        assertTrue(status.reason.contains("TCP connect"));
        assertTrue(CoreToolCatalog.evaluate(nmap, true, true, true)
                .reason.contains("SYN"));
    }

    public void testBlockedReasonsInOrder() {
        CoreToolCatalog.Entry ettercap =
                CoreToolCatalog.byId("ettercap");
        assertEquals(CoreToolCatalog.State.NOT_INSTALLED,
                CoreToolCatalog.evaluate(ettercap, false, false, true)
                        .state);
        CoreToolCatalog.Status root = CoreToolCatalog.evaluate(
                ettercap, true, false, true);
        assertEquals(CoreToolCatalog.State.REQUIRES_ROOT, root.state);
        assertTrue(root.reason.contains("root"));
        assertTrue(CoreToolCatalog.evaluate(ettercap, true, true,
                true).isReady());
        assertEquals(CoreToolCatalog.State.NO_PLUGIN_FOR_TARGET,
                CoreToolCatalog.evaluate(ettercap, true, true, false)
                        .state);
    }

    public void testInternalToolsExplainThemselves() {
        CoreToolCatalog.Status status = CoreToolCatalog.evaluate(
                CoreToolCatalog.byId("msfrpcd"), true, true, false);
        assertEquals(CoreToolCatalog.State.INTERNAL_ONLY,
                status.state);
        assertTrue(status.reason.length() > 20);
    }

    public void testRadarAndFusemountsHonestlyNotInCore() {
        // Solo constan sus handlers; los binarios no vienen en
        // el core y no se ofrecen como descargables.
        for (String id : new String[]{"network-radar",
                "fusemounts"}) {
            CoreToolCatalog.Entry entry = CoreToolCatalog.byId(id);
            assertNotNull(id, entry);
            assertNull(id, entry.componentId);
            CoreToolCatalog.Status status = CoreToolCatalog.evaluate(
                    entry, true, true, true);
            assertEquals(id, CoreToolCatalog.State.NOT_IN_CORE,
                    status.state);
            assertTrue(id, status.reason.contains("handler-"));
        }
        assertTrue(ComponentRegistry.isKnown(
                "handler-network-radar"));
        assertTrue(ComponentRegistry.isKnown("handler-fusemounts"));
    }

    public void testCategoriesSearchAndFilters() {
        for (CoreToolCatalog.Entry entry : CoreToolCatalog.all())
            assertNotNull(entry.id, entry.category);
        assertEquals(CoreToolCatalog.Category.RED,
                CoreToolCatalog.byId("nmap").category);
        assertEquals(CoreToolCatalog.Category.EXPLOTACION,
                CoreToolCatalog.byId("msf").category);
        assertTrue(CoreToolCatalog.matchesSearch(
                CoreToolCatalog.byId("nmap"), "escaneo"));
        assertTrue(CoreToolCatalog.matchesSearch(
                CoreToolCatalog.byId("tcpdump"), "análisis"));
        assertFalse(CoreToolCatalog.matchesSearch(
                CoreToolCatalog.byId("nmap"), "hydra"));
        CoreToolCatalog.Entry ettercap =
                CoreToolCatalog.byId("ettercap");
        CoreToolCatalog.Status notInstalled =
                CoreToolCatalog.evaluate(ettercap, false,
                        false, true);
        assertTrue(CoreToolCatalog.matchesFilter(ettercap,
                CoreToolCatalog.Filter.NO_INSTALADAS, false,
                notInstalled));
        assertFalse(CoreToolCatalog.matchesFilter(ettercap,
                CoreToolCatalog.Filter.LISTAS, false,
                notInstalled));
        assertTrue(CoreToolCatalog.matchesFilter(ettercap,
                CoreToolCatalog.Filter.TODOS, false,
                notInstalled));
    }

    public void testRubyRunsFixedDaemonCommand() {
        CoreToolCatalog.Entry ruby = CoreToolCatalog.byId("ruby");
        assertEquals(CoreToolCatalog.Launch.DAEMON_COMMAND,
                ruby.launch);
        assertEquals("ruby -v", ruby.daemonCommand);
    }
}
