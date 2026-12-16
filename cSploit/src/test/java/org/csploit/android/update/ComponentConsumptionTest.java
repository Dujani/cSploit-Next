package org.csploit.android.update;

import junit.framework.TestCase;

import java.io.File;
import java.io.FileOutputStream;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Consumo real del componente activado (overlay con rollback),
 * versiones instaladas leídas de disco, historial persistente y
 * componentes aún no consumibles marcados sin fingir.
 */
public class ComponentConsumptionTest extends TestCase {

  private static final String SHA =
          "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  private File tempDir(String name) throws Exception {
    File dir = new File(System.getProperty("java.io.tmpdir"),
            "csploit-test-" + name + "-" + System.nanoTime());
    assertTrue(dir.mkdirs());
    return dir;
  }

  private static void write(File file, String content)
          throws Exception {
    File parent = file.getParentFile();
    if (parent != null)
      parent.mkdirs();
    FileOutputStream out = new FileOutputStream(file);
    out.write(content.getBytes("UTF-8"));
    out.close();
  }

  private static String read(File file) throws Exception {
    byte[] buffer = new byte[(int) file.length()];
    java.io.FileInputStream in = new java.io.FileInputStream(file);
    try {
      int read = in.read(buffer);
      return new String(buffer, 0, read, "UTF-8");
    } finally {
      in.close();
    }
  }

  public void testOverlayApplyAndRollbackToCore() throws Exception {
    File filesDir = tempDir("overlay");
    // Core original: tools/nmap con binario y datos.
    write(new File(filesDir, "tools/nmap/nmap"), "core-nmap");
    write(new File(filesDir, "tools/nmap/nmap-services"), "core-data");
    // Paquete del componente activado.
    File versionDir = new File(filesDir,
            "components/nmap/7.95");
    write(new File(versionDir, "nmap"), "new-nmap");
    write(new File(versionDir, "extra.txt"), "extra");
    write(new File(versionDir, "VERSION"), "7.95\n");

    assertTrue(ComponentOverlay.apply(filesDir, "nmap", versionDir,
            "7.95"));
    // La ejecución lee el destino real: ya es la versión nueva y
    // los datos del core no tocados siguen ahí.
    assertEquals("new-nmap",
            read(new File(filesDir, "tools/nmap/nmap")));
    assertEquals("core-data",
            read(new File(filesDir, "tools/nmap/nmap-services")));
    assertEquals("7.95",
            ComponentOverlay.appliedVersion(filesDir, "nmap"));

    // Rollback: fallback exacto al core, sin archivos añadidos.
    assertTrue(ComponentOverlay.rollback(filesDir, "nmap"));
    assertEquals("core-nmap",
            read(new File(filesDir, "tools/nmap/nmap")));
    assertFalse(new File(filesDir, "tools/nmap/extra.txt").exists());
    assertNull(ComponentOverlay.appliedVersion(filesDir, "nmap"));
  }

  public void testOverlayRejectsNonConsumable() throws Exception {
    File filesDir = tempDir("overlay-daemon");
    File versionDir = new File(filesDir, "components/daemon/2.0.0");
    write(new File(versionDir, "cSploitd"), "binario");
    // El daemon aún no se consume: no se aplica nada.
    assertFalse(ComponentOverlay.apply(filesDir, "daemon",
            versionDir, "2.0.0"));
    assertFalse(ComponentRegistry.get("daemon").consumable);
    assertFalse(ComponentRegistry.get("handler-nmap").consumable);
    assertFalse(ComponentRegistry.get("openssl").consumable);
    assertTrue(ComponentRegistry.get("nmap").consumable);
    assertTrue(ComponentRegistry.get("core").consumable);
  }

  public void testReapplyAfterCoreOverwrite() throws Exception {
    File filesDir = tempDir("reapply");
    write(new File(filesDir, "tools/hydra/hydra"), "core-hydra");
    ComponentInstaller installer = new ComponentInstaller(
            new File(filesDir, "components"));
    File staging = new File(filesDir, "staging");
    write(new File(staging, "hydra"), "new-hydra");
    assertTrue(installer.activate("hydra", "9.5", staging, null));
    assertTrue(ComponentOverlay.apply(filesDir, "hydra",
            installer.versionDir("hydra", "9.5"), "9.5"));

    // El core se actualiza y sobrescribe tools/hydra.
    write(new File(filesDir, "tools/hydra/hydra"), "core2-hydra");
    new File(filesDir, "tools/hydra/"
            + ComponentOverlay.markerName("hydra")).delete();

    assertEquals(1, ComponentOverlay.reapplyAll(filesDir));
    assertEquals("new-hydra",
            read(new File(filesDir, "tools/hydra/hydra")));
    // Y el rollback devuelve el core nuevo, no el antiguo.
    assertTrue(ComponentOverlay.rollback(filesDir, "hydra"));
    assertEquals("core2-hydra",
            read(new File(filesDir, "tools/hydra/hydra")));
  }

  public void testInstalledVersionsFromDisk() throws Exception {
    File filesDir = tempDir("versions");
    write(new File(filesDir, "VERSION"), "2.0.0\n");
    write(new File(filesDir, "tools/nmap/VERSION"), "7.90\n");
    write(new File(filesDir, "VERSIONS"),
            "daemon=2.0.0\nhandler-nmap 1.0.0\nopenssl=3.5.0\n"
                    + "no-existe=1.0\n");
    File rubyDir = new File(filesDir, "ruby");
    write(new File(rubyDir, "VERSION"), "3.4.1\n");

    Map<String, String> versions = InstalledVersions.readAll(
            filesDir, rubyDir, new File(filesDir, "msf"), "2.1.0");
    assertEquals("2.1.0", versions.get("apk"));
    assertEquals("2.0.0", versions.get("core"));
    assertEquals("3.4.1", versions.get("ruby"));
    assertEquals("7.90", versions.get("nmap"));
    assertEquals("2.0.0", versions.get("daemon"));
    assertEquals("1.0.0", versions.get("handler-nmap"));
    assertEquals("3.5.0", versions.get("openssl"));
    // Sin dato en disco: ausente, «Desconocido» de verdad.
    assertFalse(versions.containsKey("msf"));
    assertFalse(versions.containsKey("hydra"));
  }

  public void testNonConsumableMarkedIncompatible() {
    String body = "daemon.version=2.0.0\n"
            + "daemon.url=https://github.com/Dujani/cSploit-Next/releases/download/v2/daemon.tar.xz\n"
            + "daemon.sha256=" + SHA + "\n"
            + "daemon.size=1024\n"
            + "nmap.version=7.95\n"
            + "nmap.url=https://github.com/Dujani/cSploit-Next/releases/download/v2/nmap.tar.xz\n"
            + "nmap.sha256=" + SHA + "\n"
            + "nmap.size=1024\n"
            + "nmap.changelog=Mejora el escaneo\n";
    ReleaseManifest manifest = ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\n" + body);
    assertNotNull(manifest);
    assertEquals("Mejora el escaneo",
            manifest.get("nmap").changelog);

    Map<String, String> current = new HashMap<String, String>();
    current.put("daemon", "1.0.0");
    current.put("nmap", "7.90");
    Set<String> enabled = new HashSet<String>(
            ComponentRegistry.ids());
    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(current, manifest,
                    enabled);
    for (CompatibilityChecker.Decision decision : decisions) {
      if ("daemon".equals(decision.componentId)) {
        assertEquals(CompatibilityChecker.Status.INCOMPATIBLE_NEWER,
                decision.status);
        assertTrue(decision.reason.contains("no lo consume"));
      } else if ("nmap".equals(decision.componentId)) {
        assertEquals(CompatibilityChecker.Status.COMPATIBLE_UPDATE,
                decision.status);
      }
    }
  }

  public void testHistoryEncoding() {
    String stored = null;
    for (int i = 0; i < UpdateHistory.MAX_ENTRIES + 5; i++)
      stored = UpdateHistory.appendEntry(stored,
              UpdateHistory.encodeEntry(1000L + i, "check",
                      "detalle | con\nsalto " + i));
    String[] lines = stored.split("\n");
    assertEquals(UpdateHistory.MAX_ENTRIES, lines.length);
    String[] last = UpdateHistory.decodeEntry(
            lines[lines.length - 1]);
    assertNotNull(last);
    assertEquals("check", last[1]);
    assertFalse(last[2].contains("|"));
    assertFalse(last[2].contains("\n"));
    assertNull(UpdateHistory.decodeEntry("basura"));

    Map<String, String> changelogs =
            new HashMap<String, String>();
    changelogs.put("nmap", "línea 1\nlínea 2");
    Map<String, String> decoded = UpdateHistory.decodeChangelogs(
            UpdateHistory.encodeChangelogs(changelogs));
    assertEquals("línea 1\nlínea 2", decoded.get("nmap"));
  }
}
