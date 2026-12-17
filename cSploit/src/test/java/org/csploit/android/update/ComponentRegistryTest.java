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
 * Registro completo de componentes, instalación atómica con
 * rollback y configuración de handlers versionada.
 */
public class ComponentRegistryTest extends TestCase {

  private static final String SHA =
          "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  public void testRegistryCoversEverything() {
    // Exactamente los 26 componentes publicados y firmados en
    // el manifiesto core-v2.0.1: nada listado sin descargar.
    String[] expected = new String[]{"apk", "core", "daemon",
            "client", "handler-nmap", "handler-hydra",
            "handler-ettercap", "handler-tcpdump",
            "handler-arpspoof", "handler-network-radar",
            "handler-fusemounts", "handler-msfrpcd",
            "handler-blind", "handler-raw",
            "nmap", "hydra", "ettercap", "tcpdump", "arpspoof",
            "ruby", "msf", "msf-gems", "msf-gems-pure",
            "libraries", "data-nmap", "data-ettercap"};
    assertEquals(expected.length, ComponentRegistry.all().size());
    for (String id : expected) {
      assertTrue(id, ComponentRegistry.isKnown(id));
      // Todo lo listado se consume de verdad en ejecución.
      assertTrue(id, ComponentRegistry.get(id).consumable);
    }
    // Retirados por no poder existir como paquete consumible:
    // librerías sueltas (.a en conjunto en "libraries"), id
    // heredado de gemas, fuentes en línea sin paquete local y
    // binarios que el core no compila.
    String[] removed = new String[]{"gems", "openssl", "libpcap",
            "data-exploitdb", "data-cve", "data-rapid7",
            "data-routerpwn", "data-wifi-keygens",
            "network-radar", "fusemounts", "no-existe"};
    for (String id : removed)
      assertFalse(id, ComponentRegistry.isKnown(id));
  }

  private File tempDir(String name) throws Exception {
    File dir = new File(System.getProperty("java.io.tmpdir"),
            "csploit-test-" + name + "-" + System.nanoTime());
    assertTrue(dir.mkdirs());
    return dir;
  }

  private File staging(File root, String content) throws Exception {
    File staging = new File(root, "staging-" + System.nanoTime());
    assertTrue(staging.mkdirs());
    FileOutputStream out =
            new FileOutputStream(new File(staging, "binario"));
    out.write(content.getBytes("UTF-8"));
    out.close();
    return staging;
  }

  public void testAtomicActivateAndRollback() throws Exception {
    File root = tempDir("installer");
    ComponentInstaller installer = new ComponentInstaller(root);

    assertTrue(installer.activate("nmap", "7.90",
            staging(root, "v1"), null));
    assertEquals("7.90", installer.currentVersion("nmap"));
    assertEquals("7.90", installer.installedVersion("nmap"));

    assertTrue(installer.activate("nmap", "7.95",
            staging(root, "v2"), null));
    assertEquals("7.95", installer.currentVersion("nmap"));

    // Rollback manual a la anterior.
    assertTrue(installer.rollback("nmap"));
    assertEquals("7.90", installer.currentVersion("nmap"));
  }

  public void testHealthCheckFailureRollsBack() throws Exception {
    File root = tempDir("health");
    ComponentInstaller installer = new ComponentInstaller(root);
    assertTrue(installer.activate("daemon", "1.0.0",
            staging(root, "ok"), null));

    boolean activated = installer.activate("daemon", "2.0.0",
            staging(root, "roto"),
            new ComponentInstaller.HealthCheck() {
              @Override
              public boolean check(String id, String version, File dir) {
                return false; // handshake falló
              }
            });
    assertFalse(activated);
    assertEquals("1.0.0", installer.currentVersion("daemon"));
  }

  public void testSha256Verify() throws Exception {
    File root = tempDir("sha");
    File file = new File(root, "paquete.tar.xz");
    FileOutputStream out = new FileOutputStream(file);
    out.write("contenido".getBytes("UTF-8"));
    out.close();
    String sha = ComponentInstaller.sha256Hex(file);
    assertEquals(64, sha.length());
    assertTrue(ComponentInstaller.verifySha256(file, sha));
    assertFalse(ComponentInstaller.verifySha256(file, SHA));
  }

  public void testHandlerConfig() {
    HandlerConfig config = HandlerConfig.parse(
            "handler_abi=2\n"
                    + "tool=nmap\n"
                    + "tool_version=>=7.90,<8.0\n"
                    + "pattern.host=^Host: (\\S+)\n"
                    + "pattern.port=^(\\d+)/(tcp|udp)\\s+open\n");
    assertNotNull(config);
    assertTrue(config.supportsToolVersion("7.95"));
    assertFalse(config.supportsToolVersion("8.1"));
    assertTrue(config.patterns.get("host")
            .matcher("Host: 192.168.1.1").find());

    // ABI no soportada o patrón roto: rechazado.
    assertNull(HandlerConfig.parse(
            "handler_abi=99\ntool=nmap\npattern.host=^Host:\n"));
    assertNull(HandlerConfig.parse(
            "handler_abi=2\ntool=nmap\npattern.host=([roto\n"));
  }

  public void testDeviceAndApkIncompatibility() {
    String body = "handler-nmap.version=2.0.0\n"
            + "handler-nmap.url=https://github.com/Dujani/cSploit-Next/releases/download/v2/handler-nmap.tar.xz\n"
            + "handler-nmap.sha256=" + SHA + "\n"
            + "handler-nmap.size=1024\n"
            + "handler-nmap.handler_abi=99\n"
            + "nmap.version=7.95\n"
            + "nmap.url=https://github.com/Dujani/cSploit-Next/releases/download/v2/nmap.tar.xz\n"
            + "nmap.sha256=" + SHA + "\n"
            + "nmap.size=1024\n"
            + "nmap.abi=armeabi-v7a\n"
            + "core.version=2.0.0\n"
            + "core.url=https://github.com/Dujani/cSploit-Next/releases/download/v2/core.tar.xz\n"
            + "core.sha256=" + SHA + "\n"
            + "core.size=1024\n"
            + "core.requires.apk=>=3.0.0\n";
    ReleaseManifest manifest = ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\n" + body);
    assertNotNull(manifest);

    Map<String, String> current = new HashMap<String, String>();
    current.put("apk", "2.0.0");
    current.put("core", "1.0.0");
    current.put("nmap", "7.90");
    current.put("handler-nmap", "1.0.0");
    Set<String> enabled = new HashSet<String>(ComponentRegistry.ids());

    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(current, manifest, enabled,
                    new CompatibilityChecker.DeviceProfile(
                            "arm64-v8a", 34, "2.0.0"));
    for (CompatibilityChecker.Decision decision : decisions) {
      assertEquals(decision.componentId,
              CompatibilityChecker.Status.INCOMPATIBLE_NEWER,
              decision.status);
      assertNotNull(decision.reason);
    }
    // El core exige APK nueva y se dice así.
    boolean mentionsApk = false;
    for (CompatibilityChecker.Decision decision : decisions)
      if (decision.reason.contains("requiere APK nueva"))
        mentionsApk = true;
    assertTrue(mentionsApk);
  }
}
