package org.csploit.android.update

import junit.framework.TestCase

import java.io.File
import java.io.FileOutputStream
import java.util.HashMap
import java.util.HashSet
import java.util.Map
import java.util.Set

/**
 * Registro completo de componentes, instalación atómica con
 * rollback y configuración de handlers versionada.
 */
class ComponentRegistryTest : TestCase() {

  companion object {
    private const val SHA =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }

  fun testRegistryCoversEverything() {
    // Exactamente los 26 componentes publicados y firmados en
    // el manifiesto core-v2.0.1: nada listado sin descargar.
    val expected = arrayOf("apk", "core", "daemon",
            "client", "handler-nmap", "handler-hydra",
            "handler-ettercap", "handler-tcpdump",
            "handler-arpspoof", "handler-network-radar",
            "handler-fusemounts", "handler-msfrpcd",
            "handler-blind", "handler-raw",
            "nmap", "hydra", "ettercap", "tcpdump", "arpspoof",
            "ruby", "msf", "msf-gems", "msf-gems-pure",
            "libraries", "data-nmap", "data-ettercap")
    assertEquals(expected.size, ComponentRegistry.all().size)
    for (id in expected) {
      assertTrue(id, ComponentRegistry.isKnown(id))
      // Todo lo listado se consume de verdad en ejecución.
      assertTrue(id, ComponentRegistry.get(id)!!.consumable)
    }
    // Retirados por no poder existir como paquete consumible:
    // librerías sueltas (.a en conjunto en "libraries"), id
    // heredado de gemas, fuentes en línea sin paquete local y
    // binarios que el core no compila.
    val removed = arrayOf("gems", "openssl", "libpcap",
            "data-exploitdb", "data-cve", "data-rapid7",
            "data-routerpwn", "data-wifi-keygens",
            "network-radar", "fusemounts", "no-existe")
    for (id in removed)
      assertFalse(id, ComponentRegistry.isKnown(id))
  }

  private fun tempDir(name: String): File {
    val dir = File(System.getProperty("java.io.tmpdir"),
            "csploit-test-" + name + "-" + System.nanoTime())
    assertTrue(dir.mkdirs())
    return dir
  }

  private fun staging(root: File, content: String): File {
    val staging = File(root, "staging-" + System.nanoTime())
    assertTrue(staging.mkdirs())
    val out = FileOutputStream(File(staging, "binario"))
    out.write(content.toByteArray(charset("UTF-8")))
    out.close()
    return staging
  }

  fun testAtomicActivateAndRollback() {
    val root = tempDir("installer")
    val installer = ComponentInstaller(root)

    assertTrue(installer.activate("nmap", "7.90",
            staging(root, "v1"), null))
    assertEquals("7.90", installer.currentVersion("nmap"))
    assertEquals("7.90", installer.installedVersion("nmap"))

    assertTrue(installer.activate("nmap", "7.95",
            staging(root, "v2"), null))
    assertEquals("7.95", installer.currentVersion("nmap"))

    // Rollback manual a la anterior.
    assertTrue(installer.rollback("nmap"))
    assertEquals("7.90", installer.currentVersion("nmap"))
  }

  fun testHealthCheckFailureRollsBack() {
    val root = tempDir("health")
    val installer = ComponentInstaller(root)
    assertTrue(installer.activate("daemon", "1.0.0",
            staging(root, "ok"), null))

    val activated = installer.activate("daemon", "2.0.0",
            staging(root, "roto"),
            object : ComponentInstaller.HealthCheck {
              override fun check(id: String?, version: String?, dir: File?): Boolean {
                return false // handshake falló
              }
            })
    assertFalse(activated)
    assertEquals("1.0.0", installer.currentVersion("daemon"))
  }

  fun testSha256Verify() {
    val root = tempDir("sha")
    val file = File(root, "paquete.tar.xz")
    val out = FileOutputStream(file)
    out.write("contenido".toByteArray(charset("UTF-8")))
    out.close()
    val sha = ComponentInstaller.sha256Hex(file)
    assertEquals(64, sha.length)
    assertTrue(ComponentInstaller.verifySha256(file, sha))
    assertFalse(ComponentInstaller.verifySha256(file, SHA))
  }

  fun testHandlerConfig() {
    val config = HandlerConfig.parse(
            "handler_abi=2\n"
                    + "tool=nmap\n"
                    + "tool_version=>=7.90,<8.0\n"
                    + "pattern.host=^Host: (\\S+)\n"
                    + "pattern.port=^(\\d+)/(tcp|udp)\\s+open\n")
    assertNotNull(config)
    assertTrue(config!!.supportsToolVersion("7.95"))
    assertFalse(config!!.supportsToolVersion("8.1"))
    assertTrue(config!!.patterns.get("host")!!
            .matcher("Host: 192.168.1.1").find())

    // ABI no soportada o patrón roto: rechazado.
    assertNull(HandlerConfig.parse(
            "handler_abi=99\ntool=nmap\npattern.host=^Host:\n"))
    assertNull(HandlerConfig.parse(
            "handler_abi=2\ntool=nmap\npattern.host=([roto\n"))
  }

  fun testDeviceAndApkIncompatibility() {
    val body = "handler-nmap.version=2.0.0\n"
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
            + "core.requires.apk=>=3.0.0\n"
    val manifest = ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\n" + body)
    assertNotNull(manifest)

    val current: Map<String, String> = HashMap<String, String>()
    current.put("apk", "2.0.0")
    current.put("core", "1.0.0")
    current.put("nmap", "7.90")
    current.put("handler-nmap", "1.0.0")
    val enabled: Set<String> = HashSet<String>(ComponentRegistry.ids())

    val decisions: List<CompatibilityChecker.Decision> =
            CompatibilityChecker.evaluate(current, manifest, enabled,
                    CompatibilityChecker.DeviceProfile(
                            "arm64-v8a", 34, "2.0.0"))
    for (decision in decisions) {
      assertEquals(decision.componentId,
              CompatibilityChecker.Status.INCOMPATIBLE_NEWER,
              decision.status)
      assertNotNull(decision.reason)
    }
    // El core exige APK nueva y se dice así.
    var mentionsApk = false
    for (decision in decisions)
      if (decision.reason!!.contains("requiere APK nueva"))
        mentionsApk = true
    assertTrue(mentionsApk)
  }
}
