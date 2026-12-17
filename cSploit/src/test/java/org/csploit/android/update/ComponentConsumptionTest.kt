package org.csploit.android.update

import junit.framework.TestCase

import java.io.File
import java.io.FileOutputStream
import java.util.HashMap
import java.util.HashSet

/**
 * Consumo real del componente activado (overlay con rollback
 * sobre filesDir, con la disposición de los paquetes del core),
 * versiones instaladas leídas de disco, historial persistente,
 * conjunto ruby/msf/gemas compatible y componentes aún no
 * consumibles marcados sin fingir.
 */
class ComponentConsumptionTest : TestCase() {

  companion object {
    private const val SHA =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

    private fun write(file: File, content: String) {
      val parent = file.parentFile
      if (parent != null)
        parent.mkdirs()
      val out = FileOutputStream(file)
      out.write(content.toByteArray(charset("UTF-8")))
      out.close()
    }

    private fun read(file: File): String {
      val buffer = ByteArray(file.length().toInt())
      val `in` = java.io.FileInputStream(file)
      try {
        val read = `in`.read(buffer)
        return String(buffer, 0, read, Charsets.UTF_8)
      } finally {
        `in`.close()
      }
    }

    private fun component(id: String, version: String,
                                  extra: String?): String {
      return id + ".version=" + version + "\n" +
              id + ".url=https://github.com/Dujani/android.native/releases/download/core-v2.0.1/" +
              id + "-" + version + ".tar.xz\n" +
              id + ".sha256=" + SHA + "\n" +
              id + ".size=1024\n" +
              (if (extra == null) "" else extra)
    }
  }

  private fun tempDir(name: String): File {
    val dir = File(System.getProperty("java.io.tmpdir"),
            "csploit-test-" + name + "-" + System.nanoTime())
    assertTrue(dir.mkdirs())
    return dir
  }

  fun testOverlayApplyAndRollbackToCore() {
    val filesDir = tempDir("overlay")
    // Core original: tools/nmap con binario y datos.
    write(File(filesDir, "tools/nmap/nmap"), "core-nmap")
    write(File(filesDir, "tools/nmap/nmap-services"), "core-data")
    // Paquete del componente activado: ya trae tools/nmap/, así
    // que el overlay va sobre filesDir y no anida tools/nmap.
    val versionDir = File(filesDir,
            "components/nmap/7.95")
    write(File(versionDir, "tools/nmap/nmap"), "new-nmap")
    write(File(versionDir, "tools/nmap/extra.txt"), "extra")
    write(File(versionDir, "VERSION"), "7.95\n")

    assertTrue(ComponentOverlay.apply(filesDir, "nmap", versionDir,
            "7.95"))
    // La ejecución lee el destino real: ya es la versión nueva y
    // los datos del core no tocados siguen ahí.
    assertEquals("new-nmap",
            read(File(filesDir, "tools/nmap/nmap")))
    assertEquals("core-data",
            read(File(filesDir, "tools/nmap/nmap-services")))
    assertEquals("7.95",
            ComponentOverlay.appliedVersion(filesDir, "nmap"))
    assertFalse(File(filesDir,
            "tools/nmap/tools/nmap/nmap").exists())

    // Rollback: fallback exacto al core, sin archivos añadidos.
    assertTrue(ComponentOverlay.rollback(filesDir, "nmap"))
    assertEquals("core-nmap",
            read(File(filesDir, "tools/nmap/nmap")))
    assertFalse(File(filesDir, "tools/nmap/extra.txt").exists())
    assertNull(ComponentOverlay.appliedVersion(filesDir, "nmap"))
  }

  fun testCorePiecesConsumableWithFilesDirLayout() {
    val filesDir = tempDir("overlay-daemon")
    // Core original en filesDir.
    write(File(filesDir, "cSploitd"), "core-daemon")
    write(File(filesDir, "handlers/nmap.so"), "core-handler")
    write(File(filesDir, "lib/libcSploitClient.so"),
            "core-client")
    write(File(filesDir, "lib/libssl.so"), "core-lib")
    write(File(filesDir, "tools/msf-gems/gems/a/a.rb"),
            "core-gem")

    // Paquetes tal como vienen del core: disposición filesDir.
    val daemonDir = File(filesDir, "components/daemon/2.0")
    write(File(daemonDir, "cSploitd"), "new-daemon")
    assertTrue(ComponentOverlay.apply(filesDir, "daemon",
            daemonDir, "2.0"))
    assertEquals("new-daemon",
            read(File(filesDir, "cSploitd")))
    assertEquals("2.0",
            ComponentOverlay.appliedVersion(filesDir, "daemon"))
    assertTrue(ComponentOverlay.rollback(filesDir, "daemon"))
    assertEquals("core-daemon",
            read(File(filesDir, "cSploitd")))

    val handlerDir = File(filesDir,
            "components/handler-nmap/2.0")
    write(File(handlerDir, "handlers/nmap.so"), "new-handler")
    assertTrue(ComponentOverlay.apply(filesDir, "handler-nmap",
            handlerDir, "2.0"))
    assertEquals("new-handler",
            read(File(filesDir, "handlers/nmap.so")))

    val clientDir = File(filesDir, "components/client/2.0")
    write(File(clientDir, "lib/libcSploitClient.so"),
            "new-client")
    assertTrue(ComponentOverlay.apply(filesDir, "client",
            clientDir, "2.0"))
    assertEquals("new-client", read(File(filesDir,
            "lib/libcSploitClient.so")))

    val librariesDir = File(filesDir,
            "components/libraries/1.0")
    write(File(librariesDir, "lib/libssl.so"), "new-lib")
    write(File(librariesDir, "include/ssl.h"), "header")
    assertTrue(ComponentOverlay.apply(filesDir, "libraries",
            librariesDir, "1.0"))
    assertEquals("new-lib",
            read(File(filesDir, "lib/libssl.so")))

    val gemsDir = File(filesDir,
            "components/msf-gems/6.5.14-ruby3.4.13")
    write(File(gemsDir, "tools/msf-gems/gems/a/a.rb"),
            "new-gem")
    assertTrue(ComponentOverlay.apply(filesDir, "msf-gems",
            gemsDir, "6.5.14-ruby3.4.13"))
    assertEquals("new-gem", read(File(filesDir,
            "tools/msf-gems/gems/a/a.rb")))

    val consumable = arrayOf("daemon", "client",
            "handler-nmap", "handler-blind", "handler-raw",
            "libraries", "ruby", "msf", "msf-gems",
            "msf-gems-pure", "nmap", "core")
    for (id in consumable) {
      assertTrue(id, ComponentRegistry.get(id)!!.consumable)
      if (!"core".equals(id))
        assertEquals(id, ".",
                ComponentRegistry.get(id)!!.overlayTarget)
    }
    // Lo retirado del registro no se aplica fingiendo.
    assertNull(ComponentRegistry.get("openssl"))
    assertNull(ComponentRegistry.get("data-cve"))
    val dataDir = File(filesDir, "components/data-cve/1.0")
    write(File(dataDir, "cve.txt"), "datos")
    assertFalse(ComponentOverlay.apply(filesDir, "data-cve",
            dataDir, "1.0"))
    assertFalse(File(filesDir, "cve.txt").exists())
    // Datos de nmap/ettercap (core-v2.0.1): overlay sobre la
    // carpeta real de cada herramienta, con la disposición de
    // los paquetes publicados (share/nmap y ettercap/).
    val nmapData = File(filesDir,
            "components/data-nmap/7.992")
    write(File(nmapData, "share/nmap/nmap-services"),
            "ssh 22/tcp")
    write(File(nmapData, "share/nmap/nmap-mac-prefixes"),
            "000C29 VMware")
    write(File(nmapData, "share/nmap/scripts/http-title.nse"),
            "script")
    assertTrue(ComponentOverlay.apply(filesDir, "data-nmap",
            nmapData, "7.992"))
    assertEquals("ssh 22/tcp", read(File(filesDir,
            "tools/nmap/share/nmap/nmap-services")))
    assertEquals("7.992", ComponentOverlay.appliedVersion(
            filesDir, "data-nmap"))
    val etterData = File(filesDir,
            "components/data-ettercap/0.8.5.2")
    write(File(etterData, "ettercap/etter.services"),
            "ssh 22/tcp")
    write(File(etterData, "ettercap/etter.finger.mac"),
            "mac")
    assertTrue(ComponentOverlay.apply(filesDir, "data-ettercap",
            etterData, "0.8.5.2"))
    assertEquals("ssh 22/tcp", read(File(filesDir,
            "tools/ettercap/share/ettercap/etter.services")))
  }

  fun testOverlayRejectsInstallerPaths() {
    val filesDir = tempDir("overlay-reserved")
    write(File(filesDir, "cSploitd"), "core-daemon")
    val versionDir = File(filesDir, "components/daemon/2.0")
    write(File(versionDir, "cSploitd"), "new-daemon")
    write(File(versionDir, "components/daemon/current"),
            "hack")
    // Con destino filesDir el paquete no puede pisar el estado
    // del instalador: se rechaza y se revierte lo aplicado.
    assertFalse(ComponentOverlay.apply(filesDir, "daemon",
            versionDir, "2.0"))
    assertEquals("core-daemon",
            read(File(filesDir, "cSploitd")))
  }

  fun testReapplyAfterCoreOverwrite() {
    val filesDir = tempDir("reapply")
    write(File(filesDir, "tools/hydra/hydra"), "core-hydra")
    val installer = ComponentInstaller(
            File(filesDir, "components"))
    val staging = File(filesDir, "staging")
    write(File(staging, "tools/hydra/hydra"), "new-hydra")
    assertTrue(installer.activate("hydra", "9.5", staging, null))
    assertTrue(ComponentOverlay.apply(filesDir, "hydra",
            installer.versionDir("hydra", "9.5"), "9.5"))

    // El core se actualiza y sobrescribe tools/hydra.
    write(File(filesDir, "tools/hydra/hydra"), "core2-hydra")
    File(filesDir,
            ComponentOverlay.markerName("hydra")).delete()

    assertEquals(1, ComponentOverlay.reapplyAll(filesDir))
    assertEquals("new-hydra",
            read(File(filesDir, "tools/hydra/hydra")))
    // Y el rollback devuelve el core nuevo, no el antiguo.
    assertTrue(ComponentOverlay.rollback(filesDir, "hydra"))
    assertEquals("core2-hydra",
            read(File(filesDir, "tools/hydra/hydra")))
  }

  fun testInstalledVersionsFromDisk() {
    val filesDir = tempDir("versions")
    write(File(filesDir, "VERSION"), "2.0.0\n")
    write(File(filesDir, "tools/nmap/VERSION"), "7.90\n")
    write(File(filesDir, "VERSIONS"),
            "daemon=2.0.0\nhandler-nmap 1.0.0\nlibraries=1.0\n" +
                    "no-existe=1.0\n")
    val rubyDir = File(filesDir, "ruby")
    // VERSION heredado viejo: no debe tapar el del core.
    write(File(rubyDir, "VERSION"), "3.0.0\n")
    write(File(filesDir, "tools/ruby/VERSION"), "3.4.1\n")
    write(File(filesDir,
            ComponentOverlay.markerName("msf-gems")),
            "6.5.14-ruby3.4.13\n")

    val versions: Map<String, String> = InstalledVersions.readAll(
            filesDir, rubyDir, File(filesDir, "msf"), "2.1.0")
    assertEquals("2.1.0", versions.get("apk"))
    assertEquals("2.0.0", versions.get("core"))
    assertEquals("3.4.1", versions.get("ruby"))
    assertEquals("6.5.14-ruby3.4.13", versions.get("msf-gems"))
    assertEquals("7.90", versions.get("nmap"))
    assertEquals("2.0.0", versions.get("daemon"))
    assertEquals("1.0.0", versions.get("handler-nmap"))
    assertEquals("1.0", versions.get("libraries"))
    // Sin dato en disco: ausente, «Desconocido» de verdad.
    assertFalse(versions.containsKey("msf"))
    assertFalse(versions.containsKey("hydra"))
  }

  fun testDaemonHandlersAndRuntimeSetCompatible() {
    // Daemon/handlers 2.0 y el conjunto ruby/msf/gemas con
    // requires circulares: compatibles en conjunto, no
    // «aún no lo consume la app».
    val body = component("daemon", "2.0", null) +
            component("client", "2.0",
                    "client.requires.daemon=>=2.0\n") +
            component("handler-nmap", "2.0",
                    "handler-nmap.handler_abi=2\n" +
                            "handler-nmap.requires.daemon=>=2.0\n") +
            component("libraries", "1.0", null) +
            component("ruby", "3.4.13", null) +
            component("msf", "6.5.14",
                    "msf.requires.ruby=>=3.4,<3.5\n" +
                            "msf.requires.msf-gems=6.5.14-ruby3.4.13\n" +
                            "msf.requires.msf-gems-pure=6.5.14-ruby3.4.13\n") +
            component("msf-gems", "6.5.14-ruby3.4.13",
                    "msf-gems.requires.ruby=3.4.13\n" +
                            "msf-gems.requires.msf=6.5.14\n") +
            component("msf-gems-pure", "6.5.14-ruby3.4.13",
                    "msf-gems-pure.requires.ruby=3.4.13\n" +
                            "msf-gems-pure.requires.msf=6.5.14\n") +
            component("nmap", "7.992",
                    "nmap.changelog=Mejora el escaneo\n") +
            component("data-nmap", "7.992",
                    "data-nmap.requires.nmap=>=7.0,<8.0\n") +
            component("data-ettercap", "0.8.5.2",
                    "data-ettercap.requires.ettercap=>=0.8,<0.9\n") +
            component("ettercap", "0.8.5.2", null)
    val manifest = ReleaseManifest.parseSigned(
            ReleaseManifest.HEADER + "\n" + body)
    assertNotNull(manifest)
    assertEquals("Mejora el escaneo",
            manifest!!.get("nmap")!!.changelog)

    // Instalación vieja: todo más nuevo que lo instalado.
    val current: MutableMap<String, String> = HashMap<String, String>()
    current.put("daemon", "1.0.0")
    current.put("handler-nmap", "1.0.0")
    current.put("ruby", "3.0.0")
    current.put("msf", "6.0.0")
    current.put("nmap", "7.90")
    val enabled: MutableSet<String> = HashSet<String>(
            ComponentRegistry.ids())
    val decisions: List<CompatibilityChecker.Decision> =
            CompatibilityChecker.evaluate(current, manifest,
                    enabled, CompatibilityChecker.DeviceProfile(
                            "arm64-v8a", 34, "2.0.0"))
    // Todo lo del manifiesto (incluidos datos con requires
    // satisfechos por el conjunto) es compatible e instalable.
    for (decision in decisions)
      assertEquals(decision.componentId + ": " +
                      decision.reason,
              CompatibilityChecker.Status.COMPATIBLE_UPDATE,
              decision.status)
  }

  fun testHistoryEncoding() {
    var stored: String? = null
    for (i in 0 until UpdateHistory.MAX_ENTRIES + 5)
      stored = UpdateHistory.appendEntry(stored,
              UpdateHistory.encodeEntry(1000L + i, "check",
                      "detalle | con\nsalto " + i))
    val lines = stored!!.split("\n")
    assertEquals(UpdateHistory.MAX_ENTRIES, lines.size)
    val last = UpdateHistory.decodeEntry(
            lines[lines.size - 1])
    assertNotNull(last)
    assertEquals("check", last!![1])
    assertFalse(last!![2].contains("|"))
    assertFalse(last!![2].contains("\n"))
    assertNull(UpdateHistory.decodeEntry("basura"))

    val changelogs: MutableMap<String, String> =
            HashMap<String, String>()
    changelogs.put("nmap", "línea 1\nlínea 2")
    val decoded: Map<String, String> = UpdateHistory.decodeChangelogs(
            UpdateHistory.encodeChangelogs(changelogs))
    assertEquals("línea 1\nlínea 2", decoded.get("nmap"))

    // Versiones disponibles del manifiesto: mismo formato
    // id\tversión, también para lo ya instalado/al día.
    val offered: MutableMap<String, String> = HashMap<String, String>()
    offered.put("nmap", "7.992")
    offered.put("ruby", "3.4.13")
    val offeredDecoded: Map<String, String> =
            UpdateHistory.decodeChangelogs(
                    UpdateHistory.encodeChangelogs(offered))
    assertEquals("7.992", offeredDecoded.get("nmap"))
    assertEquals("3.4.13", offeredDecoded.get("ruby"))
  }
}
