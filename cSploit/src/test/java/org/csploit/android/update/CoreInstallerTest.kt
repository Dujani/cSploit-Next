package org.csploit.android.update

import junit.framework.TestCase

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

/**
 * Núcleo completo por staging + overlay: sustituye archivos no
 * escribibles (de root/en uso) por rename, conserva el estado
 * de la app, retira restos del núcleo anterior y deja VERSION
 * verificada; si el paquete no declara la versión pedida, no
 * se instala nada y VERSION no cambia.
 */
class CoreInstallerTest : TestCase() {

  companion object {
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
      val `in` = FileInputStream(file)
      try {
        val read = `in`.read(buffer)
        return String(buffer, 0, Math.max(read, 0), Charsets.UTF_8)
      } finally {
        `in`.close()
      }
    }
  }

  private fun tempDir(name: String): File {
    val dir = File(System.getProperty("java.io.tmpdir"),
            "csploit-test-" + name + "-" + System.nanoTime())
    assertTrue(dir.mkdirs())
    return dir
  }

  private fun staging(filesDir: File, version: String,
                       withStale: Boolean): File {
    val staging = File(filesDir,
            "components/core/.staging-" + version)
    write(File(staging, "VERSION"), version + "\n")
    write(File(staging, "cSploitd"), "daemon-" + version)
    File(staging, "cSploitd").setExecutable(true, false)
    write(File(staging, "handlers/raw.so"), "handler")
    write(File(staging, "tools/nmap/nmap"), "nmap-" + version)
    write(File(staging, "lib/libncursesw.a"), "lib")
    if (withStale)
      write(File(staging, "tools/viejo/viejo"), "viejo")
    return staging
  }

  fun testInstallOverOldCoreKeepsStateAndVersion() {
    val filesDir = tempDir("core")
    // Núcleo 2.0 instalado, con un archivo no escribible como
    // los que crea root: truncarlo en sitio fallaría, el
    // rename del overlay lo sustituye.
    write(File(filesDir, "VERSION"), "2.0\n")
    write(File(filesDir, "cSploitd"), "daemon-2.0")
    val rootOwned = File(filesDir, "tools/nmap/nmap")
    write(rootOwned, "nmap-2.0")
    rootOwned.setWritable(false, false)
    // Estado de la app que el núcleo no debe llevarse.
    write(File(filesDir, "components/daemon/current"),
            "2.0\n")
    write(File(filesDir, "updates/descarga.tmp"), "x")
    write(File(filesDir, "secreto"), "secreto")

    val result = CoreInstaller.install(
            filesDir, staging(filesDir, "2.0.1", true), "2.0.1")

    assertEquals("2.0.1", result.version)
    assertEquals("2.0.1\n", read(File(filesDir, "VERSION")))
    assertEquals("daemon-2.0.1",
            read(File(filesDir, "cSploitd")))
    assertTrue(File(filesDir, "cSploitd").canExecute())
    assertEquals("nmap-2.0.1", read(rootOwned))
    assertEquals("2.0\n", read(File(filesDir,
            "components/daemon/current")))
    assertTrue(File(filesDir, "updates/descarga.tmp")
            .isFile)
    assertEquals("secreto", read(File(filesDir, "secreto")))
    assertTrue(CoreInstaller.installedFilesManifest(filesDir)
            .isFile)
  }

  fun testStaleFilesRemovedOnNextCore() {
    val filesDir = tempDir("core-stale")
    CoreInstaller.install(filesDir,
            staging(filesDir, "2.0.1", true), "2.0.1")
    assertTrue(File(filesDir, "tools/viejo/viejo").isFile)
    val result = CoreInstaller.install(
            filesDir, staging(filesDir, "2.0.2", false), "2.0.2")
    assertEquals(1, result.removedStale)
    assertFalse(File(filesDir, "tools/viejo/viejo").exists())
    assertEquals("2.0.2\n", read(File(filesDir, "VERSION")))
  }

  fun testVersionMismatchInstallsNothing() {
    val filesDir = tempDir("core-mismatch")
    write(File(filesDir, "VERSION"), "2.0\n")
    write(File(filesDir, "cSploitd"), "daemon-2.0")
    try {
      CoreInstaller.install(filesDir,
              staging(filesDir, "2.0.1", false), "9.9.9")
      fail("debió rechazar el paquete")
    } catch (expected: IOException) {
      assertTrue(expected.message!!.contains("2.0.1"))
    }
    assertEquals("2.0\n", read(File(filesDir, "VERSION")))
    assertEquals("daemon-2.0",
            read(File(filesDir, "cSploitd")))
  }
}
