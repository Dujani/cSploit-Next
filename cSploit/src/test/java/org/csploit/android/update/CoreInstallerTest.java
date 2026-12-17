package org.csploit.android.update;

import junit.framework.TestCase;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/**
 * Núcleo completo por staging + overlay: sustituye archivos no
 * escribibles (de root/en uso) por rename, conserva el estado
 * de la app, retira restos del núcleo anterior y deja VERSION
 * verificada; si el paquete no declara la versión pedida, no
 * se instala nada y VERSION no cambia.
 */
public class CoreInstallerTest extends TestCase {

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
    FileInputStream in = new FileInputStream(file);
    try {
      int read = in.read(buffer);
      return new String(buffer, 0, Math.max(read, 0), "UTF-8");
    } finally {
      in.close();
    }
  }

  private File staging(File filesDir, String version,
                       boolean withStale) throws Exception {
    File staging = new File(filesDir,
            "components/core/.staging-" + version);
    write(new File(staging, "VERSION"), version + "\n");
    write(new File(staging, "cSploitd"), "daemon-" + version);
    new File(staging, "cSploitd").setExecutable(true, false);
    write(new File(staging, "handlers/raw.so"), "handler");
    write(new File(staging, "tools/nmap/nmap"), "nmap-" + version);
    write(new File(staging, "lib/libncursesw.a"), "lib");
    if (withStale)
      write(new File(staging, "tools/viejo/viejo"), "viejo");
    return staging;
  }

  public void testInstallOverOldCoreKeepsStateAndVersion()
          throws Exception {
    File filesDir = tempDir("core");
    // Núcleo 2.0 instalado, con un archivo no escribible como
    // los que crea root: truncarlo en sitio fallaría, el
    // rename del overlay lo sustituye.
    write(new File(filesDir, "VERSION"), "2.0\n");
    write(new File(filesDir, "cSploitd"), "daemon-2.0");
    File rootOwned = new File(filesDir, "tools/nmap/nmap");
    write(rootOwned, "nmap-2.0");
    rootOwned.setWritable(false, false);
    // Estado de la app que el núcleo no debe llevarse.
    write(new File(filesDir, "components/daemon/current"),
            "2.0\n");
    write(new File(filesDir, "updates/descarga.tmp"), "x");
    write(new File(filesDir, "secreto"), "secreto");

    CoreInstaller.Result result = CoreInstaller.install(
            filesDir, staging(filesDir, "2.0.1", true), "2.0.1");

    assertEquals("2.0.1", result.version);
    assertEquals("2.0.1\n", read(new File(filesDir, "VERSION")));
    assertEquals("daemon-2.0.1",
            read(new File(filesDir, "cSploitd")));
    assertTrue(new File(filesDir, "cSploitd").canExecute());
    assertEquals("nmap-2.0.1", read(rootOwned));
    assertEquals("2.0\n", read(new File(filesDir,
            "components/daemon/current")));
    assertTrue(new File(filesDir, "updates/descarga.tmp")
            .isFile());
    assertEquals("secreto", read(new File(filesDir, "secreto")));
    assertTrue(CoreInstaller.installedFilesManifest(filesDir)
            .isFile());
  }

  public void testStaleFilesRemovedOnNextCore()
          throws Exception {
    File filesDir = tempDir("core-stale");
    CoreInstaller.install(filesDir,
            staging(filesDir, "2.0.1", true), "2.0.1");
    assertTrue(new File(filesDir, "tools/viejo/viejo").isFile());
    CoreInstaller.Result result = CoreInstaller.install(
            filesDir, staging(filesDir, "2.0.2", false), "2.0.2");
    assertEquals(1, result.removedStale);
    assertFalse(new File(filesDir, "tools/viejo/viejo").exists());
    assertEquals("2.0.2\n", read(new File(filesDir, "VERSION")));
  }

  public void testVersionMismatchInstallsNothing()
          throws Exception {
    File filesDir = tempDir("core-mismatch");
    write(new File(filesDir, "VERSION"), "2.0\n");
    write(new File(filesDir, "cSploitd"), "daemon-2.0");
    try {
      CoreInstaller.install(filesDir,
              staging(filesDir, "2.0.1", false), "9.9.9");
      fail("debió rechazar el paquete");
    } catch (IOException expected) {
      assertTrue(expected.getMessage().contains("2.0.1"));
    }
    assertEquals("2.0\n", read(new File(filesDir, "VERSION")));
    assertEquals("daemon-2.0",
            read(new File(filesDir, "cSploitd")));
  }
}
