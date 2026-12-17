package org.csploit.android.update;

import junit.framework.TestCase;

import java.io.File;
import java.io.FileOutputStream;
import java.util.Map;

/**
 * Regresiones de la release core-v2.0.0: el manifiesto firmado
 * por asset nombra el archivo real (hydra-9.9.tar.xz) y el core
 * se instala por componentes sin un paquete "core" que escriba
 * filesDir/VERSION.
 */
public class ComponentCoreDetectionTest extends TestCase {

  public void testAssetNameIsRealFileName() {
    assertEquals("hydra-9.9.tar.xz", Update.assetNameFor(
            "https://github.com/Dujani/android.native/releases/"
                    + "download/core-v2.0.0/hydra-9.9.tar.xz",
            "hydra.tar.xz"));
    assertEquals("msf-gems-pure-6.5.14-ruby3.4.13.tar.xz",
            Update.assetNameFor(
                    "https://example.invalid/x/"
                            + "msf-gems-pure-6.5.14-ruby3.4.13.tar.xz"
                            + "?token=1",
                    "msf-gems-pure.tar.xz"));
    assertEquals("hydra.tar.xz",
            Update.assetNameFor(null, "hydra.tar.xz"));
  }

  public void testCoreVersionFromDaemonComponent()
          throws Exception {
    File filesDir = new File(System.getProperty("java.io.tmpdir"),
            "csploit-test-core-" + System.nanoTime());
    assertTrue(filesDir.mkdirs());
    // Sin daemon no hay core aunque exista el marcador.
    write(new File(filesDir,
            ComponentOverlay.markerName("daemon")), "2.0\n");
    Map<String, String> versions = InstalledVersions.readAll(
            filesDir, null, null, "2.0.0");
    assertNull(versions.get("core"));
    // Con cSploitd aplicado por overlay sí: versión del daemon.
    write(new File(filesDir, "cSploitd"), "daemon");
    versions = InstalledVersions.readAll(
            filesDir, null, null, "2.0.0");
    assertEquals("2.0", versions.get("core"));
  }

  private static void write(File file, String text)
          throws Exception {
    FileOutputStream out = new FileOutputStream(file);
    try {
      out.write(text.getBytes("UTF-8"));
    } finally {
      out.close();
    }
  }
}
