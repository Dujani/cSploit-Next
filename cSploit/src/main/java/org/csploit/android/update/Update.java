package org.csploit.android.update;

import android.content.Context;
import android.content.Intent;

import org.csploit.android.core.PrivateFiles;

import java.io.File;
import java.io.Serializable;

/**
 * just a simple struct to handle archives metadata
 */
public abstract class Update implements Serializable {
  public String
          url,
          name,
          path,
          version,
          outputDir,
          executableOutputDir,
          // Fase 2: SHA-256 esperado según el manifiesto firmado
          // (lo rellena UpdateService tras verificar la firma Ed25519).
          // MD5/SHA-1 retirados: no autentican nada.
          sha256,
          manifestUrl;
  public compressionAlgorithm
          compression;
  public archiveAlgorithm
          archiver;
  public boolean
          skipRoot,
          fixShebang,
          errorOccurred,
          wipeOnFail;
  public String
          prompt,
          // Notas de cambios reales (manifiesto firmado o release
          // de GitHub); null si la fuente no las trae.
          changelog;

  public Update() {
    reset();
  }

  public void reset() {
    synchronized (this) {
      url = name = sha256 = manifestUrl = version = path =
              outputDir = executableOutputDir = changelog = null;
      version = null;
      compression = null;
      archiver = null;
      wipeOnFail = fixShebang = errorOccurred = skipRoot = false;
    }
  }

  /**
   * Fase 2: ruta de descarga privada y aleatoria
   * (filesDir/updates/<aleatorio>-<nombre>). Nunca en almacenamiento
   * compartido ni con nombre predecible: nada pre-plantado por otra
   * app puede ser reutilizado como actualización.
   */
  protected static String privateDownloadPath(Context context, String name) {
    File dir = new File(context.getFilesDir(), "updates");
    String safeName = name.replaceAll("[^A-Za-z0-9._-]", "_");
    return new File(dir,
            PrivateFiles.randomHex(8) + "-" + safeName).getAbsolutePath();
  }

  /** URL del manifiesto firmado hermano del asset (<url>.manifest). */
  protected static String manifestUrlFor(String url) {
    return url != null ? url + ".manifest" : null;
  }

  public boolean haveIntent() {
    return false;
  }

  public Intent buildIntent() {
    return null;
  }

  public enum compressionAlgorithm {
    none,
    gzip,
    bzip,
    xz
  }

  public enum archiveAlgorithm {
    none,
    tar,
    zip
  }
}