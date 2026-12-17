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
          manifestUrl,
          // SHA-256/tamaño según el manifiesto de release firmado
          // ya verificado por UpdateChecker (null/0 si la fuente
          // no los trae, p. ej. el camino heredado de GitHub).
          // UpdateService los exige además del manifiesto por
          // asset (<url>.manifest), también firmado.
          expectedSha256;
  public long expectedSize;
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
              outputDir = executableOutputDir = changelog =
              expectedSha256 = null;
      expectedSize = 0;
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

  /**
   * Nombre real del asset según su URL (p. ej.
   * {@code hydra-9.9.tar.xz}). Es el {@code name=} que firma el
   * manifiesto por asset; usar un nombre inventado
   * ({@code hydra.tar.xz}) hacía que toda instalación de
   * componente fallara como "File is corrupted" por no coincidir
   * con el manifiesto firmado.
   */
  public static String assetNameFor(String url, String fallback) {
    if (url == null)
      return fallback;
    String clean = url;
    int query = clean.indexOf('?');
    if (query >= 0)
      clean = clean.substring(0, query);
    int slash = clean.lastIndexOf('/');
    String base = slash >= 0 ? clean.substring(slash + 1) : clean;
    return base.length() > 0 ? base : fallback;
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