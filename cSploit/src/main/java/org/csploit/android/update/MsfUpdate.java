package org.csploit.android.update;

import android.content.Context;

import org.csploit.android.R;
import org.csploit.android.core.*;
import org.csploit.android.core.System;

/**
 * A MSF update
 */
public class MsfUpdate extends Update {
  public MsfUpdate(Context context, String url, String version) {
    this.url = url;
    this.version =  version;

    name = assetNameFor(url, "msf.tar.xz");
    path = privateDownloadPath(context, name);
    manifestUrl = manifestUrlFor(url);
    // MSF_MANIFEST_URL tenía interfaz sin efecto: si el usuario
    // puso una URL https, es el manifiesto firmado que se pedirá
    // (UpdateService sigue exigiendo host GitHub permitido y
    // firma Ed25519 válida; "NONE"/vacío = manifiesto hermano).
    String customManifest = System.getSettings()
            .getString("MSF_MANIFEST_URL", null);
    if (customManifest != null
            && customManifest.trim().startsWith("https://"))
      manifestUrl = customManifest.trim();
    outputDir = System.getMsfPath();
    executableOutputDir = ExecChecker.msf().getRoot();
    archiver = Update.archiveAlgorithm.tar;
    compression = Update.compressionAlgorithm.xz;
    fixShebang = wipeOnFail = true;
    prompt = context.getString(R.string.new_msf_found);
  }
}
