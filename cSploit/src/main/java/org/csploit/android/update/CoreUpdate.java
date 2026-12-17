package org.csploit.android.update;

import android.content.Context;

import org.csploit.android.R;

import java.io.File;

/**
 * El núcleo completo. Ya no se extrae directamente sobre
 * filesDir en uso (eso fallaba a mitad con archivos de root o
 * en ejecución y VERSION, penúltima entrada del tar, nunca se
 * actualizaba): se extrae a staging y
 * {@link CoreInstaller} lo aplica como overlay con
 * temporal+rename, dejando VERSION verificada al final.
 */
public class CoreUpdate extends Update {
  public CoreUpdate(Context context, String url, String version) {
    this.url = url;
    this.version = version;
    name = assetNameFor(url, "core.tar.xz");
    path = privateDownloadPath(context, name);
    manifestUrl = manifestUrlFor(url);
    archiver = Update.archiveAlgorithm.tar;
    compression = Update.compressionAlgorithm.xz;
    File staging = new File(context.getFilesDir(),
            "components/core/.staging-" + version);
    executableOutputDir = outputDir = staging.getAbsolutePath();
    prompt = String.format(context.getString(R.string.new_core_found), version);
  }
}
