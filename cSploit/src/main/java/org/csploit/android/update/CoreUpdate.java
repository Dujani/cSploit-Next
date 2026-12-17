package org.csploit.android.update;

import android.content.Context;

import org.csploit.android.R;
import org.csploit.android.core.System;

/**
 * A core update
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
    executableOutputDir = outputDir = System.getCorePath();
    prompt = String.format(context.getString(R.string.new_core_found), version);
  }
}
