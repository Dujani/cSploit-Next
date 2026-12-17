package org.csploit.android.update;

import android.content.Context;

import org.csploit.android.R;
import org.csploit.android.core.*;
import org.csploit.android.core.System;

/**
 * A ruby update
 */
public class RubyUpdate extends Update {
  public RubyUpdate(Context context, String url, String version) {
    this.url = url;
    this.version = version;
    name = assetNameFor(url, "ruby.tar.xz");
    path = privateDownloadPath(context, name);
    manifestUrl = manifestUrlFor(url);
    archiver = Update.archiveAlgorithm.tar;
    compression = Update.compressionAlgorithm.xz;

    outputDir = System.getRubyPath();
    executableOutputDir = ExecChecker.ruby().getRoot();
    fixShebang = wipeOnFail = true;
    prompt = context.getString(R.string.new_ruby_found);
  }
}
