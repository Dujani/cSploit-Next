package org.csploit.android.update

import android.content.Context
import org.csploit.android.R
import org.csploit.android.core.ExecChecker
import org.csploit.android.core.System

/**
 * A ruby update
 */
class RubyUpdate(
    context: Context,
    url: String?,
    version: String?
) : Update() {
    init {
        this.url = url
        this.version = version
        name = assetNameFor(url, "ruby.tar.xz")
        path = privateDownloadPath(context, name)
        manifestUrl = manifestUrlFor(url)
        archiver = archiveAlgorithm.tar
        compression = compressionAlgorithm.xz

        outputDir = System.getRubyPath()
        executableOutputDir = ExecChecker.ruby().getRoot()
        fixShebang = true
        wipeOnFail = true
        prompt = context.getString(R.string.new_ruby_found)
    }
}
