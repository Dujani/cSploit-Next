package org.csploit.android.update

import android.content.Context
import org.csploit.android.R
import java.io.File

/**
 * El núcleo completo. Ya no se extrae directamente sobre
 * filesDir en uso (eso fallaba a mitad con archivos de root o
 * en ejecución y VERSION, penúltima entrada del tar, nunca se
 * actualizaba): se extrae a staging y
 * [CoreInstaller] lo aplica como overlay con
 * temporal+rename, dejando VERSION verificada al final.
 */
class CoreUpdate(
    context: Context,
    url: String?,
    version: String?
) : Update() {
    init {
        this.url = url
        this.version = version
        name = assetNameFor(url, "core.tar.xz")
        path = privateDownloadPath(context, name)
        manifestUrl = manifestUrlFor(url)
        archiver = archiveAlgorithm.tar
        compression = compressionAlgorithm.xz
        val staging = File(
            context.filesDir,
            "components/core/.staging-" + version
        )
        executableOutputDir = staging.absolutePath
        outputDir = executableOutputDir
        prompt = java.lang.String.format(
            context.getString(R.string.new_core_found), version
        )
    }
}
