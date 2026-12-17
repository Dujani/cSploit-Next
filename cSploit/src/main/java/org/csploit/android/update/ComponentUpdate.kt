package org.csploit.android.update

import android.content.Context
import org.csploit.android.R
import java.io.File

/**
 * Actualización de un componente del registro (herramienta,
 * handler, librería, fuente de datos...). Se descarga verificada
 * por firma a un directorio staging; al terminar,
 * ComponentInstaller la activa atómicamente con rollback si la
 * comprobación de salud falla. Sin recompilar el APK.
 */
class ComponentUpdate(
    context: Context,
    componentId: String?,
    url: String?,
    version: String?
) : Update() {

    @JvmField var componentId: String? = null

    init {
        this.componentId = componentId
        this.url = url
        this.version = version
        name = assetNameFor(url, componentId + ".tar.xz")
        path = privateDownloadPath(context, name)
        manifestUrl = manifestUrlFor(url)
        archiver = archiveAlgorithm.tar
        compression = compressionAlgorithm.xz
        val staging = File(
            context.filesDir,
            "components/" + componentId + "/.staging-" + version
        )
        executableOutputDir = staging.absolutePath
        outputDir = executableOutputDir
        // Ruby/MSF/gemas traen scripts con shebang /usr/bin/env que
        // hay que reescribir al env real, como hacían Ruby/MsfUpdate.
        fixShebang = "ruby" == componentId
            || "msf" == componentId
            || "msf-gems" == componentId
            || "msf-gems-pure" == componentId
        val info = ComponentRegistry.get(componentId)
        prompt = java.lang.String.format(
            context.getString(R.string.new_component_found),
            if (info != null)
                ComponentNames.displayName(context, info)
            else
                componentId,
            version
        )
    }
}
