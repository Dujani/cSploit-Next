package org.csploit.android.update;

import android.content.Context;

import org.csploit.android.R;

import java.io.File;

/**
 * Actualización de un componente del registro (herramienta,
 * handler, librería, fuente de datos...). Se descarga verificada
 * por firma a un directorio staging; al terminar,
 * ComponentInstaller la activa atómicamente con rollback si la
 * comprobación de salud falla. Sin recompilar el APK.
 */
public class ComponentUpdate extends Update {
  public String componentId;

  public ComponentUpdate(Context context, String componentId,
                         String url, String version) {
    this.componentId = componentId;
    this.url = url;
    this.version = version;
    name = assetNameFor(url, componentId + ".tar.xz");
    path = privateDownloadPath(context, name);
    manifestUrl = manifestUrlFor(url);
    archiver = Update.archiveAlgorithm.tar;
    compression = Update.compressionAlgorithm.xz;
    File staging = new File(context.getFilesDir(),
            "components/" + componentId + "/.staging-" + version);
    executableOutputDir = outputDir = staging.getAbsolutePath();
    // Ruby/MSF/gemas traen scripts con shebang /usr/bin/env que
    // hay que reescribir al env real, como hacían Ruby/MsfUpdate.
    fixShebang = "ruby".equals(componentId)
            || "msf".equals(componentId)
            || "msf-gems".equals(componentId)
            || "msf-gems-pure".equals(componentId);
    ComponentRegistry.Info info = ComponentRegistry.get(componentId);
    prompt = String.format(context.getString(
            R.string.new_component_found),
            info != null
                    ? ComponentNames.displayName(context, info)
                    : componentId, version);
  }
}
