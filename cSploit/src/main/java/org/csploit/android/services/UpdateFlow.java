package org.csploit.android.services;

import android.content.Context;
import android.content.Intent;

import org.csploit.android.core.Logger;
import org.csploit.android.core.System;
import org.csploit.android.helpers.ThreadHelper;
import org.csploit.android.update.ComponentInstaller;
import org.csploit.android.update.ComponentOverlay;
import org.csploit.android.update.ComponentRegistry;
import org.csploit.android.update.ApkUpdate;
import org.csploit.android.update.ComponentUpdate;
import org.csploit.android.update.CoreUpdate;
import org.csploit.android.update.MsfUpdate;
import org.csploit.android.update.RubyUpdate;
import org.csploit.android.update.Update;
import org.csploit.android.update.UpdateHistory;

import java.io.File;
import java.io.IOException;

/**
 * Único camino de instalación de actualizaciones. Antes
 * MainFragment y la pantalla de Actualizaciones manejaban la
 * descarga/activación cada uno por su lado (diálogos duplicados,
 * activación solo si MainFragment seguía vivo, descarga sin parar
 * el RPC desde la pantalla). Ahora:
 *
 * <ul>
 *   <li>{@link #startDownload} es la única forma de arrancar
 *   {@link UpdateService} (para el RPC de MSF antes, registra en
 *   el historial persistente).</li>
 *   <li>{@link #activateComponent} lo llama UpdateService tras
 *   extraer y verificar la firma, antes de anunciar DONE: activa
 *   el puntero {@code current}, aplica el overlay sobre el
 *   destino real del core y comprueba salud; si algo falla,
 *   revierte overlay y puntero a la versión anterior (o al core
 *   original) y la instalación se reporta como error.</li>
 *   <li>MainFragment solo muestra diálogos (compatible/no
 *   compatible/auto-descarga) y la pantalla de Actualizaciones
 *   solo observa estado y pide la instalación por aquí.</li>
 * </ul>
 */
public final class UpdateFlow {

  private UpdateFlow() {
  }

  /** Id de registro de una actualización, o null si no aplica. */
  public static String componentIdOf(Update update) {
    if (update instanceof ComponentUpdate)
      return ((ComponentUpdate) update).componentId;
    if (update instanceof ApkUpdate)
      return "apk";
    if (update instanceof CoreUpdate)
      return "core";
    if (update instanceof RubyUpdate)
      return "ruby";
    if (update instanceof MsfUpdate)
      return "msf";
    return null;
  }

  /** Arranca la descarga/instalación por el único camino. */
  public static void startDownload(final Context context,
                                   Update update) {
    ThreadHelper.getSharedExecutor().execute(new Runnable() {
      @Override
      public void run() {
        Services.getMsfRpcdService().stop();
      }
    });
    String id = componentIdOf(update);
    UpdateHistory.record(System.getSettings(), "descarga",
            (id != null ? id : update.name) + " " + update.version);
    Intent intent = new Intent(context, UpdateService.class);
    intent.setAction(UpdateService.START);
    intent.putExtra(UpdateService.UPDATE, update);
    context.startService(intent);
  }

  /**
   * Activa un componente ya extraído en staging y lo hace
   * consumible de verdad (overlay sobre su destino en el core).
   *
   * @throws IOException si no es consumible, la activación falla
   *                     o la comprobación de salud no pasa (en
   *                     cuyo caso ya se revirtió todo)
   */
  public static void activateComponent(Context context,
                                       final ComponentUpdate update)
          throws IOException {
    final File filesDir = context.getFilesDir();
    ComponentRegistry.Info info =
            ComponentRegistry.get(update.componentId);
    if (info == null || !info.consumable
            || info.overlayTarget == null) {
      // No debería llegar aquí (el comprobador lo marca no
      // compatible), pero nunca se activa algo que la ejecución
      // no va a consumir.
      throw new IOException("componente no consumible: "
              + update.componentId);
    }
    final ComponentInstaller installer = new ComponentInstaller(
            new File(filesDir, "components"));
    final String previous =
            installer.currentVersion(update.componentId);
    boolean activated = installer.activate(update.componentId,
            update.version, new File(update.outputDir),
            new ComponentInstaller.HealthCheck() {
              @Override
              public boolean check(String id, String version,
                                   File dir) {
                // Salud = el overlay se aplica sobre el destino
                // real y queda marcado con esta versión. Si el
                // core estaba inicializado, debe seguir estándolo.
                boolean coreWasUp = System.isCoreInitialized();
                if (!ComponentOverlay.apply(filesDir, id, dir,
                        version))
                  return false;
                if (coreWasUp && !System.isCoreInitialized()) {
                  ComponentOverlay.rollback(filesDir, id);
                  return false;
                }
                return true;
              }
            });
    if (!activated) {
      // El instalador ya revirtió el puntero; restaurar el
      // overlay anterior (o el core original si no había).
      ComponentOverlay.rollback(filesDir, update.componentId);
      if (previous != null) {
        File previousDir = installer.versionDir(
                update.componentId, previous);
        if (previousDir.isDirectory())
          ComponentOverlay.apply(filesDir, update.componentId,
                  previousDir, previous);
      }
      UpdateHistory.record(System.getSettings(), "revertido",
              update.componentId + " " + update.version
                      + " (fallo de salud, se mantiene "
                      + (previous != null ? previous : "el core")
                      + ")");
      Logger.warning("Componente " + update.componentId + " "
              + update.version + " revertido por fallo de salud");
      throw new IOException("health check failed for "
              + update.componentId);
    }
    UpdateHistory.record(System.getSettings(), "activado",
            update.componentId + " " + update.version
                    + " aplicado en " + info.overlayTarget);
    writeCoreVersionFile(filesDir);
  }

  /**
   * Con el daemon aplicado por componentes, deja también
   * {@code filesDir/VERSION} (versión del daemon): es el archivo
   * que el camino heredado mira para saber si hay core, y la
   * release por componentes no trae un paquete "core" que lo
   * escriba. Sin daemon no se inventa ninguna versión.
   */
  static void writeCoreVersionFile(File filesDir) {
    try {
      if (!new File(filesDir, "cSploitd").isFile())
        return;
      String version = ComponentOverlay.appliedVersion(
              filesDir, "daemon");
      if (version == null)
        version = new ComponentInstaller(
                new File(filesDir, "components"))
                .currentVersion("daemon");
      if (version == null)
        return;
      File tmp = new File(filesDir, "VERSION.tmp");
      java.io.FileOutputStream out =
              new java.io.FileOutputStream(tmp);
      try {
        out.write((version + "\n").getBytes("UTF-8"));
      } finally {
        out.close();
      }
      File target = new File(filesDir, "VERSION");
      if (!tmp.renameTo(target)) {
        target.delete();
        tmp.renameTo(target);
      }
    } catch (IOException e) {
      Logger.warning("No se pudo escribir filesDir/VERSION: "
              + e.getMessage());
    }
  }
}
