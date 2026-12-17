package org.csploit.android.services

import android.content.Context
import android.content.Intent

import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.update.ComponentInstaller
import org.csploit.android.update.ComponentOverlay
import org.csploit.android.update.ComponentRegistry
import org.csploit.android.update.CoreInstaller
import org.csploit.android.update.ApkUpdate
import org.csploit.android.update.ComponentUpdate
import org.csploit.android.update.CoreUpdate
import org.csploit.android.update.MsfUpdate
import org.csploit.android.update.RubyUpdate
import org.csploit.android.update.Update
import org.csploit.android.update.UpdateHistory

import java.io.File
import java.io.IOException

/**
 * Único camino de instalación de actualizaciones. Antes
 * MainFragment y la pantalla de Actualizaciones manejaban la
 * descarga/activación cada uno por su lado (diálogos duplicados,
 * activación solo si MainFragment seguía vivo, descarga sin parar
 * el RPC desde la pantalla). Ahora:
 *
 * - [startDownload] es la única forma de arrancar
 * [UpdateService] (para el RPC de MSF antes, registra en
 * el historial persistente).
 * - [activateComponent] lo llama UpdateService tras
 * extraer y verificar la firma, antes de anunciar DONE: activa
 * el puntero `current`, aplica el overlay sobre el
 * destino real del core y comprueba salud; si algo falla,
 * revierte overlay y puntero a la versión anterior (o al core
 * original) y la instalación se reporta como error.
 * - MainFragment solo muestra diálogos (compatible/no
 * compatible/auto-descarga) y la pantalla de Actualizaciones
 * solo observa estado y pide la instalación por aquí.
 */
class UpdateFlow private constructor() {

    companion object {

        /** Id de registro de una actualización, o null si no aplica. */
        @JvmStatic
        fun componentIdOf(update: Update?): String? {
            if (update is ComponentUpdate)
                return update.componentId
            if (update is ApkUpdate)
                return "apk"
            if (update is CoreUpdate)
                return "core"
            if (update is RubyUpdate)
                return "ruby"
            if (update is MsfUpdate)
                return "msf"
            return null
        }

        /** Arranca la descarga/instalación por el único camino. */
        @JvmStatic
        fun startDownload(context: Context, update: Update) {
            ThreadHelper.getSharedExecutor().execute {
                Services.getMsfRpcdService().stop()
            }
            val id = componentIdOf(update)
            UpdateHistory.record(
                System.getSettings(), "descarga",
                (id ?: update.name) + " " + update.version
            )
            val intent = Intent(context, UpdateService::class.java)
            intent.action = UpdateService.START
            intent.putExtra(UpdateService.UPDATE, update)
            context.startService(intent)
        }

        /**
         * Activa un componente ya extraído en staging y lo hace
         * consumible de verdad (overlay sobre su destino en el core).
         *
         * @throws IOException si no es consumible, la activación falla
         *                     o la comprobación de salud no pasa (en
         *                     cuyo caso ya se revirtió todo)
         */
        @JvmStatic
        @Throws(IOException::class)
        fun activateComponent(
            context: Context,
            update: ComponentUpdate
        ) {
            val filesDir = context.filesDir
            val info = ComponentRegistry.get(update.componentId)
            if (info == null || !info.consumable ||
                info.overlayTarget == null
            ) {
                // No debería llegar aquí (el comprobador lo marca no
                // compatible), pero nunca se activa algo que la ejecución
                // no va a consumir.
                throw IOException(
                    "componente no consumible: " + update.componentId
                )
            }
            val installer = ComponentInstaller(
                File(filesDir, "components")
            )
            val previous = installer.currentVersion(update.componentId)
            val activated = installer.activate(
                update.componentId,
                update.version, File(update.outputDir),
                object : ComponentInstaller.HealthCheck {
                    override fun check(
                        id: String?, version: String?,
                        dir: File?
                    ): Boolean {
                        // Salud = el overlay se aplica sobre el destino
                        // real y queda marcado con esta versión. Si el
                        // core estaba inicializado, debe seguir estándolo.
                        val coreWasUp = System.isCoreInitialized()
                        if (!ComponentOverlay.apply(
                                filesDir, id, dir, version
                            )
                        )
                            return false
                        if (coreWasUp && !System.isCoreInitialized()) {
                            ComponentOverlay.rollback(filesDir, id)
                            return false
                        }
                        return true
                    }
                }
            )
            if (!activated) {
                // El instalador ya revirtió el puntero; restaurar el
                // overlay anterior (o el core original si no había).
                ComponentOverlay.rollback(filesDir, update.componentId)
                if (previous != null) {
                    val previousDir = installer.versionDir(
                        update.componentId, previous
                    )
                    if (previousDir.isDirectory)
                        ComponentOverlay.apply(
                            filesDir, update.componentId,
                            previousDir, previous
                        )
                }
                UpdateHistory.record(
                    System.getSettings(), "revertido",
                    update.componentId + " " + update.version +
                            " (fallo de salud, se mantiene " +
                            (previous ?: "el core") + ")"
                )
                Logger.warning(
                    "Componente " + update.componentId + " " +
                            update.version +
                            " revertido por fallo de salud"
                )
                throw IOException(
                    "health check failed for " + update.componentId
                )
            }
            UpdateHistory.record(
                System.getSettings(), "activado",
                update.componentId + " " + update.version +
                        " aplicado en " + info.overlayTarget
            )
            writeCoreVersionFile(filesDir)
        }

        /**
         * Activa el núcleo completo ya extraído en staging: overlay
         * atómico archivo a archivo sobre filesDir y VERSION
         * verificada al final (CoreInstaller). Después se invalidan
         * los overlays de componentes (su backup era el núcleo
         * anterior) y se reaplican los activados sobre el núcleo
         * nuevo, para que marcador y contenido coincidan.
         *
         * @throws IOException con la causa concreta si el núcleo no
         *                     quedó instalado y verificado
         */
        @JvmStatic
        @Throws(IOException::class)
        fun activateCore(context: Context, update: CoreUpdate) {
            val filesDir = context.filesDir
            val result = CoreInstaller.install(
                filesDir, File(update.outputDir), update.version
            )
            for (info in ComponentRegistry.all()) {
                if (info.overlayTarget == null)
                    continue
                val target = if ("." == info.overlayTarget) filesDir
                else File(filesDir, info.overlayTarget)
                File(
                    target,
                    ComponentOverlay.markerName(info.id)
                ).delete()
                File(
                    filesDir, "components/" + info.id +
                            "/overlay-manifest.txt"
                ).delete()
                deleteRecursively(
                    File(
                        filesDir, "components/" + info.id +
                                "/.overlay-backup"
                    )
                )
            }
            val reapplied = ComponentOverlay.reapplyAll(filesDir)
            val installed = CoreInstaller.readFirstLine(
                File(filesDir, "VERSION")
            )
            if (update.version != installed)
                throw IOException(
                    "VERSION quedó en " + installed +
                            " tras reaplicar componentes sobre el núcleo " +
                            update.version + "; no se da por instalado"
                )
            UpdateHistory.record(
                System.getSettings(), "activado",
                "core " + update.version + " aplicado en filesDir (" +
                        result.applied + " archivos, " +
                        result.removedStale + " restos retirados, " +
                        reapplied + " componentes reaplicados)"
            )
            Logger.info(
                "Núcleo " + update.version + " instalado: " +
                        result.applied +
                        " archivos, VERSION verificada"
            )
        }

        private fun deleteRecursively(file: File?) {
            if (file == null || !file.exists())
                return
            val children = file.listFiles()
            if (children != null)
                for (child in children)
                    deleteRecursively(child)
            file.delete()
        }

        /**
         * Con el daemon aplicado por componentes, deja también
         * `filesDir/VERSION` (versión del daemon): es el archivo
         * que el camino heredado mira para saber si hay core, y la
         * release por componentes no trae un paquete "core" que lo
         * escriba. Sin daemon no se inventa ninguna versión.
         */
        @JvmStatic
        internal fun writeCoreVersionFile(filesDir: File) {
            try {
                if (!File(filesDir, "cSploitd").isFile)
                    return
                // Si ya hay VERSION (núcleo completo instalado, p. ej.
                // 2.0.1) no se tapa con la del daemon (2.0): hacerlo
                // dejaba el core como no actualizado y la actualización
                // se reofrecía en bucle aunque se hubiera instalado.
                if (File(filesDir, "VERSION").isFile)
                    return
                var version = ComponentOverlay.appliedVersion(
                    filesDir, "daemon"
                )
                if (version == null)
                    version = ComponentInstaller(
                        File(filesDir, "components")
                    ).currentVersion("daemon")
                if (version == null)
                    return
                val tmp = File(filesDir, "VERSION.tmp")
                val out = java.io.FileOutputStream(tmp)
                try {
                    out.write((version + "\n").toByteArray(charset("UTF-8")))
                } finally {
                    out.close()
                }
                val target = File(filesDir, "VERSION")
                if (!tmp.renameTo(target)) {
                    target.delete()
                    tmp.renameTo(target)
                }
            } catch (e: IOException) {
                Logger.warning(
                    "No se pudo escribir filesDir/VERSION: " +
                            e.message
                )
            }
        }
    }
}
