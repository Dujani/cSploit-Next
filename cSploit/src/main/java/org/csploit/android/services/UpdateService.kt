/*
 * This file is part of the cSploit.
 *
 * Copyleft of Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.services

import org.csploit.android.BuildConfig

import android.app.IntentService
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.app.NotificationCompat

import org.apache.commons.compress.archivers.ArchiveEntry
import org.apache.commons.compress.archivers.ArchiveInputStream
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry
import org.apache.commons.compress.archivers.zip.ZipArchiveInputStream
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream
import org.apache.commons.compress.utils.CountingInputStream
import org.apache.commons.compress.utils.IOUtils
import org.csploit.android.MainActivity
import org.csploit.android.R
import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import org.csploit.android.core.InternalBroadcasts
import org.csploit.android.core.Logger
import org.csploit.android.core.Notifications
import org.csploit.android.net.GitHubParser
import org.csploit.android.update.ComponentUpdate
import org.csploit.android.update.CoreUpdate
import org.csploit.android.update.UpdateHistory
import org.csploit.android.update.MsfUpdate
import org.csploit.android.update.Update
import org.csploit.android.update.UpdateManifest
import org.csploit.android.update.Update.archiveAlgorithm
import org.csploit.android.core.System
import org.csploit.android.tools.Raw

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyException
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.util.Arrays
import java.util.concurrent.CancellationException

@Suppress("DEPRECATION")
open class UpdateService : IntentService("UpdateService") {

    /** Archivo de actualización rechazado por peligroso (Fase 1). */
    private class UnsafeArchiveException(message: String) :
        IOException(message)

    private var mRunning = false
    private var mCurrentTask: Update? = null
    private val mErrorOutput = StringBuffer()
    private var mErrorReceiver: Raw.RawReceiver? = null

    private var mNotificationManager: NotificationManager? = null
    private var mBuilder: NotificationCompat.Builder? = null
    private var mReceiver: BroadcastReceiver? = null

    init {
        // prepare error receiver
        mErrorReceiver = object : Raw.RawReceiver() {
            override fun onStart(command: String?) {
                mErrorOutput.delete(0, mErrorOutput.length)
                mErrorOutput.append("running: ")
                mErrorOutput.append(command)
                mErrorOutput.append("\n")
            }

            override fun onNewLine(line: String?) {
                mErrorOutput.append(line)
                mErrorOutput.append("\n")
            }

            override fun onStderr(line: String?) {
                mErrorOutput.append(line)
                mErrorOutput.append("\n")
            }

            override fun onEnd(exitCode: Int) {
                mErrorOutput.append("exitValue: ")
                mErrorOutput.append(exitCode)
            }
        }
    }

    /**
     * notify activities that some error occurred
     * @param message an error message
     */
    private fun sendError(message: Int) {
        sendError(message, null)
    }

    /**
     * Error con causa concreta en español: qué componente, por qué
     * falló y que se puede reintentar. Nada de un genérico
     * "File is corrupted" sin decir de qué archivo ni por qué.
     */
    private fun sendError(message: Int, detail: String?) {
        val task = mCurrentTask
        val component = if (task != null)
            UpdateFlow.componentIdOf(task) else null
        val text = detail ?: getString(message)
        if (task != null)
            UpdateHistory.record(
                System.getSettings(), "error",
                component + " " + task.version + ": " + text
            )
        val i = Intent(ERROR)
        i.putExtra(MESSAGE, message)
        i.putExtra(MESSAGE_TEXT, text)
        if (task != null)
            i.putExtra(UPDATE, task)
        // Fase 1: broadcast solo para esta app y solo para quien tenga el
        // permiso signature interno; nunca un broadcast implícito abierto.
        i.setPackage(packageName)
        sendBroadcast(i, INTERNAL_PERMISSION)
    }

    /** Nombre visible del componente en curso, para los errores. */
    private fun currentComponentLabel(): String {
        val task = mCurrentTask ?: return "actualización"
        val id = UpdateFlow.componentIdOf(task)
        return (id ?: task.name) + " " + task.version
    }

    private var mLastProgressSent = -1
    private var mLastPhaseSent: String? = null

    /** Progreso real 0-100 (descarga/comprobación/instalación). */
    private fun sendProgress(percentInput: Int, phase: String) {
        var percent = percentInput
        if (percent < 0)
            percent = 0
        if (percent > 100)
            percent = 100
        if (percent == mLastProgressSent &&
            phase == mLastPhaseSent
        )
            return
        mLastProgressSent = percent
        mLastPhaseSent = phase
        val i = Intent(PROGRESS)
        i.putExtra(PERCENT, percent)
        i.putExtra(PHASE, phase)
        val task = mCurrentTask
        if (task != null)
            i.putExtra(UPDATE, task)
        i.setPackage(packageName)
        sendBroadcast(i, INTERNAL_PERMISSION)
    }

    /**
     * notify activities that we finished our job
     */
    private fun sendDone() {
        val task = mCurrentTask
        if (task != null && task !is ComponentUpdate)
            UpdateHistory.record(
                System.getSettings(), "instalado",
                UpdateFlow.componentIdOf(task) + " " + task.version
            )
        val i = Intent(DONE)
        i.putExtra(UPDATE, task)
        i.setPackage(packageName)
        sendBroadcast(i, INTERNAL_PERMISSION)
    }

    /**
     * convert a byte array to it's hexadecimal string representation
     * @param digest the byte array to convert
     * @return the hexadecimal string that represent the given array
     */
    private fun digest2string(digest: ByteArray): String {
        val sb = StringBuilder()
        for (b in digest) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }

    // ------------------------------------------------------------------
    // Fase 1: validación de rutas y entradas de archivo (anti zip/tar-slip)
    // ------------------------------------------------------------------

    /**
     * Crea un enlace del tar ya validado: symlink tal cual (destino
     * relativo dentro de la instalación) y hardlink como copia del
     * archivo ya extraído dentro del destino.
     */
    @Throws(IOException::class)
    private fun extractLink(
        canonicalOutputDir: File, name: String,
        entry: TarArchiveEntry
    ) {
        var destination = resolveEntryDestination(
            canonicalOutputDir, name
        )
        val parent = destination.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs())
            throw IOException(
                "no se pudo crear el directorio '" + parent + "'"
            )
        destination = resolveEntryDestination(canonicalOutputDir, name)
        if (destination.isDirectory)
            throw UnsafeArchiveException(
                "enlace sobre un directorio existente: '" + name + "'"
            )
        if (destination.exists() && !destination.delete())
            throw IOException(
                "no se pudo sustituir '" + name + "'"
            )
        val target = entry.linkName
        if (entry.isSymbolicLink) {
            try {
                android.system.Os.symlink(
                    target,
                    destination.absolutePath
                )
            } catch (e: Exception) {
                throw IOException(
                    "no se pudo crear el enlace '" +
                            name + "' -> '" + target + "': " +
                            e.message
                )
            }
            return
        }
        // Hardlink: copiar el contenido del destino ya extraído.
        var sourceName = target.replaceFirst(Regex("^\\./"), "")
        val task = mCurrentTask!!
        if (task.skipRoot && sourceName.contains("/"))
            sourceName = sourceName.substring(
                sourceName.indexOf('/') + 1
            )
        validateEntryName(sourceName)
        val source = resolveEntryDestination(
            canonicalOutputDir, sourceName
        )
        if (!source.isFile)
            throw UnsafeArchiveException(
                "enlace duro a un archivo aún no extraído: '" +
                        name + "' -> '" + target + "'"
            )
        val input = FileInputStream(source)
        try {
            val out = FileOutputStream(destination)
            try {
                val buffer = ByteArray(8192)
                var read: Int
                while (input.read(buffer).also { read = it } != -1)
                    out.write(buffer, 0, read)
            } finally {
                out.close()
            }
        } finally {
            input.close()
        }
        if (source.canExecute())
            destination.setExecutable(true, false)
    }

    /**
     * Fase 2: Update.path es una ruta privada aleatoria bajo
     * filesDir/updates (ver Update.privateDownloadPath). Se exige que la
     * ruta canonicalizada quede bajo filesDir/cacheDir propios; el
     * almacenamiento compartido ya no es raíz válida, para que nada
     * pre-plantado por otra app pueda colarse como actualización.
     */
    @Throws(IOException::class)
    private fun isAllowedLocalPath(file: File): Boolean {
        val canonicalPath = file.canonicalPath
        val roots = arrayOf(
            filesDir?.absolutePath,
            cacheDir?.absolutePath
        )
        for (root in roots) {
            if (root.isNullOrEmpty())
                continue
            val canonicalRoot = File(root).canonicalPath
            val prefix = if (canonicalRoot.endsWith(File.separator))
                canonicalRoot else canonicalRoot + File.separator
            if (canonicalPath.startsWith(prefix))
                return true
        }
        return false
    }

    /**
     * open a compressed InputStream
     * @param in the InputStream to decompress
     * @return the InputStream to read from
     * @throws IOException if an I/O error occurs
     */
    @Throws(IOException::class)
    private fun openCompressedStream(input: InputStream): InputStream {
        val task = mCurrentTask!!
        if (task.compression == null)
            return input
        return when (task.compression) {
            Update.compressionAlgorithm.gzip ->
                GzipCompressorInputStream(input)
            Update.compressionAlgorithm.bzip ->
                BZip2CompressorInputStream(input)
            Update.compressionAlgorithm.xz ->
                XZCompressorInputStream(input)
            else -> input
        }
    }

    /**
     * open an Archive InputStream
     * @param in the InputStream to the archive
     * @return the ArchiveInputStream to read from
     * @throws IOException if an I/O error occurs
     * @throws IllegalStateException if no archive method has been choose
     */
    @Throws(IOException::class, IllegalStateException::class)
    private fun openArchiveStream(
        input: InputStream
    ): ArchiveInputStream<*> {
        return when (mCurrentTask!!.archiver) {
            archiveAlgorithm.tar ->
                TarArchiveInputStream(
                    BufferedInputStream(openCompressedStream(input))
                )
            archiveAlgorithm.zip ->
                ZipArchiveInputStream(
                    BufferedInputStream(openCompressedStream(input))
                )
            else ->
                throw IllegalStateException(
                    "trying to open an archive, but no archive algorithm selected."
                )
        }
    }

    /**
     * Limpia el directorio destino antes de extraer. Solo si es
     * un directorio dedicado dentro de filesDir (staging de
     * componente/núcleo, ruby, msf): nunca filesDir entero ni un
     * ancestro de la descarga. Antes, con el núcleo extrayendo
     * sobre filesDir, esto era un rm -rf de todo filesDir vía
     * daemon (o un borrado parcial si el daemon estaba apagado),
     * que se llevaba por delante estado de la app y dejaba la
     * extracción a medias. Sin raw/root: borrado Java de mejor
     * esfuerzo, archivo a archivo.
     */
    private fun wipe() {
        val task = mCurrentTask
        if (task == null || task.outputDir.isNullOrEmpty())
            return
        val outputFile = File(task.outputDir)
        if (!outputFile.exists())
            return
        try {
            val filesDir = this.filesDir.canonicalFile
            val target = outputFile.canonicalFile
            val filesPath = filesDir.path
            if (target.path == filesPath ||
                !target.path.startsWith(
                    filesPath + File.separator
                )
            ) {
                Logger.warning(
                    "wipe rechazado fuera de un directorio" +
                            " dedicado: " + target
                )
                return
            }
            if (task.path != null) {
                val download = File(task.path)
                    .canonicalPath
                if (download.startsWith(
                        target.path + File.separator
                    )
                ) {
                    Logger.warning(
                        "wipe rechazado: contiene la descarga"
                    )
                    return
                }
            }
        } catch (e: IOException) {
            System.errorLogging(e)
            return
        }
        deleteRecursivelyQuietly(outputFile)
    }

    /**
     * connect to the notification manager and create a notification builder.
     * it also setup the cancellation Intent for get notified when our notification got cancelled.
     */
    private fun setupNotification() {
        // get notification manager
        mNotificationManager = getSystemService(
            Context.NOTIFICATION_SERVICE
        ) as NotificationManager
        // get notification builder
        mBuilder = NotificationCompat.Builder(
            this, "csploit_updates_silent"
        )
        mBuilder!!.setOnlyAlertOnce(true).setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
        // create a broadcast receiver to get actions
        // performed on the notification by the user
        mReceiver = object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?, intent: Intent?
            ) {
                val action = intent?.action ?: return
                // user cancelled our notification
                if (action == NOTIFICATION_CANCELLED) {
                    mRunning = false
                }
            }
        }
        // register our receiver
        InternalBroadcasts.register(
            this, mReceiver, IntentFilter(NOTIFICATION_CANCELLED)
        )
        // set common notification actions
        val cancelIntent = Intent(NOTIFICATION_CANCELLED)
        cancelIntent.setPackage(packageName)
        mBuilder!!.setDeleteIntent(
            PendingIntent.getBroadcast(
                this, CANCEL_CODE, cancelIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or
                        PendingIntent.FLAG_IMMUTABLE
            )
        )
        mBuilder!!.setContentIntent(
            PendingIntent.getActivity(
                this, 0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or
                        PendingIntent.FLAG_IMMUTABLE
            )
        )
    }

    /**
     * if mContentIntent is null delete our notification,
     * else assign it to the notification onClick
     */
    private fun finishNotification() {
        val task = mCurrentTask!!
        val errorOccurred = task.errorOccurred
        val contentIntent = if (task.haveIntent())
            task.buildIntent() else null

        if (errorOccurred || contentIntent == null) {
            Logger.debug("deleting notifications")
            mNotificationManager?.cancel(NOTIFICATION_ID)
        } else {
            Logger.debug(
                "assign '" + contentIntent.toString() +
                        "' to notification"
            )
            val builder = mBuilder
            val manager = mNotificationManager
            if (builder != null && manager != null) {
                builder.setContentIntent(
                    PendingIntent.getActivity(
                        this, DOWNLOAD_COMPLETE_CODE, contentIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or
                                PendingIntent.FLAG_IMMUTABLE
                    )
                ).setChannelId("csploit_updates_silent")
                Notifications.post(
                    this, manager, NOTIFICATION_ID, builder.build()
                )
            }
        }
        val receiver = mReceiver
        if (receiver != null)
            unregisterReceiver(receiver)
        mReceiver = null
        mBuilder = null
        mNotificationManager = null
    }

    /**
     * wait that a shell terminate or user cancel the notification.
     * @param child the Child returned by [org.csploit.android.tools.Tool.async]
     * @param cancellationMessage the message of the CancellationException
     * @throws IOException when cannot execute shell
     * @throws CancellationException when user cancelled the notification
     */
    @Throws(
        IOException::class, CancellationException::class,
        InterruptedException::class
    )
    private fun execShell(
        child: Child, cancellationMessage: String
    ): Int {
        while (mRunning && child.running)
            Thread.sleep(10)
        if (!mRunning) {
            child.kill()
            throw CancellationException(cancellationMessage)
        }

        if ((child.exitValue != 0 || child.signal >= 0) &&
            mErrorOutput.isNotEmpty()
        )
            for (line in mErrorOutput.toString().split("\n"))
                if (line.isNotEmpty())
                    Logger.error(line)

        if (child.signal >= 0) {
            return 128 + child.signal
        }
        return child.exitValue
    }

    /**
     * check if an archive is valid by reading it.
     *
     * Fase 1: además de consumir el archivo entero, se valida cada entrada
     * (nombre sin absolutos ni "..", sin enlaces simbólicos/duros, límites
     * de número de entradas y de bytes descomprimidos contados al leer) para
     * no aceptar como bueno un archivo que la extracción rechazaría o que
     * sería peligroso extraer. Un archivo peligroso se rechaza con
     * IOException; uno corrupto, con KeyException como antes.
     *
     * @throws RuntimeException if trying to run this with no archive
     * @throws IOException if the archive contains unsafe entries or exceeds limits
     */
    @Throws(
        RuntimeException::class, KeyException::class,
        IOException::class
    )
    private fun verifyArchiveIntegrity() {
        Logger.info("verifying archive integrity")

        val task = mCurrentTask
        if (task == null || task.path == null)
            throw RuntimeException("no archive to test")

        val builder = mBuilder
        val manager = mNotificationManager
        if (builder != null && manager != null) {
            builder.setContentTitle(getString(R.string.checking))
                .setSmallIcon(R.drawable.ic_hex_updates)
                .setContentText("")
                .setContentInfo("")
                .setProgress(100, 0, true)
                .setChannelId("csploit_updates_silent")
            Notifications.post(
                this, manager, NOTIFICATION_ID, builder.build()
            )
        }

        val f = File(task.path)
        val counter: CountingInputStream = try {
            CountingInputStream(FileInputStream(f))
        } catch (e: FileNotFoundException) {
            throw RuntimeException(
                String.format(
                    "archive '%s' does not exists", task.path
                )
            )
        }

        var rootDirectory: String? = null
        try {
            val archive = openArchiveStream(counter)
            var entryCount = 0
            var extractedBytes = 0L
            val buffer = ByteArray(8192)
            val total = f.length()
            val extractedLimit = extractedLimitFor(total)
            var oldPercentage: Short = -1

            // consume and validate the whole archive, entry by entry
            var entry: ArchiveEntry? = null
            while (mRunning &&
                archive.nextEntry.also { entry = it } != null
            ) {
                val currentEntry = entry!!
                entryCount++
                if (entryCount > MAX_ARCHIVE_ENTRIES)
                    throw UnsafeArchiveException(
                        "archive has more than " +
                                MAX_ARCHIVE_ENTRIES + " entries"
                    )

                val name = currentEntry.name
                // "." / "./" es la entrada raíz habitual de tar: no es un destino.
                if (name != "." && name != "./") {
                    validateEntryName(name)

                    var relativeName =
                        name.replaceFirst(Regex("^\\./"), "")
                    if (task.skipRoot) {
                        if (rootDirectory == null) {
                            if (relativeName.contains("/")) {
                                rootDirectory = relativeName.substring(
                                    0, relativeName.indexOf('/')
                                )
                            } else if (currentEntry.isDirectory) {
                                rootDirectory = relativeName
                            } else {
                                throw UnsafeArchiveException(
                                    String.format(
                                        "archive '%s' contains files under it's root",
                                        task.path
                                    )
                                )
                            }
                        } else if (relativeName != rootDirectory &&
                            !relativeName.startsWith(
                                rootDirectory + "/"
                            )
                        ) {
                            throw UnsafeArchiveException(
                                "multiple directories found in the archive root"
                            )
                        }
                        if (relativeName.contains("/"))
                            relativeName = relativeName.substring(
                                relativeName.indexOf('/') + 1
                            )
                        else if (currentEntry.isDirectory)
                            relativeName = ""
                        // el nombre tras skipRoot también debe ser seguro por sí solo
                        if (relativeName.isNotEmpty())
                            validateEntryName(relativeName)
                    }
                    // Enlaces solo con destino relativo dentro del destino.
                    validateEntryType(currentEntry, relativeName)
                }

                if (currentEntry.size > extractedLimit - extractedBytes)
                    throw UnsafeArchiveException(
                        "archive decompressed size exceeds " +
                                extractedLimit + " bytes"
                    )

                // leer la entrada entera contando bytes reales, no el tamaño
                // declarado: un tamaño mentiroso no debe saltarse el límite.
                var read = -1
                while (mRunning &&
                    archive.read(buffer).also { read = it } != -1
                ) {
                    if (read == 0)
                        continue
                    extractedBytes += read
                    if (extractedBytes > extractedLimit)
                        throw UnsafeArchiveException(
                            "archive decompressed size exceeds " +
                                    extractedLimit + " bytes"
                        )
                    if (total > 0) {
                        val percentage = (
                                counter.bytesRead.toDouble() / total *
                                        100
                                ).toInt().toShort()
                        sendProgress(
                            percentage.toInt(), "Comprobando"
                        )
                        if (percentage != oldPercentage &&
                            builder != null && manager != null
                        ) {
                            builder.setProgress(
                                100, percentage.toInt(), false
                            )
                                .setContentInfo(percentage.toString() + "%")
                                .setChannelId("csploit_updates_silent")
                            Notifications.post(
                                this, manager, NOTIFICATION_ID,
                                builder.build()
                            )
                            oldPercentage = percentage
                        }
                    }
                }
            }
        } catch (e: UnsafeArchiveException) {
            // archivo peligroso: se rechaza tal cual, no como "corrupto"
            throw e
        } catch (e: IOException) {
            throw KeyException(
                "el archivo descargado está dañado o incompleto (" +
                        e.message + ")"
            )
        } finally {
            try {
                counter.close()
            } catch (ignore: IOException) {
            }
        }

        if (!mRunning)
            throw CancellationException(
                "archive integrity check cancelled"
            )

        if (task.skipRoot && rootDirectory == null)
            throw KeyException("el paquete descargado está vacío")
    }

    /**
     * Fase 2: nunca se reutiliza un archivo ya presente. Antes, sin
     * checksum, un archivo pre-plantado en almacenamiento compartido se
     * aceptaba como actualización; ahora cada actualización se descarga
     * de nuevo a una ruta privada aleatoria y se verifica contra el
     * manifiesto firmado (SHA-256). Si quedara un archivo en la ruta de
     * esta tarea, se borra sin leerlo.
     *
     * @return siempre false (hay que descargar)
     */
    @Throws(IOException::class)
    private fun haveLocalFile(): Boolean {
        val task = mCurrentTask!!
        if (task.path == null)
            return false
        val file = File(task.path)
        if (!isAllowedLocalPath(file))
            throw SecurityException(
                String.format(
                    "local update file outside private directories: '%s'",
                    task.path
                )
            )
        if ((file.exists() || isSymbolicLink(file)) && !file.delete())
            throw IOException(
                String.format(
                    "cannot delete stale local file '%s'", task.path
                )
            )
        return false
    }

    /**
     * Fase 2: descarga y verifica el manifiesto firmado Ed25519
     * (mCurrentTask.manifestUrl, https GitHub como la descarga) y
     * comprueba que nombre/versión coinciden con la actualización
     * pedida. Sin manifiesto válido no hay descarga ni instalación.
     */
    @Throws(IOException::class, KeyException::class)
    private fun fetchVerifiedManifest(): UpdateManifest {
        val task = mCurrentTask!!
        if (task.manifestUrl == null)
            throw KeyException("update without signed manifest URL")
        if (!UpdateManifest.isPublicKeyConfigured())
            throw KeyException(
                "update public key not configured (TODO-DUJANI): " +
                        "refusing unsigned updates"
            )

        var url: URL
        try {
            url = URL(task.manifestUrl)
        } catch (e: IOException) {
            throw IOException("invalid manifest URL")
        }
        if (!GitHubParser.isAllowedDownloadUrl(url))
            throw IOException(
                "manifest URL not allowed (host: " + url.host + ")"
            )

        var connection: HttpURLConnection? = null
        var reader: InputStream? = null
        try {
            var responseCode = -1
            var redirect = 0
            while (true) {
                connection =
                    url.openConnection() as HttpURLConnection
                connection.instanceFollowRedirects = false
                connection.connectTimeout = CONNECT_TIMEOUT_MS
                connection.readTimeout = READ_TIMEOUT_MS
                responseCode = connection.responseCode
                if (responseCode == 301 || responseCode == 302 ||
                    responseCode == 303 || responseCode == 307 ||
                    responseCode == 308
                ) {
                    if (redirect >= MAX_REDIRECTS)
                        throw IOException(
                            "too many redirects downloading manifest"
                        )
                    val location =
                        connection.getHeaderField("Location")
                    connection.disconnect()
                    connection = null
                    if (location.isNullOrEmpty())
                        throw IOException(
                            "redirect without Location downloading manifest"
                        )
                    val next = URL(url, location)
                    if (!GitHubParser.isAllowedDownloadUrl(next))
                        throw IOException(
                            "manifest redirect to not allowed URL (host: " +
                                    next.host + ")"
                        )
                    url = next
                    redirect++
                    continue
                }
                break
            }
            if (responseCode != 200)
                throw IOException(
                    "cannot download update manifest: responseCode: " +
                            responseCode
                )

            reader = connection!!.inputStream
            val content = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            var read: Int
            while (reader.read(buffer).also { read = it } != -1) {
                content.write(buffer, 0, read)
                if (content.size() > 8192)
                    throw IOException("update manifest too large")
            }

            val manifest =
                UpdateManifest.parseAndVerify(content.toByteArray())
                    ?: throw KeyException(
                        "la firma del manifiesto de '" +
                                task.name + "' no verifica"
                    )
            // El manifiesto firmado nombra el asset real
            // (hydra-9.9.tar.xz), no un nombre genérico: comparar
            // contra el nombre real de la URL. Antes se comparaba
            // contra "hydra.tar.xz" y TODA instalación de componente
            // caía aquí como "File is corrupted".
            val assetName = Update.assetNameFor(task.url, task.name)
            if (manifest.name != assetName &&
                manifest.name != task.name
            )
                throw KeyException(
                    "el manifiesto firmado es de '" + manifest.name +
                            "' y se esperaba '" + assetName + "'"
                )
            // Si el manifiesto de release firmado ya fijó hash/tamaño,
            // el manifiesto por asset debe coincidir con ellos; la
            // versión puede venir con sufijo de empaquetado
            // (6.5.14-ruby3.4.13) y no manda sobre el hash firmado.
            if (task.expectedSha256 != null &&
                !task.expectedSha256.equals(
                    manifest.sha256, ignoreCase = true
                )
            )
                throw KeyException(
                    "el SHA-256 firmado de '" + assetName +
                            "' no coincide con el manifiesto de " +
                            "la release"
                )
            if (task.expectedSize > 0 &&
                manifest.size != task.expectedSize
            )
                throw KeyException(
                    "el tamaño firmado de '" + assetName +
                            "' no coincide con el manifiesto de " +
                            "la release"
                )
            if (task.expectedSha256 == null &&
                task.version != null &&
                manifest.version != task.version
            )
                throw KeyException(
                    "la versión firmada de '" + assetName + "' es " +
                            manifest.version + " y se esperaba " +
                            task.version
                )

            task.sha256 = manifest.sha256
            Logger.info(
                "update manifest verified for '" + manifest.name +
                        "' version " + manifest.version
            )
            return manifest
        } finally {
            try {
                reader?.close()
                connection?.disconnect()
            } catch (e: IOException) {
                System.errorLogging(e)
            }
        }
    }

    /**
     * download mCurrentTask.url to mCurrentTask.path
     *
     * Fase 1: solo https y hosts GitHub permitidos (misma regla que
     * GitHubParser.isAllowedDownloadUrl) en la URL inicial y en cada
     * redirección, seguidas a mano con un máximo de 5; timeouts de
     * conexión/lectura; límite de 1 GiB contando bytes realmente
     * recibidos; el código de respuesta se comprueba antes de crear el
     * archivo destino. En los logs solo van host y nombre de archivo,
     * nunca la URL completa (puede llevar tokens de descarga firmados).
     *
     * @throws KeyException when the signed manifest or SHA-256 fails
     * @throws IOException when IOError occurs or the URL/redirect is not allowed
     * @throws NoSuchAlgorithmException when required digest algorithm is not available
     * @throws CancellationException when user cancelled the download via notification
     */
    @Throws(
        SecurityException::class, KeyException::class,
        IOException::class, NoSuchAlgorithmException::class,
        CancellationException::class
    )
    private fun downloadFile() {
        val task = mCurrentTask!!
        if (task.url == null || task.path == null)
            return

        var file: File? = null
        var writer: FileOutputStream? = null
        var reader: InputStream? = null
        var connection: HttpURLConnection? = null
        var exitForError = true
        // Fase 1: no borrar en el finally una ruta que no se validó como propia.
        var mayDeleteFile = false

        try {
            val builder = mBuilder!!
            builder.setContentTitle(
                getString(R.string.downloading_update)
            )
                .setContentText(getString(R.string.connecting))
                .setSmallIcon(R.drawable.ic_hex_download)
                .setProgress(100, 0, true)
                .setChannelId("csploit_updates_silent")
            Notifications.post(
                this, mNotificationManager, NOTIFICATION_ID,
                builder.build()
            )

            // Fase 2: primero el manifiesto firmado; sin firma válida ni
            // se descarga el archivo. El SHA-256 esperado sale de ahí.
            val manifest = fetchVerifiedManifest()
            val sha256 = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(4096)
            file = File(task.path)

            // Fase 2: el destino canonicalizado debe quedar bajo
            // filesDir/cacheDir privados, igual que en haveLocalFile().
            if (!isAllowedLocalPath(file)) {
                exitForError = false
                throw SecurityException(
                    String.format(
                        "download destination outside allowed directories: '%s'",
                        task.path
                    )
                )
            }
            mayDeleteFile = true

            var url: URL
            try {
                url = URL(task.url)
            } catch (e: IOException) {
                throw IOException("invalid download URL")
            }
            if (!GitHubParser.isAllowedDownloadUrl(url))
                throw IOException(
                    "download URL not allowed (host: " + url.host + ")"
                )

            // Seguir redirecciones a mano validando cada Location: el
            // seguimiento automático de HttpURLConnection aceptaría bajar a
            // http o saltar a cualquier host.
            var responseCode = -1
            var redirect = 0
            while (true) {
                connection =
                    url.openConnection() as HttpURLConnection
                connection.instanceFollowRedirects = false
                connection.connectTimeout = CONNECT_TIMEOUT_MS
                connection.readTimeout = READ_TIMEOUT_MS

                responseCode = connection.responseCode

                if (responseCode == 301 || responseCode == 302 ||
                    responseCode == 303 || responseCode == 307 ||
                    responseCode == 308
                ) {
                    if (redirect >= MAX_REDIRECTS)
                        throw IOException(
                            "too many redirects downloading '" +
                                    file.name + "' from " + url.host
                        )
                    val location =
                        connection.getHeaderField("Location")
                    connection.disconnect()
                    connection = null
                    if (location.isNullOrEmpty())
                        throw IOException(
                            "redirect without Location downloading '" +
                                    file.name + "' from " + url.host
                        )
                    val next = URL(url, location)
                    if (!GitHubParser.isAllowedDownloadUrl(next))
                        throw IOException(
                            "redirect to not allowed URL (host: " +
                                    next.host + ")"
                        )
                    url = next
                    redirect++
                    continue
                }
                break
            }

            // Comprobar la respuesta antes de abrir/crear el archivo destino.
            if (responseCode != 200)
                throw IOException(
                    String.format(
                        "cannot download '%s' from %s: responseCode: %d",
                        file.name, url.host, responseCode
                    )
                )

            val total = connection!!.contentLength.toLong()
            if (total > MAX_DOWNLOAD_BYTES)
                throw IOException(
                    "download of '" + file.name + "' exceeds " +
                            MAX_DOWNLOAD_BYTES + " bytes"
                )

            // Borrar cualquier archivo o enlace preexistente sin seguirlo:
            // File.delete() sobre un symlink borra el enlace, no el destino.
            if (file.exists() || isSymbolicLink(file)) {
                if (!file.delete())
                    throw IOException(
                        String.format(
                            "cannot delete existing file '%s'",
                            task.path
                        )
                    )
            }
            val parent = file.parentFile
            if (parent != null && !parent.exists() &&
                !parent.mkdirs()
            )
                throw IOException(
                    String.format(
                        "cannot create directory '%s'",
                        parent.absolutePath
                    )
                )
            if (!isAllowedLocalPath(file)) {
                exitForError = false
                throw SecurityException(
                    String.format(
                        "download destination outside allowed directories: '%s'",
                        task.path
                    )
                )
            }

            writer = FileOutputStream(file)
            reader = connection!!.inputStream

            var downloaded = 0L
            var previousPercentage: Short = -1

            builder.setContentText(file.name)
                .setChannelId("csploit_updates_silent")
            Notifications.post(
                this, mNotificationManager, NOTIFICATION_ID,
                builder.build()
            )

            Logger.info(
                String.format(
                    "downloading '%s' from %s to '%s'",
                    file.name, url.host, task.path
                )
            )

            var read = -1
            while (mRunning &&
                reader.read(buffer).also { read = it } != -1
            ) {
                downloaded += read
                if (downloaded > MAX_DOWNLOAD_BYTES)
                    throw IOException(
                        "download of '" + file.name + "' exceeds " +
                                MAX_DOWNLOAD_BYTES + " bytes"
                    )
                writer.write(buffer, 0, read)
                sha256.update(buffer, 0, read)

                if (total > 0) {
                    val percentage = (
                            downloaded.toDouble() / total * 100
                            ).toInt().toShort()

                    sendProgress(percentage.toInt(), "Descargando")
                    if (percentage != previousPercentage) {
                        builder.setProgress(
                            100, percentage.toInt(), false
                        )
                            .setContentInfo(percentage.toString() + "%")
                            .setChannelId("csploit_updates_silent")
                        Notifications.post(
                            this, mNotificationManager,
                            NOTIFICATION_ID, builder.build()
                        )
                        previousPercentage = percentage
                    }
                }
            }

            if (!mRunning)
                throw CancellationException("download cancelled")

            writer.flush()
            writer.close()
            writer = null

            Logger.info("download finished successfully")

            // Fase 2: tamaño y SHA-256 deben coincidir con el manifiesto
            // firmado; si no, el archivo se borra en el finally.
            if (downloaded != manifest.size)
                throw KeyException(
                    "el tamaño descargado no coincide con el manifiesto firmado"
                )
            if (manifest.sha256 != digest2string(sha256.digest()))
                throw KeyException(
                    "el SHA-256 descargado no coincide con el manifiesto firmado"
                )
            Logger.info(
                "SHA-256 ok against signed manifest: '" +
                        file.name + "'"
            )

            if (task.archiver != null) {
                verifyArchiveIntegrity()
            }

            exitForError = false
        } finally {
            val currentFile = file
            if (exitForError && mayDeleteFile && currentFile != null &&
                currentFile.exists() && !currentFile.delete()
            )
                Logger.error(
                    String.format(
                        "cannot delete file '%s'", task.path
                    )
                )
            try {
                writer?.close()
                reader?.close()
                connection?.disconnect()
            } catch (e: IOException) {
                System.errorLogging(e)
            }
        }
    }

    /**
     * extract an archive into a directory
     *
     * Fase 1 (anti zip/tar-slip): el directorio destino se canonicaliza y
     * cada entrada debe quedar dentro de él tras canonicalizarla; se
     * rechazan nombres absolutos y con ".." (también tras skipRoot),
     * enlaces simbólicos/duros del archivo y symlinks ya existentes en el
     * destino o en un padre por debajo de la salida. Límites: 20000
     * entradas y 2 GiB descomprimidos contando los bytes realmente
     * escritos; superarlos aborta con IOException. Se crean los
     * directorios padre que falten.
     *
     * @throws IOException if some I/O error occurs or the archive is unsafe
     * @throws CancellationException if task is cancelled by user
     * @throws InterruptedException when the the running thread get cancelled.
     */
    @Throws(
        RuntimeException::class, IOException::class,
        InterruptedException::class,
        ChildManager.ChildNotStartedException::class
    )
    private fun extract() {
        val task = mCurrentTask!!
        if (task.path == null || task.outputDir == null)
            return

        val builder = mBuilder!!
        builder.setContentTitle(getString(R.string.extracting))
            .setContentText("")
            .setContentInfo("")
            .setSmallIcon(R.drawable.ic_hex_updates)
            .setProgress(100, 0, false)
            .setChannelId("csploit_updates_silent")
        Notifications.post(
            this, mNotificationManager, NOTIFICATION_ID,
            builder.build()
        )

        Logger.info(
            String.format(
                "extracting '%s' to '%s'",
                task.path, task.outputDir
            )
        )

        var envPath: String? = null
        var archive: ArchiveInputStream<*>? = null
        var outputStream: OutputStream? = null
        var tmpEntryFile: File? = null

        try {
            // Sin daemon/root: env del core si existe, si no el del
            // sistema. Antes se pedía por raw al daemon y sin core
            // instalado la instalación de ruby moría con
            // "cannot start commands".
            if (task.fixShebang) {
                val coreEnv = File(filesDir, "tools/env")
                envPath = if (coreEnv.isFile)
                    coreEnv.absolutePath else "/system/bin/env"
            }

            // Fase 1: destino canonicalizado y sin ser él mismo un symlink.
            val canonicalOutputDir =
                canonicalOutputDirectory(task.outputDir)
            if (!canonicalOutputDir.exists()) {
                if (!canonicalOutputDir.mkdirs())
                    throw IOException(
                        String.format(
                            "Couldn't create directory '%s'.",
                            canonicalOutputDir.absolutePath
                        )
                    )
            } else if (!canonicalOutputDir.isDirectory) {
                throw IOException(
                    String.format(
                        "output path is not a directory: '%s'",
                        task.outputDir
                    )
                )
            }

            val inFile = File(task.path)
            val total = inFile.length()
            val extractedLimit = extractedLimitFor(total)
            val counter =
                CountingInputStream(FileInputStream(inFile))
            val archiveStream = openArchiveStream(counter)
            archive = archiveStream
            val isTar = task.archiver == archiveAlgorithm.tar
            var oldPercentage: Short = -1
            var entryCount = 0
            var extractedBytes = 0L

            var f = canonicalOutputDir
            val list = if (f.exists() && f.isDirectory)
                f.listFiles() else null
            if (list != null && list.size > 2)
                wipe()

            var entry: ArchiveEntry? = null
            while (mRunning &&
                archiveStream.nextEntry.also { entry = it } != null
            ) {
                val currentEntry = entry!!
                entryCount++
                if (entryCount > MAX_ARCHIVE_ENTRIES)
                    throw UnsafeArchiveException(
                        "el paquete tiene más de " +
                                MAX_ARCHIVE_ENTRIES + " entradas"
                    )

                val rawName = currentEntry.name
                // "." / "./" es la entrada raíz habitual de tar: no es un destino.
                if (rawName == "." || rawName == "./")
                    continue
                validateEntryName(rawName)

                var name = rawName.replaceFirst(Regex("^\\./"), "")
                if (name.isEmpty())
                    continue

                if (task.skipRoot) {
                    if (name.contains("/"))
                        name = name.substring(name.indexOf('/') + 1)
                    else if (currentEntry.isDirectory)
                        continue
                }
                if (name.isEmpty())
                    continue

                // el nombre tras skipRoot también debe ser seguro por sí solo
                validateEntryName(name)
                validateEntryType(currentEntry, name)

                // Un enlace anterior en el propio destino se sustituye,
                // nunca se sigue (los padres sí deben ser reales).
                deleteExistingLink(canonicalOutputDir, name)
                f = resolveEntryDestination(canonicalOutputDir, name)

                var isElf = false
                var isScript = false

                if (isTar && currentEntry is TarArchiveEntry &&
                    (currentEntry.isSymbolicLink ||
                            currentEntry.isLink)
                ) {
                    extractLink(
                        canonicalOutputDir, name, currentEntry
                    )
                    continue
                }

                if (currentEntry.isDirectory) {
                    if (f.exists()) {
                        if (!f.isDirectory)
                            throw UnsafeArchiveException(
                                String.format(
                                    "archive directory entry over existing file: '%s'",
                                    name
                                )
                            )
                    } else if (!f.mkdirs()) {
                        throw IOException(
                            String.format(
                                "Couldn't create directory '%s'.",
                                f.absolutePath
                            )
                        )
                    }
                    // revalidar tras crear: ningún componente puede ser un symlink
                    f = resolveEntryDestination(
                        canonicalOutputDir, name
                    )
                } else {
                    var buffer: ByteArray? = null
                    var writeMe: ByteArray? = null

                    if (currentEntry.size >
                        extractedLimit - extractedBytes
                    )
                        throw UnsafeArchiveException(
                            "archive decompressed size exceeds " +
                                    extractedLimit + " bytes"
                        )

                    // crear directorios padre que el archivo no traiga como entradas
                    val parent = f.parentFile
                    if (parent != null && !parent.exists() &&
                        !parent.mkdirs()
                    )
                        throw IOException(
                            String.format(
                                "Couldn't create directory '%s'.",
                                parent.absolutePath
                            )
                        )
                    // revalidar tras crear los padres y antes de abrir el destino
                    f = resolveEntryDestination(
                        canonicalOutputDir, name
                    )
                    if (f.isDirectory)
                        throw UnsafeArchiveException(
                            String.format(
                                "archive file entry over existing directory: '%s'",
                                name
                            )
                        )

                    // Temporal + rename al cerrar: nunca truncar en sitio
                    // un archivo de root o en ejecución (eso hacía fallar
                    // la extracción del núcleo a mitad); renombrar lo
                    // sustituye conservando el inode viejo para quien lo
                    // tenga abierto.
                    tmpEntryFile = File(
                        parent, f.name + ".tmp-" +
                                java.lang.System.nanoTime()
                    )
                    outputStream = FileOutputStream(tmpEntryFile)

                    // check il file is an ELF or a script
                    if ((!isTar || task.fixShebang) &&
                        currentEntry.size > 4
                    ) {
                        buffer = ByteArray(4)
                        writeMe = buffer

                        IOUtils.readFully(archiveStream, buffer)

                        if (buffer[0] == 0x7F.toByte() &&
                            buffer[1] == 0x45.toByte() &&
                            buffer[2] == 0x4C.toByte() &&
                            buffer[3] == 0x46.toByte()
                        ) {
                            isElf = true
                        } else if (buffer[0] == '#'.code.toByte() &&
                            buffer[1] == '!'.code.toByte()
                        ) {
                            isScript = true

                            val firstLine = ByteArrayOutputStream()
                            var newline = -1

                            // assume that '\n' is more far then 4 chars.
                            firstLine.write(buffer)
                            buffer = ByteArray(1024)
                            var count = 0

                            while (mRunning &&
                                archiveStream.read(buffer)
                                    .also { count = it } >= 0 &&
                                Arrays.binarySearch(
                                    buffer, 0, count,
                                    0x0A.toByte()
                                ).also { newline = it } < 0
                            ) {
                                firstLine.write(buffer, 0, count)
                                // Fase 1: la primera línea se carga en memoria; acotarla
                                // para que un script sin saltos de línea no la agote.
                                if (firstLine.size() > 1024 * 1024)
                                    throw UnsafeArchiveException(
                                        "script first line too long in entry: '" +
                                                name + "'"
                                    )
                            }

                            if (!mRunning) {
                                throw CancellationException(
                                    "cancelled while searching for newline."
                                )
                            } else if (count < 0) {
                                newline = 0
                                count = 0
                            } else if (newline < 0) {
                                newline = count
                            }

                            firstLine.write(buffer, 0, newline)
                            firstLine.close()

                            val newFirstLine = String(
                                firstLine.toByteArray()
                            ).replace("/usr/bin/env", envPath!!)
                                .toByteArray()

                            writeMe = ByteArray(
                                newFirstLine.size + (count - newline)
                            )

                            java.lang.System.arraycopy(
                                newFirstLine, 0, writeMe, 0,
                                newFirstLine.size
                            )
                            java.lang.System.arraycopy(
                                buffer, newline, writeMe,
                                newFirstLine.size, count - newline
                            )
                        }
                    }

                    if (writeMe != null) {
                        extractedBytes += writeMe.size
                        if (extractedBytes > extractedLimit)
                            throw UnsafeArchiveException(
                                "archive decompressed size exceeds " +
                                        extractedLimit + " bytes"
                            )
                        outputStream.write(writeMe)
                    }

                    // copia contando bytes realmente escritos, no el tamaño
                    // declarado por la entrada
                    val copyBuffer = ByteArray(8192)
                    var read = -1
                    while (mRunning &&
                        archiveStream.read(copyBuffer)
                            .also { read = it } != -1
                    ) {
                        if (read == 0)
                            continue
                        extractedBytes += read
                        if (extractedBytes > extractedLimit)
                            throw UnsafeArchiveException(
                                "archive decompressed size exceeds " +
                                        extractedLimit + " bytes"
                            )
                        outputStream.write(copyBuffer, 0, read)
                    }
                    if (!mRunning)
                        throw CancellationException(
                            "extraction cancelled."
                        )

                    outputStream.close()
                    outputStream = null
                    if (!tmpEntryFile.renameTo(f)) {
                        if ((f.exists() || isSymbolicLink(f)) &&
                            !f.delete()
                        )
                            throw IOException(
                                "no se pudo sustituir '" + name + "'"
                            )
                        if (!tmpEntryFile.renameTo(f))
                            throw IOException(
                                "no se pudo aplicar '" + name + "'"
                            )
                    }

                    if (total > 0) {
                        val percentage = (
                                counter.bytesRead.toDouble() / total *
                                        100
                                ).toInt().toShort()
                        sendProgress(
                            percentage.toInt(), "Instalando"
                        )
                        if (percentage != oldPercentage) {
                            builder.setProgress(
                                100, percentage.toInt(), false
                            )
                                .setContentInfo(
                                    percentage.toString() + "%"
                                )
                                .setChannelId(
                                    "csploit_updates_silent"
                                )
                            Notifications.post(
                                this, mNotificationManager,
                                NOTIFICATION_ID, builder.build()
                            )
                            oldPercentage = percentage
                        }
                    }
                }
                // Zip does not store file permissions.
                val r: Boolean
                val w: Boolean
                val x: Boolean
                if (isTar) {
                    val mode =
                        (currentEntry as TarArchiveEntry).mode

                    r = (mode and 0x100) > 0
                    w = (mode and 0x80) > 0
                    x = (mode and 0x40) > 0
                } else if (isElf || isScript) {
                    r = true
                    w = true
                    x = true
                } else {
                    continue
                }

                if (!f.setExecutable(x, true)) {
                    Logger.warning(
                        String.format(
                            "cannot set executable permission of '%s'",
                            name
                        )
                    )
                }

                if (!f.setWritable(w, true)) {
                    Logger.warning(
                        String.format(
                            "cannot set writable permission of '%s'",
                            name
                        )
                    )
                }

                if (!f.setReadable(r, true)) {
                    Logger.warning(
                        String.format(
                            "cannot set readable permission of '%s'",
                            name
                        )
                    )
                }
            }

            if (!mRunning)
                throw CancellationException("extraction cancelled.")

            Logger.info("extraction completed")

            if (!canonicalOutputDir.exists())
                canonicalOutputDir.mkdirs()
            // sin seguir un posible symlink preexistente llamado .nomedia
            f = resolveEntryDestination(
                canonicalOutputDir, ".nomedia"
            )
            if (!f.exists() && f.createNewFile())
                Logger.info(".nomedia created")

            builder.setContentInfo("")
                .setProgress(100, 100, true)
                .setChannelId("csploit_updates_silent")
            Notifications.post(
                this, mNotificationManager, NOTIFICATION_ID,
                builder.build()
            )
        } finally {
            archive?.close()
            outputStream?.close()
            tmpEntryFile?.delete()
        }
    }

    /**
     * install gems required by the MSF
     */
    @Throws(
        RuntimeException::class, IOException::class,
        InterruptedException::class,
        ChildManager.ChildNotStartedException::class,
        ChildManager.ChildDiedException::class
    )
    private fun installGems() {
        val msfPath = System.getMsfPath()

        val builder = mBuilder!!
        builder.setContentTitle(getString(R.string.installing_gems))
            .setContentText(getString(R.string.installing_bundle))
            .setContentInfo("")
            .setSmallIcon(R.drawable.ic_hex_download)
            .setProgress(100, 0, true)
            .setChannelId("csploit_updates_silent")
        Notifications.post(
            this, mNotificationManager, NOTIFICATION_ID,
            builder.build()
        )
        var bundleInstallTask: Child? = null

        try {
            // install bundle gem, required for install msf
            if (System.getTools().ruby.run("which bundle") != 0) {
                bundleInstallTask = System.getTools().ruby.async(
                    "gem install bundle", mErrorReceiver
                )
            }

            builder.setContentText(
                getString(R.string.installing_msf_gems)
            )
                .setChannelId("csploit_updates_silent")
            Notifications.post(
                this, mNotificationManager, NOTIFICATION_ID,
                builder.build()
            )

            // remove cache version file
            File(msfPath, "Gemfile.lock").delete()

            if (bundleInstallTask != null &&
                execShell(
                    bundleInstallTask,
                    "cancelled while install bundle"
                ) != 0
            )
                throw RuntimeException("cannot install bundle")

            bundleInstallTask = System.getTools().ruby.async(
                String.format(
                    "bundle install --verbose --local --gemfile '%s/Gemfile' --without development test",
                    msfPath
                ),
                mErrorReceiver
            )

            // install gem required by msf using bundle
            if (execShell(
                    bundleInstallTask,
                    "cancelled on bundle install"
                ) != 0
            )
                throw RuntimeException("cannot install msf gems")
        } finally {
            val task = bundleInstallTask
            if (task != null && task.running)
                task.kill(2)
        }
    }

    private fun clearGemsCache() {

        if (!System.getSettings().getBoolean("MSF_ENABLED", true))
            return

        try {
            System.getTools().raw.run(
                String.format(
                    "rm -rf '%s/lib/ruby/gems/1.9.1/cache/'",
                    System.getRubyPath()
                )
            )
        } catch (e: Exception) {
            System.errorLogging(e)
        }
    }

    private fun deleteTemporaryFiles() {
        val task = mCurrentTask!!
        if (task.outputDir == null || task.path.isNullOrEmpty())
            return
        if (!File(task.path).delete())
            Logger.error(
                String.format(
                    "cannot delete temporary file '%s'", task.path
                )
            )
    }

    @Throws(IOException::class)
    private fun createVersionFile() {
        val task = mCurrentTask!!
        if (task.outputDir == null)
            return

        if (task.version.isNullOrEmpty()) {
            Logger.warning("version string not found")
            return
        }

        var fos: FileOutputStream? = null
        try {
            // Fase 1: no seguir un posible symlink preexistente llamado VERSION
            val f = resolveEntryDestination(
                canonicalOutputDirectory(task.outputDir), "VERSION"
            )
            fos = FileOutputStream(f)
            fos.write(task.version!!.toByteArray())
        } catch (e: Exception) {
            System.errorLogging(e)
            throw IOException("cannot create VERSION file")
        } finally {
            if (fos != null) {
                try {
                    fos.close()
                } catch (e: Exception) {
                    // ignored
                }
            }
        }
    }

    /**
     * El núcleo se extrae a staging (863 MB descomprimidos en
     * core-2.0.1) y luego se aplica sobre el instalado: sin
     * espacio libre suficiente se dice antes de descargar,
     * con las cifras, en vez de fallar a mitad.
     */
    @Throws(IOException::class)
    private fun checkCoreInstallSpace() {
        val task = mCurrentTask!!
        val archiveBytes = if (task.expectedSize > 0)
            task.expectedSize
        else
            File(task.path).length()
        if (archiveBytes <= 0)
            return // sin tamaño firmado no se inventa una cifra
        // Descarga + descomprimido medido (3,65x el .tar.xz en
        // staging) + margen para temporales del overlay.
        val needed = archiveBytes * 5
        val available = android.os.StatFs(
            filesDir.absolutePath
        ).availableBytes
        if (available < needed)
            throw IOException(
                "espacio insuficiente para instalar" +
                        " el núcleo " + task.version + ": quedan " +
                        (available / (1024 * 1024)) +
                        " MB libres y hacen" +
                        " falta unos " + (needed / (1024 * 1024)) +
                        " MB (descarga + extracción en staging). Libera" +
                        " espacio y pulsa Reintentar."
            )
    }

    protected override fun onHandleIntent(intent: Intent?) {
        mCurrentTask = intent!!.getSerializableExtra(UPDATE) as Update?
        var exitForError = true

        val task = mCurrentTask
        if (task == null) {
            Logger.error("received null update")
            return
        }

        mRunning = true
        mLastProgressSent = -1
        mLastPhaseSent = null

        try {
            setupNotification()
            sendProgress(0, "Descargando")

            task.errorOccurred = true
            if (task.url == null)
                throw KeyException(
                    "update without download URL (local pre-planted files " +
                            "are not accepted)"
                )
            if (task is CoreUpdate)
                checkCoreInstallSpace()
            if (!haveLocalFile())
                downloadFile()

            if (task is CoreUpdate)
                System.shutdownCoreDaemon()

            extract()

            if (task is MsfUpdate)
                installGems()

            // Núcleo completo: overlay desde staging y VERSION
            // verificada antes de anunciar DONE. Si falla, el error
            // dice qué archivo y VERSION sigue en la anterior.
            if (task is CoreUpdate) {
                sendProgress(95, "Aplicando núcleo")
                UpdateFlow.activateCore(this, task)
            }

            deleteTemporaryFiles()
            // La VERSION del núcleo la escribe y verifica
            // CoreInstaller en filesDir; createVersionFile escribiría
            // en el staging, que se limpia al terminar.
            if (task !is CoreUpdate)
                createVersionFile()

            // Único camino de activación: el componente queda activo y
            // aplicado (overlay) antes de anunciar DONE; si la salud
            // falla, UpdateFlow revierte y esto salta como error.
            if (task is ComponentUpdate)
                UpdateFlow.activateComponent(this, task)

            task.errorOccurred = false
            exitForError = false

            sendProgress(100, "Instalado")
            sendDone()
        } catch (e: SecurityException) {
            sendError(
                R.string.bad_permissions,
                "No se pudo instalar " + currentComponentLabel() +
                        ": " + e.message +
                        ". Pulsa Reintentar para volver a " +
                        "descargarlo."
            )
            Logger.warning(e.javaClass.name + ": " + e.message)
        } catch (e: KeyException) {
            // Firma/hash/tamaño: causa exacta, no un genérico
            // "File is corrupted".
            sendError(
                R.string.checksum_failed,
                "No se instaló " + currentComponentLabel() +
                        " porque no pasó la verificación: " +
                        e.message +
                        ". Pulsa Reintentar para descargarlo " +
                        "de nuevo."
            )
            Logger.warning(e.javaClass.name + ": " + e.message)
        } catch (e: CancellationException) {
            sendError(
                R.string.update_cancelled,
                "Descarga de " + currentComponentLabel() +
                        " cancelada. Pulsa Actualizar cuando " +
                        "quieras reintentarlo."
            )
            Logger.warning(e.javaClass.name + ": " + e.message)
        } catch (e: UnsafeArchiveException) {
            sendError(
                R.string.error_occured,
                "No se instaló " + currentComponentLabel() +
                        " porque el paquete no es seguro o no " +
                        "cabe en los límites: " + e.message +
                        ". Pulsa Reintentar; si se repite, el " +
                        "paquete publicado hay que corregirlo."
            )
            System.errorLogging(e)
        } catch (e: NoSuchAlgorithmException) {
            onInstallError(e)
        } catch (e: RuntimeException) {
            onInstallError(e)
        } catch (e: ChildManager.ChildDiedException) {
            onInstallError(e)
        } catch (e: ChildManager.ChildNotStartedException) {
            onInstallError(e)
        } catch (e: InterruptedException) {
            onInstallError(e)
        } catch (e: IOException) {
            onInstallError(e)
        } finally {
            if (exitForError) {
                if (task is MsfUpdate)
                    clearGemsCache()
                if (task !is CoreUpdate)
                    wipe()
            }
            // El staging del núcleo (863 MB) no se queda ocupando
            // espacio ni tras instalar ni tras fallar: reintentar
            // vuelve a descargar y extraer.
            if (task is CoreUpdate && task.outputDir != null)
                deleteRecursivelyQuietly(File(task.outputDir))
            stopSelf()
            mRunning = false
        }
    }

    private fun onInstallError(e: Exception) {
        sendError(
            R.string.error_occured,
            "No se pudo descargar o instalar " +
                    currentComponentLabel() + ": " +
                    (e.message ?: e.javaClass.simpleName) +
                    ". Comprueba la conexión y pulsa " +
                    "Reintentar."
        )
        System.errorLogging(e)
    }

    override fun onDestroy() {
        finishNotification()
        super.onDestroy()
    }

    companion object {
        // Intent defines
        @JvmField
        val START: String = BuildConfig.APPLICATION_ID +
                ".UpdateService.action.START"

        @JvmField
        val ERROR: String = BuildConfig.APPLICATION_ID +
                ".UpdateService.action.ERROR"

        @JvmField
        val DONE: String = BuildConfig.APPLICATION_ID +
                ".UpdateService.action.DONE"

        const val UPDATE: String = "UpdateService.data.UPDATE"
        const val MESSAGE: String = "UpdateService.data.MESSAGE"

        /** Progreso real 0-100 para la pantalla de Actualizaciones. */
        @JvmField
        val PROGRESS: String = BuildConfig.APPLICATION_ID +
                ".UpdateService.action.PROGRESS"

        const val PERCENT: String = "UpdateService.data.PERCENT"
        const val PHASE: String = "UpdateService.data.PHASE"

        /** Causa concreta en español (componente + motivo + reintento). */
        const val MESSAGE_TEXT: String =
            "UpdateService.data.MESSAGE_TEXT"

        // notification defines
        private const val NOTIFICATION_ID = 1
        private const val DOWNLOAD_COMPLETE_CODE = 1
        private const val CANCEL_CODE = 2
        private val NOTIFICATION_CANCELLED: String =
            BuildConfig.APPLICATION_ID +
                    ".services.UpdateService.CANCELLED"

        // Fase 1: permiso signature para los broadcasts internos. Se usa el
        // literal a propósito: el helper/manifest que lo define puede venir de
        // otro frente y este código no debe depender de él.
        private val INTERNAL_PERMISSION: String =
            BuildConfig.APPLICATION_ID + ".permission.INTERNAL"

        // Fase 1: límites duros de descarga y extracción.
        private const val MAX_REDIRECTS = 5
        private const val CONNECT_TIMEOUT_MS = 15000
        private const val READ_TIMEOUT_MS = 60000
        private const val MAX_DOWNLOAD_BYTES =
            1024L * 1024L * 1024L        // 1 GiB
        // Entradas reales del core firmado core-v2.0.0 (contadas sobre
        // los assets publicados): msf 18.007, msf-gems-pure 18.166,
        // msf-gems 4.443, ruby 1.674, libraries 477. El límite anterior
        // (20.000) quedaba a un suspiro de rechazar msf/gemas en cuanto
        // crecieran; 60.000 da margen sin abrir la puerta a una bomba
        // de entradas, que además acotan los bytes descomprimidos y la
        // ratio de compresión de abajo.
        private const val MAX_ARCHIVE_ENTRIES = 60000
        private const val MAX_EXTRACTED_BYTES =
            2L * 1024L * 1024L * 1024L   // 2 GiB
        // Anti zip-bomb: lo descomprimido no puede pasar de 32 veces lo
        // descargado (el core real va de 2,9x en gemas puras a ~3,6x en
        // hydra), con un suelo para componentes pequeños.
        private const val MAX_COMPRESSION_RATIO = 32L
        private const val MIN_EXTRACTED_ALLOWANCE =
            256L * 1024L * 1024L

        /** Techo de bytes descomprimidos para un archivo dado. */
        private fun extractedLimitFor(compressedBytes: Long): Long {
            val byRatio = if (compressedBytes > 0)
                compressedBytes * MAX_COMPRESSION_RATIO else 0
            return Math.min(
                MAX_EXTRACTED_BYTES,
                Math.max(MIN_EXTRACTED_ALLOWANCE, byRatio)
            )
        }

        private fun isInsideDirectory(
            canonicalDir: String, canonicalPath: String
        ): Boolean {
            val prefix = if (canonicalDir.endsWith(File.separator))
                canonicalDir else canonicalDir + File.separator
            return canonicalPath == canonicalDir ||
                    canonicalPath.startsWith(prefix)
        }

        /**
         * Valida el nombre crudo de una entrada: rechaza nombres absolutos,
         * unidades tipo "C:", barras invertidas, caracteres de control y
         * cualquier segmento "..". Debe llamarse sobre el nombre original y
         * también sobre el nombre resultante tras aplicar skipRoot.
         */
        @Throws(UnsafeArchiveException::class)
        private fun validateEntryName(name: String?) {
            if (name.isNullOrEmpty())
                throw UnsafeArchiveException(
                    "archive entry with empty name"
                )
            if (name.startsWith("/") || name.startsWith("\\") ||
                (name.length >= 2 && name[1] == ':' &&
                        ((name[0] >= 'A' && name[0] <= 'Z') ||
                                (name[0] >= 'a' && name[0] <= 'z')))
            )
                throw UnsafeArchiveException(
                    "archive entry with absolute name: '" + name + "'"
                )
            for (i in name.indices) {
                val c = name[i]
                if (c.code < 0x20 || c.code == 0x7F || c == '\\')
                    throw UnsafeArchiveException(
                        "archive entry with illegal character in name: '" +
                                name + "'"
                    )
            }
            val segments = name.split("/")
            for (segment in segments) {
                if (segment == "..")
                    throw UnsafeArchiveException(
                        "archive entry escapes destination: '" +
                                name + "'"
                    )
            }
        }

        /**
         * Enlaces del tar: el core firmado los trae de verdad
         * (libraries: 11 symlinks, p. ej. `lib/terminfo ->
         * ../share/terminfo`, `include/mysql -> mariadb`), así
         * que rechazarlos todos hacía imposible instalar ese
         * componente. Se acepta un enlace solo si su destino es
         * relativo y, normalizado desde el directorio de la entrada
         * (symlink) o desde la raíz del archivo (hardlink), queda
         * dentro del destino de extracción. Absolutos o que escapen
         * se rechazan. En zip se sigue rechazando el symlink (ningún
         * componente firmado va en zip).
         *
         * @param relativeName nombre de la entrada ya sin raíz (skipRoot)
         */
        @Throws(UnsafeArchiveException::class)
        private fun validateEntryType(
            entry: ArchiveEntry,
            relativeName: String
        ) {
            if (entry is TarArchiveEntry) {
                if (entry.isSymbolicLink || entry.isLink) {
                    val target = entry.linkName
                    if (!isSafeLinkTarget(
                            relativeName, target, entry.isLink
                        )
                    )
                        throw UnsafeArchiveException(
                            "enlace inseguro en el paquete: '" +
                                    entry.name + "' -> '" + target +
                                    "' (solo se aceptan destinos relativos " +
                                    "dentro del directorio de instalación)"
                        )
                }
            } else if (entry is ZipArchiveEntry) {
                val unixMode = entry.unixMode
                if ((unixMode and 0xF000) == 0xA000)
                    throw UnsafeArchiveException(
                        "enlace simbólico no aceptado en zip: '" +
                                entry.name + "'"
                    )
            }
        }

        /** true si el destino del enlace queda dentro de la raíz. */
        @JvmStatic
        internal fun isSafeLinkTarget(
            relativeName: String?,
            target: String?, hardLink: Boolean
        ): Boolean {
            if (target.isNullOrEmpty() ||
                target.startsWith("/") || target.startsWith("\\") ||
                target.indexOf('\\') >= 0
            )
                return false
            for (i in target.indices) {
                val c = target[i]
                if (c.code < 0x20 || c.code == 0x7F)
                    return false
            }
            val stack = java.util.ArrayDeque<String>()
            if (!hardLink && relativeName != null) {
                // El symlink se resuelve desde su directorio padre.
                val parent = relativeName.split("/")
                for (i in 0 until parent.size - 1)
                    if (parent[i].isNotEmpty() && parent[i] != ".")
                        stack.addLast(parent[i])
            }
            for (segment in target.split("/")) {
                if (segment.isEmpty() || segment == ".")
                    continue
                if (segment == "..") {
                    if (stack.isEmpty())
                        return false
                    stack.removeLast()
                } else {
                    stack.addLast(segment)
                }
            }
            return stack.isNotEmpty()
        }

        /**
         * Resuelve el destino de una entrada dentro de [canonicalOutputDir]
         * (ya canonicalizado) y garantiza que:
         *  - el destino canonicalizado queda dentro del directorio de salida, y
         *  - ningún componente ya existente del destino (ni el propio archivo ni
         *    un directorio padre por debajo de la salida) es un enlace
         *    simbólico, aunque apunte dentro: no se siguen symlinks previos.
         *
         * La detección de symlink compara, componente a componente desde la
         * raíz canonicalizada, la ruta canonicalizada con la absoluta: si
         * difieren, ese componente es un enlace (también si está roto).
         * minSdk 14 impide usar java.nio.file.Files.isSymbolicLink (API 26).
         */
        @Throws(IOException::class)
        private fun resolveEntryDestination(
            canonicalOutputDir: File, relativeName: String
        ): File {
            var current = canonicalOutputDir
            val segments = relativeName.split("/")
            for (segment in segments) {
                if (segment.isEmpty() || segment == ".")
                    continue
                current = File(current, segment)
                if (current.canonicalPath != current.absolutePath)
                    throw UnsafeArchiveException(
                        "destination path contains a symbolic link: '" +
                                current.absolutePath + "'"
                    )
            }
            val destination = File(canonicalOutputDir, relativeName)
            if (!isInsideDirectory(
                    canonicalOutputDir.path,
                    destination.canonicalPath
                )
            )
                throw UnsafeArchiveException(
                    "archive entry escapes destination directory: '" +
                            relativeName + "'"
                )
            return destination
        }

        /**
         * Borra un symlink preexistente en el propio destino (p. ej. de
         * una versión anterior del componente) para sustituirlo sin
         * seguirlo jamás. Los directorios padre deben ser reales: si
         * alguno es un enlace, no se toca nada y la resolución
         * posterior rechazará la entrada.
         */
        @Throws(IOException::class)
        private fun deleteExistingLink(
            canonicalOutputDir: File,
            relativeName: String
        ) {
            val segments = relativeName.split("/")
            var current = canonicalOutputDir
            for (i in 0 until segments.size - 1) {
                if (segments[i].isEmpty() || segments[i] == ".")
                    continue
                current = File(current, segments[i])
                if (current.canonicalPath != current.absolutePath)
                    return
            }
            val destination = File(canonicalOutputDir, relativeName)
            if (isSymbolicLink(destination))
                destination.delete()
        }

        /**
         * Canonicaliza el directorio de salida y rechaza que el propio
         * directorio sea un enlace simbólico preexistente. Los ancestros por
         * encima de él sí pueden ser enlaces del sistema (p. ej. /data/data ->
         * /data/user/0 en Android antiguo): por eso se compara contra el padre
         * ya canonicalizado y no contra la ruta absoluta original.
         */
        @Throws(IOException::class)
        private fun canonicalOutputDirectory(
            outputDir: String?
        ): File {
            if (outputDir.isNullOrEmpty() ||
                outputDir.contains("/../") ||
                outputDir.endsWith("/..") ||
                outputDir == ".."
            )
                throw UnsafeArchiveException(
                    "invalid output directory: '" + outputDir + "'"
                )
            val absolute = File(outputDir).absoluteFile
            val parent = absolute.parentFile
            if (parent != null) {
                val expected = File(parent.canonicalFile, absolute.name)
                if (absolute.canonicalPath != expected.path)
                    throw UnsafeArchiveException(
                        "output directory is a symbolic link: '" +
                                outputDir + "'"
                    )
            }
            return absolute.canonicalFile
        }

        /**
         * true si el último componente de la ruta es un enlace simbólico
         * (también roto), comparando su ruta canonicalizada con la esperada
         * bajo el padre ya canonicalizado. Sin java.nio.file por minSdk 14.
         */
        @Throws(IOException::class)
        private fun isSymbolicLink(file: File): Boolean {
            val absolute = file.absoluteFile
            val parent = absolute.parentFile ?: return false
            val expected = File(parent.canonicalFile, absolute.name)
            return absolute.canonicalPath != expected.path
        }

        /** Borrado recursivo de mejor esfuerzo: sigue tras un fallo. */
        @JvmStatic
        internal fun deleteRecursivelyQuietly(file: File?) {
            if (file == null)
                return
            val children = file.listFiles()
            if (children != null)
                for (child in children)
                    deleteRecursivelyQuietly(child)
            if (!file.delete() && file.exists())
                Logger.warning("no se pudo borrar " + file)
        }
    }
}
