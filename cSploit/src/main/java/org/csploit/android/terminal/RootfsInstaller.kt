package org.csploit.android.terminal

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.ArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.regex.Pattern
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream

/**
 * Descarga y extraccion real de rootfs ARM64 oficiales.
 *
 * Honestidad: se verifica el tamano contra el Content-Length del
 * servidor, se calcula el SHA-256 de lo descargado y se cuentan las
 * entradas que no se pueden crear sin root (nodos de dispositivo) o
 * que apuntan fuera del rootfs (se rechazan por seguridad). Nada de
 * esto finge que la distribucion corre: ejecutarla dentro necesita
 * proot (no incluido todavia en el APK) o root con chroot.
 */
object RootfsInstaller {

    fun interface Progress {
        fun onProgress(phase: String?, done: Long, total: Long)
    }

    /** Crea un enlace simbolico; en Android via Os.symlink. */
    fun interface SymlinkCreator {
        @Throws(Exception::class)
        fun create(target: String?, link: File?)
    }

    class Result {
        @JvmField
        var sourceUrl: String? = null

        @JvmField
        var downloadedBytes: Long = 0

        @JvmField
        var sha256: String? = null

        @JvmField
        var filesExtracted: Int = 0

        @JvmField
        var symlinksCreated: Int = 0

        @JvmField
        var skippedEntries: Int = 0
    }

    private const val BUFFER = 64 * 1024

    // ------------------------------------------------------------------
    // Resolucion de URL desde el listado oficial
    // ------------------------------------------------------------------

    /**
     * Elige el nombre de archivo mas nuevo de un listado HTML oficial
     * segun el patron dado (comparacion numerica por trozos). Null si
     * ninguno encaja.
     */
    @JvmStatic
    fun pickFromListing(listingHtml: String?, pattern: String?): String? {
        if (listingHtml == null || pattern == null)
            return null
        val matcher = Pattern.compile(pattern).matcher(listingHtml)
        var best: String? = null
        while (matcher.find()) {
            val candidate = matcher.group()
            // Evitar variantes rc/beta cuando hay estable con el
            // mismo patron base (p. ej. Alpine *_rc1).
            if (candidate.contains("_rc") || candidate.contains("-rc"))
                continue
            if (best == null || compareNames(candidate, best) > 0)
                best = candidate
        }
        return best
    }

    /** Comparacion por trozos numericos: 24.04.10 > 24.04.9. */
    // En Java era package-private; en Kotlin queda público.
    @JvmStatic
    fun compareNames(a: String?, b: String?): Int {
        val partsA = Pattern.compile("[^0-9]+").split(a!!)
        val partsB = Pattern.compile("[^0-9]+").split(b!!)
        val max = Math.max(partsA.size, partsB.size)
        for (i in 0 until max) {
            val numA = if (i < partsA.size && partsA[i].length > 0)
                parseLongSafe(partsA[i]) else 0
            val numB = if (i < partsB.size && partsB[i].length > 0)
                parseLongSafe(partsB[i]) else 0
            if (numA != numB)
                return if (numA > numB) 1 else -1
        }
        return a.compareTo(b)
    }

    private fun parseLongSafe(text: String?): Long {
        try {
            return java.lang.Long.parseLong(text)
        } catch (e: NumberFormatException) {
            return 0
        }
    }

    /** URL final a descargar para una distribucion y variante. */
    @JvmStatic
    @Throws(IOException::class)
    fun resolveUrl(
        distro: DistroCatalog.Distro?,
        variant: DistroCatalog.Variant?,
        cancelled: AtomicBoolean?
    ): String {
        val ultra = variant == DistroCatalog.Variant.ULTRA
        val direct = if (ultra && distro!!.ultraDirectUrl != null)
            distro.ultraDirectUrl else distro!!.directUrl
        if (direct != null)
            return direct
        val pattern = if (ultra && distro.ultraListingPattern != null)
            distro.ultraListingPattern else distro.listingPattern
        if (distro.listingUrl == null || pattern == null)
            throw IOException("Sin URL oficial para " + distro.name)
        val listing = fetchText(distro.listingUrl, cancelled)
        val fileName = pickFromListing(listing, pattern)
            ?: throw IOException(
                "El listado oficial de " + distro.name
                    + " ya no contiene un rootfs ARM64 que encaje; "
                    + "no se inventa otra URL."
            )
        return distro.listingUrl + fileName
    }

    @Throws(IOException::class)
    private fun fetchText(url: String?, cancelled: AtomicBoolean?): String {
        val connection = open(url)
        try {
            val `in`: InputStream = BufferedInputStream(
                connection.inputStream
            )
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(BUFFER)
            var read: Int
            while (`in`.read(buffer).also { read = it } != -1) {
                checkCancelled(cancelled)
                out.write(buffer, 0, read)
                if (out.size() > 4 * 1024 * 1024)
                    throw IOException("Listado demasiado grande")
            }
            `in`.close()
            return String(out.toByteArray(), Charsets.UTF_8)
        } finally {
            connection.disconnect()
        }
    }

    @Throws(IOException::class)
    private fun open(url: String?): HttpURLConnection {
        val connection =
            URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = 30000
        connection.readTimeout = 60000
        connection.instanceFollowRedirects = true
        connection.setRequestProperty(
            "User-Agent",
            "cSploit-Next Terminal (rootfs oficial)"
        )
        val code = connection.responseCode
        if (code < 200 || code >= 300)
            throw IOException("HTTP " + code + " al pedir " + url)
        return connection
    }

    // ------------------------------------------------------------------
    // Descarga con progreso y verificacion de tamano
    // ------------------------------------------------------------------

    @JvmStatic
    @Throws(Exception::class)
    fun download(
        url: String?, destination: File?,
        progress: Progress?,
        cancelled: AtomicBoolean?
    ): Result {
        val connection = open(url)
        val result = Result()
        result.sourceUrl = url
        try {
            val total = connection.contentLengthLong
            val digest = MessageDigest.getInstance("SHA-256")
            val `in`: InputStream = BufferedInputStream(
                connection.inputStream
            )
            val out: OutputStream = BufferedOutputStream(
                FileOutputStream(destination)
            )
            val buffer = ByteArray(BUFFER)
            var done: Long = 0
            var read: Int
            try {
                while (`in`.read(buffer).also { read = it } != -1) {
                    checkCancelled(cancelled)
                    out.write(buffer, 0, read)
                    digest.update(buffer, 0, read)
                    done += read
                    if (progress != null)
                        progress.onProgress("descarga", done, total)
                }
            } finally {
                out.close()
                `in`.close()
            }
            if (total > 0 && done != total)
                throw IOException(
                    "Descarga incompleta: " + done
                        + " de " + total + " bytes"
                )
            result.downloadedBytes = done
            result.sha256 = toHex(digest.digest())
            return result
        } finally {
            connection.disconnect()
        }
    }

    private fun toHex(bytes: ByteArray): String {
        val builder = StringBuilder()
        for (b in bytes)
            builder.append(String.format("%02x", b.toInt() and 0xff))
        return builder.toString()
    }

    @Throws(IOException::class)
    private fun checkCancelled(cancelled: AtomicBoolean?) {
        if (cancelled != null && cancelled.get())
            throw IOException("Cancelado por el usuario")
    }

    // ------------------------------------------------------------------
    // Extraccion tar.gz / tar.xz / OCI
    // ------------------------------------------------------------------

    @JvmStatic
    @Throws(Exception::class)
    fun extract(
        archive: File?,
        kind: DistroCatalog.ArchiveKind?,
        rootfsDir: File?, symlinks: SymlinkCreator?,
        progress: Progress?,
        cancelled: AtomicBoolean?, result: Result?
    ) {
        if (!rootfsDir!!.exists() && !rootfsDir.mkdirs())
            throw IOException("No se pudo crear " + rootfsDir)
        if (kind == DistroCatalog.ArchiveKind.OCI_TAR_XZ) {
            extractOci(
                archive, rootfsDir, symlinks, progress,
                cancelled, result
            )
        } else {
            val `in` = openArchive(archive, kind)
            try {
                extractTar(
                    `in`, rootfsDir, symlinks, progress,
                    cancelled, result
                )
            } finally {
                `in`.close()
            }
        }
        normalizeRootfs(rootfsDir)
    }

    @Throws(IOException::class)
    private fun openArchive(
        archive: File?,
        kind: DistroCatalog.ArchiveKind?
    ): InputStream {
        val file: InputStream = BufferedInputStream(
            FileInputStream(archive)
        )
        if (kind == DistroCatalog.ArchiveKind.TAR_GZ)
            return GzipCompressorInputStream(file)
        return XZCompressorInputStream(file)
    }

    /**
     * Imagen OCI (Fedora): el tar exterior trae index.json y blobs;
     * se extraen las capas en orden como rootfs, respetando los
     * whiteouts basicos (.wh.<nombre> borra el destino).
     */
    @Throws(Exception::class)
    private fun extractOci(
        archive: File?, rootfsDir: File,
        symlinks: SymlinkCreator?,
        progress: Progress?,
        cancelled: AtomicBoolean?, result: Result?
    ) {
        val staging = File(
            rootfsDir.parentFile,
            rootfsDir.name + ".oci-tmp"
        )
        deleteRecursively(staging)
        if (!staging.mkdirs())
            throw IOException("No se pudo crear " + staging)
        try {
            val `in` = openArchive(
                archive,
                DistroCatalog.ArchiveKind.TAR_XZ
            )
            try {
                extractTar(
                    `in`, staging, symlinks, null, cancelled,
                    Result()
                )
            } finally {
                `in`.close()
            }
            val index = readText(File(staging, "index.json"))
            val indexDigests = digestsIn(index)
            if (indexDigests.isEmpty())
                throw IOException("Imagen OCI sin manifiesto")
            val manifestFile = blobFile(staging, indexDigests[0])
            val manifest = readText(manifestFile)
            val digests = digestsIn(manifest)
            if (digests.size < 2)
                throw IOException("Manifiesto OCI sin capas")
            // El primer digest del manifiesto es la config; el resto
            // son las capas del rootfs en orden.
            for (i in 1 until digests.size) {
                checkCancelled(cancelled)
                val layer = blobFile(staging, digests[i])
                if (!layer.isFile)
                    throw IOException(
                        "Falta la capa OCI " + digests[i]
                    )
                val layerIn: InputStream = BufferedInputStream(
                    FileInputStream(layer)
                )
                val tarIn: InputStream = if (isGzip(layer))
                    GzipCompressorInputStream(layerIn)
                else
                    layerIn
                try {
                    extractTar(
                        tarIn, rootfsDir, symlinks, progress,
                        cancelled, result
                    )
                } finally {
                    tarIn.close()
                }
            }
        } finally {
            deleteRecursively(staging)
        }
    }

    private fun blobFile(staging: File, digest: String?): File {
        return File(staging, "blobs/sha256/" + digest)
    }

    @Throws(IOException::class)
    private fun isGzip(file: File): Boolean {
        val `in`: InputStream = FileInputStream(file)
        try {
            val first = `in`.read()
            val second = `in`.read()
            return first == 0x1f && second == 0x8b
        } finally {
            `in`.close()
        }
    }

    /** Digests sha256 en orden de aparicion en un JSON OCI. */
    @JvmStatic
    fun digestsIn(json: String?): List<String> {
        val digests = ArrayList<String>()
        if (json == null)
            return digests
        val matcher = Pattern.compile(
            "\"digest\"\\s*:\\s*\"sha256:([0-9a-f]{64})\""
        ).matcher(json)
        while (matcher.find())
            digests.add(matcher.group(1)!!)
        return digests
    }

    @Throws(IOException::class)
    private fun readText(file: File): String {
        val `in`: InputStream = BufferedInputStream(
            FileInputStream(file)
        )
        try {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(BUFFER)
            var read: Int
            while (`in`.read(buffer).also { read = it } != -1)
                out.write(buffer, 0, read)
            return String(out.toByteArray(), Charsets.UTF_8)
        } finally {
            `in`.close()
        }
    }

    @Throws(Exception::class)
    private fun extractTar(
        `in`: InputStream, rootfsDir: File,
        symlinks: SymlinkCreator?,
        progress: Progress?,
        cancelled: AtomicBoolean?, result: Result?
    ) {
        val tar = TarArchiveInputStream(`in`)
        val rootPath = rootfsDir.canonicalPath
        var entry: TarArchiveEntry?
        var count = 0
        val buffer = ByteArray(BUFFER)
        while (tar.nextTarEntry.also { entry = it } != null) {
            checkCancelled(cancelled)
            val name = entry!!.name
            if (name == null || name.length == 0)
                continue
            // Whiteout OCI: .wh.<nombre> borra el destino de capas
            // anteriores y no se materializa.
            val baseName = File(name).name
            if (baseName.startsWith(".wh.")) {
                val parent = File(name).parent
                val targetName = baseName.substring(4)
                if (targetName.length > 0
                    && ".wh..wh..opq" != baseName
                ) {
                    val victim = if (parent == null)
                        File(rootfsDir, targetName)
                    else
                        File(
                            File(rootfsDir, parent),
                            targetName
                        )
                    if (victim.canonicalPath.startsWith(rootPath))
                        deleteRecursively(victim)
                }
                continue
            }
            val target = File(rootfsDir, name)
            val targetPath = target.canonicalPath
            if (targetPath != rootPath
                && !targetPath.startsWith(rootPath + File.separator)
            ) {
                // Entrada que escapa del rootfs: se rechaza.
                result!!.skippedEntries++
                continue
            }
            if (entry.isDirectory) {
                if (!target.exists())
                    target.mkdirs()
                continue
            }
            val parent = target.parentFile
            if (parent != null && !parent.exists())
                parent.mkdirs()
            if (entry.isSymbolicLink) {
                deleteRecursively(target)
                try {
                    symlinks!!.create(entry.linkName, target)
                    result!!.symlinksCreated++
                } catch (e: Exception) {
                    result!!.skippedEntries++
                }
                continue
            }
            if (entry.isLink) {
                // Hardlink: copiar el destino si ya se extrajo.
                val source = File(rootfsDir, entry.linkName)
                if (source.isFile
                    && source.canonicalPath.startsWith(rootPath)
                ) {
                    copyFile(source, target)
                    result!!.filesExtracted++
                } else {
                    result!!.skippedEntries++
                }
                continue
            }
            if (!entry.isFile) {
                // Nodos de dispositivo/FIFO: sin root no se pueden
                // crear; se cuentan y se dice, no se fingen.
                result!!.skippedEntries++
                continue
            }
            val out: OutputStream = BufferedOutputStream(
                FileOutputStream(target)
            )
            try {
                var read: Int
                while (tar.read(buffer).also { read = it } != -1) {
                    checkCancelled(cancelled)
                    out.write(buffer, 0, read)
                }
            } finally {
                out.close()
            }
            val mode = entry.mode
            // 64 = 0100 octal, 128 = 0200 octal (Kotlin sin octales).
            if ((mode and 64) != 0)
                target.setExecutable(true, false)
            if ((mode and 128) == 0)
                target.setWritable(false, false)
            result!!.filesExtracted++
            count++
            if (progress != null && count % 200 == 0)
                progress.onProgress("extraccion", count.toLong(), -1)
        }
    }

    /**
     * Algunos rootfs (Kali NetHunter) traen una unica carpeta raiz
     * dentro del tar. Si la raiz no tiene etc/ pero una subcarpeta
     * unica si, se sube su contenido un nivel.
     */
    // En Java era package-private; en Kotlin queda público.
    @JvmStatic
    @Throws(IOException::class)
    fun normalizeRootfs(rootfsDir: File?) {
        if (File(rootfsDir, "etc").isDirectory)
            return
        val children = rootfsDir!!.listFiles()
        if (children == null || children.size != 1
            || !children[0].isDirectory
            || !File(children[0], "etc").isDirectory
        )
            return
        val inner = children[0]
        val innerChildren = inner.listFiles() ?: return
        for (child in innerChildren) {
            val destination = File(rootfsDir, child.name)
            if (!child.renameTo(destination))
                throw IOException(
                    "No se pudo normalizar el rootfs: " + child.name
                )
        }
        inner.delete()
    }

    @Throws(IOException::class)
    private fun copyFile(source: File, target: File) {
        val `in`: InputStream = BufferedInputStream(
            FileInputStream(source)
        )
        val out: OutputStream = BufferedOutputStream(
            FileOutputStream(target)
        )
        try {
            val buffer = ByteArray(BUFFER)
            var read: Int
            while (`in`.read(buffer).also { read = it } != -1)
                out.write(buffer, 0, read)
        } finally {
            out.close()
            `in`.close()
        }
        if (source.canExecute())
            target.setExecutable(true, false)
    }

    /** Borrado recursivo sin seguir enlaces simbolicos. */
    @JvmStatic
    fun deleteRecursively(file: File?) {
        if (file == null)
            return
        // listFiles() sigue el enlace si file es symlink a carpeta:
        // se comprueba antes con el padre canonico.
        if (isSymlink(file)) {
            file.delete()
            return
        }
        if (file.isDirectory) {
            val children = file.listFiles()
            if (children != null)
                for (child in children)
                    deleteRecursively(child)
        }
        file.delete()
    }

    // En Java era package-private; en Kotlin queda público.
    @JvmStatic
    fun isSymlink(file: File?): Boolean {
        try {
            val parent = file!!.parentFile ?: return false
            return file.canonicalPath !=
                File(
                    parent.canonicalFile,
                    file.name
                ).path
        } catch (e: IOException) {
            return false
        }
    }
}
