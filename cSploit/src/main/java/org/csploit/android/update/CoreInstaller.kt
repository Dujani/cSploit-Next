package org.csploit.android.update

import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FileReader
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.ArrayList
import java.util.Collections
import java.util.HashSet
import java.util.regex.Pattern

/**
 * Instalación real del núcleo completo (core-2.0.1.tar.xz,
 * 43.739 entradas, 863 MB descomprimidos, medido sobre el asset
 * firmado de core-v2.0.1).
 *
 * Antes el paquete se extraía directamente sobre
 * `filesDir` en uso: `extract()` llamaba a
 * `wipe()` (rm -rf de todo filesDir vía daemon, o borrado
 * recursivo parcial en Java) y luego truncaba cada archivo en
 * sitio. Con el daemon apagado el rm por raw fallaba y el
 * borrado quedaba a medias; al sobrescribir archivos creados
 * por root (logs, datos de herramientas) o binarios en uso, la
 * extracción moría a mitad con permiso denegado/texto ocupado.
 * Como `./VERSION` es la penúltima entrada del tar
 * (43.738 de 43.739), cualquier fallo anterior dejaba la
 * versión vieja: se descargaba pero no se actualizaba.
 *
 * Ahora: extracción a staging
 * (`components/core/.staging-<versión>`), validación del
 * staging (cSploitd, handlers/, tools/ y su VERSION igual a la
 * versión pedida) y overlay archivo a archivo sobre filesDir
 * con temporal + rename en el mismo directorio. Renombrar
 * sustituye también archivos de root o en ejecución (el proceso
 * viejo conserva su inode) sin truncarlos, y no se borra el
 * estado de la app (components/, updates/, secretos, datos).
 * Los archivos del núcleo anterior que ya no vienen se retiran
 * según el manifiesto de la instalación anterior
 * (`components/core/installed-files.txt`). VERSION se
 * escribe al final, atómicamente, y se relee para verificarla:
 * si algo falla antes, VERSION sigue en la versión anterior y
 * el error dice qué archivo y por qué; reintentar completa la
 * instalación porque el overlay es idempotente.
 *
 * Solo java.io más `android.system.Os` para symlinks
 * (con fallback a copia en JVM): testeable en JVM.
 */
object CoreInstaller {

    /** Resultado de una instalación verificada. */
    class Result internal constructor(
        @JvmField val applied: Int,
        @JvmField val removedStale: Int,
        @JvmField val version: String?
    )

    @JvmStatic
    fun installedFilesManifest(filesDir: File?): File {
        return File(
            filesDir,
            "components/core/installed-files.txt"
        )
    }

    /** true si la ruta relativa es estado de la app, no del core. */
    @JvmStatic
    fun isReserved(rel: String): Boolean {
        return rel == "components"
            || rel.startsWith("components/")
            || rel == "updates"
            || rel.startsWith("updates/")
            || rel.startsWith(".csploit-component-")
    }

    /**
     * Aplica el staging del núcleo sobre filesDir y deja VERSION
     * verificada. Lanza IOException con la causa concreta (qué
     * archivo, cuántos iban aplicados y que VERSION no cambió).
     */
    @JvmStatic
    @Throws(IOException::class)
    fun install(
        filesDir: File?,
        stagingDir: File?,
        version: String?
    ): Result {
        if (filesDir == null || stagingDir == null
            || !stagingDir.isDirectory || version == null
        )
            throw IOException("staging del núcleo no disponible")
        val stagedVersion = readFirstLine(
            File(stagingDir, "VERSION")
        )
        if (version != stagedVersion)
            throw IOException(
                "el paquete del núcleo declara VERSION=" +
                    stagedVersion + " y se esperaba " + version +
                    "; no se instala"
            )
        if (!File(stagingDir, "cSploitd").isFile
            || !File(stagingDir, "handlers").isDirectory
            || !File(stagingDir, "tools").isDirectory
        )
            throw IOException(
                "el paquete del núcleo está incompleto" +
                    " (faltan cSploitd, handlers/ o tools/);" +
                    " no se instala"
            )
        val previousVersion = readFirstLine(
            File(filesDir, "VERSION")
        )

        val entries = ArrayList<String>()
        collect(stagingDir, stagingDir, entries)
        Collections.sort(entries)
        if (entries.isEmpty())
            throw IOException("el staging del núcleo está vacío")

        var applied = 0
        try {
            for (rel in entries) {
                if (rel == "VERSION")
                    continue // al final, tras aplicar todo lo demás
                applyEntry(filesDir, stagingDir, rel)
                applied++
            }
        } catch (e: IOException) {
            throw IOException(
                "no se pudo aplicar el núcleo " +
                    version + ": " + e.message +
                    " (aplicados " + applied + " de " +
                    (entries.size - 1) + " archivos; VERSION sigue" +
                    " en " + (previousVersion ?: "sin instalar") +
                    ". Pulsa Reintentar para completar la" +
                    " instalación.)"
            )
        }

        val removedStale = removeStale(
            filesDir,
            HashSet<String>(entries)
        )
        writeInstalledFilesManifest(filesDir, entries)

        // VERSION al final y verificada releyéndola de disco: el
        // estado «Instalada» sale de este archivo, no de un aviso.
        writeAtomically(
            File(filesDir, "VERSION"),
            (version + "\n").toByteArray(Charsets.UTF_8)
        )
        val installed = readFirstLine(File(filesDir, "VERSION"))
        if (version != installed)
            throw IOException(
                "VERSION quedó en " + installed +
                    " tras instalar el núcleo " + version +
                    "; no se da por instalado"
            )
        return Result(applied, removedStale, version)
    }

    /** Rutas relativas de archivos y symlinks del staging. */
    @Throws(IOException::class)
    private fun collect(
        root: File, dir: File,
        entries: MutableList<String>
    ) {
        val children = dir.listFiles()
            ?: throw IOException("no se puede leer " + dir)
        for (child in children) {
            var rel = root.toURI().relativize(child.toURI()).path
            if (rel.endsWith("/"))
                rel = rel.substring(0, rel.length - 1)
            if (isReserved(rel))
                throw IOException(
                    "ruta reservada en el paquete del" +
                        " núcleo: " + rel
                )
            if (isSymlink(child) || child.isFile) {
                entries.add(rel)
            } else if (child.isDirectory) {
                collect(root, child, entries)
            }
        }
    }

    @Throws(IOException::class)
    private fun applyEntry(
        filesDir: File, stagingDir: File,
        rel: String
    ) {
        val source = File(stagingDir, rel)
        val dest = safeChild(filesDir, rel)
            ?: throw IOException("ruta fuera de filesDir: " + rel)
        if (isSymlink(source)) {
            applySymlink(source, dest, rel)
            return
        }
        val parent = dest.parentFile
        if (parent != null && !parent.isDirectory
            && !parent.mkdirs()
        )
            throw IOException(
                "no se pudo crear el directorio de '" +
                    rel + "'"
            )
        if (dest.isDirectory && !isSymlink(dest))
            throw IOException(
                "'" + rel +
                    "' es un directorio en el núcleo instalado"
            )
        // Temporal + rename: sustituye archivos de root o en uso
        // sin truncarlos en sitio.
        val tmp = File(
            parent, dest.name + ".tmp-" +
                System.nanoTime()
        )
        try {
            val `in`: InputStream = FileInputStream(source)
            try {
                val out: OutputStream = FileOutputStream(tmp)
                try {
                    val buffer = ByteArray(65536)
                    var read: Int
                    while (`in`.read(buffer).also { read = it } != -1)
                        out.write(buffer, 0, read)
                } finally {
                    out.close()
                }
            } finally {
                `in`.close()
            }
            if (source.canExecute())
                tmp.setExecutable(true, false)
            if (!tmp.renameTo(dest)) {
                if ((dest.exists() || isSymlink(dest))
                    && !dest.delete()
                )
                    throw IOException(
                        "no se pudo sustituir '" + rel +
                            "' (¿archivo de root en un directorio sin" +
                            " permiso de escritura?)"
                    )
                if (!tmp.renameTo(dest))
                    throw IOException(
                        "no se pudo aplicar '" + rel + "'"
                    )
            }
        } finally {
            tmp.delete()
        }
        if (source.canExecute())
            dest.setExecutable(true, false)
    }

    @Throws(IOException::class)
    private fun applySymlink(
        source: File, dest: File,
        rel: String
    ) {
        val target = readLinkTarget(source)
        if (target == null || !linkStaysInside(rel, target))
            throw IOException(
                "enlace inseguro en el núcleo: '" +
                    rel + "' -> '" + target + "'"
            )
        val parent = dest.parentFile
        if (parent != null && !parent.isDirectory
            && !parent.mkdirs()
        )
            throw IOException(
                "no se pudo crear el directorio de '" +
                    rel + "'"
            )
        if (dest.isDirectory && !isSymlink(dest))
            throw IOException(
                "enlace '" + rel +
                    "' sobre un directorio existente"
            )
        if ((dest.exists() || isSymlink(dest)) && !dest.delete())
            throw IOException(
                "no se pudo sustituir '" + rel + "'"
            )
        try {
            android.system.Os.symlink(target, dest.absolutePath)
        } catch (e: Throwable) {
            // Sin symlinks (JVM): materializar el contenido apuntado.
            val resolved = source.canonicalFile
            if (!resolved.isFile)
                throw IOException(
                    "no se pudo crear el enlace '" +
                        rel + "' -> '" + target + "'"
                )
            applyEntryCopy(resolved, dest, rel)
        }
    }

    @Throws(IOException::class)
    private fun applyEntryCopy(
        source: File, dest: File,
        rel: String
    ) {
        val parent = dest.parentFile
        val tmp = File(
            parent, dest.name + ".tmp-" +
                System.nanoTime()
        )
        try {
            val `in`: InputStream = FileInputStream(source)
            try {
                val out: OutputStream = FileOutputStream(tmp)
                try {
                    val buffer = ByteArray(65536)
                    var read: Int
                    while (`in`.read(buffer).also { read = it } != -1)
                        out.write(buffer, 0, read)
                } finally {
                    out.close()
                }
            } finally {
                `in`.close()
            }
            if (!tmp.renameTo(dest))
                throw IOException(
                    "no se pudo aplicar '" + rel + "'"
                )
        } finally {
            tmp.delete()
        }
    }

    /**
     * Retira archivos que traía el núcleo anterior (según su
     * manifiesto) y ya no vienen en el nuevo. Sin manifiesto
     * anterior no se borra nada: no se adivina qué es del core y
     * qué es estado de la app.
     */
    private fun removeStale(
        filesDir: File,
        current: Set<String>
    ): Int {
        val manifest = installedFilesManifest(filesDir)
        if (!manifest.isFile)
            return 0
        var removed = 0
        for (rel in readLines(manifest)) {
            if (current.contains(rel) || rel == "VERSION"
                || isReserved(rel)
            )
                continue
            try {
                val dest = safeChild(filesDir, rel)
                if (dest != null && (dest.isFile || isSymlink(dest))
                    && dest.delete()
                ) {
                    removed++
                    pruneEmptyParents(filesDir, dest.parentFile)
                }
            } catch (ignored: IOException) {
                // Un resto que no se deja borrar no invalida el núcleo
                // nuevo ya aplicado; queda registrado en el conteo.
            }
        }
        return removed
    }

    private fun pruneEmptyParents(filesDir: File, startDir: File?) {
        var dir = startDir
        while (dir != null && dir != filesDir) {
            val children = dir.list()
            if (children == null || children.isNotEmpty())
                return
            if (!dir.delete())
                return
            dir = dir.parentFile
        }
    }

    @Throws(IOException::class)
    private fun writeInstalledFilesManifest(
        filesDir: File,
        entries: List<String>
    ) {
        val sb = StringBuilder()
        for (rel in entries)
            sb.append(rel).append('\n')
        writeAtomically(
            installedFilesManifest(filesDir),
            sb.toString().toByteArray(Charsets.UTF_8)
        )
    }

    @Throws(IOException::class)
    private fun writeAtomically(dest: File, content: ByteArray) {
        val parent = dest.parentFile
        if (parent != null && !parent.isDirectory
            && !parent.mkdirs()
        )
            throw IOException("no se pudo crear " + parent)
        val tmp = File(
            parent, dest.name + ".tmp-" +
                System.nanoTime()
        )
        try {
            val out: OutputStream = FileOutputStream(tmp)
            try {
                out.write(content)
                out.flush()
            } finally {
                out.close()
            }
            if (!tmp.renameTo(dest)) {
                dest.delete()
                if (!tmp.renameTo(dest))
                    throw IOException(
                        "no se pudo escribir " + dest
                    )
            }
        } finally {
            tmp.delete()
        }
    }

    @Throws(IOException::class)
    private fun safeChild(base: File, rel: String?): File? {
        if (rel == null || rel.isEmpty() || rel.startsWith("/")
            || rel.contains("\\")
        )
            return null
        for (segment in Pattern.compile("/").split(rel))
            if (segment == "..")
                return null
        val child = File(base, rel)
        val basePath = base.canonicalPath
        // El padre puede contener symlinks del propio core
        // (include/mysql -> mariadb): se exige que el destino
        // canonicalizado siga dentro de filesDir.
        val parentPath = child.parentFile?.canonicalPath
            ?: basePath
        if (parentPath != basePath
            && !parentPath.startsWith(basePath + File.separator)
        )
            return null
        return child
    }

    private fun linkStaysInside(
        rel: String,
        linkTarget: String?
    ): Boolean {
        if (linkTarget == null || linkTarget.isEmpty()
            || linkTarget.startsWith("/")
            || linkTarget.indexOf('\\') >= 0
        )
            return false
        val stack = java.util.ArrayDeque<String>()
        val parent = Pattern.compile("/").split(rel)
        for (i in 0 until parent.size - 1)
            if (parent[i].isNotEmpty())
                stack.addLast(parent[i])
        for (segment in Pattern.compile("/").split(linkTarget)) {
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

    @Throws(IOException::class)
    private fun isSymlink(file: File): Boolean {
        try {
            return android.system.OsConstants.S_ISLNK(
                android.system.Os.lstat(
                    file.absolutePath
                ).st_mode
            )
        } catch (e: Throwable) {
            // Sin Os (JVM) o ruta inexistente: fallback canónico.
        }
        val absolute = file.absoluteFile
        val parent = absolute.parentFile
            ?: return false
        val expected = File(parent.canonicalFile, absolute.name)
        return absolute.canonicalPath != expected.path
    }

    private fun readLinkTarget(child: File): String? {
        try {
            return android.system.Os.readlink(child.absolutePath)
        } catch (e: Throwable) {
            // Sin Os (JVM): derivar del destino canonicalizado.
        }
        try {
            val parent = child.absoluteFile.parentFile
                ?: return null
            return relativePath(
                parent.canonicalPath,
                child.canonicalPath
            )
        } catch (e: IOException) {
            return null
        }
    }

    private fun relativePath(fromDir: String, to: String): String? {
        val from = Pattern.compile("/").split(fromDir)
        val dest = Pattern.compile("/").split(to)
        var common = 0
        while (common < from.size && common < dest.size
            && from[common] == dest[common]
        )
            common++
        val rel = StringBuilder()
        for (i in common until from.size) {
            if (from[i].isEmpty())
                continue
            if (rel.isNotEmpty())
                rel.append('/')
            rel.append("..")
        }
        for (i in common until dest.size) {
            if (dest[i].isEmpty())
                continue
            if (rel.isNotEmpty())
                rel.append('/')
            rel.append(dest[i])
        }
        return if (rel.isEmpty()) null else rel.toString()
    }

    @JvmStatic
    fun readFirstLine(file: File?): String? {
        return ComponentOverlay.readFirstLine(file)
    }

    private fun readLines(file: File): List<String> {
        val lines = ArrayList<String>()
        try {
            val reader =
                BufferedReader(FileReader(file))
            try {
                var line: String?
                while (reader.readLine().also { line = it } != null)
                    if (line!!.trim().isNotEmpty())
                        lines.add(line!!.trim())
            } finally {
                reader.close()
            }
        } catch (e: IOException) {
            // Sin manifiesto legible no se retira nada.
        }
        return lines
    }
}
