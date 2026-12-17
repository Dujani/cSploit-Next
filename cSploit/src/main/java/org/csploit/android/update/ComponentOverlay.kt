package org.csploit.android.update

import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FileReader
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.ArrayDeque
import java.util.ArrayList
import java.util.regex.Pattern

/**
 * Consumo real de un componente activado en
 * `components/<id>/current`: sus archivos se aplican como
 * overlay (copia que fusiona, archivo a archivo) sobre el
 * directorio del core del que la ejecución lee de verdad. Los
 * paquetes del core traen la disposición de `filesDir`
 * (`cSploitd`, `handlers/ (archivos .so)`, `lib/`,
 * `tools/<herramienta>/`), así que su destino es
 * `"."` (= filesDir); los datos de nmap/ettercap van sobre
 * su carpeta. Sin esto, activar el puntero no cambiaba nada en
 * ejecución.
 *
 * Seguridad y reversibilidad:
 * - Antes de sobrescribir un archivo del core se guarda su
 * copia en `components/<id>/.overlay-backup/` y se anota
 * en `overlay-manifest.txt` (`R` = reemplazado,
 * `A` = añadido). [rollback] restaura los
 * originales y borra los añadidos: fallback al core.
 * - Aplicar una versión nueva primero revierte el overlay
 * anterior, así el backup siempre es el core original.
 * - No se siguen symlinks del paquete ni se escriben rutas
 * fuera del destino (comprobación canónica).
 * - Un marcador `.csploit-component-<id>-version` en el
 * destino indica qué versión está aplicada; si el core se
 * actualiza y lo borra, [reapplyAll] reaplica el
 * componente activado al arrancar.
 *
 * java.io más `android.system.Os` (API 21, minSdk 24)
 * para leer/crear symlinks, con fallback canónico/copia si no
 * está disponible (p. ej. tests JVM): testeable en JVM. Nada de
 * `java.nio.file`: es API 26 y lint lo rechaza con
 * minSdk 24.
 */
object ComponentOverlay {

    @JvmStatic
    fun markerName(id: String?): String {
        return ".csploit-component-" + id + "-version"
    }

    private fun backupDir(filesDir: File, id: String?): File {
        return File(filesDir, "components/" + id + "/.overlay-backup")
    }

    private fun manifestFile(filesDir: File, id: String?): File {
        return File(
            filesDir,
            "components/" + id + "/overlay-manifest.txt"
        )
    }

    private fun targetDir(
        filesDir: File,
        info: ComponentRegistry.Info
    ): File? {
        if (info.overlayTarget == null)
            return null
        // "." = filesDir: el paquete ya trae su ruta real dentro
        // (cSploitd, handlers/, lib/, tools/<id>/).
        return if ("." == info.overlayTarget) filesDir
        else File(filesDir, info.overlayTarget)
    }

    /** Versión aplicada como overlay según el marcador, o null. */
    @JvmStatic
    fun appliedVersion(filesDir: File, id: String?): String? {
        val info = ComponentRegistry.get(id)
        if (info == null || info.overlayTarget == null)
            return null
        return readFirstLine(
            File(
                targetDir(filesDir, info),
                markerName(id)
            )
        )
    }

    /**
     * Aplica el contenido de `versionDir` sobre el destino
     * real del componente. Devuelve false (sin dejar el overlay a
     * medias: se revierte lo aplicado) si el componente no es
     * consumible por overlay o algo falla.
     */
    @JvmStatic
    fun apply(
        filesDir: File,
        id: String?,
        versionDir: File?,
        version: String?
    ): Boolean {
        val info = ComponentRegistry.get(id)
        if (info == null || !info.consumable
            || info.overlayTarget == null || versionDir == null
            || !versionDir.isDirectory || version == null
        )
            return false
        val entries = ArrayList<String>()
        try {
            // El backup debe ser siempre el core vigente. Si el
            // marcador sigue, hay overlay anterior y se revierte. Si
            // el marcador ya no está (el core se actualizó y sobrescribió
            // el destino), el manifest/backup anteriores están caducos:
            // se descartan sin restaurar, para que el backup nuevo sea
            // el core nuevo y el rollback devuelva ese, no el antiguo.
            if (appliedVersion(filesDir, id) != null) {
                rollback(filesDir, id)
            } else {
                manifestFile(filesDir, id).delete()
                deleteRecursively(backupDir(filesDir, id))
            }
            val target = targetDir(filesDir, info)!!
            if (!target.isDirectory && !target.mkdirs())
                return false
            copyTree(
                versionDir, versionDir, target,
                backupDir(filesDir, id),
                entries
            )
            if (entries.isEmpty())
                return false
            writeLines(manifestFile(filesDir, id), entries)
            writeText(File(target, markerName(id)), version + "\n")
            return version == appliedVersion(filesDir, id)
        } catch (e: IOException) {
            // Dejar constancia de lo ya aplicado para poder revertirlo.
            try {
                if (entries.isNotEmpty())
                    writeLines(manifestFile(filesDir, id), entries)
            } catch (ignored: IOException) {
            }
            rollback(filesDir, id)
            return false
        }
    }

    /**
     * Revierte el overlay: restaura los archivos originales del
     * core y borra los añadidos. Sin overlay aplicado, no hace
     * nada y devuelve true.
     */
    @JvmStatic
    fun rollback(filesDir: File, id: String?): Boolean {
        val info = ComponentRegistry.get(id)
        if (info == null || info.overlayTarget == null)
            return false
        val manifest = manifestFile(filesDir, id)
        val target = targetDir(filesDir, info)!!
        var ok = true
        if (manifest.isFile) {
            val entries = readLines(manifest)
            // En orden inverso por si hubiera rutas anidadas repetidas.
            for (i in entries.size - 1 downTo 0) {
                val entry = entries[i]
                if (entry.length < 3)
                    continue
                val type = entry[0]
                val rel = entry.substring(2)
                try {
                    val dest = safeChild(target, rel)
                    if (dest == null) {
                        ok = false
                        continue
                    }
                    if (type == 'R') {
                        val backup =
                            safeChild(backupDir(filesDir, id), rel)
                        if (backup != null && backup.isFile)
                            copyFile(backup, dest)
                        else
                            ok = false
                    } else if (type == 'A') {
                        // exists() es false en un enlace roto: isSymlink lo
                        // detecta igual para poder borrarlo.
                        val present = dest.exists() || isSymlink(dest)
                        if (present && !dest.delete())
                            ok = false
                    }
                } catch (e: IOException) {
                    ok = false
                }
            }
            manifest.delete()
        }
        deleteRecursively(backupDir(filesDir, id))
        File(target, markerName(id)).delete()
        return ok
    }

    /**
     * Reaplica cada componente consumible cuya versión activada no
     * esté aplicada (p. ej. tras actualizar el core, que sobrescribe
     * `filesDir`). Devuelve cuántos se reaplicaron.
     */
    @JvmStatic
    fun reapplyAll(filesDir: File): Int {
        val installer = ComponentInstaller(
            File(filesDir, "components")
        )
        var reapplied = 0
        for (info in ComponentRegistry.all()) {
            if (!info.consumable || info.overlayTarget == null)
                continue
            val current = installer.currentVersion(info.id)
            if (current == null
                || current == appliedVersion(filesDir, info.id)
            )
                continue
            val versionDir = installer.versionDir(info.id, current)
            if (versionDir.isDirectory
                && apply(filesDir, info.id, versionDir, current)
            )
                reapplied++
        }
        return reapplied
    }

    @Throws(IOException::class)
    private fun copyTree(
        root: File, dir: File, target: File,
        backup: File, entries: MutableList<String>
    ) {
        val children = dir.listFiles()
            ?: throw IOException("no se puede leer " + dir)
        for (child in children) {
            // Symlinks del paquete (libraries trae 11): se recrean en
            // el destino si apuntan dentro del paquete; nunca se
            // siguen para copiar contenido de fuera.
            if (isSymlink(child)) {
                applySymlink(root, child, target, backup, entries)
                continue
            }
            var rel = root.toURI().relativize(child.toURI()).path
            if (rel.endsWith("/"))
                rel = rel.substring(0, rel.length - 1)
            if ("VERSION" == rel)
                continue // lo escribe el instalador; no es del core
            if (rel == "components"
                || rel.startsWith("components/")
                || rel.startsWith(".csploit-component-")
            )
            // Con destino "." un paquete no puede pisar el estado del
            // instalador (punteros, backups, marcadores de overlay).
                throw IOException(
                    "ruta reservada en el paquete: " + rel
                )
            if (child.isDirectory) {
                copyTree(root, child, target, backup, entries)
            } else if (child.isFile) {
                val dest = safeChild(target, rel)
                    ?: throw IOException(
                        "ruta fuera del destino: " + rel
                    )
                if (dest.isFile) {
                    val backupFile = safeChild(backup, rel)
                        ?: throw IOException(
                            "ruta de backup inválida: " + rel
                        )
                    copyFile(dest, backupFile)
                    entries.add("R " + rel)
                } else {
                    entries.add("A " + rel)
                }
                copyFile(child, dest)
                if (child.canExecute())
                    dest.setExecutable(true, false)
            }
        }
    }

    /**
     * Recrea en el destino un symlink del paquete cuyo destino
     * relativo queda dentro del propio paquete. Si la plataforma
     * no permite crear symlinks, materializa el contenido.
     */
    @Throws(IOException::class)
    private fun applySymlink(
        root: File, child: File,
        target: File, backup: File,
        entries: MutableList<String>
    ) {
        var rel = root.toURI().relativize(child.toURI()).path
        if (rel.endsWith("/"))
            rel = rel.substring(0, rel.length - 1)
        if ("VERSION" == rel || rel == "components"
            || rel.startsWith("components/")
            || rel.startsWith(".csploit-component-")
        )
            throw IOException("ruta reservada en el paquete: " + rel)
        val linkTarget = readLinkTarget(child)
        if (linkTarget == null
            || !linkStaysInside(rel, linkTarget)
        )
            throw IOException(
                "enlace inseguro en el paquete: " +
                    rel + " -> " + linkTarget
            )
        var dest = File(target, rel)
        // Sustituir un enlace anterior sin seguirlo.
        if (isSymlink(dest))
            dest.delete()
        dest = safeChild(target, rel)
            ?: throw IOException("ruta fuera del destino: " + rel)
        if (dest.isFile) {
            val backupFile = safeChild(backup, rel)
                ?: throw IOException(
                    "ruta de backup inválida: " + rel
                )
            copyFile(dest, backupFile)
            entries.add("R " + rel)
            dest.delete()
        } else if (dest.isDirectory) {
            throw IOException(
                "enlace sobre un directorio existente: " + rel
            )
        } else {
            entries.add("A " + rel)
        }
        val parent = dest.parentFile
        if (parent != null && !parent.isDirectory
            && !parent.mkdirs()
        )
            throw IOException("no se pudo crear " + parent)
        try {
            // Os.symlink es API 21 (minSdk 24); el equivalente
            // java.nio.file es API 26 y lint lo rechaza.
            android.system.Os.symlink(
                linkTarget,
                dest.absolutePath
            )
        } catch (e: Throwable) {
            // Sin symlinks: copiar el contenido apuntado si es archivo.
            val resolved = child.canonicalFile
            if (!resolved.isFile)
                throw IOException(
                    "no se pudo crear el enlace " +
                        rel + " -> " + linkTarget
                )
            copyFile(resolved, dest)
        }
    }

    /** true si el destino relativo del enlace queda en la raíz. */
    private fun linkStaysInside(
        rel: String,
        linkTarget: String?
    ): Boolean {
        if (linkTarget == null || linkTarget.isEmpty()
            || linkTarget.startsWith("/")
            || linkTarget.indexOf('\\') >= 0
        )
            return false
        val stack = ArrayDeque<String>()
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

    /**
     * true si el último componente de la ruta es un enlace
     * simbólico (también roto, y también si apunta a un archivo
     * del mismo directorio). En Android, `Os.lstat` +
     * `S_ISLNK` (API 21): exacto incluso con enlaces
     * rotos, que la comparación canónica no ve (la ruta
     * canonicalizada de un enlace roto puede coincidir con la
     * esperada). Sin Os (tests JVM), fallback canónico como
     * UpdateService.isSymbolicLink: detecta enlaces válidos.
     * Sin java.nio.file (API 26) por minSdk 24.
     */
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
            // Una ruta que no existe tampoco es enlace: la
            // comparación de abajo da false para ella.
        }
        val absolute = file.absoluteFile
        val parent = absolute.parentFile
            ?: return false
        val expected = File(
            parent.canonicalFile,
            absolute.name
        )
        return absolute.canonicalPath != expected.path
    }

    /**
     * Destino tal cual de un symlink, o null si no se puede leer.
     * En Android, `Os.readlink` (API 21). Sin él (tests
     * JVM), se deriva relativizando la ruta canonicalizada del
     * enlace contra su directorio padre canonicalizado: apunta
     * al mismo archivo y [linkStaysInside] sigue
     * rechazando lo que salga del paquete.
     */
    private fun readLinkTarget(child: File): String? {
        try {
            return android.system.Os.readlink(
                child.absolutePath
            )
        } catch (e: Throwable) {
            // Sin Os (JVM) o enlace ilegible: fallback canónico.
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

    /** Ruta de `to` relativa a `fromDir`, con '/'. */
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

    /** Hijo de `base` si la ruta relativa no se sale de él. */
    @Throws(IOException::class)
    private fun safeChild(base: File, rel: String?): File? {
        if (rel == null || rel.isEmpty() || rel.startsWith("/")
            || rel.contains("\\")
        )
            return null
        val child = File(base, rel)
        val basePath = base.canonicalPath
        val childPath = child.canonicalPath
        return if (childPath.startsWith(basePath + File.separator))
            child else null
    }

    @Throws(IOException::class)
    private fun copyFile(from: File, to: File) {
        val parent = to.parentFile
        if (parent != null && !parent.isDirectory && !parent.mkdirs())
            throw IOException("no se pudo crear " + parent)
        // Temporal + rename: no se trunca en sitio un binario/.so
        // que pueda estar en ejecución/cargado (daemon, handlers,
        // cliente, librerías); el proceso viejo conserva su inode.
        val tmp = File(
            parent, to.name + ".tmp-" +
                System.nanoTime()
        )
        try {
            val `in`: InputStream = FileInputStream(from)
            try {
                val out: OutputStream = FileOutputStream(tmp)
                try {
                    val buffer = ByteArray(8192)
                    var read: Int
                    while (`in`.read(buffer).also { read = it } != -1)
                        out.write(buffer, 0, read)
                } finally {
                    out.close()
                }
            } finally {
                `in`.close()
            }
            if (from.canExecute())
                tmp.setExecutable(true, false)
            if (!tmp.renameTo(to)) {
                to.delete()
                if (!tmp.renameTo(to))
                    throw IOException("no se pudo aplicar " + to)
            }
        } finally {
            tmp.delete()
        }
        if (from.canExecute())
            to.setExecutable(true, false)
    }

    @JvmStatic
    fun readFirstLine(file: File?): String? {
        if (file == null || !file.isFile)
            return null
        try {
            val reader = BufferedReader(FileReader(file))
            try {
                var line = reader.readLine()
                    ?: return null
                line = line.trim()
                return if (line.isEmpty()) null else line
            } finally {
                reader.close()
            }
        } catch (e: IOException) {
            return null
        }
    }

    private fun readLines(file: File): List<String> {
        val lines = ArrayList<String>()
        try {
            val reader = BufferedReader(FileReader(file))
            try {
                var line: String?
                while (reader.readLine().also { line = it } != null)
                    if (line!!.trim().isNotEmpty())
                        lines.add(line!!.trim())
            } finally {
                reader.close()
            }
        } catch (e: IOException) {
            // Sin manifiesto legible no hay nada que revertir.
        }
        return lines
    }

    @Throws(IOException::class)
    private fun writeLines(file: File, lines: List<String>) {
        val sb = StringBuilder()
        for (line in lines)
            sb.append(line).append('\n')
        writeText(file, sb.toString())
    }

    @Throws(IOException::class)
    private fun writeText(file: File, text: String) {
        val parent = file.parentFile
        if (parent != null && !parent.isDirectory && !parent.mkdirs())
            throw IOException("no se pudo crear " + parent)
        val out: OutputStream = FileOutputStream(file)
        try {
            out.write(text.toByteArray(Charsets.UTF_8))
            out.flush()
        } finally {
            out.close()
        }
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
}
