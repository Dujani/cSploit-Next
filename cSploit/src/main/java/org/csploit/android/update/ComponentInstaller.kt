package org.csploit.android.update

import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FileReader
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest

/**
 * Instalación de componentes versionados sin recompilar el APK:
 * cada versión vive en `<root>/<id>/<versión>` y un
 * puntero `<root>/<id>/current` (archivo con la versión)
 * se intercambia atómicamente escribiendo un temporal y
 * renombrando. La versión anterior se conserva: si el arranque
 * o el handshake fallan, [rollback] restaura el puntero.
 *
 * Solo java.io: testeable en JVM.
 */
class ComponentInstaller(private val root: File?) {

    /** Comprobación de salud tras activar (arranque/handshake). */
    fun interface HealthCheck {
        fun check(componentId: String?, version: String?, dir: File?): Boolean
    }

    fun componentDir(id: String?): File {
        return File(root, id!!)
    }

    fun versionDir(id: String?, version: String?): File {
        return File(componentDir(id), version!!)
    }

    /** Versión activa según el puntero, o null si no hay ninguna. */
    fun currentVersion(id: String?): String? {
        val pointer = File(componentDir(id), "current")
        if (!pointer.isFile)
            return null
        try {
            val reader = BufferedReader(FileReader(pointer))
            try {
                val line = reader.readLine()
                return line?.trim()
            } finally {
                reader.close()
            }
        } catch (e: IOException) {
            return null
        }
    }

    /** Versión instalada leyendo VERSION del directorio activo. */
    fun installedVersion(id: String?): String? {
        val current = currentVersion(id)
        if (current != null)
            return current
        val versionFile = File(componentDir(id), "VERSION")
        if (!versionFile.isFile)
            return null
        try {
            val reader =
                BufferedReader(FileReader(versionFile))
            try {
                val line = reader.readLine()
                return line?.trim()
            } finally {
                reader.close()
            }
        } catch (e: IOException) {
            return null
        }
    }

    /**
     * Activa una versión ya extraída en `stagingDir`:
     * la mueve a `<id>/<versión>`, intercambia el puntero
     * atómicamente y ejecuta la comprobación de salud; si falla,
     * rollback automático a la versión anterior.
     *
     * @return true si quedó activa la nueva versión
     */
    @Throws(IOException::class)
    fun activate(
        id: String?,
        version: String?,
        stagingDir: File?,
        healthCheck: HealthCheck?
    ): Boolean {
        if (!ComponentRegistry.isKnown(id)
            || !VersionCompare.isValid(version)
            || stagingDir == null || !stagingDir.isDirectory
        )
            return false
        val dir = componentDir(id)
        if (!dir.isDirectory && !dir.mkdirs())
            return false
        val target = versionDir(id, version)
        if (target.exists())
            deleteRecursively(target)
        if (!stagingDir.renameTo(target)) {
            copyRecursively(stagingDir, target)
            deleteRecursively(stagingDir)
        }
        // VERSION dentro de la versión activa para el registro.
        writeText(File(target, "VERSION"), version + "\n")

        val previous = currentVersion(id)
        writePointerAtomically(id, version)
        if (healthCheck != null
            && !healthCheck.check(id, version, target)
        ) {
            // Rollback: restaurar puntero anterior (o quitarlo).
            if (previous != null)
                writePointerAtomically(id, previous)
            else
                File(dir, "current").delete()
            return false
        }
        if (previous != null && previous != version)
            writeText(File(dir, "previous"), previous + "\n")
        return true
    }

    /** Revierte a la versión anterior registrada, si existe. */
    @Throws(IOException::class)
    fun rollback(id: String?): Boolean {
        val previousFile = File(componentDir(id), "previous")
        if (!previousFile.isFile)
            return false
        val reader =
            BufferedReader(FileReader(previousFile))
        var previous: String?
        try {
            previous = reader.readLine()
        } finally {
            reader.close()
        }
        if (previous == null)
            return false
        previous = previous.trim()
        if (!versionDir(id, previous).isDirectory)
            return false
        val current = currentVersion(id)
        writePointerAtomically(id, previous)
        if (current != null)
            writeText(previousFile, current + "\n")
        return true
    }

    @Throws(IOException::class)
    private fun writePointerAtomically(id: String?, version: String?) {
        val dir = componentDir(id)
        val tmp = File(dir, "current.tmp")
        writeText(tmp, version + "\n")
        val pointer = File(dir, "current")
        if (!tmp.renameTo(pointer)) {
            // renameTo puede fallar si el destino existe en algunos FS.
            pointer.delete()
            if (!tmp.renameTo(pointer))
                throw IOException(
                    "no se pudo intercambiar el puntero de " + id
                )
        }
    }

    companion object {
        /** SHA-256 hex de un archivo, para verificar la descarga. */
        @JvmStatic
        @Throws(Exception::class)
        fun sha256Hex(file: File?): String {
            val digest = MessageDigest.getInstance("SHA-256")
            val `in`: InputStream = FileInputStream(file!!)
            try {
                val buffer = ByteArray(8192)
                var read: Int
                while (`in`.read(buffer).also { read = it } != -1)
                    digest.update(buffer, 0, read)
            } finally {
                `in`.close()
            }
            val sb = StringBuilder()
            for (b in digest.digest())
                sb.append(
                    java.lang.String.format(
                        "%02x", b.toInt() and 0xff
                    )
                )
            return sb.toString()
        }

        @JvmStatic
        fun verifySha256(file: File?, expectedHex: String?): Boolean {
            if (file == null || expectedHex == null)
                return false
            return try {
                expectedHex.equals(sha256Hex(file), ignoreCase = true)
            } catch (e: Exception) {
                false
            }
        }

        @Throws(IOException::class)
        private fun writeText(file: File, text: String) {
            val out = FileOutputStream(file)
            try {
                out.write(text.toByteArray(Charsets.UTF_8))
                out.flush()
            } finally {
                out.close()
            }
        }

        @JvmStatic
        fun deleteRecursively(file: File?) {
            if (file == null || !file.exists())
                return
            val children = file.listFiles()
            if (children != null)
                for (child in children)
                    deleteRecursively(child)
            file.delete()
        }

        @Throws(IOException::class)
        private fun copyRecursively(from: File, to: File) {
            if (from.isDirectory) {
                if (!to.isDirectory && !to.mkdirs())
                    throw IOException("no se pudo crear " + to)
                val children = from.listFiles()
                if (children != null)
                    for (child in children)
                        copyRecursively(child, File(to, child.name))
            } else {
                val `in`: InputStream = FileInputStream(from)
                try {
                    val out = FileOutputStream(to)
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
            }
        }
    }
}
