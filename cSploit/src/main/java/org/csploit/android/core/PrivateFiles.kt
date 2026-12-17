package org.csploit.android.core

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom
import java.util.regex.Pattern
import org.csploit.android.BuildConfig

/**
 * Fase 2: utilidades para ficheros sensibles dentro del almacenamiento
 * privado de la app (filesDir/cacheDir, modo 600) y para exportarlos solo
 * cuando el usuario lo pide explícitamente.
 *
 * <p>Android no ofrece una API portable (minSdk 14) para crear un fichero
 * con modo 0600 de forma atómica: {@code File.createNewFile()} usa el
 * umask del proceso y después hay que restringir permisos. Por eso estos
 * ficheros viven siempre dentro de filesDir (directorio privado de la
 * app, 0700 en la práctica), donde otra app sin root no puede ni entrar
 * durante esa ventana; el 600 explícito es defensa en profundidad frente
 * a procesos del mismo uid y a copias del árbol de datos.</p>
 */
object PrivateFiles {

    /** Debe coincidir con android:authorities del FileProvider. */
    @JvmField
    val FILE_PROVIDER_AUTHORITY: String = BuildConfig.APPLICATION_ID + ".fileprovider"

    private val RANDOM = SecureRandom()
    private val HEX = "0123456789abcdef".toCharArray()

    /** Hex minúscula de {@code numBytes} bytes de SecureRandom. */
    @JvmStatic
    fun randomHex(numBytes: Int): String {
        val bytes = ByteArray(numBytes)
        RANDOM.nextBytes(bytes)
        val sb = StringBuilder(numBytes * 2)
        for (b in bytes) {
            sb.append(HEX[(b.toInt() shr 4) and 0xF])
            sb.append(HEX[b.toInt() and 0xF])
        }
        return sb.toString()
    }

    /** true si {@code s} es hex minúscula de exactamente {@code hexLength}. */
    @JvmStatic
    fun isHex(s: String?, hexLength: Int): Boolean {
        if (s == null || s.length != hexLength)
            return false
        for (i in 0 until s.length) {
            val c = s[i]
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return false
        }
        return true
    }

    /** Deja el fichero en 600 (rw solo propietario) en la medida de la API. */
    @JvmStatic
    fun setOwnerOnly(file: File?) {
        // Primero quitar todo a grupo/otros, luego dar rw al propietario.
        file!!.setReadable(false, false)
        file.setWritable(false, false)
        file.setExecutable(false, false)
        file.setReadable(true, true)
        file.setWritable(true, true)
    }

    /** Crea el directorio si falta y lo deja accesible solo al propietario. */
    @JvmStatic
    @Throws(IOException::class)
    fun ensurePrivateDir(dir: File?): File {
        if (!dir!!.isDirectory && !dir.mkdirs() && !dir.isDirectory)
            throw IOException("cannot create private directory: " + dir)
        dir.setReadable(false, false)
        dir.setWritable(false, false)
        dir.setExecutable(false, false)
        dir.setReadable(true, true)
        dir.setWritable(true, true)
        dir.setExecutable(true, true)
        return dir
    }

    /**
     * Escribe {@code content} en {@code file} con modo 600, vía fichero
     * temporal aleatorio en el mismo directorio + rename, para que un
     * lector (p. ej. el daemon root) nunca vea un fichero a medias y para
     * no seguir un symlink preexistente en el destino.
     */
    @JvmStatic
    @Throws(IOException::class)
    fun writePrivateFile(file: File?, content: ByteArray?) {
        val parent = file!!.parentFile
        if (parent != null)
            ensurePrivateDir(parent)

        val tmp = File(parent, ".tmp-" + randomHex(8))
        var out: FileOutputStream? = null
        var done = false
        try {
            if (!tmp.createNewFile())
                throw IOException("cannot create temporary private file")
            setOwnerOnly(tmp)
            out = FileOutputStream(tmp)
            out.write(content)
            out.flush()
            out.fd.sync()
            out.close()
            out = null
            setOwnerOnly(tmp)

            // renameTo() sobre un destino existente no es fiable en todos los
            // sistemas de ficheros de Android; borrar antes (delete() sobre un
            // symlink borra el enlace, no el destino).
            if (file.exists() || isSymbolicLink(file)) {
                if (!file.delete())
                    throw IOException("cannot replace private file: " + file.name)
            }
            if (!tmp.renameTo(file))
                throw IOException("cannot move private file into place: " + file.name)
            setOwnerOnly(file)
            done = true
        } finally {
            if (out != null) {
                try {
                    out.close()
                } catch (ignored: IOException) {
                }
            }
            if (!done && tmp.exists())
                tmp.delete()
        }
    }

    /** Lee un fichero privado pequeño y devuelve su contenido sin espacios. */
    @JvmStatic
    @Throws(IOException::class)
    fun readTrimmed(file: File?, maxBytes: Int): String {
        var `in`: InputStream? = null
        try {
            `in` = FileInputStream(file)
            val buffer = ByteArray(maxBytes + 1)
            var total = 0
            var read = 0
            while (total < buffer.size
                && `in`.read(buffer, total, buffer.size - total).also { read = it } != -1
            ) {
                total += read
            }
            if (total > maxBytes)
                throw IOException("private file too large: " + file!!.name)
            return String(buffer, 0, total, Charsets.UTF_8).trim()
        } finally {
            if (`in` != null) {
                try {
                    `in`.close()
                } catch (ignored: IOException) {
                }
            }
        }
    }

    /** true si el último componente de la ruta es un enlace simbólico. */
    @JvmStatic
    @Throws(IOException::class)
    fun isSymbolicLink(file: File?): Boolean {
        val absolute = file!!.absoluteFile
        val parent = absolute.parentFile
        if (parent == null)
            return false
        val expected = File(parent.canonicalFile, absolute.name)
        return absolute.canonicalPath != expected.path
    }

    /**
     * Fase 2 (exportación explícita): copia un fichero privado al
     * directorio que el usuario haya elegido (p. ej. su carpeta de
     * guardado), sin sobrescribir nunca un fichero existente y sin seguir
     * symlinks en el destino. Es la única vía prevista para sacar datos
     * sensibles (pcap, contraseñas olfateadas, sesiones) del almacenamiento
     * privado; nada se exporta automáticamente.
     *
     * @return el fichero creado en {@code destDir}
     */
    @JvmStatic
    @Throws(IOException::class)
    fun exportCopy(src: File?, destDir: File?): File {
        if (src == null || !src.isFile)
            throw IOException("nothing to export")
        if (destDir == null)
            throw IOException("no export directory chosen")
        if (!destDir.isDirectory && !destDir.mkdirs() && !destDir.isDirectory)
            throw IOException("cannot create export directory: " + destDir)

        var name = Pattern.compile("[^A-Za-z0-9._-]").matcher(src.name).replaceAll("_")
        if (name.length == 0 || name.startsWith("."))
            name = "csploit-export-" + name

        var dest = File(destDir, name)
        var suffix = 1
        while (dest.exists() || isSymbolicLink(dest)) {
            dest = File(destDir, name + "." + suffix)
            suffix++
        }

        var `in`: InputStream? = null
        var out: OutputStream? = null
        var done = false
        try {
            `in` = FileInputStream(src)
            out = FileOutputStream(dest)
            val buffer = ByteArray(8192)
            var read: Int
            while (`in`.read(buffer).also { read = it } != -1)
                out.write(buffer, 0, read)
            out.flush()
            done = true
        } finally {
            if (`in` != null) {
                try {
                    `in`.close()
                } catch (ignored: IOException) {
                }
            }
            if (out != null) {
                try {
                    out.close()
                } catch (ignored: IOException) {
                }
            }
            if (!done && dest.exists())
                dest.delete()
        }
        return dest
    }

    /**
     * Intent de compartir un fichero privado mediante FileProvider, con
     * permiso de lectura temporal solo para la app que el usuario elija.
     * Para usar desde la UI cuando el usuario pida exportar/compartir.
     */
    @JvmStatic
    fun buildShareIntent(context: Context?, file: File?, mimeType: String?): Intent {
        val uri: Uri = FileProvider.getUriForFile(context!!, FILE_PROVIDER_AUTHORITY, file!!)
        val intent = Intent(Intent.ACTION_SEND)
        intent.type = mimeType ?: "application/octet-stream"
        intent.putExtra(Intent.EXTRA_STREAM, uri)
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        return intent
    }
}
