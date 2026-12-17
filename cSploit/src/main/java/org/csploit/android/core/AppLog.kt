package org.csploit.android.core

import android.content.Context
import android.content.pm.PackageInfo
import android.os.Build
import java.io.BufferedWriter
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.io.PrintWriter
import java.io.RandomAccessFile
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.regex.Pattern

/**
 * Registro persistente completo de la app, en almacenamiento
 * privado: {@code filesDir/logs/csploit.log} con rotación por
 * tamaño a {@code csploit.log.1} (un solo fichero rotado).
 *
 * <p>Se anota el arranque (con su hora), la navegación principal,
 * cada pulsación instrumentada, los comandos de la terminal con su
 * resultado, los errores capturados y los crashes (handler de
 * excepciones no capturadas que encadena con el anterior). Todo
 * pasa por {@link #redact(String)}: contraseñas, claves, tokens y
 * credenciales en URL nunca se escriben tal cual, y la entrada
 * estándar de un proceso en marcha ni siquiera se pasa aquí (solo
 * se anota que se envió una línea oculta).</p>
 *
 * <p>Escritura síncrona con el fichero abierto y flush por evento:
 * así un crash no pierde lo último anotado. Nunca lanza: si el
 * registro falla, la app sigue.</p>
 */
object AppLog {

    /** Tamaño máximo de cada fichero antes de rotar. */
    // En Java era package-private; en Kotlin queda público.
    const val MAX_FILE_BYTES = 512L * 1024L

    /** Tope por línea anotada (salida de terminal muy larga). */
    const val MAX_LINE_CHARS = 2000

    private const val DIR_NAME = "logs"
    private const val FILE_NAME = "csploit.log"
    private const val ROTATED_NAME = "csploit.log.1"
    private const val EXPORT_NAME = "csploit-registro.txt"
    private const val REDACTED = "[redactado]"

    private val LOCK = Any()
    private var logDir: File? = null
    private var logFile: File? = null
    private var rotatedFile: File? = null
    private var writer: BufferedWriter? = null
    private var currentBytes: Long = 0
    private var initialized: Boolean = false

    /**
     * Inicializa el registro una vez por proceso: abre el fichero,
     * instala el handler de crashes y anota el arranque con hora,
     * versión y Android. Llamar al principio de Application.
     */
    @JvmStatic
    fun init(context: Context?) {
        synchronized(LOCK) {
            if (initialized || context == null)
                return
            try {
                val app = context.applicationContext
                logDir = File(app.filesDir, DIR_NAME)
                if (!logDir!!.isDirectory)
                    logDir!!.mkdirs()
                logFile = File(logDir, FILE_NAME)
                rotatedFile = File(logDir, ROTATED_NAME)
                openWriterLocked()
                initialized = true
                installCrashHandlerLocked()
                var version = "desconocida"
                try {
                    val info: PackageInfo = app.packageManager
                        .getPackageInfo(app.packageName, 0)
                    if (info.versionName != null)
                        version = info.versionName!!
                } catch (ignored: Exception) {
                    // La versión es informativa; el arranque se anota igual.
                }
                writeLocked(
                    "ARRANQUE", "=== cSploit " + version
                        + " · Android " + Build.VERSION.RELEASE
                        + " (API " + Build.VERSION.SDK_INT + ") · "
                        + Build.MANUFACTURER + " " + Build.MODEL
                        + " · arranque del proceso ==="
                )
            } catch (ignored: Throwable) {
                // Sin registro usable la app debe seguir abriendo.
                initialized = false
            }
        }
    }

    @JvmStatic
    fun isInitialized(): Boolean {
        synchronized(LOCK) {
            return initialized
        }
    }

    /** Anota un evento con categoría (BOTON, NAVEGACION, ...). */
    @JvmStatic
    fun log(category: String?, message: String?) {
        synchronized(LOCK) {
            if (!initialized)
                return
            try {
                writeLocked(category, message)
            } catch (ignored: Throwable) {
                // El registro nunca tumba al llamante.
            }
        }
    }

    @JvmStatic
    fun button(what: String?) {
        log("BOTON", what)
    }

    @JvmStatic
    fun navigation(where: String?) {
        log("NAVEGACION", where)
    }

    @JvmStatic
    fun command(command: String?) {
        log("COMANDO", command)
    }

    @JvmStatic
    fun result(what: String?) {
        log("RESULTADO", what)
    }

    @JvmStatic
    fun error(what: String?) {
        log("ERROR", what)
    }

    /** Error capturado con su traza (redactada). */
    @JvmStatic
    fun error(what: String?, throwable: Throwable?) {
        if (throwable == null) {
            error(what)
            return
        }
        val buffer = StringWriter()
        throwable.printStackTrace(PrintWriter(buffer))
        log("ERROR", what + "\n" + buffer.toString())
    }

    /** Flush explícito (antes de leer/exportar). */
    @JvmStatic
    fun flush() {
        synchronized(LOCK) {
            flushLocked()
        }
    }

    /** Bytes totales del registro (actual + rotado). */
    @JvmStatic
    fun totalBytes(): Long {
        synchronized(LOCK) {
            flushLocked()
            var total: Long = 0
            if (logFile != null && logFile!!.isFile)
                total += logFile!!.length()
            if (rotatedFile != null && rotatedFile!!.isFile)
                total += rotatedFile!!.length()
            return total
        }
    }

    /**
     * Últimos {@code maxChars} caracteres del registro completo
     * (rotado + actual, en orden cronológico), para la pantalla.
     */
    @JvmStatic
    fun readTail(maxChars: Int): String {
        synchronized(LOCK) {
            flushLocked()
            val builder = StringBuilder()
            appendFileTailLocked(rotatedFile, maxChars, builder)
            appendFileTailLocked(logFile, maxChars, builder)
            var text = builder.toString()
            if (text.length > maxChars)
                text = text.substring(text.length - maxChars)
            return text
        }
    }

    /**
     * Fichero único con todo el registro (rotado + actual) para
     * compartir/exportar, en filesDir/logs (FileProvider ya cubre
     * filesDir). Devuelve null si no se pudo crear.
     */
    @JvmStatic
    fun exportFile(): File? {
        synchronized(LOCK) {
            if (!initialized || logDir == null)
                return null
            flushLocked()
            val export = File(logDir, EXPORT_NAME)
            var out: FileOutputStream? = null
            try {
                out = FileOutputStream(export, false)
                copyFileLocked(rotatedFile, out)
                copyFileLocked(logFile, out)
                out.flush()
                return export
            } catch (ignored: Throwable) {
                return null
            } finally {
                if (out != null) {
                    try {
                        out.close()
                    } catch (ignored: Exception) {
                    }
                }
            }
        }
    }

    /** Borra el registro entero y deja constancia del borrado. */
    @JvmStatic
    fun clear() {
        synchronized(LOCK) {
            if (!initialized)
                return
            try {
                closeWriterLocked()
                if (logFile != null)
                    logFile!!.delete()
                if (rotatedFile != null)
                    rotatedFile!!.delete()
                val export = File(logDir, EXPORT_NAME)
                export.delete()
                openWriterLocked()
                writeLocked(
                    "REGISTRO",
                    "Registro borrado por el usuario."
                )
            } catch (ignored: Throwable) {
                // Si no se puede reabrir, se reintenta en el próximo uso.
            }
        }
    }

    // ------------------------------------------------------------------
    // Escritura y rotación
    // ------------------------------------------------------------------

    @Throws(Exception::class)
    private fun openWriterLocked() {
        currentBytes = if (logFile!!.isFile) logFile!!.length() else 0
        writer = BufferedWriter(
            OutputStreamWriter(
                FileOutputStream(logFile, true), "UTF-8"
            )
        )
        PrivateFiles.setOwnerOnly(logFile)
    }

    private fun closeWriterLocked() {
        if (writer != null) {
            try {
                writer!!.flush()
                writer!!.close()
            } catch (ignored: Exception) {
            }
            writer = null
        }
    }

    private fun flushLocked() {
        if (writer != null) {
            try {
                writer!!.flush()
            } catch (ignored: Exception) {
            }
        }
    }

    private fun rotateLocked() {
        try {
            closeWriterLocked()
            if (rotatedFile!!.exists())
                rotatedFile!!.delete()
            if (logFile!!.exists())
                logFile!!.renameTo(rotatedFile)
            openWriterLocked()
        } catch (ignored: Throwable) {
            // Si la rotación falla se sigue escribiendo donde se pueda.
            try {
                if (writer == null)
                    openWriterLocked()
            } catch (ignoredAgain: Throwable) {
            }
        }
    }

    @Throws(Exception::class)
    private fun writeLocked(category: String?, message: String?) {
        if (writer == null)
            openWriterLocked()
        if (currentBytes >= MAX_FILE_BYTES)
            rotateLocked()
        val stamp = SimpleDateFormat(
            "yyyy-MM-dd HH:mm:ss.SSS",
            Locale.US
        ).format(Date())
        val clean = redact(message ?: "")
        // Traza multilínea: cada línea con su marca, sin perder orden.
        for (line in Pattern.compile("\n").split(clean, -1)) {
            val trimmed = if (line.length > MAX_LINE_CHARS)
                line.substring(0, MAX_LINE_CHARS) + "…[truncado]"
            else
                line
            val entry = stamp + " [" + category + "] " + trimmed + "\n"
            writer!!.write(entry)
            currentBytes += entry.toByteArray(Charsets.UTF_8).size.toLong()
        }
        writer!!.flush()
    }

    private fun appendFileTailLocked(
        file: File?, maxChars: Int,
        builder: StringBuilder
    ) {
        if (file == null || !file.isFile || file.length() == 0L)
            return
        try {
            // Solo se lee la cola necesaria para la pantalla.
            val skip = Math.max(0L, file.length() - maxChars * 2L)
            val raf = RandomAccessFile(file, "r")
            try {
                raf.seek(skip)
                val buffer = ByteArray(
                    Math.min(
                        file.length() - skip, maxChars * 2L
                    ).toInt()
                )
                val read = raf.read(buffer)
                if (read > 0)
                    builder.append(String(buffer, 0, read, Charsets.UTF_8))
            } finally {
                raf.close()
            }
        } catch (ignored: Throwable) {
            // Pantalla sin esa parte; el fichero sigue en disco.
        }
    }

    @Throws(Exception::class)
    private fun copyFileLocked(file: File?, out: FileOutputStream) {
        if (file == null || !file.isFile)
            return
        val `in` = FileInputStream(file)
        try {
            val buffer = ByteArray(8192)
            var read: Int
            while (`in`.read(buffer).also { read = it } > 0)
                out.write(buffer, 0, read)
        } finally {
            `in`.close()
        }
    }

    private fun installCrashHandlerLocked() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                error(
                    "Crash no capturado en hilo "
                        + thread.name, throwable
                )
                flush()
            } catch (ignored: Throwable) {
                // Nunca tapar el crash original.
            }
            if (previous != null)
                previous.uncaughtException(thread, throwable)
        }
    }

    // ------------------------------------------------------------------
    // Redacción de secretos (pura, testeable)
    // ------------------------------------------------------------------

    private val SECRET_KEY =
        "(?:password|passwd|pwd|pass|contrase(?:ñ|n)a|clave|token|" +
            "secret|api[-_]?key|access[-_]?key|private[-_]?key|" +
            "authorization|cookie|session|credential)"

    // Orden importa: Bearer/PEM/URL antes que clave=valor, para
    // que «Authorization: Bearer <redacted>» no redacte solo «Bearer».
    private val REDACTIONS = arrayOf(
        // Bloques PEM (clave privada)
        Pattern.compile(
            "(?s)-----BEGIN [^-]*PRIVATE KEY-----"
                + ".*?-----END [^-]*PRIVATE KEY-----"
        ),
        // Authorization: Bearer <redacted> / Bearer <redacted> suelto
        Pattern.compile("(?i)(\\bBearer\\s+)\\S+"),
        // credenciales en URL: esquema://usuario:clave@host
        Pattern.compile("(://[^/\\s:@]+:)[^/\\s@]+(@)"),
        // adb pair <host:puerto> <código de emparejamiento>
        Pattern.compile("(?i)(\\badb\\s+pair\\s+\\S+\\s+)\\S+"),
        // --password valor / --token=<redacted>
        Pattern.compile("(?i)(--" + SECRET_KEY + "(?:=|\\s+))\\S+"),
        // clave=valor / clave: valor
        Pattern.compile(
            "(?i)(\\b" + SECRET_KEY
                + "\\b\\s*[:=]\\s*)\\S+"
        ),
        // clave valor (set PASSWORD x), sin comerse palabras
        // normales («clave de firma» no es un secreto)
        Pattern.compile(
            "(?i)(\\b" + SECRET_KEY + "\\b\\s+)"
                + "(?!(?:de|la|el|los|las|sin|no|es|y|en|del|"
                + "para|con|una|un)\\b)\\S+"
        )
    )

    private val REPLACEMENTS = arrayOf(
        REDACTED,
        "$1" + REDACTED,
        "$1" + REDACTED + "$2",
        "$1" + REDACTED,
        "$1" + REDACTED,
        "$1" + REDACTED,
        "$1" + REDACTED
    )

    /**
     * Sustituye secretos por {@code [redactado]} conservando el
     * resto del texto. No toca hashes etiquetados como sha256 ni
     * nombres de paquete: solo valores tras claves conocidas,
     * Bearer, credenciales en URL, código de emparejamiento adb y
     * bloques PEM.
     */
    @JvmStatic
    fun redact(text: String?): String {
        if (text == null)
            return ""
        var result = text
        for (i in REDACTIONS.indices)
            result = REDACTIONS[i].matcher(result)
                .replaceAll(REPLACEMENTS[i])
        return result
    }
}
