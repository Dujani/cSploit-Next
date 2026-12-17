package org.csploit.android.core;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Build;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.RandomAccessFile;
import java.io.StringWriter;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.regex.Pattern;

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
public final class AppLog {

    /** Tamaño máximo de cada fichero antes de rotar. */
    static final long MAX_FILE_BYTES = 512L * 1024L;
    /** Tope por línea anotada (salida de terminal muy larga). */
    static final int MAX_LINE_CHARS = 2000;

    private static final String DIR_NAME = "logs";
    private static final String FILE_NAME = "csploit.log";
    private static final String ROTATED_NAME = "csploit.log.1";
    private static final String EXPORT_NAME = "csploit-registro.txt";
    private static final String REDACTED = "[redactado]";

    private static final Object LOCK = new Object();
    private static File logDir;
    private static File logFile;
    private static File rotatedFile;
    private static BufferedWriter writer;
    private static long currentBytes;
    private static boolean initialized;

    private AppLog() {
    }

    /**
     * Inicializa el registro una vez por proceso: abre el fichero,
     * instala el handler de crashes y anota el arranque con hora,
     * versión y Android. Llamar al principio de Application.
     */
    public static void init(Context context) {
        synchronized (LOCK) {
            if (initialized || context == null)
                return;
            try {
                Context app = context.getApplicationContext();
                logDir = new File(app.getFilesDir(), DIR_NAME);
                if (!logDir.isDirectory())
                    logDir.mkdirs();
                logFile = new File(logDir, FILE_NAME);
                rotatedFile = new File(logDir, ROTATED_NAME);
                openWriterLocked();
                initialized = true;
                installCrashHandlerLocked();
                String version = "desconocida";
                try {
                    PackageInfo info = app.getPackageManager()
                            .getPackageInfo(app.getPackageName(), 0);
                    if (info.versionName != null)
                        version = info.versionName;
                } catch (Exception ignored) {
                    // La versión es informativa; el arranque se anota igual.
                }
                writeLocked("ARRANQUE", "=== cSploit " + version
                        + " · Android " + Build.VERSION.RELEASE
                        + " (API " + Build.VERSION.SDK_INT + ") · "
                        + Build.MANUFACTURER + " " + Build.MODEL
                        + " · arranque del proceso ===");
            } catch (Throwable ignored) {
                // Sin registro usable la app debe seguir abriendo.
                initialized = false;
            }
        }
    }

    public static boolean isInitialized() {
        synchronized (LOCK) {
            return initialized;
        }
    }

    /** Anota un evento con categoría (BOTON, NAVEGACION, ...). */
    public static void log(String category, String message) {
        synchronized (LOCK) {
            if (!initialized)
                return;
            try {
                writeLocked(category, message);
            } catch (Throwable ignored) {
                // El registro nunca tumba al llamante.
            }
        }
    }

    public static void button(String what) {
        log("BOTON", what);
    }

    public static void navigation(String where) {
        log("NAVEGACION", where);
    }

    public static void command(String command) {
        log("COMANDO", command);
    }

    public static void result(String what) {
        log("RESULTADO", what);
    }

    public static void error(String what) {
        log("ERROR", what);
    }

    /** Error capturado con su traza (redactada). */
    public static void error(String what, Throwable throwable) {
        if (throwable == null) {
            error(what);
            return;
        }
        StringWriter buffer = new StringWriter();
        throwable.printStackTrace(new PrintWriter(buffer));
        log("ERROR", what + "\n" + buffer.toString());
    }

    /** Flush explícito (antes de leer/exportar). */
    public static void flush() {
        synchronized (LOCK) {
            flushLocked();
        }
    }

    /** Bytes totales del registro (actual + rotado). */
    public static long totalBytes() {
        synchronized (LOCK) {
            flushLocked();
            long total = 0;
            if (logFile != null && logFile.isFile())
                total += logFile.length();
            if (rotatedFile != null && rotatedFile.isFile())
                total += rotatedFile.length();
            return total;
        }
    }

    /**
     * Últimos {@code maxChars} caracteres del registro completo
     * (rotado + actual, en orden cronológico), para la pantalla.
     */
    public static String readTail(int maxChars) {
        synchronized (LOCK) {
            flushLocked();
            StringBuilder builder = new StringBuilder();
            appendFileTailLocked(rotatedFile, maxChars, builder);
            appendFileTailLocked(logFile, maxChars, builder);
            String text = builder.toString();
            if (text.length() > maxChars)
                text = text.substring(text.length() - maxChars);
            return text;
        }
    }

    /**
     * Fichero único con todo el registro (rotado + actual) para
     * compartir/exportar, en filesDir/logs (FileProvider ya cubre
     * filesDir). Devuelve null si no se pudo crear.
     */
    public static File exportFile() {
        synchronized (LOCK) {
            if (!initialized || logDir == null)
                return null;
            flushLocked();
            File export = new File(logDir, EXPORT_NAME);
            FileOutputStream out = null;
            try {
                out = new FileOutputStream(export, false);
                copyFileLocked(rotatedFile, out);
                copyFileLocked(logFile, out);
                out.flush();
                return export;
            } catch (Throwable ignored) {
                return null;
            } finally {
                if (out != null) {
                    try {
                        out.close();
                    } catch (Exception ignored) {
                    }
                }
            }
        }
    }

    /** Borra el registro entero y deja constancia del borrado. */
    public static void clear() {
        synchronized (LOCK) {
            if (!initialized)
                return;
            try {
                closeWriterLocked();
                if (logFile != null)
                    logFile.delete();
                if (rotatedFile != null)
                    rotatedFile.delete();
                File export = new File(logDir, EXPORT_NAME);
                export.delete();
                openWriterLocked();
                writeLocked("REGISTRO",
                        "Registro borrado por el usuario.");
            } catch (Throwable ignored) {
                // Si no se puede reabrir, se reintenta en el próximo uso.
            }
        }
    }

    // ------------------------------------------------------------------
    // Escritura y rotación
    // ------------------------------------------------------------------

    private static void openWriterLocked() throws Exception {
        currentBytes = logFile.isFile() ? logFile.length() : 0;
        writer = new BufferedWriter(new OutputStreamWriter(
                new FileOutputStream(logFile, true), "UTF-8"));
        PrivateFiles.setOwnerOnly(logFile);
    }

    private static void closeWriterLocked() {
        if (writer != null) {
            try {
                writer.flush();
                writer.close();
            } catch (Exception ignored) {
            }
            writer = null;
        }
    }

    private static void flushLocked() {
        if (writer != null) {
            try {
                writer.flush();
            } catch (Exception ignored) {
            }
        }
    }

    private static void rotateLocked() {
        try {
            closeWriterLocked();
            if (rotatedFile.exists())
                rotatedFile.delete();
            if (logFile.exists())
                logFile.renameTo(rotatedFile);
            openWriterLocked();
        } catch (Throwable ignored) {
            // Si la rotación falla se sigue escribiendo donde se pueda.
            try {
                if (writer == null)
                    openWriterLocked();
            } catch (Throwable ignoredAgain) {
            }
        }
    }

    private static void writeLocked(String category, String message)
            throws Exception {
        if (writer == null)
            openWriterLocked();
        if (currentBytes >= MAX_FILE_BYTES)
            rotateLocked();
        String stamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS",
                Locale.US).format(new Date());
        String clean = redact(message == null ? "" : message);
        // Traza multilínea: cada línea con su marca, sin perder orden.
        for (String line : clean.split("\n", -1)) {
            String trimmed = line.length() > MAX_LINE_CHARS
                    ? line.substring(0, MAX_LINE_CHARS) + "…[truncado]"
                    : line;
            String entry = stamp + " [" + category + "] " + trimmed
                    + "\n";
            writer.write(entry);
            currentBytes += entry.getBytes("UTF-8").length;
        }
        writer.flush();
    }

    private static void appendFileTailLocked(File file, int maxChars,
                                             StringBuilder builder) {
        if (file == null || !file.isFile() || file.length() == 0)
            return;
        try {
            // Solo se lee la cola necesaria para la pantalla.
            long skip = Math.max(0, file.length() - maxChars * 2L);
            RandomAccessFile raf = new RandomAccessFile(file, "r");
            try {
                raf.seek(skip);
                byte[] buffer = new byte[(int) Math.min(
                        file.length() - skip, maxChars * 2L)];
                int read = raf.read(buffer);
                if (read > 0)
                    builder.append(new String(buffer, 0, read, "UTF-8"));
            } finally {
                raf.close();
            }
        } catch (Throwable ignored) {
            // Pantalla sin esa parte; el fichero sigue en disco.
        }
    }

    private static void copyFileLocked(File file, FileOutputStream out)
            throws Exception {
        if (file == null || !file.isFile())
            return;
        FileInputStream in = new FileInputStream(file);
        try {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) > 0)
                out.write(buffer, 0, read);
        } finally {
            in.close();
        }
    }

    private static void installCrashHandlerLocked() {
        final Thread.UncaughtExceptionHandler previous =
                Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler(
                new Thread.UncaughtExceptionHandler() {
                    @Override
                    public void uncaughtException(Thread thread,
                                                  Throwable throwable) {
                        try {
                            error("Crash no capturado en hilo "
                                    + thread.getName(), throwable);
                            flush();
                        } catch (Throwable ignored) {
                            // Nunca tapar el crash original.
                        }
                        if (previous != null)
                            previous.uncaughtException(thread, throwable);
                    }
                });
    }

    // ------------------------------------------------------------------
    // Redacción de secretos (pura, testeable)
    // ------------------------------------------------------------------

    private static final String SECRET_KEY =
            "(?:password|passwd|pwd|pass|contrase(?:ñ|n)a|clave|token|"
                    + "secret|api[-_]?key|access[-_]?key|private[-_]?key|"
                    + "authorization|cookie|session|credential)";

    // Orden importa: Bearer/PEM/URL antes que clave=valor, para
    // que «Authorization: Bearer x» no redacte solo «Bearer».
    private static final Pattern[] REDACTIONS = new Pattern[]{
            // Bloques PEM (clave privada)
            Pattern.compile("(?s)-----BEGIN [^-]*PRIVATE KEY-----"
                    + ".*?-----END [^-]*PRIVATE KEY-----"),
            // Authorization: Bearer xxx / Bearer xxx suelto
            Pattern.compile("(?i)(\\bBearer\\s+)\\S+"),
            // credenciales en URL: esquema://usuario:clave@host
            Pattern.compile("(://[^/\\s:@]+:)[^/\\s@]+(@)"),
            // adb pair <host:puerto> <código de emparejamiento>
            Pattern.compile("(?i)(\\badb\\s+pair\\s+\\S+\\s+)\\S+"),
            // --password valor / --token=valor
            Pattern.compile("(?i)(--" + SECRET_KEY + "(?:=|\\s+))\\S+"),
            // clave=valor / clave: valor
            Pattern.compile("(?i)(\\b" + SECRET_KEY
                    + "\\b\\s*[:=]\\s*)\\S+"),
            // clave valor (set PASSWORD x), sin comerse palabras
            // normales («clave de firma» no es un secreto)
            Pattern.compile("(?i)(\\b" + SECRET_KEY + "\\b\\s+)"
                    + "(?!(?:de|la|el|los|las|sin|no|es|y|en|del|"
                    + "para|con|una|un)\\b)\\S+"),
    };

    private static final String[] REPLACEMENTS = new String[]{
            REDACTED,
            "$1" + REDACTED,
            "$1" + REDACTED + "$2",
            "$1" + REDACTED,
            "$1" + REDACTED,
            "$1" + REDACTED,
            "$1" + REDACTED,
    };

    /**
     * Sustituye secretos por {@code [redactado]} conservando el
     * resto del texto. No toca hashes etiquetados como sha256 ni
     * nombres de paquete: solo valores tras claves conocidas,
     * Bearer, credenciales en URL, código de emparejamiento adb y
     * bloques PEM.
     */
    public static String redact(String text) {
        if (text == null)
            return "";
        String result = text;
        for (int i = 0; i < REDACTIONS.length; i++)
            result = REDACTIONS[i].matcher(result)
                    .replaceAll(REPLACEMENTS[i]);
        return result;
    }
}
