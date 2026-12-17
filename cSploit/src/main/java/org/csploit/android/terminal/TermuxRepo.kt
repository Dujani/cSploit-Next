package org.csploit.android.terminal

import android.content.Context
import android.system.Os
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.ArrayList
import java.util.LinkedHashMap
import java.util.LinkedHashSet
import java.util.Locale
import java.util.regex.Pattern
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream

/**
 * Compatibilidad con los repositorios oficiales de Termux.
 *
 * Los paquetes de Termux son .deb ARM64 compilados para el prefijo
 * /data/data/com.termux/files/usr. Aqui se descargan del repositorio
 * oficial (packages.termux.dev, termux-main), se verifica su SHA-256
 * contra el indice Packages, se resuelven dependencias y se extraen
 * en filesDir/termux/usr de esta app.
 *
 * Limite honesto de ejecucion: con targetSdk 34 Android (W^X) impide
 * ejecutar binarios desde filesDir. La via real es proot empaquetado
 * en el APK (nativeLibraryDir): se enlaza el prefijo propio sobre
 * /data/data/com.termux/files/usr dentro de la vista proot y el
 * loader de proot mapea el binario sin execve sobre datos de la app.
 * Sin proot ni root, instalar funciona pero ejecutar puede fallar
 * con "Permission denied"; se dice, no se finge.
 */
class TermuxRepo(context: Context?) {

    fun interface Output {
        fun line(text: String?)
    }

    class PackageInfo {
        @JvmField
        var name: String? = null

        @JvmField
        var version: String? = null

        @JvmField
        var filename: String? = null

        @JvmField
        var sha256: String? = null

        @JvmField
        var size: Long = 0

        @JvmField
        var depends: String? = null

        @JvmField
        var description: String? = null
    }

    private val baseDir: File = File(context!!.filesDir, "termux")
    private val mPrefixDir: File = File(baseDir, "usr")
    private val indexFile: File = File(baseDir, "Packages")
    private val registryFile: File = File(baseDir, "installed.txt")

    fun prefixDir(): File {
        return mPrefixDir
    }

    fun binDir(): File {
        return File(mPrefixDir, "bin")
    }

    // ------------------------------------------------------------------
    // Comandos termux / pkg
    // ------------------------------------------------------------------

    fun execute(command: String?, out: Output?) {
        val parts = Pattern.compile("\\s+").split(command!!.trim())
        val sub = if (parts.size > 1) parts[1] else "help"
        try {
            if ("help" == sub || parts.size == 1) {
                out!!.line(
                    "termux update            descarga el indice" +
                        " oficial de Termux (aarch64)"
                )
                out.line("termux search <texto>    busca paquetes")
                out.line(
                    "termux install <paquete> instala con sus" +
                        " dependencias en el prefijo propio"
                )
                out.line("termux list              paquetes instalados")
                out.line(
                    "termux run <comando...>  ejecuta una" +
                        " herramienta instalada (via proot si esta)"
                )
                out.line(
                    "«pkg install <paquete>» y «apt install" +
                        " <paquete>» equivalen a «termux install»" +
                        " en shell Android/Shizuku/Root; dentro de" +
                        " una distribución usan su gestor real."
                )
                out.line(
                    "Repositorio: " + REPO_BASE +
                        " (estable, main, aarch64)."
                )
            } else if ("update" == sub) {
                val index = updateIndex(out)
                out!!.line(
                    "Indice actualizado: " + index.size +
                        " paquetes disponibles."
                )
            } else if ("search" == sub) {
                if (parts.size < 3) {
                    out!!.line("Uso: termux search <texto>")
                    return
                }
                val index = loadIndex(out)
                val needle = parts[2].lowercase(Locale.US)
                var shown = 0
                for (info in index.values) {
                    val hay = (info.name + " " +
                        (info.description ?: ""))
                        .lowercase(Locale.US)
                    if (hay.contains(needle)) {
                        out!!.line(
                            info.name + " " + info.version +
                                (if (info.description == null) ""
                                else " - " + info.description)
                        )
                        if (++shown >= 50) {
                            out.line(
                                "... (50 primeros; afina la" +
                                    " busqueda)"
                            )
                            break
                        }
                    }
                }
                if (shown == 0)
                    out!!.line("Sin resultados para «" + parts[2] + "».")
            } else if ("install" == sub) {
                val packages = installPackages(command)
                if (packages.isEmpty()) {
                    out!!.line(
                        "Uso: pkg/apt install <herramienta>" +
                            " [otra...]"
                    )
                    return
                }
                // Cada herramienta se instala individualmente,
                // con sus dependencias, en el orden pedido.
                for (pkg in packages)
                    install(pkg, out)
            } else if ("list" == sub
                || "list-installed" == sub
            ) {
                val installed = installedPackages()
                if (installed.isEmpty())
                    out!!.line(
                        "Ningun paquete Termux instalado todavia." +
                            " Prueba «termux update» y luego" +
                            " «termux install <paquete>»."
                    )
                for (name in installed)
                    out!!.line(name)
            } else if ("run" == sub) {
                out!!.line(
                    "«termux run» lo atiende la terminal para" +
                        " lanzar el proceso; escribe el comando" +
                        " tras run."
                )
            } else {
                out!!.line(
                    "Subcomando no conocido: " + sub +
                        ". Prueba «termux help»."
                )
            }
        } catch (e: Exception) {
            out!!.line("Error Termux: " + e.message)
        }
    }

    fun installedPackages(): Set<String> {
        val installed = LinkedHashSet<String>()
        if (!registryFile.isFile)
            return installed
        try {
            val reader = BufferedReader(
                InputStreamReader(
                    FileInputStream(registryFile),
                    StandardCharsets.UTF_8
                )
            )
            try {
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    line = line!!.trim()
                    if (line!!.isNotEmpty())
                        installed.add(Pattern.compile("\\s+").split(line)[0])
                }
            } finally {
                reader.close()
            }
        } catch (ignored: IOException) {
            // Registro ilegible: se trata como vacio y se dice al
            // instalar; no se inventan paquetes.
        }
        return installed
    }

    @Throws(Exception::class)
    private fun loadIndex(out: Output?): Map<String, PackageInfo> {
        if (!indexFile.isFile) {
            out!!.line("Sin indice local: descargando el oficial...")
            return updateIndex(out)
        }
        return parseIndex(readText(indexFile))
    }

    @Throws(Exception::class)
    private fun updateIndex(out: Output?): Map<String, PackageInfo> {
        if (!baseDir.exists() && !baseDir.mkdirs())
            throw IOException("No se pudo crear " + baseDir)
        val tmp = File(baseDir, "Packages.tmp")
        downloadTo(INDEX_URL, tmp, null)
        if (!tmp.renameTo(indexFile)) {
            copyFile(tmp, indexFile)
            tmp.delete()
        }
        return parseIndex(readText(indexFile))
    }

    @Throws(Exception::class)
    private fun install(name: String?, out: Output?) {
        val index = loadIndex(out)
        val installed = installedPackages()
        if (name != null && installed.contains(name)) {
            out!!.line(
                name + " ya esta instalado en el prefijo" +
                    " Termux propio."
            )
            return
        }
        val missing = ArrayList<String>()
        val order = resolve(
            index, name,
            LinkedHashSet(installed), missing
        )
        if (order.isEmpty()) {
            out!!.line(
                "Paquete no encontrado en el repositorio" +
                    " oficial de Termux: " + name
            )
            return
        }
        if (missing.isNotEmpty())
            out!!.line(
                "Aviso: dependencias no presentes en el indice" +
                    " (se continua sin ellas): " + missing
            )
        var total: Long = 0
        for (info in order)
            total += info.size
        out!!.line(
            "Se instalaran " + order.size + " paquete(s), " +
                (total / 1024) + " KiB de descarga: " +
                namesOf(order)
        )
        val cache = File(baseDir, "cache")
        if (!cache.exists() && !cache.mkdirs())
            throw IOException("No se pudo crear " + cache)
        for (info in order) {
            val deb = File(
                cache, info.name + "_" +
                    info.version + "_aarch64.deb"
            )
            out.line(
                "Descargando " + info.name + " " + info.version +
                    "..."
            )
            val sha = downloadTo(
                REPO_BASE + "/" + info.filename,
                deb, null
            )
            if (info.sha256 != null
                && !info.sha256.equals(sha, ignoreCase = true)
            ) {
                deb.delete()
                throw IOException(
                    "SHA-256 no coincide en " +
                        info.name + ": descarga rechazada."
                )
            }
            extractDeb(deb, out)
            appendRegistry(info)
            out.line(
                "Instalado " + info.name + " " + info.version +
                    " (SHA-256 verificado)."
            )
        }
        out.line(
            "Listo. Ejecuta con «termux run " + name +
                " ...» o el binario desde el prefijo " + binDir() +
                ". Sin proot en el APK ni root, Android puede" +
                " impedir ejecutar binarios desde datos de la app" +
                " (W^X, targetSdk 34)."
        )
    }

    @Throws(IOException::class)
    private fun appendRegistry(info: PackageInfo) {
        val out: OutputStream = BufferedOutputStream(
            FileOutputStream(registryFile, true)
        )
        try {
            out.write(
                (info.name + " " + info.version + "\n")
                    .toByteArray(StandardCharsets.UTF_8)
            )
        } finally {
            out.close()
        }
    }

    // ------------------------------------------------------------------
    // .deb: ar + data.tar.xz/gz, prefijo Termux -> prefijo propio
    // ------------------------------------------------------------------

    /** Extrae el data.tar de un .deb sobre el prefijo propio. */
    @Throws(Exception::class)
    fun extractDeb(deb: File?, out: Output?) {
        val all = readAll(deb!!)
        if (all.size < 8
            || "!<arch>\n" != String(all, 0, 8, StandardCharsets.US_ASCII)
        )
            throw IOException(
                "No es un .deb (falta cabecera ar): " + deb.name
            )
        var offset = 8
        var extracted = false
        while (offset + 60 <= all.size) {
            val name = String(
                all, offset, 16,
                StandardCharsets.US_ASCII
            ).trim()
            val sizeText = String(
                all, offset + 48, 10,
                StandardCharsets.US_ASCII
            ).trim()
            val size: Long
            try {
                size = java.lang.Long.parseLong(sizeText)
            } catch (e: NumberFormatException) {
                throw IOException(
                    "Cabecera ar corrupta en " + deb.name
                )
            }
            val dataStart = offset + 60
            if (name.startsWith("data.tar")) {
                val raw: InputStream = BufferedInputStream(
                    ByteArrayInputStream(
                        all,
                        dataStart, size.toInt()
                    )
                )
                val tar: InputStream
                if (name.endsWith(".xz"))
                    tar = XZCompressorInputStream(raw)
                else if (name.endsWith(".gz"))
                    tar = GzipCompressorInputStream(raw)
                else if (name == "data.tar")
                    tar = raw
                else
                    throw IOException(
                        "Compresion de .deb no" +
                            " soportada todavia: " + name
                    )
                try {
                    extractDataTar(tar, out)
                } finally {
                    tar.close()
                }
                extracted = true
            }
            offset = dataStart + size.toInt() + (if (size % 2 == 1L) 1 else 0)
        }
        if (!extracted)
            throw IOException(
                "El .deb no trae data.tar: " + deb.name
            )
    }

    @Throws(Exception::class)
    private fun extractDataTar(tarIn: InputStream?, out: Output?) {
        val tar = TarArchiveInputStream(tarIn)
        var entry: TarArchiveEntry?
        var skipped = 0
        while (tar.nextTarEntry.also { entry = it } != null) {
            var name = entry!!.name
            while (name.startsWith("./"))
                name = name.substring(2)
            if (!name.startsWith(DEB_PREFIX)) {
                skipped++
                continue
            }
            val relative = name.substring(DEB_PREFIX.length)
            if (relative.isEmpty() || relative.contains("..")) {
                skipped++
                continue
            }
            val target = File(mPrefixDir, relative)
            if (entry.isDirectory) {
                target.mkdirs()
                continue
            }
            val parent = target.parentFile
            if (parent != null && !parent.exists())
                parent.mkdirs()
            if (entry.isSymbolicLink || entry.isLink) {
                var linkName = entry.linkName
                // Enlaces absolutos al prefijo Termux -> prefijo
                // propio; relativos se conservan tal cual.
                if (linkName.startsWith(TERMUX_PREFIX + "/"))
                    linkName = File(
                        mPrefixDir,
                        linkName.substring(
                            TERMUX_PREFIX.length + 1
                        )
                    ).absolutePath
                target.delete()
                try {
                    Os.symlink(linkName, target.absolutePath)
                } catch (e: Exception) {
                    skipped++
                }
                continue
            }
            if (!entry.isFile) {
                skipped++
                continue
            }
            val fileOut: OutputStream = BufferedOutputStream(
                FileOutputStream(target)
            )
            try {
                val buffer = ByteArray(64 * 1024)
                var read: Int
                while (tar.read(buffer).also { read = it } != -1)
                    fileOut.write(buffer, 0, read)
            } finally {
                fileOut.close()
            }
            val mode = entry.mode
            // 64 = 0100 octal (Kotlin sin literales octales).
            if ((mode and 64) != 0)
                target.setExecutable(true, false)
            target.setReadable(true, false)
            if (relative.startsWith("bin/"))
                rewriteShebang(target)
        }
        if (skipped > 0)
            out!!.line(
                "Entradas fuera del prefijo Termux omitidas: " +
                    skipped
            )
    }

    /**
     * Los scripts de Termux traen shebang al prefijo oficial; se
     * reescribe al prefijo propio para que el interprete exista.
     */
    private fun rewriteShebang(file: File) {
        try {
            val head = ByteArray(256)
            val `in`: InputStream = FileInputStream(file)
            val read: Int
            try {
                read = `in`.read(head)
            } finally {
                `in`.close()
            }
            if (read < 2 || head[0] != '#'.code.toByte()
                || head[1] != '!'.code.toByte()
            )
                return
            val first = String(
                head, 0, read,
                StandardCharsets.UTF_8
            )
            val newline = first.indexOf('\n')
            if (newline < 0)
                return
            val shebang = first.substring(0, newline)
            if (!shebang.contains(TERMUX_PREFIX))
                return
            val fixed = shebang.replace(
                TERMUX_PREFIX,
                mPrefixDir.absolutePath
            )
            val all = readAll(file)
            val rebuilt = ByteArrayOutputStream()
            rebuilt.write(fixed.toByteArray(StandardCharsets.UTF_8))
            rebuilt.write(all, newline, all.size - newline)
            val out: OutputStream = BufferedOutputStream(
                FileOutputStream(file)
            )
            try {
                out.write(rebuilt.toByteArray())
            } finally {
                out.close()
            }
            file.setExecutable(true, false)
        } catch (ignored: IOException) {
            // Si no se puede reescribir, el error saldra al ejecutar.
        }
    }

    companion object {
        const val REPO_BASE =
            "https://packages.termux.dev/apt/termux-main"

        @JvmField
        val INDEX_URL: String = REPO_BASE +
            "/dists/stable/main/binary-aarch64/Packages"

        const val TERMUX_PREFIX =
            "/data/data/com.termux/files/usr"

        private const val DEB_PREFIX =
            "data/data/com.termux/files/usr/"

        @JvmStatic
        fun isTermuxCommand(command: String?): Boolean {
            val trimmed = command!!.trim()
            return trimmed == "termux"
                || trimmed.startsWith("termux ")
                || trimmed == "pkg"
                || trimmed.startsWith("pkg ")
        }

        /** apt/apt-get/pkg como gestor según el modo de shell. */
        @JvmStatic
        fun isPackageCommand(command: String?): Boolean {
            if (command == null)
                return false
            val trimmed = command.trim()
            return isTermuxCommand(trimmed)
                || trimmed == "apt"
                || trimmed.startsWith("apt ")
                || trimmed == "apt-get"
                || trimmed.startsWith("apt-get ")
        }

        /**
         * Paquetes de «apt/pkg install [-y] a b c», en orden y sin
         * banderas. Vacío si no es un install válido.
         */
        @JvmStatic
        fun installPackages(command: String?): List<String> {
            val packages = ArrayList<String>()
            if (command == null)
                return packages
            val parts = Pattern.compile("\\s+").split(command.trim())
            if (parts.size < 3 || "install" != parts[1])
                return packages
            for (i in 2 until parts.size) {
                val part = parts[i]
                if (part.startsWith("-"))
                    continue
                if (Pattern.compile("[A-Za-z0-9][A-Za-z0-9._+\\-]*")
                        .matcher(part).matches()
                )
                    packages.add(part)
            }
            return packages
        }

        /** Subcomando apt/pkg/termux normalizado, o null. */
        @JvmStatic
        fun packageSubcommand(command: String?): String? {
            if (!isPackageCommand(command))
                return null
            val parts = Pattern.compile("\\s+").split(command!!.trim())
            return if (parts.size > 1) parts[1] else "help"
        }

        // ------------------------------------------------------------------
        // Indice Packages
        // ------------------------------------------------------------------

        /** Parsea el indice Packages de un repositorio apt. */
        @JvmStatic
        fun parseIndex(text: String?): Map<String, PackageInfo> {
            val packages = LinkedHashMap<String, PackageInfo>()
            var current: PackageInfo? = null
            var lastField: String? = null
            for (rawLine in Pattern.compile("\n").split(text!!)) {
                val line = rawLine.replace("\r", "")
                if (line.isEmpty()) {
                    if (current != null && current.name != null)
                        packages[current.name!!] = current
                    current = null
                    lastField = null
                    continue
                }
                if (line.startsWith(" ") || line.startsWith("\t")) {
                    if (current != null && "Description" == lastField)
                        current.description = (if (current.description == null)
                            "" else current.description + " ") +
                            line.trim()
                    continue
                }
                val colon = line.indexOf(':')
                if (colon < 0)
                    continue
                val field = line.substring(0, colon).trim()
                val value = line.substring(colon + 1).trim()
                lastField = field
                if ("Package" == field) {
                    current = PackageInfo()
                    current.name = value
                } else if (current == null) {
                    continue
                } else if ("Version" == field) {
                    current.version = value
                } else if ("Filename" == field) {
                    current.filename = value
                } else if ("SHA256" == field) {
                    current.sha256 = value
                } else if ("Size" == field) {
                    try {
                        current.size = java.lang.Long.parseLong(value)
                    } catch (ignored: NumberFormatException) {
                        current.size = 0
                    }
                } else if ("Depends" == field) {
                    current.depends = value
                } else if ("Description" == field) {
                    current.description = value
                }
            }
            if (current != null && current.name != null)
                packages[current.name!!] = current
            return packages
        }

        /** Nombres de dependencia: sin versiones ni alternativas. */
        @JvmStatic
        fun dependencyNames(depends: String?): List<String> {
            val names = ArrayList<String>()
            if (depends == null || depends.trim().isEmpty())
                return names
            for (part in Pattern.compile(",").split(depends)) {
                var first = Pattern.compile("\\|").split(part)[0].trim()
                val space = first.indexOf(' ')
                if (space > 0)
                    first = first.substring(0, space)
                val paren = first.indexOf('(')
                if (paren > 0)
                    first = first.substring(0, paren)
                first = first.trim()
                if (first.isNotEmpty())
                    names.add(first)
            }
            return names
        }

        /**
         * Resuelve el cierre de dependencias en orden de instalacion
         * (dependencias antes que el paquete). Los ya instalados y los
         * ausentes del indice se anotan en missing.
         */
        @JvmStatic
        fun resolve(
            index: Map<String, PackageInfo>?, name: String?,
            installed: MutableSet<String>?, missing: MutableList<String>?
        ): List<PackageInfo> {
            val order = ArrayList<PackageInfo>()
            resolveInto(
                index, name, installed,
                LinkedHashSet(), order, missing
            )
            return order
        }

        private fun resolveInto(
            index: Map<String, PackageInfo>?,
            name: String?,
            installed: MutableSet<String>?,
            visiting: MutableSet<String>,
            order: MutableList<PackageInfo>,
            missing: MutableList<String>?
        ) {
            @Suppress("UNCHECKED_CAST")
            val installedSet = installed as MutableSet<String?>?
            @Suppress("UNCHECKED_CAST")
            val visitingSet = visiting as MutableSet<String?>
            @Suppress("UNCHECKED_CAST")
            val missingList = missing as MutableList<String?>?
            if (installedSet!!.contains(name) || visitingSet.contains(name))
                return
            @Suppress("UNCHECKED_CAST")
            val info = (index as Map<String?, PackageInfo>?)!![name]
            if (info == null) {
                if (!missingList!!.contains(name))
                    missingList.add(name)
                return
            }
            visitingSet.add(name)
            for (dep in dependencyNames(info.depends))
                resolveInto(
                    index, dep, installed, visiting, order,
                    missing
                )
            visitingSet.remove(name)
            installedSet.add(name)
            order.add(info)
        }

        private fun namesOf(order: List<PackageInfo>): String {
            val builder = StringBuilder()
            for (info in order) {
                if (builder.length > 0)
                    builder.append(", ")
                builder.append(info.name)
            }
            return builder.toString()
        }

        // ------------------------------------------------------------------
        // Descarga
        // ------------------------------------------------------------------

        /** Descarga a destino y devuelve el SHA-256 en hexadecimal. */
        @JvmStatic
        @Throws(Exception::class)
        fun downloadTo(
            url: String?, destination: File?,
            out: Output?
        ): String {
            val connection = URL(url).openConnection() as HttpURLConnection
            connection.connectTimeout = 30000
            connection.readTimeout = 60000
            connection.instanceFollowRedirects = true
            connection.setRequestProperty(
                "User-Agent",
                "cSploit-Next Terminal (repos Termux)"
            )
            val code = connection.responseCode
            if (code < 200 || code >= 300)
                throw IOException("HTTP " + code + " al pedir " + url)
            val digest = MessageDigest.getInstance("SHA-256")
            val `in`: InputStream = BufferedInputStream(
                connection.inputStream
            )
            val fileOut: OutputStream = BufferedOutputStream(
                FileOutputStream(destination)
            )
            val buffer = ByteArray(64 * 1024)
            var read: Int
            try {
                while (`in`.read(buffer).also { read = it } != -1) {
                    fileOut.write(buffer, 0, read)
                    digest.update(buffer, 0, read)
                }
            } finally {
                fileOut.close()
                `in`.close()
                connection.disconnect()
            }
            val hex = StringBuilder()
            for (b in digest.digest())
                hex.append(
                    String.format(
                        Locale.US, "%02x", b.toInt() and 0xff
                    )
                )
            return hex.toString()
        }

        @Throws(IOException::class)
        private fun readAll(file: File): ByteArray {
            val `in`: InputStream = BufferedInputStream(
                FileInputStream(file)
            )
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var read: Int
            try {
                while (`in`.read(buffer).also { read = it } != -1)
                    out.write(buffer, 0, read)
            } finally {
                `in`.close()
            }
            return out.toByteArray()
        }

        @Throws(IOException::class)
        private fun readText(file: File): String {
            return String(readAll(file), StandardCharsets.UTF_8)
        }

        @Throws(IOException::class)
        private fun copyFile(from: File, to: File) {
            val `in`: InputStream = BufferedInputStream(
                FileInputStream(from)
            )
            val out: OutputStream = BufferedOutputStream(
                FileOutputStream(to)
            )
            val buffer = ByteArray(64 * 1024)
            var read: Int
            try {
                while (`in`.read(buffer).also { read = it } != -1)
                    out.write(buffer, 0, read)
            } finally {
                out.close()
                `in`.close()
            }
        }
    }
}
