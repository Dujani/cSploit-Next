package org.csploit.android.terminal;

import android.content.Context;
import android.system.Os;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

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
public final class TermuxRepo {

    public interface Output {
        void line(String text);
    }

    public static final String REPO_BASE =
            "https://packages.termux.dev/apt/termux-main";
    public static final String INDEX_URL = REPO_BASE
            + "/dists/stable/main/binary-aarch64/Packages";
    public static final String TERMUX_PREFIX =
            "/data/data/com.termux/files/usr";
    private static final String DEB_PREFIX =
            "data/data/com.termux/files/usr/";

    private final File baseDir;
    private final File prefixDir;
    private final File indexFile;
    private final File registryFile;

    public TermuxRepo(Context context) {
        baseDir = new File(context.getFilesDir(), "termux");
        prefixDir = new File(baseDir, "usr");
        indexFile = new File(baseDir, "Packages");
        registryFile = new File(baseDir, "installed.txt");
    }

    public File prefixDir() {
        return prefixDir;
    }

    public File binDir() {
        return new File(prefixDir, "bin");
    }

    public static boolean isTermuxCommand(String command) {
        String trimmed = command.trim();
        return trimmed.equals("termux")
                || trimmed.startsWith("termux ")
                || trimmed.equals("pkg")
                || trimmed.startsWith("pkg ");
    }

    /** apt/apt-get/pkg como gestor según el modo de shell. */
    public static boolean isPackageCommand(String command) {
        if (command == null)
            return false;
        String trimmed = command.trim();
        return isTermuxCommand(trimmed)
                || trimmed.equals("apt")
                || trimmed.startsWith("apt ")
                || trimmed.equals("apt-get")
                || trimmed.startsWith("apt-get ");
    }

    /**
     * Paquetes de «apt/pkg install [-y] a b c», en orden y sin
     * banderas. Vacío si no es un install válido.
     */
    public static List<String> installPackages(String command) {
        List<String> packages = new ArrayList<String>();
        if (command == null)
            return packages;
        String[] parts = command.trim().split("\\s+");
        if (parts.length < 3 || !"install".equals(parts[1]))
            return packages;
        for (int i = 2; i < parts.length; i++) {
            String part = parts[i];
            if (part.startsWith("-"))
                continue;
            if (part.matches("[A-Za-z0-9][A-Za-z0-9._+\\-]*"))
                packages.add(part);
        }
        return packages;
    }

    /** Subcomando apt/pkg/termux normalizado, o null. */
    public static String packageSubcommand(String command) {
        if (!isPackageCommand(command))
            return null;
        String[] parts = command.trim().split("\\s+");
        return parts.length > 1 ? parts[1] : "help";
    }

    // ------------------------------------------------------------------
    // Indice Packages
    // ------------------------------------------------------------------

    public static final class PackageInfo {
        public String name;
        public String version;
        public String filename;
        public String sha256;
        public long size;
        public String depends;
        public String description;
    }

    /** Parsea el indice Packages de un repositorio apt. */
    public static Map<String, PackageInfo> parseIndex(String text) {
        Map<String, PackageInfo> packages =
                new LinkedHashMap<String, PackageInfo>();
        PackageInfo current = null;
        String lastField = null;
        for (String rawLine : text.split("\n")) {
            String line = rawLine.replace("\r", "");
            if (line.isEmpty()) {
                if (current != null && current.name != null)
                    packages.put(current.name, current);
                current = null;
                lastField = null;
                continue;
            }
            if (line.startsWith(" ") || line.startsWith("\t")) {
                if (current != null && "Description".equals(lastField))
                    current.description = (current.description == null
                            ? "" : current.description + " ")
                            + line.trim();
                continue;
            }
            int colon = line.indexOf(':');
            if (colon < 0)
                continue;
            String field = line.substring(0, colon).trim();
            String value = line.substring(colon + 1).trim();
            lastField = field;
            if ("Package".equals(field)) {
                current = new PackageInfo();
                current.name = value;
            } else if (current == null) {
                continue;
            } else if ("Version".equals(field)) {
                current.version = value;
            } else if ("Filename".equals(field)) {
                current.filename = value;
            } else if ("SHA256".equals(field)) {
                current.sha256 = value;
            } else if ("Size".equals(field)) {
                try {
                    current.size = Long.parseLong(value);
                } catch (NumberFormatException ignored) {
                    current.size = 0;
                }
            } else if ("Depends".equals(field)) {
                current.depends = value;
            } else if ("Description".equals(field)) {
                current.description = value;
            }
        }
        if (current != null && current.name != null)
            packages.put(current.name, current);
        return packages;
    }

    /** Nombres de dependencia: sin versiones ni alternativas. */
    public static List<String> dependencyNames(String depends) {
        List<String> names = new ArrayList<String>();
        if (depends == null || depends.trim().isEmpty())
            return names;
        for (String part : depends.split(",")) {
            String first = part.split("\\|")[0].trim();
            int space = first.indexOf(' ');
            if (space > 0)
                first = first.substring(0, space);
            int paren = first.indexOf('(');
            if (paren > 0)
                first = first.substring(0, paren);
            first = first.trim();
            if (!first.isEmpty())
                names.add(first);
        }
        return names;
    }

    /**
     * Resuelve el cierre de dependencias en orden de instalacion
     * (dependencias antes que el paquete). Los ya instalados y los
     * ausentes del indice se anotan en missing.
     */
    public static List<PackageInfo> resolve(
            Map<String, PackageInfo> index, String name,
            Set<String> installed, List<String> missing) {
        List<PackageInfo> order = new ArrayList<PackageInfo>();
        resolveInto(index, name, installed,
                new LinkedHashSet<String>(), order, missing);
        return order;
    }

    private static void resolveInto(Map<String, PackageInfo> index,
                                    String name,
                                    Set<String> installed,
                                    Set<String> visiting,
                                    List<PackageInfo> order,
                                    List<String> missing) {
        if (installed.contains(name) || visiting.contains(name))
            return;
        PackageInfo info = index.get(name);
        if (info == null) {
            if (!missing.contains(name))
                missing.add(name);
            return;
        }
        visiting.add(name);
        for (String dep : dependencyNames(info.depends))
            resolveInto(index, dep, installed, visiting, order,
                    missing);
        visiting.remove(name);
        installed.add(name);
        order.add(info);
    }

    // ------------------------------------------------------------------
    // Comandos termux / pkg
    // ------------------------------------------------------------------

    public void execute(String command, Output out) {
        String[] parts = command.trim().split("\\s+");
        String sub = parts.length > 1 ? parts[1] : "help";
        try {
            if ("help".equals(sub) || parts.length == 1) {
                out.line("termux update            descarga el indice"
                        + " oficial de Termux (aarch64)");
                out.line("termux search <texto>    busca paquetes");
                out.line("termux install <paquete> instala con sus"
                        + " dependencias en el prefijo propio");
                out.line("termux list              paquetes instalados");
                out.line("termux run <comando...>  ejecuta una"
                        + " herramienta instalada (via proot si esta)");
                out.line("«pkg install <paquete>» y «apt install"
                        + " <paquete>» equivalen a «termux install»"
                        + " en shell Android/Shizuku/Root; dentro de"
                        + " una distribución usan su gestor real.");
                out.line("Repositorio: " + REPO_BASE
                        + " (estable, main, aarch64).");
            } else if ("update".equals(sub)) {
                Map<String, PackageInfo> index = updateIndex(out);
                out.line("Indice actualizado: " + index.size()
                        + " paquetes disponibles.");
            } else if ("search".equals(sub)) {
                if (parts.length < 3) {
                    out.line("Uso: termux search <texto>");
                    return;
                }
                Map<String, PackageInfo> index = loadIndex(out);
                String needle = parts[2].toLowerCase(Locale.US);
                int shown = 0;
                for (PackageInfo info : index.values()) {
                    String hay = (info.name + " "
                            + (info.description == null ? ""
                            : info.description))
                            .toLowerCase(Locale.US);
                    if (hay.contains(needle)) {
                        out.line(info.name + " " + info.version
                                + (info.description == null ? ""
                                : " - " + info.description));
                        if (++shown >= 50) {
                            out.line("... (50 primeros; afina la"
                                    + " busqueda)");
                            break;
                        }
                    }
                }
                if (shown == 0)
                    out.line("Sin resultados para «" + parts[2] + "».");
            } else if ("install".equals(sub)) {
                List<String> packages = installPackages(command);
                if (packages.isEmpty()) {
                    out.line("Uso: pkg/apt install <herramienta>"
                            + " [otra...]");
                    return;
                }
                // Cada herramienta se instala individualmente,
                // con sus dependencias, en el orden pedido.
                for (String pkg : packages)
                    install(pkg, out);
            } else if ("list".equals(sub)
                    || "list-installed".equals(sub)) {
                Set<String> installed = installedPackages();
                if (installed.isEmpty())
                    out.line("Ningun paquete Termux instalado todavia."
                            + " Prueba «termux update» y luego"
                            + " «termux install <paquete>».");
                for (String name : installed)
                    out.line(name);
            } else if ("run".equals(sub)) {
                out.line("«termux run» lo atiende la terminal para"
                        + " lanzar el proceso; escribe el comando"
                        + " tras run.");
            } else {
                out.line("Subcomando no conocido: " + sub
                        + ". Prueba «termux help».");
            }
        } catch (Exception e) {
            out.line("Error Termux: " + e.getMessage());
        }
    }

    public Set<String> installedPackages() {
        Set<String> installed = new LinkedHashSet<String>();
        if (!registryFile.isFile())
            return installed;
        try {
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(
                            new FileInputStream(registryFile),
                            StandardCharsets.UTF_8));
            try {
                String line;
                while ((line = reader.readLine()) != null) {
                    line = line.trim();
                    if (!line.isEmpty())
                        installed.add(line.split("\\s+")[0]);
                }
            } finally {
                reader.close();
            }
        } catch (IOException ignored) {
            // Registro ilegible: se trata como vacio y se dice al
            // instalar; no se inventan paquetes.
        }
        return installed;
    }

    private Map<String, PackageInfo> loadIndex(Output out)
            throws Exception {
        if (!indexFile.isFile()) {
            out.line("Sin indice local: descargando el oficial...");
            return updateIndex(out);
        }
        return parseIndex(readText(indexFile));
    }

    private Map<String, PackageInfo> updateIndex(Output out)
            throws Exception {
        if (!baseDir.exists() && !baseDir.mkdirs())
            throw new IOException("No se pudo crear " + baseDir);
        File tmp = new File(baseDir, "Packages.tmp");
        downloadTo(INDEX_URL, tmp, null);
        if (!tmp.renameTo(indexFile)) {
            copyFile(tmp, indexFile);
            tmp.delete();
        }
        return parseIndex(readText(indexFile));
    }

    private void install(String name, Output out) throws Exception {
        Map<String, PackageInfo> index = loadIndex(out);
        Set<String> installed = installedPackages();
        if (installed.contains(name)) {
            out.line(name + " ya esta instalado en el prefijo"
                    + " Termux propio.");
            return;
        }
        List<String> missing = new ArrayList<String>();
        List<PackageInfo> order = resolve(index, name,
                new LinkedHashSet<String>(installed), missing);
        if (order.isEmpty()) {
            out.line("Paquete no encontrado en el repositorio"
                    + " oficial de Termux: " + name);
            return;
        }
        if (!missing.isEmpty())
            out.line("Aviso: dependencias no presentes en el indice"
                    + " (se continua sin ellas): " + missing);
        long total = 0;
        for (PackageInfo info : order)
            total += info.size;
        out.line("Se instalaran " + order.size() + " paquete(s), "
                + (total / 1024) + " KiB de descarga: "
                + namesOf(order));
        File cache = new File(baseDir, "cache");
        if (!cache.exists() && !cache.mkdirs())
            throw new IOException("No se pudo crear " + cache);
        for (PackageInfo info : order) {
            File deb = new File(cache, info.name + "_"
                    + info.version + "_aarch64.deb");
            out.line("Descargando " + info.name + " " + info.version
                    + "...");
            String sha = downloadTo(REPO_BASE + "/" + info.filename,
                    deb, null);
            if (info.sha256 != null
                    && !info.sha256.equalsIgnoreCase(sha)) {
                deb.delete();
                throw new IOException("SHA-256 no coincide en "
                        + info.name + ": descarga rechazada.");
            }
            extractDeb(deb, out);
            appendRegistry(info);
            out.line("Instalado " + info.name + " " + info.version
                    + " (SHA-256 verificado).");
        }
        out.line("Listo. Ejecuta con «termux run " + name
                + " ...» o el binario desde el prefijo " + binDir()
                + ". Sin proot en el APK ni root, Android puede"
                + " impedir ejecutar binarios desde datos de la app"
                + " (W^X, targetSdk 34).");
    }

    private static String namesOf(List<PackageInfo> order) {
        StringBuilder builder = new StringBuilder();
        for (PackageInfo info : order) {
            if (builder.length() > 0)
                builder.append(", ");
            builder.append(info.name);
        }
        return builder.toString();
    }

    private void appendRegistry(PackageInfo info) throws IOException {
        OutputStream out = new BufferedOutputStream(
                new FileOutputStream(registryFile, true));
        try {
            out.write((info.name + " " + info.version + "\n")
                    .getBytes(StandardCharsets.UTF_8));
        } finally {
            out.close();
        }
    }

    // ------------------------------------------------------------------
    // .deb: ar + data.tar.xz/gz, prefijo Termux -> prefijo propio
    // ------------------------------------------------------------------

    /** Extrae el data.tar de un .deb sobre el prefijo propio. */
    public void extractDeb(File deb, Output out) throws Exception {
        byte[] all = readAll(deb);
        if (all.length < 8
                || !"!<arch>\n".equals(new String(all, 0, 8,
                StandardCharsets.US_ASCII)))
            throw new IOException("No es un .deb (falta cabecera ar): "
                    + deb.getName());
        int offset = 8;
        boolean extracted = false;
        while (offset + 60 <= all.length) {
            String name = new String(all, offset, 16,
                    StandardCharsets.US_ASCII).trim();
            String sizeText = new String(all, offset + 48, 10,
                    StandardCharsets.US_ASCII).trim();
            long size;
            try {
                size = Long.parseLong(sizeText);
            } catch (NumberFormatException e) {
                throw new IOException("Cabecera ar corrupta en "
                        + deb.getName());
            }
            int dataStart = offset + 60;
            if (name.startsWith("data.tar")) {
                InputStream raw = new BufferedInputStream(
                        new java.io.ByteArrayInputStream(all,
                                dataStart, (int) size));
                InputStream tar;
                if (name.endsWith(".xz"))
                    tar = new XZCompressorInputStream(raw);
                else if (name.endsWith(".gz"))
                    tar = new GzipCompressorInputStream(raw);
                else if (name.equals("data.tar"))
                    tar = raw;
                else
                    throw new IOException("Compresion de .deb no"
                            + " soportada todavia: " + name);
                try {
                    extractDataTar(tar, out);
                } finally {
                    tar.close();
                }
                extracted = true;
            }
            offset = dataStart + (int) size + (size % 2 == 1 ? 1 : 0);
        }
        if (!extracted)
            throw new IOException("El .deb no trae data.tar: "
                    + deb.getName());
    }

    private void extractDataTar(InputStream tarIn, Output out)
            throws Exception {
        TarArchiveInputStream tar = new TarArchiveInputStream(tarIn);
        TarArchiveEntry entry;
        int skipped = 0;
        while ((entry = tar.getNextTarEntry()) != null) {
            String name = entry.getName();
            while (name.startsWith("./"))
                name = name.substring(2);
            if (!name.startsWith(DEB_PREFIX)) {
                skipped++;
                continue;
            }
            String relative = name.substring(DEB_PREFIX.length());
            if (relative.isEmpty() || relative.contains("..")) {
                skipped++;
                continue;
            }
            File target = new File(prefixDir, relative);
            if (entry.isDirectory()) {
                target.mkdirs();
                continue;
            }
            File parent = target.getParentFile();
            if (parent != null && !parent.exists())
                parent.mkdirs();
            if (entry.isSymbolicLink() || entry.isLink()) {
                String linkName = entry.getLinkName();
                // Enlaces absolutos al prefijo Termux -> prefijo
                // propio; relativos se conservan tal cual.
                if (linkName.startsWith(TERMUX_PREFIX + "/"))
                    linkName = new File(prefixDir,
                            linkName.substring(
                                    TERMUX_PREFIX.length() + 1))
                            .getAbsolutePath();
                target.delete();
                try {
                    Os.symlink(linkName, target.getAbsolutePath());
                } catch (Exception e) {
                    skipped++;
                }
                continue;
            }
            if (!entry.isFile()) {
                skipped++;
                continue;
            }
            OutputStream fileOut = new BufferedOutputStream(
                    new FileOutputStream(target));
            try {
                byte[] buffer = new byte[64 * 1024];
                int read;
                while ((read = tar.read(buffer)) != -1)
                    fileOut.write(buffer, 0, read);
            } finally {
                fileOut.close();
            }
            int mode = entry.getMode();
            if ((mode & 0100) != 0)
                target.setExecutable(true, false);
            target.setReadable(true, false);
            if (relative.startsWith("bin/"))
                rewriteShebang(target);
        }
        if (skipped > 0)
            out.line("Entradas fuera del prefijo Termux omitidas: "
                    + skipped);
    }

    /**
     * Los scripts de Termux traen shebang al prefijo oficial; se
     * reescribe al prefijo propio para que el interprete exista.
     */
    private void rewriteShebang(File file) {
        try {
            byte[] head = new byte[256];
            InputStream in = new FileInputStream(file);
            int read;
            try {
                read = in.read(head);
            } finally {
                in.close();
            }
            if (read < 2 || head[0] != '#' || head[1] != '!')
                return;
            String first = new String(head, 0, read,
                    StandardCharsets.UTF_8);
            int newline = first.indexOf('\n');
            if (newline < 0)
                return;
            String shebang = first.substring(0, newline);
            if (!shebang.contains(TERMUX_PREFIX))
                return;
            String fixed = shebang.replace(TERMUX_PREFIX,
                    prefixDir.getAbsolutePath());
            byte[] all = readAll(file);
            ByteArrayOutputStream rebuilt =
                    new ByteArrayOutputStream();
            rebuilt.write(fixed.getBytes(StandardCharsets.UTF_8));
            rebuilt.write(all, newline, all.length - newline);
            OutputStream out = new BufferedOutputStream(
                    new FileOutputStream(file));
            try {
                out.write(rebuilt.toByteArray());
            } finally {
                out.close();
            }
            file.setExecutable(true, false);
        } catch (IOException ignored) {
            // Si no se puede reescribir, el error saldra al ejecutar.
        }
    }

    // ------------------------------------------------------------------
    // Descarga
    // ------------------------------------------------------------------

    /** Descarga a destino y devuelve el SHA-256 en hexadecimal. */
    public static String downloadTo(String url, File destination,
                                    Output out) throws Exception {
        HttpURLConnection connection = (HttpURLConnection)
                new URL(url).openConnection();
        connection.setConnectTimeout(30000);
        connection.setReadTimeout(60000);
        connection.setInstanceFollowRedirects(true);
        connection.setRequestProperty("User-Agent",
                "cSploit-Next Terminal (repos Termux)");
        int code = connection.getResponseCode();
        if (code < 200 || code >= 300)
            throw new IOException("HTTP " + code + " al pedir " + url);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        InputStream in = new BufferedInputStream(
                connection.getInputStream());
        OutputStream fileOut = new BufferedOutputStream(
                new FileOutputStream(destination));
        byte[] buffer = new byte[64 * 1024];
        int read;
        try {
            while ((read = in.read(buffer)) != -1) {
                fileOut.write(buffer, 0, read);
                digest.update(buffer, 0, read);
            }
        } finally {
            fileOut.close();
            in.close();
            connection.disconnect();
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : digest.digest())
            hex.append(String.format(Locale.US, "%02x", b & 0xff));
        return hex.toString();
    }

    private static byte[] readAll(File file) throws IOException {
        InputStream in = new BufferedInputStream(
                new FileInputStream(file));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[64 * 1024];
        int read;
        try {
            while ((read = in.read(buffer)) != -1)
                out.write(buffer, 0, read);
        } finally {
            in.close();
        }
        return out.toByteArray();
    }

    private static String readText(File file) throws IOException {
        return new String(readAll(file), StandardCharsets.UTF_8);
    }

    private static void copyFile(File from, File to)
            throws IOException {
        InputStream in = new BufferedInputStream(
                new FileInputStream(from));
        OutputStream out = new BufferedOutputStream(
                new FileOutputStream(to));
        byte[] buffer = new byte[64 * 1024];
        int read;
        try {
            while ((read = in.read(buffer)) != -1)
                out.write(buffer, 0, read);
        } finally {
            out.close();
            in.close();
        }
    }
}
