package org.csploit.android.terminal;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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
public final class RootfsInstaller {

    public interface Progress {
        void onProgress(String phase, long done, long total);
    }

    /** Crea un enlace simbolico; en Android via Os.symlink. */
    public interface SymlinkCreator {
        void create(String target, File link) throws Exception;
    }

    public static final class Result {
        public String sourceUrl;
        public long downloadedBytes;
        public String sha256;
        public int filesExtracted;
        public int symlinksCreated;
        public int skippedEntries;
    }

    private static final int BUFFER = 64 * 1024;

    private RootfsInstaller() {
    }

    // ------------------------------------------------------------------
    // Resolucion de URL desde el listado oficial
    // ------------------------------------------------------------------

    /**
     * Elige el nombre de archivo mas nuevo de un listado HTML oficial
     * segun el patron dado (comparacion numerica por trozos). Null si
     * ninguno encaja.
     */
    public static String pickFromListing(String listingHtml,
                                         String pattern) {
        if (listingHtml == null || pattern == null)
            return null;
        Matcher matcher = Pattern.compile(pattern).matcher(listingHtml);
        String best = null;
        while (matcher.find()) {
            String candidate = matcher.group();
            // Evitar variantes rc/beta cuando hay estable con el
            // mismo patron base (p. ej. Alpine *_rc1).
            if (candidate.contains("_rc") || candidate.contains("-rc"))
                continue;
            if (best == null || compareNames(candidate, best) > 0)
                best = candidate;
        }
        return best;
    }

    /** Comparacion por trozos numericos: 24.04.10 > 24.04.9. */
    static int compareNames(String a, String b) {
        String[] partsA = a.split("[^0-9]+");
        String[] partsB = b.split("[^0-9]+");
        int max = Math.max(partsA.length, partsB.length);
        for (int i = 0; i < max; i++) {
            long numA = i < partsA.length && partsA[i].length() > 0
                    ? parseLongSafe(partsA[i]) : 0;
            long numB = i < partsB.length && partsB[i].length() > 0
                    ? parseLongSafe(partsB[i]) : 0;
            if (numA != numB)
                return numA > numB ? 1 : -1;
        }
        return a.compareTo(b);
    }

    private static long parseLongSafe(String text) {
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** URL final a descargar para una distribucion y variante. */
    public static String resolveUrl(DistroCatalog.Distro distro,
                                    DistroCatalog.Variant variant,
                                    AtomicBoolean cancelled)
            throws IOException {
        boolean ultra = variant == DistroCatalog.Variant.ULTRA;
        String direct = ultra && distro.ultraDirectUrl != null
                ? distro.ultraDirectUrl : distro.directUrl;
        if (direct != null)
            return direct;
        String pattern = ultra && distro.ultraListingPattern != null
                ? distro.ultraListingPattern : distro.listingPattern;
        if (distro.listingUrl == null || pattern == null)
            throw new IOException("Sin URL oficial para " + distro.name);
        String listing = fetchText(distro.listingUrl, cancelled);
        String fileName = pickFromListing(listing, pattern);
        if (fileName == null)
            throw new IOException("El listado oficial de " + distro.name
                    + " ya no contiene un rootfs ARM64 que encaje; "
                    + "no se inventa otra URL.");
        return distro.listingUrl + fileName;
    }

    private static String fetchText(String url, AtomicBoolean cancelled)
            throws IOException {
        HttpURLConnection connection = open(url);
        try {
            InputStream in = new BufferedInputStream(
                    connection.getInputStream());
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[BUFFER];
            int read;
            while ((read = in.read(buffer)) != -1) {
                checkCancelled(cancelled);
                out.write(buffer, 0, read);
                if (out.size() > 4 * 1024 * 1024)
                    throw new IOException("Listado demasiado grande");
            }
            in.close();
            return new String(out.toByteArray(), "UTF-8");
        } finally {
            connection.disconnect();
        }
    }

    private static HttpURLConnection open(String url) throws IOException {
        HttpURLConnection connection =
                (HttpURLConnection) new URL(url).openConnection();
        connection.setConnectTimeout(30000);
        connection.setReadTimeout(60000);
        connection.setInstanceFollowRedirects(true);
        connection.setRequestProperty("User-Agent",
                "cSploit-Next Terminal (rootfs oficial)");
        int code = connection.getResponseCode();
        if (code < 200 || code >= 300)
            throw new IOException("HTTP " + code + " al pedir " + url);
        return connection;
    }

    // ------------------------------------------------------------------
    // Descarga con progreso y verificacion de tamano
    // ------------------------------------------------------------------

    public static Result download(String url, File destination,
                                  Progress progress,
                                  AtomicBoolean cancelled)
            throws Exception {
        HttpURLConnection connection = open(url);
        Result result = new Result();
        result.sourceUrl = url;
        try {
            long total = connection.getContentLengthLong();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            InputStream in = new BufferedInputStream(
                    connection.getInputStream());
            OutputStream out = new BufferedOutputStream(
                    new FileOutputStream(destination));
            byte[] buffer = new byte[BUFFER];
            long done = 0;
            int read;
            try {
                while ((read = in.read(buffer)) != -1) {
                    checkCancelled(cancelled);
                    out.write(buffer, 0, read);
                    digest.update(buffer, 0, read);
                    done += read;
                    if (progress != null)
                        progress.onProgress("descarga", done, total);
                }
            } finally {
                out.close();
                in.close();
            }
            if (total > 0 && done != total)
                throw new IOException("Descarga incompleta: " + done
                        + " de " + total + " bytes");
            result.downloadedBytes = done;
            result.sha256 = toHex(digest.digest());
            return result;
        } finally {
            connection.disconnect();
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder builder = new StringBuilder();
        for (byte b : bytes)
            builder.append(String.format("%02x", b & 0xff));
        return builder.toString();
    }

    private static void checkCancelled(AtomicBoolean cancelled)
            throws IOException {
        if (cancelled != null && cancelled.get())
            throw new IOException("Cancelado por el usuario");
    }

    // ------------------------------------------------------------------
    // Extraccion tar.gz / tar.xz / OCI
    // ------------------------------------------------------------------

    public static void extract(File archive,
                               DistroCatalog.ArchiveKind kind,
                               File rootfsDir, SymlinkCreator symlinks,
                               Progress progress,
                               AtomicBoolean cancelled, Result result)
            throws Exception {
        if (!rootfsDir.exists() && !rootfsDir.mkdirs())
            throw new IOException("No se pudo crear " + rootfsDir);
        if (kind == DistroCatalog.ArchiveKind.OCI_TAR_XZ) {
            extractOci(archive, rootfsDir, symlinks, progress,
                    cancelled, result);
        } else {
            InputStream in = openArchive(archive, kind);
            try {
                extractTar(in, rootfsDir, symlinks, progress,
                        cancelled, result);
            } finally {
                in.close();
            }
        }
        normalizeRootfs(rootfsDir);
    }

    private static InputStream openArchive(File archive,
                                           DistroCatalog.ArchiveKind kind)
            throws IOException {
        InputStream file = new BufferedInputStream(
                new FileInputStream(archive));
        if (kind == DistroCatalog.ArchiveKind.TAR_GZ)
            return new GzipCompressorInputStream(file);
        return new XZCompressorInputStream(file);
    }

    /**
     * Imagen OCI (Fedora): el tar exterior trae index.json y blobs;
     * se extraen las capas en orden como rootfs, respetando los
     * whiteouts basicos (.wh.<nombre> borra el destino).
     */
    private static void extractOci(File archive, File rootfsDir,
                                   SymlinkCreator symlinks,
                                   Progress progress,
                                   AtomicBoolean cancelled, Result result)
            throws Exception {
        File staging = new File(rootfsDir.getParentFile(),
                rootfsDir.getName() + ".oci-tmp");
        deleteRecursively(staging);
        if (!staging.mkdirs())
            throw new IOException("No se pudo crear " + staging);
        try {
            InputStream in = openArchive(archive,
                    DistroCatalog.ArchiveKind.TAR_XZ);
            try {
                extractTar(in, staging, symlinks, null, cancelled,
                        new Result());
            } finally {
                in.close();
            }
            String index = readText(new File(staging, "index.json"));
            List<String> indexDigests = digestsIn(index);
            if (indexDigests.isEmpty())
                throw new IOException("Imagen OCI sin manifiesto");
            File manifestFile = blobFile(staging, indexDigests.get(0));
            String manifest = readText(manifestFile);
            List<String> digests = digestsIn(manifest);
            if (digests.size() < 2)
                throw new IOException("Manifiesto OCI sin capas");
            // El primer digest del manifiesto es la config; el resto
            // son las capas del rootfs en orden.
            for (int i = 1; i < digests.size(); i++) {
                checkCancelled(cancelled);
                File layer = blobFile(staging, digests.get(i));
                if (!layer.isFile())
                    throw new IOException("Falta la capa OCI "
                            + digests.get(i));
                InputStream layerIn = new BufferedInputStream(
                        new FileInputStream(layer));
                InputStream tarIn = isGzip(layer)
                        ? new GzipCompressorInputStream(layerIn)
                        : layerIn;
                try {
                    extractTar(tarIn, rootfsDir, symlinks, progress,
                            cancelled, result);
                } finally {
                    tarIn.close();
                }
            }
        } finally {
            deleteRecursively(staging);
        }
    }

    private static File blobFile(File staging, String digest) {
        return new File(staging, "blobs/sha256/" + digest);
    }

    private static boolean isGzip(File file) throws IOException {
        InputStream in = new FileInputStream(file);
        try {
            int first = in.read();
            int second = in.read();
            return first == 0x1f && second == 0x8b;
        } finally {
            in.close();
        }
    }

    /** Digests sha256 en orden de aparicion en un JSON OCI. */
    public static List<String> digestsIn(String json) {
        List<String> digests = new ArrayList<String>();
        if (json == null)
            return digests;
        Matcher matcher = Pattern.compile(
                "\"digest\"\\s*:\\s*\"sha256:([0-9a-f]{64})\"")
                .matcher(json);
        while (matcher.find())
            digests.add(matcher.group(1));
        return digests;
    }

    private static String readText(File file) throws IOException {
        InputStream in = new BufferedInputStream(
                new FileInputStream(file));
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[BUFFER];
            int read;
            while ((read = in.read(buffer)) != -1)
                out.write(buffer, 0, read);
            return new String(out.toByteArray(), "UTF-8");
        } finally {
            in.close();
        }
    }

    private static void extractTar(InputStream in, File rootfsDir,
                                   SymlinkCreator symlinks,
                                   Progress progress,
                                   AtomicBoolean cancelled, Result result)
            throws Exception {
        TarArchiveInputStream tar = new TarArchiveInputStream(in);
        String rootPath = rootfsDir.getCanonicalPath();
        TarArchiveEntry entry;
        int count = 0;
        byte[] buffer = new byte[BUFFER];
        while ((entry = tar.getNextTarEntry()) != null) {
            checkCancelled(cancelled);
            String name = entry.getName();
            if (name == null || name.length() == 0)
                continue;
            // Whiteout OCI: .wh.<nombre> borra el destino de capas
            // anteriores y no se materializa.
            String baseName = new File(name).getName();
            if (baseName.startsWith(".wh.")) {
                String parent = new File(name).getParent();
                String targetName = baseName.substring(4);
                if (targetName.length() > 0
                        && !".wh..wh..opq".equals(baseName)) {
                    File victim = parent == null
                            ? new File(rootfsDir, targetName)
                            : new File(new File(rootfsDir, parent),
                                    targetName);
                    if (victim.getCanonicalPath().startsWith(rootPath))
                        deleteRecursively(victim);
                }
                continue;
            }
            File target = new File(rootfsDir, name);
            String targetPath = target.getCanonicalPath();
            if (!targetPath.equals(rootPath)
                    && !targetPath.startsWith(rootPath + File.separator)) {
                // Entrada que escapa del rootfs: se rechaza.
                result.skippedEntries++;
                continue;
            }
            if (entry.isDirectory()) {
                if (!target.exists())
                    target.mkdirs();
                continue;
            }
            File parent = target.getParentFile();
            if (parent != null && !parent.exists())
                parent.mkdirs();
            if (entry.isSymbolicLink()) {
                deleteRecursively(target);
                try {
                    symlinks.create(entry.getLinkName(), target);
                    result.symlinksCreated++;
                } catch (Exception e) {
                    result.skippedEntries++;
                }
                continue;
            }
            if (entry.isLink()) {
                // Hardlink: copiar el destino si ya se extrajo.
                File source = new File(rootfsDir, entry.getLinkName());
                if (source.isFile()
                        && source.getCanonicalPath().startsWith(rootPath)) {
                    copyFile(source, target);
                    result.filesExtracted++;
                } else {
                    result.skippedEntries++;
                }
                continue;
            }
            if (!entry.isFile()) {
                // Nodos de dispositivo/FIFO: sin root no se pueden
                // crear; se cuentan y se dice, no se fingen.
                result.skippedEntries++;
                continue;
            }
            OutputStream out = new BufferedOutputStream(
                    new FileOutputStream(target));
            try {
                int read;
                while ((read = tar.read(buffer)) != -1) {
                    checkCancelled(cancelled);
                    out.write(buffer, 0, read);
                }
            } finally {
                out.close();
            }
            int mode = entry.getMode();
            if ((mode & 0100) != 0)
                target.setExecutable(true, false);
            if ((mode & 0200) == 0)
                target.setWritable(false, false);
            result.filesExtracted++;
            count++;
            if (progress != null && count % 200 == 0)
                progress.onProgress("extraccion", count, -1);
        }
    }

    /**
     * Algunos rootfs (Kali NetHunter) traen una unica carpeta raiz
     * dentro del tar. Si la raiz no tiene etc/ pero una subcarpeta
     * unica si, se sube su contenido un nivel.
     */
    static void normalizeRootfs(File rootfsDir) throws IOException {
        if (new File(rootfsDir, "etc").isDirectory())
            return;
        File[] children = rootfsDir.listFiles();
        if (children == null || children.length != 1
                || !children[0].isDirectory()
                || !new File(children[0], "etc").isDirectory())
            return;
        File inner = children[0];
        File[] innerChildren = inner.listFiles();
        if (innerChildren == null)
            return;
        for (File child : innerChildren) {
            File destination = new File(rootfsDir, child.getName());
            if (!child.renameTo(destination))
                throw new IOException("No se pudo normalizar el rootfs: "
                        + child.getName());
        }
        inner.delete();
    }

    private static void copyFile(File source, File target)
            throws IOException {
        InputStream in = new BufferedInputStream(
                new FileInputStream(source));
        OutputStream out = new BufferedOutputStream(
                new FileOutputStream(target));
        try {
            byte[] buffer = new byte[BUFFER];
            int read;
            while ((read = in.read(buffer)) != -1)
                out.write(buffer, 0, read);
        } finally {
            out.close();
            in.close();
        }
        if (source.canExecute())
            target.setExecutable(true, false);
    }

    /** Borrado recursivo sin seguir enlaces simbolicos. */
    public static void deleteRecursively(File file) {
        if (file == null)
            return;
        // listFiles() sigue el enlace si file es symlink a carpeta:
        // se comprueba antes con el padre canonico.
        if (isSymlink(file)) {
            file.delete();
            return;
        }
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null)
                for (File child : children)
                    deleteRecursively(child);
        }
        file.delete();
    }

    static boolean isSymlink(File file) {
        try {
            File parent = file.getParentFile();
            if (parent == null)
                return false;
            return !file.getCanonicalPath().equals(
                    new File(parent.getCanonicalFile(),
                            file.getName()).getPath());
        } catch (IOException e) {
            return false;
        }
    }
}
