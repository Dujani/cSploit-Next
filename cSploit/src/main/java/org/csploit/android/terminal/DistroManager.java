package org.csploit.android.terminal;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * Distribuciones instaladas en filesDir/distros/<distro>-<variante>,
 * cada una aislada en su carpeta: varias pueden convivir sin
 * conflictos. Una distribucion cuenta como instalada solo si su
 * marcador y su etc/ existen de verdad en disco.
 */
public final class DistroManager {

    public static final class Installed {
        public final DistroCatalog.Distro distro;
        public final DistroCatalog.Variant variant;
        public final File rootfsDir;
        /** Paquetes del tamano elegido aun sin instalar dentro. */
        public final String[] pendingPackages;
        public final String sourceUrl;
        public final String sha256;

        Installed(DistroCatalog.Distro distro,
                  DistroCatalog.Variant variant, File rootfsDir,
                  String[] pendingPackages, String sourceUrl,
                  String sha256) {
            this.distro = distro;
            this.variant = variant;
            this.rootfsDir = rootfsDir;
            this.pendingPackages = pendingPackages;
            this.sourceUrl = sourceUrl;
            this.sha256 = sha256;
        }

        public String label() {
            return distro.name + " (" + variant.label + ")";
        }
    }

    private static final String MARKER = ".csploit-distro.properties";
    private static final String[] BIN_DIRS = {
            "usr/bin", "usr/sbin", "bin", "sbin", "usr/local/bin",
            "usr/local/sbin"
    };

    private final File distrosDir;

    public DistroManager(Context context) {
        distrosDir = new File(context.getFilesDir(), "distros");
    }

    public File distrosDir() {
        return distrosDir;
    }

    public File rootfsDir(DistroCatalog.Distro distro,
                          DistroCatalog.Variant variant) {
        return new File(distrosDir, distro.id + "-" + variant.id);
    }

    public List<Installed> listInstalled() {
        List<Installed> installed = new ArrayList<Installed>();
        File[] children = distrosDir.listFiles();
        if (children == null)
            return installed;
        for (File child : children) {
            if (!child.isDirectory()
                    || child.getName().endsWith(".oci-tmp")
                    || child.getName().endsWith(".partial"))
                continue;
            Installed entry = readInstalled(child);
            if (entry != null)
                installed.add(entry);
        }
        return installed;
    }

    private Installed readInstalled(File dir) {
        File marker = new File(dir, MARKER);
        if (!marker.isFile() || !new File(dir, "etc").isDirectory())
            return null;
        Properties properties = new Properties();
        try {
            FileInputStream in = new FileInputStream(marker);
            try {
                properties.load(in);
            } finally {
                in.close();
            }
        } catch (IOException e) {
            return null;
        }
        DistroCatalog.Distro distro =
                DistroCatalog.byId(properties.getProperty("distro"));
        if (distro == null)
            return null;
        String pending = properties.getProperty("pendingPackages", "");
        return new Installed(distro,
                DistroCatalog.Variant.fromId(
                        properties.getProperty("variant")),
                dir,
                pending.length() == 0
                        ? new String[0] : pending.split(" "),
                properties.getProperty("sourceUrl", ""),
                properties.getProperty("sha256", ""));
    }

    public Installed find(String distroId,
                          DistroCatalog.Variant variant) {
        for (Installed installed : listInstalled())
            if (installed.distro.id.equals(distroId)
                    && installed.variant == variant)
                return installed;
        return null;
    }

    /**
     * Distribucion ya instalada compatible con la herramienta: se
     * prefiere la recomendada y, si no, cualquiera cuyo gestor tenga
     * el paquete. Null si ninguna sirve y hay que instalar una.
     */
    public Installed compatibleInstalledFor(ToolCatalog.Tool tool) {
        Installed fallback = null;
        for (Installed installed : listInstalled()) {
            if (!tool.compatibleWith(installed.distro))
                continue;
            if (installed.distro.id.equals(tool.recommendedDistroId))
                return installed;
            if (fallback == null)
                fallback = installed;
        }
        return fallback;
    }

    /** El binario de la herramienta ya existe dentro del rootfs. */
    public boolean toolPresent(Installed installed,
                               ToolCatalog.Tool tool) {
        for (String binary : tool.binaries)
            for (String binDir : BIN_DIRS)
                if (new File(installed.rootfsDir,
                        binDir + "/" + binary).exists())
                    return true;
        return false;
    }

    /** Shell dentro del rootfs, o null si el rootfs no trae ninguna. */
    public String shellInside(Installed installed) {
        if (new File(installed.rootfsDir, "bin/sh").exists())
            return "/bin/sh";
        if (new File(installed.rootfsDir, "usr/bin/sh").exists())
            return "/usr/bin/sh";
        if (new File(installed.rootfsDir, "bin/bash").exists())
            return "/bin/bash";
        return null;
    }

    /**
     * Binario proot utilizable: viene en el APK como libproot.so
     * (nativeLibraryDir, generado en compilacion desde el repo
     * oficial de Termux; ver tools/fetch-proot.py) o el usuario lo
     * deja en filesDir/bin. Si la compilacion no tuvo red, el APK
     * sale sin proot y esto devuelve null: se dice en la UI.
     */
    public File findProot(Context context) {
        File nativeDir = new File(
                context.getApplicationInfo().nativeLibraryDir);
        String[] candidates = {"libproot.so", "proot"};
        for (String name : candidates) {
            File candidate = new File(nativeDir, name);
            if (candidate.isFile() && candidate.canExecute())
                return candidate;
        }
        File userBin = new File(context.getFilesDir(), "bin/proot");
        if (userBin.isFile() && userBin.canExecute())
            return userBin;
        return null;
    }

    /**
     * Loader de proot empaquetado (libproot-loader.so). Sin el,
     * proot no puede mapear binarios desde datos de la app (W^X,
     * targetSdk 34); se pasa con PROOT_LOADER al lanzarlo.
     */
    public File findProotLoader(Context context) {
        File nativeDir = new File(
                context.getApplicationInfo().nativeLibraryDir);
        File loader = new File(nativeDir, "libproot-loader.so");
        if (loader.isFile() && loader.canExecute())
            return loader;
        return null;
    }

    /** Creador de enlaces simbolicos para la extraccion en Android. */
    public RootfsInstaller.SymlinkCreator symlinkCreator() {
        return new RootfsInstaller.SymlinkCreator() {
            @Override
            public void create(String target, File link)
                    throws ErrnoException {
                Os.symlink(target, link.getAbsolutePath());
            }
        };
    }

    /** Escribe el marcador de instalacion completada. */
    public void writeMarker(Installed installed) throws IOException {
        Properties properties = new Properties();
        properties.setProperty("distro", installed.distro.id);
        properties.setProperty("variant", installed.variant.id);
        properties.setProperty("sourceUrl", installed.sourceUrl);
        properties.setProperty("sha256", installed.sha256);
        StringBuilder pending = new StringBuilder();
        for (String pkg : installed.pendingPackages) {
            if (pending.length() > 0)
                pending.append(' ');
            pending.append(pkg);
        }
        properties.setProperty("pendingPackages", pending.toString());
        FileOutputStream out = new FileOutputStream(
                new File(installed.rootfsDir, MARKER));
        try {
            properties.store(out, "cSploit Terminal");
        } finally {
            out.close();
        }
    }

    public Installed newInstalled(DistroCatalog.Distro distro,
                                  DistroCatalog.Variant variant,
                                  File rootfsDir,
                                  String[] pendingPackages,
                                  String sourceUrl, String sha256) {
        return new Installed(distro, variant, rootfsDir,
                pendingPackages, sourceUrl, sha256);
    }

    /** Marca los paquetes pendientes como instalados. */
    public void clearPending(Installed installed) throws IOException {
        writeMarker(new Installed(installed.distro, installed.variant,
                installed.rootfsDir, new String[0], installed.sourceUrl,
                installed.sha256));
    }

    /**
     * Borra una distribucion instalada. Solo dentro de
     * filesDir/distros y solo carpetas con marcador.
     */
    public boolean delete(Installed installed) {
        try {
            String base = distrosDir.getCanonicalPath();
            String target = installed.rootfsDir.getCanonicalPath();
            if (!target.startsWith(base + File.separator))
                return false;
        } catch (IOException e) {
            return false;
        }
        RootfsInstaller.deleteRecursively(installed.rootfsDir);
        return !installed.rootfsDir.exists();
    }

    /** Tamano en disco aproximado, con tope de recorrido. */
    public long diskUsageBytes(File dir) {
        long[] total = new long[1];
        int[] budget = new int[]{200000};
        accumulate(dir, total, budget);
        return total[0];
    }

    private void accumulate(File file, long[] total, int[] budget) {
        if (budget[0]-- <= 0)
            return;
        if (file.isDirectory()
                && !RootfsInstaller.isSymlink(file)) {
            File[] children = file.listFiles();
            if (children != null)
                for (File child : children)
                    accumulate(child, total, budget);
        } else if (file.isFile()) {
            total[0] += file.length();
        }
    }
}
