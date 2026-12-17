package org.csploit.android.terminal

import android.content.Context
import android.system.ErrnoException
import android.system.Os
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.ArrayList
import java.util.Properties
import java.util.regex.Pattern

/**
 * Distribuciones instaladas en filesDir/distros/<distro>-<variante>,
 * cada una aislada en su carpeta: varias pueden convivir sin
 * conflictos. Una distribucion cuenta como instalada solo si su
 * marcador y su etc/ existen de verdad en disco.
 */
class DistroManager(context: Context?) {

    class Installed(
        distro: DistroCatalog.Distro?,
        variant: DistroCatalog.Variant?,
        rootfsDir: File?,
        pendingPackages: Array<String>?,
        sourceUrl: String?,
        sha256: String?
    ) {
        @JvmField
        val distro: DistroCatalog.Distro? = distro

        @JvmField
        val variant: DistroCatalog.Variant? = variant

        @JvmField
        val rootfsDir: File? = rootfsDir

        /** Paquetes del tamano elegido aun sin instalar dentro. */
        @JvmField
        val pendingPackages: Array<String>? = pendingPackages

        @JvmField
        val sourceUrl: String? = sourceUrl

        @JvmField
        val sha256: String? = sha256

        fun label(): String {
            return distro!!.name + " (" + variant!!.label + ")"
        }
    }

    private val mDistrosDir: File = File(context!!.filesDir, "distros")

    fun distrosDir(): File {
        return mDistrosDir
    }

    fun rootfsDir(
        distro: DistroCatalog.Distro?,
        variant: DistroCatalog.Variant?
    ): File {
        return File(mDistrosDir, distro!!.id + "-" + variant!!.id)
    }

    fun listInstalled(): List<Installed> {
        val installed = ArrayList<Installed>()
        val children = mDistrosDir.listFiles() ?: return installed
        for (child in children) {
            if (!child.isDirectory
                || child.name.endsWith(".oci-tmp")
                || child.name.endsWith(".partial")
            )
                continue
            val entry = readInstalled(child)
            if (entry != null)
                installed.add(entry)
        }
        return installed
    }

    private fun readInstalled(dir: File): Installed? {
        val marker = File(dir, MARKER)
        if (!marker.isFile || !File(dir, "etc").isDirectory)
            return null
        val properties = Properties()
        try {
            val `in` = FileInputStream(marker)
            try {
                properties.load(`in`)
            } finally {
                `in`.close()
            }
        } catch (e: IOException) {
            return null
        }
        val distro = DistroCatalog.byId(properties.getProperty("distro"))
            ?: return null
        val pending = properties.getProperty("pendingPackages", "")
        return Installed(
            distro,
            DistroCatalog.Variant.fromId(
                properties.getProperty("variant")
            ),
            dir,
            if (pending.length == 0)
                arrayOf<String>() else Pattern.compile(" ").split(pending),
            properties.getProperty("sourceUrl", ""),
            properties.getProperty("sha256", "")
        )
    }

    fun find(
        distroId: String?,
        variant: DistroCatalog.Variant?
    ): Installed? {
        for (installed in listInstalled())
            if (installed.distro!!.id == distroId
                && installed.variant == variant
            )
                return installed
        return null
    }

    /**
     * Distribucion ya instalada compatible con la herramienta: se
     * prefiere la recomendada y, si no, cualquiera cuyo gestor tenga
     * el paquete. Null si ninguna sirve y hay que instalar una.
     */
    fun compatibleInstalledFor(tool: ToolCatalog.Tool?): Installed? {
        var fallback: Installed? = null
        for (installed in listInstalled()) {
            if (!tool!!.compatibleWith(installed.distro))
                continue
            if (installed.distro!!.id == tool.recommendedDistroId)
                return installed
            if (fallback == null)
                fallback = installed
        }
        return fallback
    }

    /** El binario de la herramienta ya existe dentro del rootfs. */
    fun toolPresent(
        installed: Installed?,
        tool: ToolCatalog.Tool?
    ): Boolean {
        for (binary in tool!!.binaries)
            for (binDir in BIN_DIRS)
                if (File(
                        installed!!.rootfsDir,
                        binDir + "/" + binary
                    ).exists()
                )
                    return true
        return false
    }

    /** Shell dentro del rootfs, o null si el rootfs no trae ninguna. */
    fun shellInside(installed: Installed?): String? {
        if (File(installed!!.rootfsDir, "bin/sh").exists())
            return "/bin/sh"
        if (File(installed.rootfsDir, "usr/bin/sh").exists())
            return "/usr/bin/sh"
        if (File(installed.rootfsDir, "bin/bash").exists())
            return "/bin/bash"
        return null
    }

    /**
     * Binario proot utilizable: viene en el APK como libproot.so
     * (nativeLibraryDir, generado en compilacion desde el repo
     * oficial de Termux; ver tools/fetch-proot.py) o el usuario lo
     * deja en filesDir/bin. Si la compilacion no tuvo red, el APK
     * sale sin proot y esto devuelve null: se dice en la UI.
     */
    fun findProot(context: Context?): File? {
        val nativeDir = File(
            context!!.applicationInfo.nativeLibraryDir
        )
        val candidates = arrayOf("libproot.so", "proot")
        for (name in candidates) {
            val candidate = File(nativeDir, name)
            if (candidate.isFile && candidate.canExecute())
                return candidate
        }
        val userBin = File(context.filesDir, "bin/proot")
        if (userBin.isFile && userBin.canExecute())
            return userBin
        return null
    }

    /**
     * Loader de proot empaquetado (libproot-loader.so). Sin el,
     * proot no puede mapear binarios desde datos de la app (W^X,
     * targetSdk 34); se pasa con PROOT_LOADER al lanzarlo.
     */
    fun findProotLoader(context: Context?): File? {
        val nativeDir = File(
            context!!.applicationInfo.nativeLibraryDir
        )
        val loader = File(nativeDir, "libproot-loader.so")
        if (loader.isFile && loader.canExecute())
            return loader
        return null
    }

    /** Creador de enlaces simbolicos para la extraccion en Android. */
    fun symlinkCreator(): RootfsInstaller.SymlinkCreator {
        return object : RootfsInstaller.SymlinkCreator {
            @Throws(ErrnoException::class)
            override fun create(target: String?, link: File?) {
                Os.symlink(target!!, link!!.absolutePath)
            }
        }
    }

    /** Escribe el marcador de instalacion completada. */
    @Throws(IOException::class)
    fun writeMarker(installed: Installed?) {
        val properties = Properties()
        properties.setProperty("distro", installed!!.distro!!.id)
        properties.setProperty("variant", installed.variant!!.id)
        properties.setProperty("sourceUrl", installed.sourceUrl)
        properties.setProperty("sha256", installed.sha256)
        val pending = StringBuilder()
        for (pkg in installed.pendingPackages!!) {
            if (pending.length > 0)
                pending.append(' ')
            pending.append(pkg)
        }
        properties.setProperty("pendingPackages", pending.toString())
        val out = FileOutputStream(
            File(installed.rootfsDir, MARKER)
        )
        try {
            properties.store(out, "cSploit Terminal")
        } finally {
            out.close()
        }
    }

    fun newInstalled(
        distro: DistroCatalog.Distro?,
        variant: DistroCatalog.Variant?,
        rootfsDir: File?,
        pendingPackages: Array<String>?,
        sourceUrl: String?,
        sha256: String?
    ): Installed {
        return Installed(
            distro, variant, rootfsDir,
            pendingPackages, sourceUrl, sha256
        )
    }

    /** Marca los paquetes pendientes como instalados. */
    @Throws(IOException::class)
    fun clearPending(installed: Installed?) {
        writeMarker(
            Installed(
                installed!!.distro, installed.variant,
                installed.rootfsDir, arrayOf<String>(), installed.sourceUrl,
                installed.sha256
            )
        )
    }

    /**
     * Borra una distribucion instalada. Solo dentro de
     * filesDir/distros y solo carpetas con marcador.
     */
    fun delete(installed: Installed?): Boolean {
        try {
            val base = mDistrosDir.canonicalPath
            val target = installed!!.rootfsDir!!.canonicalPath
            if (!target.startsWith(base + File.separator))
                return false
        } catch (e: IOException) {
            return false
        }
        RootfsInstaller.deleteRecursively(installed!!.rootfsDir)
        return !installed.rootfsDir!!.exists()
    }

    /** Tamano en disco aproximado, con tope de recorrido. */
    fun diskUsageBytes(dir: File?): Long {
        val total = LongArray(1)
        val budget = intArrayOf(200000)
        accumulate(dir, total, budget)
        return total[0]
    }

    private fun accumulate(file: File?, total: LongArray, budget: IntArray) {
        if (budget[0]-- <= 0)
            return
        if (file!!.isDirectory
            && !RootfsInstaller.isSymlink(file)
        ) {
            val children = file.listFiles()
            if (children != null)
                for (child in children)
                    accumulate(child, total, budget)
        } else if (file.isFile) {
            total[0] += file.length()
        }
    }

    companion object {
        private const val MARKER = ".csploit-distro.properties"
        private val BIN_DIRS = arrayOf(
            "usr/bin", "usr/sbin", "bin", "sbin", "usr/local/bin",
            "usr/local/sbin"
        )
    }
}
