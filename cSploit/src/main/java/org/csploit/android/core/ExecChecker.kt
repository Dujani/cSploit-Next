package org.csploit.android.core

import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.io.IOException
import java.util.ArrayList
import java.util.UUID
import java.util.regex.Pattern
import org.csploit.android.tools.Fusemounts

/**
 * this class check if there is a way to execute binary files in some place
 */
open class ExecChecker {

    private var modifiedMountpoit: String? = null
    private var resolvedDir: String? = null

    private class FuseBind {
        @JvmField
        var source: String? = null

        @JvmField
        var mountpoint: String? = null

        override fun equals(other: Any?): Boolean {
            if (other == null || other.javaClass != FuseBind::class.java)
                return false

            val b = other as FuseBind

            if (b.source != null) {
                if (b.source != this.source)
                    return false
            } else if (this.source != null)
                return false

            if (b.mountpoint != null) {
                if (b.mountpoint != this.mountpoint)
                    return false
            } else if (this.mountpoint != null)
                return false

            return true
        }
    }

    /**
     * test if root can execute stuff inside a directory
     * @param dir the directory to check
     * @return true if root can create executable files inside {@code dir}
     */
    private fun root(dir: String?): Boolean {

        if (dir == null || dir.contains("'") || dir.contains("\n")
            || dir.contains("\r")
        )
            return false

        var tmpname: String? = null
        var created = false
        try {
            do {
                tmpname = dir + "/" + UUID.randomUUID().toString()
            } while (System.getTools().raw.run(String.format("test -f '%s'", tmpname)) == 0)

            // Fase 2: sin sh en el daemon (raw con allowlist: touch, chmod,
            // test y rm están permitidos). Secuencia equivalente al antiguo
            // "touch && chmod 755 && test -x && rm", con limpieza del
            // temporal aunque un paso intermedio falle.
            if (System.getTools().raw.run(String.format("touch '%s'", tmpname)) != 0)
                return false
            created = true
            // 493 decimal = 0755 octal (Kotlin no tiene literales octales);
            // con %o se imprime "755", igual que en Java.
            if (System.getTools().raw.run(
                    String.format("chmod %o '%s'", 493, tmpname)
                ) != 0
            )
                return false
            return System.getTools().raw.run(
                String.format("test -x '%s'", tmpname)
            ) == 0
        } catch (e: Exception) {
            Logger.error(e.message)
            return false
        } finally {
            if (created && tmpname != null) {
                try {
                    System.getTools().raw.run(String.format("rm '%s'", tmpname))
                } catch (ignored: Exception) {
                }
            }
        }
    }

    /**
     * search for the real path of file.
     * it retrieve FUSE bind mounts and search if {@code file} is inside one of them.
     * @param file the file/directory to check
     * @return the unrestricted path to file, or null if not found
     */
    private fun getRealPath(file: String?): String? {

        if (file == null)
            return null

        if (mFuseBinds.size == 0)
            updateFuseBinds()

        synchronized(mFuseBinds) {
            for (b in mFuseBinds) {
                if (file.startsWith(b.mountpoint!!)) {
                    return b.source + file.substring(b.mountpoint!!.length)
                }
            }
            return null
        }
    }

    /**
     * check if the cSploit user can create executable files inside a directory.
     * @param dir directory to check
     * @return true if can execute files into {@code dir}, false otherwise
     */
    private fun user(dir: String?): Boolean {
        var tmpname: String
        var tmpfile: File? = null

        if (dir == null)
            return false

        tmpfile = File(dir)

        try {
            if (!tmpfile.exists())
                tmpfile.mkdirs()

            do {
                tmpname = UUID.randomUUID().toString()
                tmpfile = File(dir, tmpname)
            } while (tmpfile!!.exists())

            tmpfile!!.createNewFile()

            return (tmpfile.canExecute() || tmpfile.setExecutable(true, false))

        } catch (e: IOException) {
            Logger.warning(String.format("cannot create files over '%s'", dir))
        } finally {
            if (tmpfile != null && tmpfile.exists())
                tmpfile.delete()
        }
        return false
    }

    /**
     * check if we can execute binaries in {@code dir}
     * after remounting it without the {@code noexec} mount
     * flag.
     *
     * @param dir the directory to check
     */
    private fun remount(dir: String?): Boolean {
        var mounts: BufferedReader? = null
        var line: String?
        var mountpoint: String?
        var tmp: String

        try {
            // find the mountpoint
            mounts = BufferedReader(FileReader("/proc/mounts"))

            mountpoint = null

            while (mounts.readLine().also { line = it } != null) {
                tmp = Pattern.compile(" ").split(line!!)[1]
                if (line!!.contains("noexec") &&
                    dir!!.startsWith(tmp) &&
                    (mountpoint == null || tmp.length > mountpoint.length)
                ) {
                    mountpoint = tmp
                }
            }

            if (mountpoint == null)
                return false

            // remount
            if (System.getTools().raw.run(
                    String.format("mount -oremount,exec '%s'", mountpoint)
                ) != 0
            ) {
                Logger.warning(String.format("cannot remount '%s' with exec flag", mountpoint))
                return false
            }

            // check it now
            if (user(dir)) {
                synchronized(this) {
                    if (modifiedMountpoit != null && modifiedMountpoit != mountpoint)
                        restoreMountpoint(modifiedMountpoit)
                    modifiedMountpoit = mountpoint
                    resolvedDir = dir
                }
                return true
            }
        } catch (e: Exception) {
            System.errorLogging(e)
        } finally {
            if (mounts != null) {
                try {
                    mounts.close()
                } catch (ignored: IOException) {
                }
            }
        }

        return false
    }

    private fun restoreMountpoint(mountpoint: String?) {
        try {
            if (System.getTools().raw.run(
                    String.format("mount -oremount,noexec '%s'", mountpoint)
                ) != 0
            ) {
                Logger.warning(String.format("cannot remount '%s' with noexec flag", mountpoint))
            }
        } catch (e: Exception) {
            Logger.error(e.message)
        }
    }

    open fun canExecuteInDir(dirParam: String?): Boolean {
        var dir = dirParam

        if (!user(dir) && !remount(dir)) {
            dir = getRealPath(dir)
            if (!root(dir)) {
                dir = null
            }
        }

        if (dir != null) {
            if (System.getKnownIssues()!!.isIssueFound(1)) {
                var corePath: String? = System.getCorePath()

                dir = dir.replace(corePath!!, "/cSploit")

                corePath = getRealPath(corePath)

                if (corePath != null)
                    dir = dir.replace(corePath, "/cSploit")
            }

            synchronized(this) {
                resolvedDir = dir
            }
            return true
        }
        return false
    }

    open fun getRoot(): String? {
        return resolvedDir
    }

    open fun clear() {
        synchronized(this) {
            if (modifiedMountpoit != null) {
                restoreMountpoint(modifiedMountpoit)
                modifiedMountpoit = null
            }
        }
    }

    @Throws(Throwable::class)
    protected fun finalize() {
        clear()
    }

    companion object {

        private val mFuseBinds = ArrayList<FuseBind>()

        private val mRubyChecker = ExecChecker()
        private val mMsfChecker = ExecChecker()

        @JvmStatic
        fun ruby(): ExecChecker {
            return mRubyChecker
        }

        @JvmStatic
        fun msf(): ExecChecker {
            return mMsfChecker
        }

        private fun updateFuseBinds() {
            try {
                System.getTools().fusemounts.getSources(object : Fusemounts.fuseReceiver() {
                    override fun onNewMountpoint(source: String?, mountpoint: String?) {
                        var newMountpointFound: Boolean
                        val fb = FuseBind()
                        fb.mountpoint = mountpoint
                        fb.source = source

                        synchronized(mFuseBinds) {
                            newMountpointFound = !mFuseBinds.contains(fb)
                            if (newMountpointFound)
                                mFuseBinds.add(fb)
                        }

                        if (newMountpointFound)
                            Logger.info(
                                "found a fuse mount: source='" + source
                                    + "' mountpoint='" + mountpoint + "'"
                            )
                    }
                }).join()
            } catch (e: Exception) {
                Logger.error(e.message)
            }
        }
    }
}
