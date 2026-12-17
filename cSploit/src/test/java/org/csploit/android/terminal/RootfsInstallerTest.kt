package org.csploit.android.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicBoolean

class RootfsInstallerTest {

    @Rule
    @JvmField
    val folder = TemporaryFolder()

    private fun makeTarGz(entries: Array<Array<String>>): File {
        val archive = folder.newFile("rootfs.tar.gz")
        val out: OutputStream = GzipCompressorOutputStream(
                FileOutputStream(archive))
        val tar = TarArchiveOutputStream(out)
        for (entry in entries) {
            val data = entry[1].toByteArray(StandardCharsets.UTF_8)
            val tarEntry = TarArchiveEntry(entry[0])
            tarEntry.setSize(data.size.toLong())
            tarEntry.setMode(0x81ED) // 0100755 en octal
            tar.putArchiveEntry(tarEntry)
            tar.write(data)
            tar.closeArchiveEntry()
        }
        tar.close()
        return archive
    }

    private fun symlinks(): RootfsInstaller.SymlinkCreator {
        return object : RootfsInstaller.SymlinkCreator {
            override fun create(target: String?, link: File?) {
                Files.createSymbolicLink(link!!.toPath(),
                        File(target!!).toPath())
            }
        }
    }

    @Test
    fun extractsRootfsAndRejectsTraversal() {
        val archive = makeTarGz(arrayOf(
                arrayOf("etc/os-release", "ID=test\n"),
                arrayOf("usr/bin/tool", "#!/bin/sh\n"),
                arrayOf("../fuera.txt", "no debe salir"),
        ))
        val rootfs = folder.newFolder("rootfs")
        val result = RootfsInstaller.Result()
        RootfsInstaller.extract(archive,
                DistroCatalog.ArchiveKind.TAR_GZ, rootfs, symlinks(),
                null, AtomicBoolean(false), result)
        assertTrue(File(rootfs, "etc/os-release").isFile)
        assertTrue(File(rootfs, "usr/bin/tool").canExecute())
        assertFalse(File(rootfs.parentFile,
                "fuera.txt").exists())
        assertEquals(2, result.filesExtracted)
        assertEquals(1, result.skippedEntries)
    }

    @Test
    fun normalizesSingleTopFolder() {
        val archive = makeTarGz(arrayOf(
                arrayOf("kali-arm64/etc/os-release", "ID=kali\n"),
                arrayOf("kali-arm64/usr/bin/nmap", "bin"),
        ))
        val rootfs = folder.newFolder("kali")
        RootfsInstaller.extract(archive,
                DistroCatalog.ArchiveKind.TAR_GZ, rootfs, symlinks(),
                null, AtomicBoolean(false),
                RootfsInstaller.Result())
        assertTrue(File(rootfs, "etc/os-release").isFile)
        assertTrue(File(rootfs, "usr/bin/nmap").isFile)
        assertFalse(File(rootfs, "kali-arm64").exists())
    }
}
