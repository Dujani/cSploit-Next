package org.csploit.android.terminal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.atomic.AtomicBoolean;

public class RootfsInstallerTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private File makeTarGz(String[][] entries) throws Exception {
        File archive = folder.newFile("rootfs.tar.gz");
        OutputStream out = new GzipCompressorOutputStream(
                new FileOutputStream(archive));
        TarArchiveOutputStream tar = new TarArchiveOutputStream(out);
        for (String[] entry : entries) {
            byte[] data = entry[1].getBytes(StandardCharsets.UTF_8);
            TarArchiveEntry tarEntry =
                    new TarArchiveEntry(entry[0]);
            tarEntry.setSize(data.length);
            tarEntry.setMode(0100755);
            tar.putArchiveEntry(tarEntry);
            tar.write(data);
            tar.closeArchiveEntry();
        }
        tar.close();
        return archive;
    }

    private RootfsInstaller.SymlinkCreator symlinks() {
        return new RootfsInstaller.SymlinkCreator() {
            @Override
            public void create(String target, File link)
                    throws Exception {
                Files.createSymbolicLink(link.toPath(),
                        new File(target).toPath());
            }
        };
    }

    @Test
    public void extractsRootfsAndRejectsTraversal() throws Exception {
        File archive = makeTarGz(new String[][]{
                {"etc/os-release", "ID=test\n"},
                {"usr/bin/tool", "#!/bin/sh\n"},
                {"../fuera.txt", "no debe salir"},
        });
        File rootfs = folder.newFolder("rootfs");
        RootfsInstaller.Result result = new RootfsInstaller.Result();
        RootfsInstaller.extract(archive,
                DistroCatalog.ArchiveKind.TAR_GZ, rootfs, symlinks(),
                null, new AtomicBoolean(false), result);
        assertTrue(new File(rootfs, "etc/os-release").isFile());
        assertTrue(new File(rootfs, "usr/bin/tool").canExecute());
        assertFalse(new File(rootfs.getParentFile(),
                "fuera.txt").exists());
        assertEquals(2, result.filesExtracted);
        assertEquals(1, result.skippedEntries);
    }

    @Test
    public void normalizesSingleTopFolder() throws Exception {
        File archive = makeTarGz(new String[][]{
                {"kali-arm64/etc/os-release", "ID=kali\n"},
                {"kali-arm64/usr/bin/nmap", "bin"},
        });
        File rootfs = folder.newFolder("kali");
        RootfsInstaller.extract(archive,
                DistroCatalog.ArchiveKind.TAR_GZ, rootfs, symlinks(),
                null, new AtomicBoolean(false),
                new RootfsInstaller.Result());
        assertTrue(new File(rootfs, "etc/os-release").isFile());
        assertTrue(new File(rootfs, "usr/bin/nmap").isFile());
        assertFalse(new File(rootfs, "kali-arm64").exists());
    }
}
