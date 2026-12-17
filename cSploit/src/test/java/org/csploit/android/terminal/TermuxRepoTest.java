package org.csploit.android.terminal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class TermuxRepoTest {

    private static final String INDEX =
            "Package: proot\n"
            + "Version: 5.1.107.77\n"
            + "Filename: pool/main/p/proot/proot_5.1.107.77_aarch64.deb\n"
            + "SHA256: abc123\n"
            + "Size: 123456\n"
            + "Depends: libtalloc, libandroid-shmem (>= 0.7)\n"
            + "Description: Emulate chroot, bind mount and binfmt_misc\n"
            + " for non-root users\n"
            + "\n"
            + "Package: libtalloc\n"
            + "Version: 2.4.2\n"
            + "Filename: pool/main/libt/libtalloc/libtalloc_2.4.2_aarch64.deb\n"
            + "SHA256: def456\n"
            + "Size: 7890\n"
            + "Description: Hierarchical memory allocator\n"
            + "\n"
            + "Package: nmap\n"
            + "Version: 7.95\n"
            + "Filename: pool/main/n/nmap/nmap_7.95_aarch64.deb\n"
            + "Depends: libpcap | libpcap-dev, openssl (>= 3.0)\n"
            + "Description: Network exploration tool\n";

    @Test
    public void parsesOfficialIndexShape() {
        Map<String, TermuxRepo.PackageInfo> index =
                TermuxRepo.parseIndex(INDEX);
        assertEquals(3, index.size());
        TermuxRepo.PackageInfo proot = index.get("proot");
        assertEquals("5.1.107.77", proot.version);
        assertEquals("abc123", proot.sha256);
        assertEquals(123456L, proot.size);
        assertTrue(proot.filename.endsWith("_aarch64.deb"));
        assertTrue(proot.description.contains("non-root"));
    }

    @Test
    public void dependencyNamesStripVersionsAndAlternatives() {
        List<String> names = TermuxRepo.dependencyNames(
                "libpcap | libpcap-dev, openssl (>= 3.0), zlib");
        assertEquals(3, names.size());
        assertEquals("libpcap", names.get(0));
        assertEquals("openssl", names.get(1));
        assertEquals("zlib", names.get(2));
        assertTrue(TermuxRepo.dependencyNames(null).isEmpty());
        assertTrue(TermuxRepo.dependencyNames("").isEmpty());
    }

    @Test
    public void resolveOrdersDependenciesFirstAndReportsMissing() {
        Map<String, TermuxRepo.PackageInfo> index =
                TermuxRepo.parseIndex(INDEX);
        List<String> missing = new ArrayList<String>();
        Set<String> installed = new LinkedHashSet<String>();
        List<TermuxRepo.PackageInfo> order =
                TermuxRepo.resolve(index, "proot", installed, missing);
        assertEquals(2, order.size());
        assertEquals("libtalloc", order.get(0).name);
        assertEquals("proot", order.get(1).name);
        assertEquals(1, missing.size());
        assertEquals("libandroid-shmem", missing.get(0));
    }

    @Test
    public void resolveSkipsAlreadyInstalled() {
        Map<String, TermuxRepo.PackageInfo> index =
                TermuxRepo.parseIndex(INDEX);
        Set<String> installed = new LinkedHashSet<String>();
        installed.add("libtalloc");
        List<TermuxRepo.PackageInfo> order = TermuxRepo.resolve(
                index, "proot", installed, new ArrayList<String>());
        assertEquals(1, order.size());
        assertEquals("proot", order.get(0).name);
    }

    @Test
    public void aptPkgInstallParsesEachTool() {
        assertTrue(TermuxRepo.isPackageCommand("apt install nmap"));
        assertTrue(TermuxRepo.isPackageCommand("apt-get update"));
        assertTrue(TermuxRepo.isPackageCommand("pkg install hydra"));
        assertFalse(TermuxRepo.isPackageCommand("aptitude install nmap"));
        assertEquals(java.util.Arrays.asList("nmap", "hydra"),
                TermuxRepo.installPackages("apt install -y nmap hydra"));
        assertEquals(java.util.Arrays.asList("tcpdump"),
                TermuxRepo.installPackages("pkg install tcpdump"));
        assertTrue(TermuxRepo.installPackages("apt update").isEmpty());
        assertEquals("install",
                TermuxRepo.packageSubcommand("apt-get install nmap"));
        assertEquals("update",
                TermuxRepo.packageSubcommand("pkg update"));
    }

    @Test
    public void termuxCommandDetection() {
        assertTrue(TermuxRepo.isTermuxCommand("termux update"));
        assertTrue(TermuxRepo.isTermuxCommand("pkg install nmap"));
        assertTrue(TermuxRepo.isTermuxCommand("termux"));
        assertFalse(TermuxRepo.isTermuxCommand("termuxfoo"));
        assertFalse(TermuxRepo.isTermuxCommand("nmap -sn 192.168.1.0/24"));
    }
}
