package org.csploit.android.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

import org.junit.Test

import java.util.ArrayList
import java.util.LinkedHashSet
import java.util.List
import java.util.Map
import java.util.Set

class TermuxRepoTest {

    companion object {
        private const val INDEX =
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
            + "Description: Network exploration tool\n"
    }

    @Test
    fun parsesOfficialIndexShape() {
        val index: Map<String, TermuxRepo.PackageInfo> =
                TermuxRepo.parseIndex(INDEX)
        assertEquals(3, index.size)
        val proot = index.get("proot")
        assertEquals("5.1.107.77", proot.version)
        assertEquals("abc123", proot.sha256)
        assertEquals(123456L, proot.size)
        assertTrue(proot.filename.endsWith("_aarch64.deb"))
        assertTrue(proot.description.contains("non-root"))
    }

    @Test
    fun dependencyNamesStripVersionsAndAlternatives() {
        val names: List<String> = TermuxRepo.dependencyNames(
                "libpcap | libpcap-dev, openssl (>= 3.0), zlib")
        assertEquals(3, names.size)
        assertEquals("libpcap", names.get(0))
        assertEquals("openssl", names.get(1))
        assertEquals("zlib", names.get(2))
        assertTrue(TermuxRepo.dependencyNames(null).isEmpty())
        assertTrue(TermuxRepo.dependencyNames("").isEmpty())
    }

    @Test
    fun resolveOrdersDependenciesFirstAndReportsMissing() {
        val index: Map<String, TermuxRepo.PackageInfo> =
                TermuxRepo.parseIndex(INDEX)
        val missing: List<String> = ArrayList<String>()
        val installed: Set<String> = LinkedHashSet<String>()
        val order: List<TermuxRepo.PackageInfo> =
                TermuxRepo.resolve(index, "proot", installed, missing)
        assertEquals(2, order.size)
        assertEquals("libtalloc", order.get(0).name)
        assertEquals("proot", order.get(1).name)
        assertEquals(1, missing.size)
        assertEquals("libandroid-shmem", missing.get(0))
    }

    @Test
    fun resolveSkipsAlreadyInstalled() {
        val index: Map<String, TermuxRepo.PackageInfo> =
                TermuxRepo.parseIndex(INDEX)
        val installed: Set<String> = LinkedHashSet<String>()
        installed.add("libtalloc")
        val order: List<TermuxRepo.PackageInfo> = TermuxRepo.resolve(
                index, "proot", installed, ArrayList<String>())
        assertEquals(1, order.size)
        assertEquals("proot", order.get(0).name)
    }

    @Test
    fun aptPkgInstallParsesEachTool() {
        assertTrue(TermuxRepo.isPackageCommand("apt install nmap"))
        assertTrue(TermuxRepo.isPackageCommand("apt-get update"))
        assertTrue(TermuxRepo.isPackageCommand("pkg install hydra"))
        assertFalse(TermuxRepo.isPackageCommand("aptitude install nmap"))
        assertEquals(java.util.Arrays.asList("nmap", "hydra"),
                TermuxRepo.installPackages("apt install -y nmap hydra"))
        assertEquals(java.util.Arrays.asList("tcpdump"),
                TermuxRepo.installPackages("pkg install tcpdump"))
        assertTrue(TermuxRepo.installPackages("apt update").isEmpty())
        assertEquals("install",
                TermuxRepo.packageSubcommand("apt-get install nmap"))
        assertEquals("update",
                TermuxRepo.packageSubcommand("pkg update"))
    }

    @Test
    fun termuxCommandDetection() {
        assertTrue(TermuxRepo.isTermuxCommand("termux update"))
        assertTrue(TermuxRepo.isTermuxCommand("pkg install nmap"))
        assertTrue(TermuxRepo.isTermuxCommand("termux"))
        assertFalse(TermuxRepo.isTermuxCommand("termuxfoo"))
        assertFalse(TermuxRepo.isTermuxCommand("nmap -sn 192.168.1.0/24"))
    }
}
