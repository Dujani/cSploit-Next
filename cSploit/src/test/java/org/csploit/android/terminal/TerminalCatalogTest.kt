package org.csploit.android.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

import org.junit.Test

class TerminalCatalogTest {

    @Test
    fun twelveDistrosWithHonestInstallableState() {
        val distros: List<DistroCatalog.Distro> = DistroCatalog.all()
        assertEquals(12, distros.size)
        val expected = arrayOf("kali", "parrot", "blackarch", "ubuntu",
                "debian", "arch", "manjaro", "fedora", "opensuse",
                "alpine", "void", "gentoo")
        for (i in expected.indices)
            assertEquals(expected[i], distros.get(i).id)
        // Sin rootfs ARM64 oficial estable: no instalables con motivo.
        for (id in arrayOf("parrot", "blackarch", "debian")) {
            val distro = DistroCatalog.byId(id)!!
            assertFalse(id, distro.installable)
            assertNotNull(id, distro.notInstallableReason)
            assertNull(id, distro.directUrl)
        }
        for (distro in distros) {
            if (!distro.installable)
                continue
            assertTrue(distro.id, distro.baseDownloadMb > 0)
            assertTrue(distro.id, distro.directUrl != null ||
                    (distro.listingUrl != null &&
                            distro.listingPattern != null))
            assertTrue(distro.id,
                    distro.approxDownloadMb(
                            DistroCatalog.Variant.ULTRA) >=
                            distro.approxDownloadMb(
                                    DistroCatalog.Variant.MINIMA))
        }
    }

    @Test
    fun packageManagerCommandsPerFamily() {
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.APT, arrayOf("nmap"))
                .contains("apt-get install -y nmap"))
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.APK, arrayOf("nmap"))
                .startsWith("apk add"))
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.PACMAN, arrayOf("nmap"))
                .startsWith("pacman -Sy --noconfirm"))
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.DNF, arrayOf("nmap"))
                .startsWith("dnf install -y"))
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.ZYPPER, arrayOf("nmap"))
                .contains("zypper --non-interactive install"))
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.XBPS, arrayOf("nmap"))
                .startsWith("xbps-install -Sy"))
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.EMERGE,
                arrayOf("net-analyzer/nmap"))
                .startsWith("emerge --ask=n"))
    }

    @Test
    fun toolsHaveRecommendationAndPrivilege() {
        for (tool in ToolCatalog.all()) {
            assertNotNull(tool.id,
                    DistroCatalog.byId(tool.recommendedDistroId))
            assertNotNull(tool.id, tool.recommendedVariant)
            assertNotNull(tool.id, tool.variantReason)
            assertTrue(tool.id, tool.binaries.size > 0)
        }
        // Red cruda = root obligatorio.
        assertEquals(ToolCatalog.Privilege.ROOT_RAW,
                ToolCatalog.byId("tcpdump")!!.privilege)
        assertEquals(ToolCatalog.Privilege.ROOT_RAW,
                ToolCatalog.byId("ettercap")!!.privilege)
        assertEquals(ToolCatalog.Privilege.NORMAL,
                ToolCatalog.byId("sqlmap")!!.privilege)
        // Suite pesada -> Ultra; ligera -> Minima.
        assertEquals(DistroCatalog.Variant.ULTRA,
                ToolCatalog.byId("metasploit")!!.recommendedVariant)
        assertEquals(DistroCatalog.Variant.MINIMA,
                ToolCatalog.byId("nmap")!!.recommendedVariant)
        // Metasploit solo consta en Kali/Parrot.
        assertEquals("metasploit-framework",
                ToolCatalog.byId("metasploit")!!.packageFor(
                        DistroCatalog.byId("kali")))
        assertNull(ToolCatalog.byId("metasploit")!!.packageFor(
                DistroCatalog.byId("ubuntu")))
        // Compatibilidad por familia para reutilizar instaladas.
        assertTrue(ToolCatalog.byId("nmap")!!.compatibleWith(
                DistroCatalog.byId("alpine")))
        assertTrue(ToolCatalog.byId("hashcat")!!.compatibleWith(
                DistroCatalog.byId("arch")))
        // Herramientas pedidas desde Herramientas > Terminal.
        for (id in arrayOf("traceroute", "curl", "ruby",
                "hping3")) {
            assertNotNull(id, ToolCatalog.byId(id))
            assertTrue(id, ToolCatalog.byId(id)!!.compatibleWith(
                    DistroCatalog.byId("kali")))
        }
        assertEquals(ToolCatalog.Privilege.ROOT_RAW,
                ToolCatalog.byId("hping3")!!.privilege)
    }

    @Test
    fun listingPickerChoosesNewestStable() {
        val alpine = "<a href=\"alpine-minirootfs-3.25.0-aarch64.tar.gz\">" +
                "<a href=\"alpine-minirootfs-3.25.1-aarch64.tar.gz\">" +
                "<a href=\"alpine-minirootfs-3.26.0_rc1-aarch64.tar.gz\">"
        assertEquals("alpine-minirootfs-3.25.1-aarch64.tar.gz",
                RootfsInstaller.pickFromListing(alpine,
                        DistroCatalog.byId("alpine")!!.listingPattern))
        val ubuntu = "ubuntu-base-24.04.9-base-arm64.tar.gz " +
                "ubuntu-base-24.04.10-base-arm64.tar.gz"
        assertEquals("ubuntu-base-24.04.10-base-arm64.tar.gz",
                RootfsInstaller.pickFromListing(ubuntu,
                        DistroCatalog.byId("ubuntu")!!.listingPattern))
        assertNull(RootfsInstaller.pickFromListing("sin nada",
                DistroCatalog.byId("void")!!.listingPattern))
    }

    @Test
    fun ociDigestsInOrder() {
        val manifest = "{\"config\":{\"digest\":\"sha256:" +
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
                "\"},\"layers\":[{\"digest\":\"sha256:" +
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" +
                "\"}]}"
        val digests: List<String> = RootfsInstaller.digestsIn(manifest)
        assertEquals(2, digests.size)
        assertTrue(digests.get(0).startsWith("aaaa"))
        assertTrue(digests.get(1).startsWith("bbbb"))
    }

    @Test
    fun adbCommandDetectionAndTokenize() {
        assertTrue(AdbBridge.isAdbCommand("adb devices"))
        assertTrue(AdbBridge.isAdbCommand("  adb shell id"))
        assertFalse(AdbBridge.isAdbCommand("adbd"))
        assertFalse(AdbBridge.isAdbCommand("echo adb"))
        val tokens: List<String> = AdbBridge.tokenize(
                "adb shell echo 'hola mundo'")
        assertEquals(4, tokens.size)
        assertEquals("hola mundo", tokens.get(3))
    }
}
