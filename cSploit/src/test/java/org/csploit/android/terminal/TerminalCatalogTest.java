package org.csploit.android.terminal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.List;

public class TerminalCatalogTest {

    @Test
    public void twelveDistrosWithHonestInstallableState() {
        List<DistroCatalog.Distro> distros = DistroCatalog.all();
        assertEquals(12, distros.size());
        String[] expected = {"kali", "parrot", "blackarch", "ubuntu",
                "debian", "arch", "manjaro", "fedora", "opensuse",
                "alpine", "void", "gentoo"};
        for (int i = 0; i < expected.length; i++)
            assertEquals(expected[i], distros.get(i).id);
        // Sin rootfs ARM64 oficial estable: no instalables con motivo.
        for (String id : new String[]{"parrot", "blackarch", "debian"}) {
            DistroCatalog.Distro distro = DistroCatalog.byId(id);
            assertFalse(id, distro.installable);
            assertNotNull(id, distro.notInstallableReason);
            assertNull(id, distro.directUrl);
        }
        for (DistroCatalog.Distro distro : distros) {
            if (!distro.installable)
                continue;
            assertTrue(distro.id, distro.baseDownloadMb > 0);
            assertTrue(distro.id, distro.directUrl != null
                    || (distro.listingUrl != null
                            && distro.listingPattern != null));
            assertTrue(distro.id,
                    distro.approxDownloadMb(
                            DistroCatalog.Variant.ULTRA)
                            >= distro.approxDownloadMb(
                                    DistroCatalog.Variant.MINIMA));
        }
    }

    @Test
    public void packageManagerCommandsPerFamily() {
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.APT, new String[]{"nmap"})
                .contains("apt-get install -y nmap"));
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.APK, new String[]{"nmap"})
                .startsWith("apk add"));
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.PACMAN, new String[]{"nmap"})
                .startsWith("pacman -Sy --noconfirm"));
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.DNF, new String[]{"nmap"})
                .startsWith("dnf install -y"));
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.ZYPPER, new String[]{"nmap"})
                .contains("zypper --non-interactive install"));
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.XBPS, new String[]{"nmap"})
                .startsWith("xbps-install -Sy"));
        assertTrue(DistroCatalog.installCommand(
                DistroCatalog.Family.EMERGE,
                new String[]{"net-analyzer/nmap"})
                .startsWith("emerge --ask=n"));
    }

    @Test
    public void toolsHaveRecommendationAndPrivilege() {
        for (ToolCatalog.Tool tool : ToolCatalog.all()) {
            assertNotNull(tool.id,
                    DistroCatalog.byId(tool.recommendedDistroId));
            assertNotNull(tool.id, tool.recommendedVariant);
            assertNotNull(tool.id, tool.variantReason);
            assertTrue(tool.id, tool.binaries.length > 0);
        }
        // Red cruda = root obligatorio.
        assertEquals(ToolCatalog.Privilege.ROOT_RAW,
                ToolCatalog.byId("tcpdump").privilege);
        assertEquals(ToolCatalog.Privilege.ROOT_RAW,
                ToolCatalog.byId("ettercap").privilege);
        assertEquals(ToolCatalog.Privilege.NORMAL,
                ToolCatalog.byId("sqlmap").privilege);
        // Suite pesada -> Ultra; ligera -> Minima.
        assertEquals(DistroCatalog.Variant.ULTRA,
                ToolCatalog.byId("metasploit").recommendedVariant);
        assertEquals(DistroCatalog.Variant.MINIMA,
                ToolCatalog.byId("nmap").recommendedVariant);
        // Metasploit solo consta en Kali/Parrot.
        assertEquals("metasploit-framework",
                ToolCatalog.byId("metasploit").packageFor(
                        DistroCatalog.byId("kali")));
        assertNull(ToolCatalog.byId("metasploit").packageFor(
                DistroCatalog.byId("ubuntu")));
        // Compatibilidad por familia para reutilizar instaladas.
        assertTrue(ToolCatalog.byId("nmap").compatibleWith(
                DistroCatalog.byId("alpine")));
        assertTrue(ToolCatalog.byId("hashcat").compatibleWith(
                DistroCatalog.byId("arch")));
        // Herramientas pedidas desde Herramientas > Terminal.
        for (String id : new String[]{"traceroute", "curl", "ruby",
                "hping3"}) {
            assertNotNull(id, ToolCatalog.byId(id));
            assertTrue(id, ToolCatalog.byId(id).compatibleWith(
                    DistroCatalog.byId("kali")));
        }
        assertEquals(ToolCatalog.Privilege.ROOT_RAW,
                ToolCatalog.byId("hping3").privilege);
    }

    @Test
    public void listingPickerChoosesNewestStable() {
        String alpine = "<a href=\"alpine-minirootfs-3.25.0-aarch64.tar.gz\">"
                + "<a href=\"alpine-minirootfs-3.25.1-aarch64.tar.gz\">"
                + "<a href=\"alpine-minirootfs-3.26.0_rc1-aarch64.tar.gz\">";
        assertEquals("alpine-minirootfs-3.25.1-aarch64.tar.gz",
                RootfsInstaller.pickFromListing(alpine,
                        DistroCatalog.byId("alpine").listingPattern));
        String ubuntu = "ubuntu-base-24.04.9-base-arm64.tar.gz "
                + "ubuntu-base-24.04.10-base-arm64.tar.gz";
        assertEquals("ubuntu-base-24.04.10-base-arm64.tar.gz",
                RootfsInstaller.pickFromListing(ubuntu,
                        DistroCatalog.byId("ubuntu").listingPattern));
        assertNull(RootfsInstaller.pickFromListing("sin nada",
                DistroCatalog.byId("void").listingPattern));
    }

    @Test
    public void ociDigestsInOrder() {
        String manifest = "{\"config\":{\"digest\":\"sha256:"
                + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                + "\"},\"layers\":[{\"digest\":\"sha256:"
                + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                + "\"}]}";
        List<String> digests = RootfsInstaller.digestsIn(manifest);
        assertEquals(2, digests.size());
        assertTrue(digests.get(0).startsWith("aaaa"));
        assertTrue(digests.get(1).startsWith("bbbb"));
    }

    @Test
    public void adbCommandDetectionAndTokenize() {
        assertTrue(AdbBridge.isAdbCommand("adb devices"));
        assertTrue(AdbBridge.isAdbCommand("  adb shell id"));
        assertFalse(AdbBridge.isAdbCommand("adbd"));
        assertFalse(AdbBridge.isAdbCommand("echo adb"));
        List<String> tokens = AdbBridge.tokenize(
                "adb shell echo 'hola mundo'");
        assertEquals(4, tokens.size());
        assertEquals("hola mundo", tokens.get(3));
    }
}
