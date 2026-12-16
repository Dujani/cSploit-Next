package org.csploit.android.terminal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class EntryModeTest {

    @Test
    public void rootEntersWithChrootEvenWhenProotPresent() {
        assertEquals(EntryMode.Method.CHROOT, EntryMode.method(
                EntryMode.Privilege.ROOT, true));
        assertEquals(EntryMode.Method.CHROOT, EntryMode.method(
                EntryMode.Privilege.ROOT, false));
        assertEquals("Root detectado: se entrará con chroot, "
                + "privilegios reales.", EntryMode.notice(
                EntryMode.Privilege.ROOT, true));
    }

    @Test
    public void shizukuAndNormalEnterWithProot() {
        assertEquals(EntryMode.Method.PROOT, EntryMode.method(
                EntryMode.Privilege.SHIZUKU, true));
        assertEquals(EntryMode.Method.PROOT, EntryMode.method(
                EntryMode.Privilege.NORMAL, true));
        assertEquals("Sin root, con Shizuku: se entrará con proot "
                + "y privilegios de shell.", EntryMode.notice(
                EntryMode.Privilege.SHIZUKU, true));
        assertEquals("Modo normal: se entrará con proot, sin "
                + "privilegios.", EntryMode.notice(
                EntryMode.Privilege.NORMAL, true));
    }

    @Test
    public void withoutProotOrRootEntryIsUnavailable() {
        assertEquals(EntryMode.Method.UNAVAILABLE, EntryMode.method(
                EntryMode.Privilege.SHIZUKU, false));
        assertEquals(EntryMode.Method.UNAVAILABLE, EntryMode.method(
                EntryMode.Privilege.NORMAL, false));
        assertNull(EntryMode.label(EntryMode.Method.UNAVAILABLE));
    }

    @Test
    public void rawNetworkOnlyWithRoot() {
        assertTrue(EntryMode.rawNetworkCompatible(
                EntryMode.Privilege.ROOT));
        assertFalse(EntryMode.rawNetworkCompatible(
                EntryMode.Privilege.SHIZUKU));
        assertFalse(EntryMode.rawNetworkCompatible(
                EntryMode.Privilege.NORMAL));
    }
}
