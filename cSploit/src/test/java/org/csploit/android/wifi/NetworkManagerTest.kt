package org.csploit.android.wifi

import org.junit.Assert.assertEquals

import org.junit.Test

/** Espaciado del reintento automatico tras el limite de Android. */
class NetworkManagerTest {

    @Test
    fun scanRetryIsSpacedAndCapped() {
        assertEquals(15000L, NetworkManager.scanRetryDelayMillis(0))
        assertEquals(30000L, NetworkManager.scanRetryDelayMillis(1))
        assertEquals(60000L, NetworkManager.scanRetryDelayMillis(2))
        assertEquals(60000L, NetworkManager.scanRetryDelayMillis(7))
    }
}
