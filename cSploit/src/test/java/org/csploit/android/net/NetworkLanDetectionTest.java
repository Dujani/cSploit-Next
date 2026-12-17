package org.csploit.android.net;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.net.InetAddress;

/**
 * La red local es solo WiFi/LAN real: la interfaz de datos moviles
 * (rmnet/ccmni, /30 o /32 de operador) y la puerta 0.0.0.0 nunca
 * se presentan como «Mi red local» con dispositivos inventados.
 */
public class NetworkLanDetectionTest {

    @Test
    public void mobileAndVirtualInterfacesAreNotLocalLan() {
        assertFalse(Network.isLocalLanInterfaceName("rmnet_data0"));
        assertFalse(Network.isLocalLanInterfaceName("rmnet0"));
        assertFalse(Network.isLocalLanInterfaceName("v4-rmnet_data1"));
        assertFalse(Network.isLocalLanInterfaceName("ccmni0"));
        assertFalse(Network.isLocalLanInterfaceName("cc2mni1"));
        assertFalse(Network.isLocalLanInterfaceName("tun0"));
        assertFalse(Network.isLocalLanInterfaceName("ppp0"));
        assertFalse(Network.isLocalLanInterfaceName("clat4"));
        assertFalse(Network.isLocalLanInterfaceName("lo"));
        assertFalse(Network.isLocalLanInterfaceName(null));
        assertTrue(Network.isMobileOrVirtualInterfaceName("rmnet_data0"));
    }

    @Test
    public void wifiAndLanInterfacesAreLocalLan() {
        assertTrue(Network.isLocalLanInterfaceName("wlan0"));
        assertTrue(Network.isLocalLanInterfaceName("swlan0"));
        assertTrue(Network.isLocalLanInterfaceName("ap0"));
        assertTrue(Network.isLocalLanInterfaceName("p2p-wlan0-0"));
        assertTrue(Network.isLocalLanInterfaceName("eth0"));
        assertTrue(Network.isLocalLanInterfaceName("usb0"));
        assertTrue(Network.isLocalLanInterfaceName("rndis0"));
    }

    @Test
    public void usableLocalAddressRejectsHostRoutesAndPlaceholders()
            throws Exception {
        assertTrue(Network.isUsableLocalAddress(
                InetAddress.getByName("192.168.1.50"), 24));
        // Un /30 solo vale en una interfaz ya WiFi/LAN; la direccion
        // en si es usable, lo que rechaza el movil es la interfaz.
        assertTrue(Network.isUsableLocalAddress(
                InetAddress.getByName("192.168.1.2"), 30));
        assertFalse(Network.isUsableLocalAddress(
                InetAddress.getByName("100.64.1.2"), 32));
        assertFalse(Network.isUsableLocalAddress(
                InetAddress.getByName("0.0.0.0"), 24));
        assertFalse(Network.isUsableLocalAddress(
                InetAddress.getByName("127.0.0.1"), 8));
        assertFalse(Network.isUsableLocalAddress(
                InetAddress.getByName("169.254.1.2"), 16));
        assertFalse(Network.isUsableLocalAddress(
                InetAddress.getByName("192.168.1.0"), 24));
        assertFalse(Network.isUsableLocalAddress(
                InetAddress.getByName("192.168.1.255"), 24));
    }

    @Test
    public void gatewayMustBeRealAndInsideSubnet() throws Exception {
        InetAddress local = InetAddress.getByName("192.168.1.50");
        assertTrue(Network.isUsableGateway(
                InetAddress.getByName("192.168.1.1"), local, 24));
        // La puerta inventada del caso movil.
        assertFalse(Network.isUsableGateway(
                InetAddress.getByName("0.0.0.0"), local, 24));
        assertFalse(Network.isUsableGateway(
                InetAddress.getByName("192.168.1.50"), local, 24));
        assertFalse(Network.isUsableGateway(
                InetAddress.getByName("192.168.2.1"), local, 24));
        assertFalse(Network.isUsableGateway(
                InetAddress.getByName("192.168.1.0"), local, 24));
        assertFalse(Network.isUsableGateway(
                InetAddress.getByName("192.168.1.255"), local, 24));
    }
}
