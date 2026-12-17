package org.csploit.android.net;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Submenús de Herramientas: nombre de servicio conocido,
 * reconocimiento por banner real y parseo del ping con TTL
 * (trazar ruta sin root) con salidas reales de toybox/iputils.
 */
public class SubmenuNetTest {

    @Test
    public void knownServiceNamesForColumn() {
        assertEquals("FTP", KnownServices.nameForPort(21));
        assertEquals("SSH", KnownServices.nameForPort(22));
        assertEquals("HTTP", KnownServices.nameForPort(80));
        assertEquals("HTTPS", KnownServices.nameForPort(443));
        assertEquals("SMB", KnownServices.nameForPort(445));
        assertEquals("MySQL", KnownServices.nameForPort(3306));
        assertEquals("RDP", KnownServices.nameForPort(3389));
        assertNull(KnownServices.nameForPort(54321));
        assertEquals("Desconocido",
                KnownServices.displayName(54321, null));
    }

    @Test
    public void bannerWinsOverPortGuess() {
        assertEquals("SSH", KnownServices.displayName(2222,
                "SSH-2.0-OpenSSH_9.6"));
        assertEquals("HTTP", KnownServices.displayName(8000,
                "HTTP/1.1 200 OK · Server: Apache/2.4"));
        assertEquals("FTP", KnownServices.displayName(2121,
                "220 (vsFTPd 3.0.5) FTP server ready"));
        assertEquals("SMTP", KnownServices.displayName(25,
                "220 mail.example ESMTP Postfix"));
        assertEquals("POP3", KnownServices.displayName(110,
                "+OK POP3 ready"));
        assertEquals("VNC", KnownServices.displayName(5900,
                "RFB 003.008"));
        // Banner que no identifica: manda el puerto conocido.
        assertEquals("HTTP", KnownServices.displayName(80,
                "hola"));
    }

    @Test
    public void versionDetailFromRealBanner() {
        assertEquals("OpenSSH 8.9", KnownServices.versionDetail(
                "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"));
        assertEquals("vsftpd 3.0.5", KnownServices.versionDetail(
                "220 (vsFTPd 3.0.5) FTP server ready"));
        assertEquals("Apache 2.4.52", KnownServices.versionDetail(
                "HTTP/1.1 200 OK · Server: Apache/2.4.52 (Ubuntu)"));
        assertEquals("nginx 1.24.0", KnownServices.versionDetail(
                "HTTP/1.1 200 OK · Server: nginx/1.24.0"));
        assertEquals("thttpd", KnownServices.versionDetail(
                "HTTP/1.0 501 Not Implemented Server: thttpd"));
        assertEquals("hola", KnownServices.versionDetail("hola"));
        assertNull(KnownServices.versionDetail(null));
    }

    @Test
    public void probeHelpersParseHttpAndSanitize() {
        String http = "HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n"
                + "Content-Length: 0\r\n\r\n";
        assertEquals("nginx/1.25",
                ServiceProbe.headerValue(http, "Server"));
        assertEquals("HTTP/1.1 200 OK",
                ServiceProbe.firstLine(http));
        assertEquals("SSH-2.0-OpenSSH_9.6",
                ServiceProbe.sanitize(
                        "SSH-2.0-OpenSSH_9.6\r\nsegunda línea"));
        assertNull(ServiceProbe.sanitize(""));
        assertNull(ServiceProbe.sanitize(null));
    }

    @Test
    public void parseHopTimeExceeded() {
        String out = "PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.\n"
                + "From 192.168.1.1 icmp_seq=1 Time to live "
                + "exceeded\n\n--- 8.8.8.8 ping statistics ---\n"
                + "1 packets transmitted, 0 received, +1 errors, "
                + "100% packet loss, time 0ms\n";
        PingTraceroute.Hop hop =
                PingTraceroute.parseHop(1, out, 2.5);
        assertEquals(1, hop.ttl);
        assertEquals("192.168.1.1", hop.address);
        assertFalse(hop.reached);
        assertEquals(2.5, hop.rttMs, 0.001);
    }

    @Test
    public void parseHopReachedDestination() {
        String out = "64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 "
                + "time=12.3 ms\n";
        PingTraceroute.Hop hop =
                PingTraceroute.parseHop(9, out, 13.0);
        assertTrue(hop.reached);
        assertEquals("8.8.8.8", hop.address);
        assertEquals(12.3, hop.rttMs, 0.001);
        assertEquals(117, PingTraceroute.parseReplyTtl(out));
    }

    @Test
    public void parseHopNoResponseAndUnreachable() {
        PingTraceroute.Hop silent = PingTraceroute.parseHop(3,
                "1 packets transmitted, 0 received, 100% packet "
                        + "loss\n", 1000);
        assertNull(silent.address);
        assertFalse(silent.reached);
        assertEquals("sin respuesta", silent.note);

        PingTraceroute.Hop unreachable =
                PingTraceroute.parseHop(2,
                        "From 10.0.0.1 icmp_seq=1 Destination Host "
                                + "Unreachable\n", 3.0);
        assertEquals("10.0.0.1", unreachable.address);
        assertTrue(unreachable.note.contains("inalcanzable"));
    }

    @Test
    public void osGuessFromTtlIsLabelledEstimate() {
        assertTrue(PingTraceroute.osGuessFromTtl(64)
                .contains("Linux"));
        assertTrue(PingTraceroute.osGuessFromTtl(117)
                .contains("Windows"));
        assertTrue(PingTraceroute.osGuessFromTtl(250)
                .contains("255"));
        assertNull(PingTraceroute.osGuessFromTtl(-1));
    }
}
