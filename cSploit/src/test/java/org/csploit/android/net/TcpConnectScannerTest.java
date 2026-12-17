package org.csploit.android.net;

import junit.framework.TestCase;

import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Escaneo TCP connect propio: puertos comunes, parseo con
 * rangos, detección real contra un socket local, progreso y
 * cancelación. Sin root ni binarios.
 */
public class TcpConnectScannerTest extends TestCase {

    public void testTopPortsAreValidAndUnique() {
        List<Integer> ports = TcpConnectScanner.topPorts();
        assertTrue(ports.size() >= 100);
        assertEquals(ports.size(),
                new java.util.HashSet<Integer>(ports).size());
        for (int port : ports)
            assertTrue(port >= 1 && port <= 65535);
        assertTrue(ports.contains(80));
        assertTrue(ports.contains(443));
        assertTrue(ports.contains(445));
        assertTrue(ports.contains(3389));
    }

    public void testParsePortsWithRangesAndDuplicates() {
        assertEquals(Arrays.asList(80, 443, 8000, 8001, 8002),
                TcpConnectScanner.parsePorts("80, 443,8000-8002,80"));
    }

    public void testParsePortsRejectsGarbage() {
        String[] bad = {"", "0", "65536", "abc", "80,,443",
                "9000-8000", "-5", "80;rm"};
        for (String text : bad) {
            try {
                TcpConnectScanner.parsePorts(text);
                fail("debió rechazar: " + text);
            } catch (IllegalArgumentException expected) {
                // Motivo en español, sin fingir una lista válida.
                assertTrue(expected.getMessage().length() > 0);
            }
        }
    }

    public void testScanFindsOpenAndClosedLocalPorts()
            throws Exception {
        ServerSocket server = new ServerSocket(0);
        try {
            int openPort = server.getLocalPort();
            // Puerto cerrado: se abre y se cierra para conocerlo.
            ServerSocket closedSocket = new ServerSocket(0);
            int closedPort = closedSocket.getLocalPort();
            closedSocket.close();

            final List<Integer> found = new ArrayList<Integer>();
            final AtomicInteger lastDone = new AtomicInteger(0);
            TcpConnectScanner.Result result =
                    new TcpConnectScanner().scan("127.0.0.1",
                            Arrays.asList(openPort, closedPort),
                            1000, 4,
                            new TcpConnectScanner.Listener() {
                                @Override
                                public void onOpen(int port) {
                                    synchronized (found) {
                                        found.add(port);
                                    }
                                }

                                @Override
                                public void onProgress(int done,
                                                       int total,
                                                       int openCount) {
                                    lastDone.set(done);
                                    assertEquals(2, total);
                                }
                            });
            // El abierto real se detecta siempre, con progreso.
            assertTrue(result.openPorts.contains(openPort));
            assertTrue(found.contains(openPort));
            assertEquals(2, result.probed);
            assertEquals(2, lastDone.get());
            assertFalse(result.cancelled);

            // Hay entornos (proxy transparente de algún sandbox)
            // que aceptan cualquier conexión TCP: ahí «cerrado»
            // no es comprobable. Solo se exige si un socket
            // corriente a ese puerto es rechazado, como en
            // Android y en CI.
            Socket check = new Socket();
            boolean refused;
            try {
                check.connect(new InetSocketAddress(
                        "127.0.0.1", closedPort), 1000);
                refused = false;
            } catch (ConnectException expected) {
                refused = true;
            } finally {
                check.close();
            }
            if (refused) {
                assertEquals(Arrays.asList(openPort),
                        result.openPorts);
                assertEquals(1, result.closed);
            }
        } finally {
            server.close();
        }
    }

    public void testCancelStopsScan() throws Exception {
        final TcpConnectScanner scanner = new TcpConnectScanner();
        scanner.cancel();
        TcpConnectScanner.Result result = scanner.scan("127.0.0.1",
                Arrays.asList(80, 443), 200, 2, null);
        assertTrue(result.cancelled);
        assertTrue(result.openPorts.isEmpty());
    }
}
