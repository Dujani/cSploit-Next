package org.csploit.android.net

import junit.framework.TestCase

import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.ArrayList
import java.util.Arrays
import java.util.List
import java.util.concurrent.atomic.AtomicInteger

/**
 * Escaneo TCP connect propio: puertos comunes, parseo con
 * rangos, detección real contra un socket local, progreso y
 * cancelación. Sin root ni binarios.
 */
class TcpConnectScannerTest : TestCase() {

    fun testTopPortsAreValidAndUnique() {
        val ports: List<Int> = TcpConnectScanner.topPorts()
        assertTrue(ports.size >= 100)
        assertEquals(ports.size,
                java.util.HashSet<Int>(ports).size)
        for (port in ports)
            assertTrue(port >= 1 && port <= 65535)
        assertTrue(ports.contains(80))
        assertTrue(ports.contains(443))
        assertTrue(ports.contains(445))
        assertTrue(ports.contains(3389))
    }

    fun testParsePortsWithRangesAndDuplicates() {
        assertEquals(Arrays.asList(80, 443, 8000, 8001, 8002),
                TcpConnectScanner.parsePorts("80, 443,8000-8002,80"))
    }

    fun testParsePortsRejectsGarbage() {
        val bad = arrayOf("", "0", "65536", "abc", "80,,443",
                "9000-8000", "-5", "80;rm")
        for (text in bad) {
            try {
                TcpConnectScanner.parsePorts(text)
                fail("debió rechazar: " + text)
            } catch (expected: IllegalArgumentException) {
                // Motivo en español, sin fingir una lista válida.
                assertTrue(expected.message!!.length > 0)
            }
        }
    }

    fun testScanFindsOpenAndClosedLocalPorts() {
        val server = ServerSocket(0)
        try {
            val openPort = server.localPort
            // Puerto cerrado: se abre y se cierra para conocerlo.
            val closedSocket = ServerSocket(0)
            val closedPort = closedSocket.localPort
            closedSocket.close()

            val found: List<Int> = ArrayList<Int>()
            val lastDone = AtomicInteger(0)
            val result = TcpConnectScanner().scan("127.0.0.1",
                            Arrays.asList(openPort, closedPort),
                            1000, 4,
                            object : TcpConnectScanner.Listener {
                                override fun onOpen(port: Int) {
                                    synchronized(found) {
                                        found.add(port)
                                    }
                                }

                                override fun onProgress(done: Int,
                                                       total: Int,
                                                       openCount: Int) {
                                    lastDone.set(done)
                                    assertEquals(2, total)
                                }
                            })
            // El abierto real se detecta siempre, con progreso.
            assertTrue(result.openPorts.contains(openPort))
            assertTrue(found.contains(openPort))
            assertEquals(2, result.probed)
            assertEquals(2, lastDone.get())
            assertFalse(result.cancelled)

            // Hay entornos (proxy transparente de algún sandbox)
            // que aceptan cualquier conexión TCP: ahí «cerrado»
            // no es comprobable. Solo se exige si un socket
            // corriente a ese puerto es rechazado, como en
            // Android y en CI.
            val check = Socket()
            var refused: Boolean
            try {
                check.connect(InetSocketAddress(
                        "127.0.0.1", closedPort), 1000)
                refused = false
            } catch (expected: ConnectException) {
                refused = true
            } finally {
                check.close()
            }
            if (refused) {
                assertEquals(Arrays.asList(openPort),
                        result.openPorts)
                assertEquals(1, result.closed)
            }
        } finally {
            server.close()
        }
    }

    fun testCancelStopsScan() {
        val scanner = TcpConnectScanner()
        scanner.cancel()
        val result = scanner.scan("127.0.0.1",
                Arrays.asList(80, 443), 200, 2, null)
        assertTrue(result.cancelled)
        assertTrue(result.openPorts.isEmpty())
    }
}
