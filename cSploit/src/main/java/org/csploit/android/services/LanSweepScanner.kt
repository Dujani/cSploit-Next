package org.csploit.android.services

import android.os.SystemClock

import org.csploit.android.core.AppLog
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.Endpoint
import org.csploit.android.net.Target

import java.io.BufferedReader
import java.io.FileReader
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.ArrayList
import java.util.HashMap
import java.util.HashSet
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Barrido LAN real sin root ni daemon: sondea cada dirección de la
 * subred local (ICMP vía isReachable y conexión TCP a puertos
 * comunes; un rechazo TCP también prueba que el equipo responde) y
 * añade a Dispositivos los equipos que contestan, con su MAC si la
 * tabla ARP del sistema la expone. Es la vía de escaneo del botón
 * central cuando el radar del core no puede arrancar, y acompaña al
 * radar cuando sí puede para dar resultados inmediatos.
 */
class LanSweepScanner private constructor() {

    interface Callback {
        fun onFinished(
            alive: Int, added: Int, elapsedMillis: Long,
            cancelled: Boolean
        )
    }

    companion object {
        private val PROBE_PORTS =
            intArrayOf(80, 443, 445, 22, 8080, 53)
        private const val THREADS = 48

        /** Como mucho un /22; en redes mayores, el /24 propio. */
        private const val MIN_PREFIX = 22

        private val RUNNING = AtomicBoolean(false)

        @Volatile
        private var cancelRequested = false

        @Volatile
        private var executor: ExecutorService? = null

        @JvmStatic
        fun isRunning(): Boolean {
            return RUNNING.get()
        }

        @JvmStatic
        fun cancel() {
            cancelRequested = true
            val e = executor
            e?.shutdownNow()
        }

        /**
         * Arranca el barrido en segundo plano. Devuelve false si ya hay
         * uno en curso o si no hay red local IPv4 que barrer.
         */
        @JvmStatic
        fun start(callback: Callback?): Boolean {
            val network = System.getNetwork()
            if (network == null || network.getLocalAddress() == null)
                return false
            val local = network.getLocalAddress()!!.address
            if (local == null || local.size != 4)
                return false
            if (!RUNNING.compareAndSet(false, true))
                return false
            cancelRequested = false

            var prefix = network.getPrefixLength()
            if (prefix < MIN_PREFIX || prefix > 30)
                prefix = 24
            val hostBits = 32 - prefix
            val localLong = toLong(local)
            val base = (localLong ushr hostBits) shl hostBits
            val first = base + 1
            val last = base + (1L shl hostBits) - 2
            val subnet = dotted(base) + "/" + prefix

            AppLog.log(
                "escaneo", "Barrido LAN iniciado en " + subnet +
                        " (" + (last - first + 1) + " direcciones)"
            )

            val pool = Executors.newFixedThreadPool(THREADS)
            executor = pool
            val startElapsed = SystemClock.elapsedRealtime()
            val coordinator = Thread(Runnable {
                var alive = 0
                var added = 0
                try {
                    val known: MutableSet<String> = HashSet()
                    for (t in System.getTargets()) {
                        val a = t.getAddress()
                        if (a != null)
                            known.add(a.hostAddress)
                    }
                    val aliveCount = AtomicInteger()
                    val addedCount = AtomicInteger()
                    val futures: MutableList<Future<*>> = ArrayList()
                    var ip = first
                    while (ip <= last) {
                        if (cancelRequested)
                            break
                        if (ip == localLong) {
                            ip++
                            continue
                        }
                        val target = ip
                        futures.add(pool.submit(Runnable {
                            if (cancelRequested)
                                return@Runnable
                            val address: InetAddress
                            try {
                                address = InetAddress.getByAddress(
                                    toBytes(target)
                                )
                            } catch (e: Exception) {
                                return@Runnable
                            }
                            if (!probe(address))
                                return@Runnable
                            aliveCount.incrementAndGet()
                            val host = address.hostAddress
                            synchronized(known) {
                                if (known.contains(host))
                                    return@Runnable
                                known.add(host)
                            }
                            val mac = arpMac(host)
                            val found = Target(address, mac)
                            if (System.addOrderedTarget(found)) {
                                addedCount.incrementAndGet()
                                AppLog.log(
                                    "escaneo",
                                    "Dispositivo encontrado: " + host
                                )
                            }
                        }))
                        ip++
                    }
                    for (f in futures) {
                        try {
                            f.get()
                        } catch (ignored: Exception) {
                            // Cancelación o fallo de una sonda: el
                            // resto del barrido sigue contando.
                        }
                    }
                    alive = aliveCount.get()
                    added = addedCount.get()
                    enrichMacsFromArp()
                } catch (e: Exception) {
                    Logger.error("barrido LAN: " + e.message)
                    AppLog.error("Barrido LAN falló", e)
                } finally {
                    pool.shutdownNow()
                    executor = null
                    RUNNING.set(false)
                    val elapsed = SystemClock.elapsedRealtime() -
                            startElapsed
                    AppLog.log(
                        "escaneo", "Barrido LAN " +
                                (if (cancelRequested) "detenido"
                                else "terminado") +
                                " en " + subnet + ": " + alive +
                                " equipos responden, " + added +
                                " nuevos en Dispositivos, " +
                                (elapsed / 1000L) + " s"
                    )
                    callback?.onFinished(
                        alive, added, elapsed,
                        cancelRequested
                    )
                }
            }, "lan-sweep")
            coordinator.isDaemon = true
            coordinator.start()
            return true
        }

        /**
         * true solo con prueba real: conexión TCP aceptada, o
         * respuesta ICMP/rechazo TCP corroborada por una MAC en la
         * tabla ARP. En la red de Dujani el router contestaba por
         * casi todas las IP (197 falsos positivos en la auditoría
         * del clon): isReachable y el rechazo sin MAC no bastan.
         */
        private fun probe(address: InetAddress): Boolean {
            var answered = false
            try {
                answered = address.isReachable(600)
            } catch (ignored: Exception) {
            }
            for (port in PROBE_PORTS) {
                if (cancelRequested)
                    return false
                val socket = Socket()
                try {
                    socket.connect(
                        InetSocketAddress(address, port), 350
                    )
                    return true
                } catch (refused: ConnectException) {
                    answered = true
                } catch (ignored: Exception) {
                } finally {
                    try {
                        socket.close()
                    } catch (ignored: Exception) {
                    }
                }
            }
            return answered && arpMac(address.hostAddress) != null
        }

        private fun readArpTable(): Map<String, ByteArray> {
            val table: MutableMap<String, ByteArray> = HashMap()
            var reader: BufferedReader? = null
            try {
                reader = BufferedReader(FileReader("/proc/net/arp"))
                var line: String?
                var header = true
                while (reader.readLine().also { line = it } != null) {
                    if (header) {
                        header = false
                        continue
                    }
                    val parts = line!!.trim().split(Regex("\\s+"))
                    if (parts.size >= 4 &&
                        "00:00:00:00:00:00" != parts[3]
                    ) {
                        val mac = Endpoint.parseMacAddress(parts[3])
                        if (mac != null)
                            table[parts[0]] = mac
                    }
                }
            } catch (ignored: Exception) {
                // Android moderno puede restringir /proc/net/arp: sin MAC,
                // pero el dispositivo encontrado sigue siendo real.
            } finally {
                if (reader != null) {
                    try {
                        reader.close()
                    } catch (ignored: Exception) {
                    }
                }
            }
            return table
        }

        private fun arpMac(host: String): ByteArray? {
            return readArpTable()[host]
        }

        /** Completa MACs de objetivos ya conocidos tras el barrido. */
        private fun enrichMacsFromArp() {
            val table = readArpTable()
            if (table.isEmpty())
                return
            for (t in System.getTargets()) {
                val a = t.getAddress()
                if (a == null || t.getEndpoint() == null ||
                    t.getEndpoint()!!.getHardware() != null
                )
                    continue
                val mac = table[a.hostAddress]
                if (mac != null)
                    t.getEndpoint()!!.setHardware(mac)
            }
        }

        private fun toLong(b: ByteArray): Long {
            return ((b[0].toLong() and 0xFFL) shl 24) or
                    ((b[1].toLong() and 0xFFL) shl 16) or
                    ((b[2].toLong() and 0xFFL) shl 8) or
                    (b[3].toLong() and 0xFFL)
        }

        private fun toBytes(v: Long): ByteArray {
            return byteArrayOf(
                (v ushr 24).toByte(), (v ushr 16).toByte(),
                (v ushr 8).toByte(), v.toByte()
            )
        }

        private fun dotted(v: Long): String {
            return (v ushr 24).toString() + "." +
                    ((v ushr 16) and 0xFFL) + "." +
                    ((v ushr 8) and 0xFFL) + "." + (v and 0xFFL)
        }
    }
}
