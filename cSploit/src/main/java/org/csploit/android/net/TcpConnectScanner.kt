package org.csploit.android.net

import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.ArrayList
import java.util.Collections
import java.util.LinkedHashSet
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.regex.Pattern

/**
 * Escaneo de puertos TCP connect propio, sin root, sin Shizuku y
 * sin binarios del core: sockets TCP corrientes de Android.
 *
 * <p>Es el modo normal del escáner de puertos. No sustituye al
 * SYN de nmap del daemon root (no detecta UDP, ni SO, y un puerto
 * filtrado se ve como tiempo de espera agotado), pero funciona
 * siempre que haya red, con progreso real y cancelación que
 * cierra los sockets en curso. Java puro: testeable en JVM.</p>
 */
class TcpConnectScanner {

    /** Estado real de cada puerto probado. */
    enum class State {
        OPEN, CLOSED, FILTERED, ERROR
    }

    interface Listener {
        /** Puerto abierto confirmado por conexión TCP completa. */
        fun onOpen(port: Int)

        /** Avance real: puertos ya probados sobre el total. */
        fun onProgress(done: Int, total: Int, openCount: Int)

        /**
         * Resultado de cada puerto (abierto/cerrado/filtrado),
         * para la tabla Puerto|Servicio|Estado|Detalle en vivo.
         */
        fun onResult(port: Int, state: State?) {
        }
    }

    /** Resultado agregado de un escaneo terminado o cancelado. */
    class Result internal constructor(
        @JvmField val openPorts: List<Int>,
        @JvmField val probed: Int,
        @JvmField val total: Int,
        @JvmField val closed: Int,
        /** Sin respuesta en el plazo: filtrado o caído. */
        @JvmField val noResponse: Int,
        @JvmField val errors: Int,
        @JvmField val cancelled: Boolean
    )

    private val activeSockets: MutableSet<Socket> =
        Collections.newSetFromMap(
            ConcurrentHashMap<Socket, Boolean>()
        )
    @Volatile
    private var cancelled: Boolean = false

    /** Cancela: deja de lanzar sondas y cierra las en curso. */
    fun cancel() {
        cancelled = true
        for (socket in activeSockets) {
            try {
                socket.close()
            } catch (ignored: IOException) {
                // Ya cerrado; la sonda terminará igual.
            }
        }
    }

    fun isCancelled(): Boolean {
        return cancelled
    }

    /**
     * Escanea bloqueando el hilo llamante (llamar fuera del hilo
     * principal). Resuelve el host una sola vez; si no resuelve,
     * lanza UnknownHostException sin fingir resultados.
     */
    @Throws(UnknownHostException::class)
    fun scan(
        host: String?,
        ports: List<Int>?,
        timeoutMs: Int,
        parallelism: Int,
        listener: Listener?
    ): Result {
        if (host == null || host.trim().isEmpty())
            throw UnknownHostException("objetivo vacío")
        if (ports == null || ports.isEmpty())
            throw IllegalArgumentException("sin puertos que probar")
        val address: InetAddress = InetAddress.getByName(host.trim())
        val total: Int = ports.size
        val timeout: Int = Math.max(100, timeoutMs)
        val open: List<Int> = Collections.synchronizedList(
            ArrayList<Int>()
        )
        val done = AtomicInteger(0)
        val closed = AtomicInteger(0)
        val noResponse = AtomicInteger(0)
        val errors = AtomicInteger(0)

        val scannedPorts: MutableSet<Int> =
            java.util.HashSet<Int>(ports)
        val threads = Math.max(1, Math.min(parallelism, total))
        val pool: ExecutorService = Executors.newFixedThreadPool(threads)
        for (port in ports) {
            pool.execute(object : Runnable {
                override fun run() {
                    if (!cancelled)
                        probe(
                            address, port, timeout, scannedPorts,
                            open, closed, noResponse, errors,
                            listener
                        )
                    val probed = done.incrementAndGet()
                    if (listener != null)
                        listener.onProgress(probed, total, open.size)
                }
            })
        }
        pool.shutdown()
        try {
            // Cada sonda tiene su propio plazo; el margen extra
            // cubre la cola si el paralelismo es menor que la lista.
            val budgetMs: Long = timeout.toLong() *
                    (total / threads + 2) + 5000L
            pool.awaitTermination(budgetMs, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            cancel()
            pool.shutdownNow()
        }
        val sortedOpen: List<Int>
        synchronized(open) {
            sortedOpen = ArrayList<Int>(open)
        }
        Collections.sort(sortedOpen)
        return Result(
            sortedOpen, done.get(), total, closed.get(),
            noResponse.get(), errors.get(), cancelled
        )
    }

    private fun probe(
        address: InetAddress,
        port: Int,
        timeoutMs: Int,
        scannedPorts: MutableSet<Int>,
        open: List<Int>,
        closed: AtomicInteger,
        noResponse: AtomicInteger,
        errors: AtomicInteger,
        listener: Listener?
    ) {
        val socket: Socket? = bindAvoidingScannedPorts(scannedPorts)
        if (socket == null) {
            errors.incrementAndGet()
            return
        }
        activeSockets.add(socket)
        try {
            socket.connect(
                InetSocketAddress(address, port),
                timeoutMs
            )
            // Auto-conexión TCP: al escanear localhost el puerto
            // efímero de origen puede coincidir con el destino y
            // el socket se conecta consigo mismo aunque nadie
            // escuche. Eso no es un puerto abierto.
            if (socket.localPort == port &&
                address == socket.localAddress
            ) {
                closed.incrementAndGet()
                if (listener != null)
                    listener.onResult(port, State.CLOSED)
                return
            }
            (open as MutableList<Int>).add(port)
            if (listener != null) {
                listener.onOpen(port)
                listener.onResult(port, State.OPEN)
            }
        } catch (e: ConnectException) {
            // RST: el host responde y el puerto está cerrado.
            closed.incrementAndGet()
            if (listener != null)
                listener.onResult(port, State.CLOSED)
        } catch (e: SocketTimeoutException) {
            noResponse.incrementAndGet()
            if (listener != null)
                listener.onResult(port, State.FILTERED)
        } catch (e: IOException) {
            if (!cancelled) {
                errors.incrementAndGet()
                if (listener != null)
                    listener.onResult(port, State.ERROR)
            }
        } finally {
            activeSockets.remove(socket)
            try {
                socket.close()
            } catch (ignored: IOException) {
                // Cierre al terminar la sonda; nada que recuperar.
            }
        }
    }

    companion object {
        /** Tope de puertos por escaneo (evita listas desbocadas). */
        @JvmField
        val MAX_PORTS: Int = 4096

        /**
         * Puertos TCP comunes (servicios habituales en LAN e
         * Internet), en orden de interés. Sin duplicados.
         */
        private val TOP_PORTS = intArrayOf(
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443,
            445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443,
            20, 26, 37, 49, 69, 79, 81, 82, 88, 106, 113, 119,
            123, 179, 199, 389, 427, 465, 514, 515, 548, 554,
            587, 631, 636, 646, 873, 990, 1025, 1026, 1027, 1028,
            1029, 1030, 1080, 1194, 1433, 1434, 1521, 1720, 1883,
            1900, 2049, 2121, 2222, 2375, 2376, 3128, 3268, 3269,
            3690, 4444, 5000, 5060, 5061, 5222, 5357, 5432, 5555,
            5601, 5631, 5672, 5800, 5985, 5986, 6379, 6667, 7001,
            7070, 8000, 8008, 8009, 8081, 8086, 8088, 8090, 8181,
            8333, 8888, 9000, 9090, 9100, 9200, 9418, 10000,
            11211, 27017, 32400, 49152, 62078
        )

        /** Lista de puertos comunes, copia defensiva. */
        @JvmStatic
        fun topPorts(): List<Int> {
            val ports: List<Int> = ArrayList<Int>(TOP_PORTS.size)
            for (port in TOP_PORTS)
                (ports as MutableList<Int>).add(port)
            return ports
        }

        /**
         * Parsea «80,443,8000-8010» a puertos válidos sin duplicados,
         * en el orden dado. Lanza IllegalArgumentException con el
         * motivo si algo no es un puerto 1-65535 o se pasa el tope.
         */
        @JvmStatic
        fun parsePorts(text: String?): List<Int> {
            if (text == null || text.trim().isEmpty())
                throw IllegalArgumentException("lista de puertos vacía")
            val ports = LinkedHashSet<Int>()
            for (part in Pattern.compile(",").split(text)) {
                val item = part.trim()
                if (item.isEmpty())
                    throw IllegalArgumentException(
                        "elemento vacío en la lista de puertos"
                    )
                val dash = item.indexOf('-', 1)
                if (dash > 0) {
                    val from = parsePort(item.substring(0, dash).trim())
                    val to = parsePort(item.substring(dash + 1).trim())
                    if (to < from)
                        throw IllegalArgumentException(
                            "rango invertido: " + item
                        )
                    var port = from
                    while (port <= to) {
                        ports.add(port)
                        if (ports.size > MAX_PORTS)
                            throw IllegalArgumentException(
                                "demasiados puertos (máximo " +
                                        MAX_PORTS + ")"
                            )
                        port++
                    }
                } else {
                    ports.add(parsePort(item))
                    if (ports.size > MAX_PORTS)
                        throw IllegalArgumentException(
                            "demasiados puertos (máximo " +
                                    MAX_PORTS + ")"
                        )
                }
            }
            if (ports.isEmpty())
                throw IllegalArgumentException("lista de puertos vacía")
            return ArrayList<Int>(ports)
        }

        private fun parsePort(text: String): Int {
            val port: Int
            try {
                port = Integer.parseInt(text)
            } catch (e: NumberFormatException) {
                throw IllegalArgumentException(
                    "«" + text + "» no es un número de puerto"
                )
            }
            if (port < 1 || port > 65535)
                throw IllegalArgumentException(
                    "puerto fuera de rango (1-65535): " + port
                )
            return port
        }

        /**
         * Socket enlazado a un puerto efímero que NO está en la
         * lista escaneada. Sin esto, al escanear localhost una sonda
         * puede usar como origen el puerto destino de otra (o el
         * suyo) y auto-conectarse, marcando abierto un puerto donde
         * nadie escucha. Null si no se consigue tras varios intentos.
         */
        private fun bindAvoidingScannedPorts(
            scannedPorts: MutableSet<Int>
        ): Socket? {
            for (attempt in 0 until 25) {
                val socket = Socket()
                try {
                    socket.bind(InetSocketAddress(0))
                    if (!scannedPorts.contains(socket.localPort))
                        return socket
                    socket.close()
                } catch (e: IOException) {
                    try {
                        socket.close()
                    } catch (ignored: IOException) {
                        // Reintento con otro socket.
                    }
                }
            }
            return null
        }
    }
}
