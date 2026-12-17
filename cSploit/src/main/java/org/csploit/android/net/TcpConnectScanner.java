package org.csploit.android.net;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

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
public final class TcpConnectScanner {

    /** Tope de puertos por escaneo (evita listas desbocadas). */
    public static final int MAX_PORTS = 4096;

    /**
     * Puertos TCP comunes (servicios habituales en LAN e
     * Internet), en orden de interés. Sin duplicados.
     */
    private static final int[] TOP_PORTS = {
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
    };

    /** Estado real de cada puerto probado. */
    public enum State {
        OPEN, CLOSED, FILTERED, ERROR
    }

    public interface Listener {
        /** Puerto abierto confirmado por conexión TCP completa. */
        void onOpen(int port);

        /** Avance real: puertos ya probados sobre el total. */
        void onProgress(int done, int total, int openCount);

        /**
         * Resultado de cada puerto (abierto/cerrado/filtrado),
         * para la tabla Puerto|Servicio|Estado|Detalle en vivo.
         */
        default void onResult(int port, State state) {
        }
    }

    /** Resultado agregado de un escaneo terminado o cancelado. */
    public static final class Result {
        public final List<Integer> openPorts;
        public final int probed;
        public final int total;
        public final int closed;
        /** Sin respuesta en el plazo: filtrado o caído. */
        public final int noResponse;
        public final int errors;
        public final boolean cancelled;

        Result(List<Integer> openPorts, int probed, int total,
               int closed, int noResponse, int errors,
               boolean cancelled) {
            this.openPorts = openPorts;
            this.probed = probed;
            this.total = total;
            this.closed = closed;
            this.noResponse = noResponse;
            this.errors = errors;
            this.cancelled = cancelled;
        }
    }

    private final Set<Socket> activeSockets =
            Collections.newSetFromMap(
                    new ConcurrentHashMap<Socket, Boolean>());
    private volatile boolean cancelled = false;

    /** Lista de puertos comunes, copia defensiva. */
    public static List<Integer> topPorts() {
        List<Integer> ports = new ArrayList<Integer>(TOP_PORTS.length);
        for (int port : TOP_PORTS)
            ports.add(port);
        return ports;
    }

    /**
     * Parsea «80,443,8000-8010» a puertos válidos sin duplicados,
     * en el orden dado. Lanza IllegalArgumentException con el
     * motivo si algo no es un puerto 1-65535 o se pasa el tope.
     */
    public static List<Integer> parsePorts(String text) {
        if (text == null || text.trim().isEmpty())
            throw new IllegalArgumentException("lista de puertos vacía");
        LinkedHashSet<Integer> ports = new LinkedHashSet<Integer>();
        for (String part : text.split(",")) {
            String item = part.trim();
            if (item.isEmpty())
                throw new IllegalArgumentException(
                        "elemento vacío en la lista de puertos");
            int dash = item.indexOf('-', 1);
            if (dash > 0) {
                int from = parsePort(item.substring(0, dash).trim());
                int to = parsePort(item.substring(dash + 1).trim());
                if (to < from)
                    throw new IllegalArgumentException(
                            "rango invertido: " + item);
                for (int port = from; port <= to; port++) {
                    ports.add(port);
                    if (ports.size() > MAX_PORTS)
                        throw new IllegalArgumentException(
                                "demasiados puertos (máximo "
                                        + MAX_PORTS + ")");
                }
            } else {
                ports.add(parsePort(item));
                if (ports.size() > MAX_PORTS)
                    throw new IllegalArgumentException(
                            "demasiados puertos (máximo "
                                    + MAX_PORTS + ")");
            }
        }
        if (ports.isEmpty())
            throw new IllegalArgumentException("lista de puertos vacía");
        return new ArrayList<Integer>(ports);
    }

    private static int parsePort(String text) {
        final int port;
        try {
            port = Integer.parseInt(text);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    "«" + text + "» no es un número de puerto");
        }
        if (port < 1 || port > 65535)
            throw new IllegalArgumentException(
                    "puerto fuera de rango (1-65535): " + port);
        return port;
    }

    /** Cancela: deja de lanzar sondas y cierra las en curso. */
    public void cancel() {
        cancelled = true;
        for (Socket socket : activeSockets) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Ya cerrado; la sonda terminará igual.
            }
        }
    }

    public boolean isCancelled() {
        return cancelled;
    }

    /**
     * Escanea bloqueando el hilo llamante (llamar fuera del hilo
     * principal). Resuelve el host una sola vez; si no resuelve,
     * lanza UnknownHostException sin fingir resultados.
     */
    public Result scan(String host, List<Integer> ports,
                       int timeoutMs, int parallelism,
                       final Listener listener)
            throws UnknownHostException {
        if (host == null || host.trim().isEmpty())
            throw new UnknownHostException("objetivo vacío");
        if (ports == null || ports.isEmpty())
            throw new IllegalArgumentException("sin puertos que probar");
        final InetAddress address = InetAddress.getByName(host.trim());
        final int total = ports.size();
        final int timeout = Math.max(100, timeoutMs);
        final List<Integer> open = Collections.synchronizedList(
                new ArrayList<Integer>());
        final AtomicInteger done = new AtomicInteger(0);
        final AtomicInteger closed = new AtomicInteger(0);
        final AtomicInteger noResponse = new AtomicInteger(0);
        final AtomicInteger errors = new AtomicInteger(0);

        final java.util.Set<Integer> scannedPorts =
                new java.util.HashSet<Integer>(ports);
        int threads = Math.max(1, Math.min(parallelism, total));
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        for (final int port : ports) {
            pool.execute(new Runnable() {
                @Override
                public void run() {
                    if (!cancelled)
                        probe(address, port, timeout, scannedPorts,
                                open, closed, noResponse, errors,
                                listener);
                    int probed = done.incrementAndGet();
                    if (listener != null)
                        listener.onProgress(probed, total, open.size());
                }
            });
        }
        pool.shutdown();
        try {
            // Cada sonda tiene su propio plazo; el margen extra
            // cubre la cola si el paralelismo es menor que la lista.
            long budgetMs = (long) timeout
                    * (total / threads + 2) + 5000L;
            pool.awaitTermination(budgetMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cancel();
            pool.shutdownNow();
        }
        List<Integer> sortedOpen;
        synchronized (open) {
            sortedOpen = new ArrayList<Integer>(open);
        }
        Collections.sort(sortedOpen);
        return new Result(sortedOpen, done.get(), total, closed.get(),
                noResponse.get(), errors.get(), cancelled);
    }

    /**
     * Socket enlazado a un puerto efímero que NO está en la
     * lista escaneada. Sin esto, al escanear localhost una sonda
     * puede usar como origen el puerto destino de otra (o el
     * suyo) y auto-conectarse, marcando abierto un puerto donde
     * nadie escucha. Null si no se consigue tras varios intentos.
     */
    private static Socket bindAvoidingScannedPorts(
            java.util.Set<Integer> scannedPorts) {
        for (int attempt = 0; attempt < 25; attempt++) {
            Socket socket = new Socket();
            try {
                socket.bind(new InetSocketAddress(0));
                if (!scannedPorts.contains(socket.getLocalPort()))
                    return socket;
                socket.close();
            } catch (IOException e) {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // Reintento con otro socket.
                }
            }
        }
        return null;
    }

    private void probe(InetAddress address, int port, int timeoutMs,
                       java.util.Set<Integer> scannedPorts,
                       List<Integer> open, AtomicInteger closed,
                       AtomicInteger noResponse, AtomicInteger errors,
                       Listener listener) {
        Socket socket = bindAvoidingScannedPorts(scannedPorts);
        if (socket == null) {
            errors.incrementAndGet();
            return;
        }
        activeSockets.add(socket);
        try {
            socket.connect(new InetSocketAddress(address, port),
                    timeoutMs);
            // Auto-conexión TCP: al escanear localhost el puerto
            // efímero de origen puede coincidir con el destino y
            // el socket se conecta consigo mismo aunque nadie
            // escuche. Eso no es un puerto abierto.
            if (socket.getLocalPort() == port
                    && address.equals(socket.getLocalAddress())) {
                closed.incrementAndGet();
                if (listener != null)
                    listener.onResult(port, State.CLOSED);
                return;
            }
            open.add(port);
            if (listener != null) {
                listener.onOpen(port);
                listener.onResult(port, State.OPEN);
            }
        } catch (ConnectException e) {
            // RST: el host responde y el puerto está cerrado.
            closed.incrementAndGet();
            if (listener != null)
                listener.onResult(port, State.CLOSED);
        } catch (SocketTimeoutException e) {
            noResponse.incrementAndGet();
            if (listener != null)
                listener.onResult(port, State.FILTERED);
        } catch (IOException e) {
            if (!cancelled) {
                errors.incrementAndGet();
                if (listener != null)
                    listener.onResult(port, State.ERROR);
            }
        } finally {
            activeSockets.remove(socket);
            try {
                socket.close();
            } catch (IOException ignored) {
                // Cierre al terminar la sonda; nada que recuperar.
            }
        }
    }
}
