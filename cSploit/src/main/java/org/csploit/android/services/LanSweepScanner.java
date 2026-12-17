package org.csploit.android.services;

import android.os.SystemClock;

import org.csploit.android.core.AppLog;
import org.csploit.android.core.Logger;
import org.csploit.android.core.System;
import org.csploit.android.net.Endpoint;
import org.csploit.android.net.Network;
import org.csploit.android.net.Target;

import java.io.BufferedReader;
import java.io.FileReader;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Barrido LAN real sin root ni daemon: sondea cada dirección de la
 * subred local (ICMP vía isReachable y conexión TCP a puertos
 * comunes; un rechazo TCP también prueba que el equipo responde) y
 * añade a Dispositivos los equipos que contestan, con su MAC si la
 * tabla ARP del sistema la expone. Es la vía de escaneo del botón
 * central cuando el radar del core no puede arrancar, y acompaña al
 * radar cuando sí puede para dar resultados inmediatos.
 */
public final class LanSweepScanner {

    public interface Callback {
        void onFinished(int alive, int added, long elapsedMillis,
                        boolean cancelled);
    }

    private static final int[] PROBE_PORTS = {80, 443, 445, 22, 8080, 53};
    private static final int THREADS = 48;
    /** Como mucho un /22; en redes mayores, el /24 propio. */
    private static final int MIN_PREFIX = 22;

    private static final AtomicBoolean RUNNING = new AtomicBoolean(false);
    private static volatile boolean cancelRequested = false;
    private static volatile ExecutorService executor = null;

    private LanSweepScanner() {
    }

    public static boolean isRunning() {
        return RUNNING.get();
    }

    public static void cancel() {
        cancelRequested = true;
        ExecutorService e = executor;
        if (e != null)
            e.shutdownNow();
    }

    /**
     * Arranca el barrido en segundo plano. Devuelve false si ya hay
     * uno en curso o si no hay red local IPv4 que barrer.
     */
    public static boolean start(final Callback callback) {
        final Network network = System.getNetwork();
        if (network == null || network.getLocalAddress() == null)
            return false;
        final byte[] local = network.getLocalAddress().getAddress();
        if (local == null || local.length != 4)
            return false;
        if (!RUNNING.compareAndSet(false, true))
            return false;
        cancelRequested = false;

        int prefix = network.getPrefixLength();
        if (prefix < MIN_PREFIX || prefix > 30)
            prefix = 24;
        final int hostBits = 32 - prefix;
        final long localLong = toLong(local);
        final long base = (localLong >>> hostBits) << hostBits;
        final long first = base + 1;
        final long last = base + (1L << hostBits) - 2;
        final String subnet = dotted(base) + "/" + prefix;

        AppLog.log("escaneo", "Barrido LAN iniciado en " + subnet
                + " (" + (last - first + 1) + " direcciones)");

        final ExecutorService pool = Executors.newFixedThreadPool(THREADS);
        executor = pool;
        final long startElapsed = SystemClock.elapsedRealtime();
        Thread coordinator = new Thread(new Runnable() {
            @Override
            public void run() {
                int alive = 0;
                int added = 0;
                try {
                    Set<String> known = new HashSet<>();
                    for (Target t : System.getTargets()) {
                        InetAddress a = t.getAddress();
                        if (a != null)
                            known.add(a.getHostAddress());
                    }
                    final AtomicInteger aliveCount = new AtomicInteger();
                    final AtomicInteger addedCount = new AtomicInteger();
                    List<Future<?>> futures = new ArrayList<>();
                    for (long ip = first; ip <= last; ip++) {
                        if (cancelRequested)
                            break;
                        if (ip == localLong)
                            continue;
                        final long target = ip;
                        futures.add(pool.submit(new Runnable() {
                            @Override
                            public void run() {
                                if (cancelRequested)
                                    return;
                                InetAddress address;
                                try {
                                    address = InetAddress.getByAddress(
                                            toBytes(target));
                                } catch (Exception e) {
                                    return;
                                }
                                if (!probe(address))
                                    return;
                                aliveCount.incrementAndGet();
                                String host = address.getHostAddress();
                                synchronized (known) {
                                    if (known.contains(host))
                                        return;
                                    known.add(host);
                                }
                                byte[] mac = arpMac(host);
                                Target found = new Target(address, mac);
                                if (System.addOrderedTarget(found)) {
                                    addedCount.incrementAndGet();
                                    AppLog.log("escaneo",
                                            "Dispositivo encontrado: "
                                                    + host);
                                }
                            }
                        }));
                    }
                    for (Future<?> f : futures) {
                        try {
                            f.get();
                        } catch (Exception ignored) {
                            // Cancelación o fallo de una sonda: el
                            // resto del barrido sigue contando.
                        }
                    }
                    alive = aliveCount.get();
                    added = addedCount.get();
                    enrichMacsFromArp();
                } catch (Exception e) {
                    Logger.error("barrido LAN: " + e.getMessage());
                    AppLog.error("Barrido LAN falló", e);
                } finally {
                    pool.shutdownNow();
                    executor = null;
                    RUNNING.set(false);
                    long elapsed = SystemClock.elapsedRealtime()
                            - startElapsed;
                    AppLog.log("escaneo", "Barrido LAN "
                            + (cancelRequested ? "detenido" : "terminado")
                            + " en " + subnet + ": " + alive
                            + " equipos responden, " + added
                            + " nuevos en Dispositivos, "
                            + (elapsed / 1000L) + " s");
                    if (callback != null)
                        callback.onFinished(alive, added, elapsed,
                                cancelRequested);
                }
            }
        }, "lan-sweep");
        coordinator.setDaemon(true);
        coordinator.start();
        return true;
    }

    /**
     * true solo con prueba real: conexión TCP aceptada, o
     * respuesta ICMP/rechazo TCP corroborada por una MAC en la
     * tabla ARP. En la red de Dujani el router contestaba por
     * casi todas las IP (197 falsos positivos en la auditoría
     * del clon): isReachable y el rechazo sin MAC no bastan.
     */
    private static boolean probe(InetAddress address) {
        boolean answered = false;
        try {
            answered = address.isReachable(600);
        } catch (Exception ignored) {
        }
        for (int port : PROBE_PORTS) {
            if (cancelRequested)
                return false;
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(address, port), 350);
                return true;
            } catch (ConnectException refused) {
                answered = true;
            } catch (Exception ignored) {
            } finally {
                try {
                    socket.close();
                } catch (Exception ignored) {
                }
            }
        }
        return answered && arpMac(address.getHostAddress()) != null;
    }

    private static Map<String, byte[]> readArpTable() {
        Map<String, byte[]> table = new HashMap<>();
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader("/proc/net/arp"));
            String line;
            boolean header = true;
            while ((line = reader.readLine()) != null) {
                if (header) {
                    header = false;
                    continue;
                }
                String[] parts = line.trim().split("\\s+");
                if (parts.length >= 4
                        && !"00:00:00:00:00:00".equals(parts[3])) {
                    byte[] mac = Endpoint.parseMacAddress(parts[3]);
                    if (mac != null)
                        table.put(parts[0], mac);
                }
            }
        } catch (Exception ignored) {
            // Android moderno puede restringir /proc/net/arp: sin MAC,
            // pero el dispositivo encontrado sigue siendo real.
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                }
            }
        }
        return table;
    }

    private static byte[] arpMac(String host) {
        return readArpTable().get(host);
    }

    /** Completa MACs de objetivos ya conocidos tras el barrido. */
    private static void enrichMacsFromArp() {
        Map<String, byte[]> table = readArpTable();
        if (table.isEmpty())
            return;
        for (Target t : System.getTargets()) {
            InetAddress a = t.getAddress();
            if (a == null || t.getEndpoint() == null
                    || t.getEndpoint().getHardware() != null)
                continue;
            byte[] mac = table.get(a.getHostAddress());
            if (mac != null)
                t.getEndpoint().setHardware(mac);
        }
    }

    private static long toLong(byte[] b) {
        return ((b[0] & 0xFFL) << 24) | ((b[1] & 0xFFL) << 16)
                | ((b[2] & 0xFFL) << 8) | (b[3] & 0xFFL);
    }

    private static byte[] toBytes(long v) {
        return new byte[]{(byte) (v >>> 24), (byte) (v >>> 16),
                (byte) (v >>> 8), (byte) v};
    }

    private static String dotted(long v) {
        return (v >>> 24) + "." + ((v >>> 16) & 0xFF) + "."
                + ((v >>> 8) & 0xFF) + "." + (v & 0xFF);
    }
}
