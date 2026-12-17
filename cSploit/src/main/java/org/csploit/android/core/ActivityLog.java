package org.csploit.android.core;

import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;

/**
 * Registro de actividad real y persistente para la gráfica del
 * detalle/Herramientas. Solo se escriben eventos que ocurrieron de
 * verdad: escaneos de puertos completados, módulos lanzados,
 * informes exportados, conexiones ADB y activaciones de
 * Root/Shizuku. Sin eventos no hay curva: la gráfica se muestra
 * vacía. Se conservan como máximo 500 eventos de los últimos
 * 90 días en las preferencias de la app.
 */
public final class ActivityLog {

    public enum Type {
        SCAN, MODULE, EXPORT, ADB, ROOT, SHIZUKU
    }

    public static final class Event {
        public final long timestamp;
        public final Type type;
        /** Clave del objetivo (MAC/host) o null si es global. */
        public final String targetKey;
        /** Dato real asociado (p. ej. puertos abiertos), o 0. */
        public final int value;

        Event(long timestamp, Type type, String targetKey, int value) {
            this.timestamp = timestamp;
            this.type = type;
            this.targetKey = targetKey;
            this.value = value;
        }
    }

    private static final String PREF_KEY = "UI_ACTIVITY_LOG_V1";
    private static final int MAX_EVENTS = 500;
    private static final long MAX_AGE_MS = 90L * 24L * 60L * 60L * 1000L;

    private ActivityLog() {
    }

    private static SharedPreferences settings() {
        try {
            return System.getSettings();
        } catch (Exception e) {
            return null;
        }
    }

    /** Registra un evento real ocurrido ahora. */
    public static synchronized void record(Type type, String targetKey,
                                           int value) {
        SharedPreferences prefs = settings();
        if (prefs == null || type == null)
            return;
        List<Event> events = read(prefs);
        events.add(new Event(java.lang.java.lang.System.currentTimeMillis(), type,
                sanitize(targetKey), value));
        write(prefs, events);
    }

    /** Todos los eventos guardados, del más antiguo al más nuevo. */
    public static synchronized List<Event> events() {
        SharedPreferences prefs = settings();
        return prefs == null ? new ArrayList<Event>() : read(prefs);
    }

    /**
     * Eventos visibles para un objetivo: los suyos más los globales
     * (ADB/Root/Shizuku, sin objetivo). Con targetKey null, todos.
     */
    public static List<Event> eventsFor(String targetKey) {
        List<Event> result = new ArrayList<Event>();
        for (Event event : events()) {
            if (targetKey == null || event.targetKey == null
                    || targetKey.equals(event.targetKey))
                result.add(event);
        }
        return result;
    }

    /** Último escaneo completado de este objetivo, o 0 si no consta. */
    public static long lastScanTimestamp(String targetKey) {
        long last = 0L;
        for (Event event : events()) {
            if (event.type == Type.SCAN
                    && (targetKey == null
                    || targetKey.equals(event.targetKey)))
                last = Math.max(last, event.timestamp);
        }
        return last;
    }

    /**
     * Conteo real de eventos por día de los últimos {@code days}
     * días (hoy incluido, último elemento). Días sin actividad
     * quedan a 0: la gráfica no inventa puntos.
     */
    public static int[] dailyCounts(String targetKey, int days) {
        int[] counts = new int[Math.max(1, days)];
        Calendar today = Calendar.getInstance();
        today.set(Calendar.HOUR_OF_DAY, 0);
        today.set(Calendar.MINUTE, 0);
        today.set(Calendar.SECOND, 0);
        today.set(Calendar.MILLISECOND, 0);
        long todayStart = today.getTimeInMillis();
        long dayMs = 24L * 60L * 60L * 1000L;
        for (Event event : eventsFor(targetKey)) {
            long diff = todayStart - startOfDay(event.timestamp);
            long daysAgo = diff / dayMs;
            if (daysAgo >= 0 && daysAgo < counts.length)
                counts[counts.length - 1 - (int) daysAgo]++;
        }
        return counts;
    }

    private static long startOfDay(long timestamp) {
        Calendar calendar = Calendar.getInstance();
        calendar.setTimeInMillis(timestamp);
        calendar.set(Calendar.HOUR_OF_DAY, 0);
        calendar.set(Calendar.MINUTE, 0);
        calendar.set(Calendar.SECOND, 0);
        calendar.set(Calendar.MILLISECOND, 0);
        return calendar.getTimeInMillis();
    }

    private static String sanitize(String targetKey) {
        if (targetKey == null)
            return null;
        String clean = targetKey.replace('|', ' ').replace('\n', ' ').trim();
        return clean.isEmpty() ? null : clean;
    }

    private static List<Event> read(SharedPreferences prefs) {
        List<Event> events = new ArrayList<Event>();
        String raw = prefs.getString(PREF_KEY, "");
        if (raw == null || raw.isEmpty())
            return events;
        for (String line : raw.split("\n")) {
            String[] parts = line.split("\\|", -1);
            if (parts.length != 4)
                continue;
            try {
                long timestamp = Long.parseLong(parts[0]);
                Type type = Type.valueOf(parts[1]);
                String targetKey = parts[2].isEmpty() ? null : parts[2];
                int value = Integer.parseInt(parts[3]);
                events.add(new Event(timestamp, type, targetKey, value));
            } catch (Exception e) {
                // Línea corrupta: se ignora, no se inventa actividad.
            }
        }
        return events;
    }

    private static void write(SharedPreferences prefs, List<Event> events) {
        long cutoff = java.lang.java.lang.System.currentTimeMillis() - MAX_AGE_MS;
        List<Event> kept = new ArrayList<Event>();
        for (Event event : events) {
            if (event.timestamp >= cutoff)
                kept.add(event);
        }
        while (kept.size() > MAX_EVENTS)
            kept.remove(0);
        StringBuilder builder = new StringBuilder();
        for (Event event : kept) {
            if (builder.length() > 0)
                builder.append('\n');
            builder.append(event.timestamp).append('|')
                    .append(event.type.name()).append('|')
                    .append(event.targetKey == null ? "" : event.targetKey)
                    .append('|').append(event.value);
        }
        prefs.edit().putString(PREF_KEY, builder.toString()).apply();
    }
}
