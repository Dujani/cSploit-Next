package org.csploit.android.core

import android.content.SharedPreferences
import java.util.ArrayList
import java.util.Calendar
import java.util.regex.Pattern

/**
 * Registro de actividad real y persistente para la gráfica del
 * detalle/Herramientas. Solo se escriben eventos que ocurrieron de
 * verdad: escaneos de puertos completados, módulos lanzados,
 * informes exportados, conexiones ADB y activaciones de
 * Root/Shizuku. Sin eventos no hay curva: la gráfica se muestra
 * vacía. Se conservan como máximo 500 eventos de los últimos
 * 90 días en las preferencias de la app.
 */
object ActivityLog {

    enum class Type {
        SCAN, MODULE, EXPORT, ADB, ROOT, SHIZUKU
    }

    class Event(
        timestamp: Long,
        type: Type?,
        targetKey: String?,
        value: Int
    ) {
        @JvmField
        val timestamp: Long = timestamp

        @JvmField
        val type: Type? = type

        /** Clave del objetivo (MAC/host) o null si es global. */
        @JvmField
        val targetKey: String? = targetKey

        /** Dato real asociado (p. ej. puertos abiertos), o 0. */
        @JvmField
        val value: Int = value
    }

    private const val PREF_KEY = "UI_ACTIVITY_LOG_V1"
    private const val MAX_EVENTS = 500
    private const val MAX_AGE_MS = 90L * 24L * 60L * 60L * 1000L

    private fun settings(): SharedPreferences? {
        try {
            return System.getSettings()
        } catch (e: Exception) {
            return null
        }
    }

    /** Registra un evento real ocurrido ahora. */
    @JvmStatic
    @Synchronized
    fun record(type: Type?, targetKey: String?, value: Int) {
        val prefs = settings()
        if (prefs == null || type == null)
            return
        val events = read(prefs)
        events.add(
            Event(
                java.lang.System.currentTimeMillis(), type,
                sanitize(targetKey), value
            )
        )
        write(prefs, events)
    }

    /** Todos los eventos guardados, del más antiguo al más nuevo. */
    @JvmStatic
    @Synchronized
    fun events(): List<Event> {
        val prefs = settings()
        return if (prefs == null) ArrayList() else read(prefs)
    }

    /**
     * Eventos visibles para un objetivo: los suyos más los globales
     * (ADB/Root/Shizuku, sin objetivo). Con targetKey null, todos.
     */
    @JvmStatic
    fun eventsFor(targetKey: String?): List<Event> {
        val result = ArrayList<Event>()
        for (event in events()) {
            if (targetKey == null || event.targetKey == null
                || targetKey == event.targetKey
            )
                result.add(event)
        }
        return result
    }

    /** Último escaneo completado de este objetivo, o 0 si no consta. */
    @JvmStatic
    fun lastScanTimestamp(targetKey: String?): Long {
        var last = 0L
        for (event in events()) {
            if (event.type == Type.SCAN
                && (targetKey == null
                    || targetKey == event.targetKey)
            )
                last = Math.max(last, event.timestamp)
        }
        return last
    }

    /**
     * Conteo real de eventos por día de los últimos {@code days}
     * días (hoy incluido, último elemento). Días sin actividad
     * quedan a 0: la gráfica no inventa puntos.
     */
    @JvmStatic
    fun dailyCounts(targetKey: String?, days: Int): IntArray {
        val counts = IntArray(Math.max(1, days))
        val today = Calendar.getInstance()
        today.set(Calendar.HOUR_OF_DAY, 0)
        today.set(Calendar.MINUTE, 0)
        today.set(Calendar.SECOND, 0)
        today.set(Calendar.MILLISECOND, 0)
        val todayStart = today.timeInMillis
        val dayMs = 24L * 60L * 60L * 1000L
        for (event in eventsFor(targetKey)) {
            val diff = todayStart - startOfDay(event.timestamp)
            val daysAgo = diff / dayMs
            if (daysAgo >= 0 && daysAgo < counts.size)
                counts[counts.size - 1 - daysAgo.toInt()]++
        }
        return counts
    }

    private fun startOfDay(timestamp: Long): Long {
        val calendar = Calendar.getInstance()
        calendar.timeInMillis = timestamp
        calendar.set(Calendar.HOUR_OF_DAY, 0)
        calendar.set(Calendar.MINUTE, 0)
        calendar.set(Calendar.SECOND, 0)
        calendar.set(Calendar.MILLISECOND, 0)
        return calendar.timeInMillis
    }

    private fun sanitize(targetKey: String?): String? {
        if (targetKey == null)
            return null
        val clean = targetKey.replace('|', ' ').replace('\n', ' ').trim()
        return if (clean.isEmpty()) null else clean
    }

    private fun read(prefs: SharedPreferences): MutableList<Event> {
        val events = ArrayList<Event>()
        val raw = prefs.getString(PREF_KEY, "")
        if (raw == null || raw.isEmpty())
            return events
        for (line in Pattern.compile("\n").split(raw)) {
            val parts = Pattern.compile("\\|").split(line, -1)
            if (parts.size != 4)
                continue
            try {
                val timestamp = java.lang.Long.parseLong(parts[0])
                val type = Type.valueOf(parts[1])
                val targetKey = if (parts[2].isEmpty()) null else parts[2]
                val value = Integer.parseInt(parts[3])
                events.add(Event(timestamp, type, targetKey, value))
            } catch (e: Exception) {
                // Línea corrupta: se ignora, no se inventa actividad.
            }
        }
        return events
    }

    private fun write(prefs: SharedPreferences, events: List<Event>) {
        val cutoff = java.lang.System.currentTimeMillis() - MAX_AGE_MS
        val kept = ArrayList<Event>()
        for (event in events) {
            if (event.timestamp >= cutoff)
                kept.add(event)
        }
        while (kept.size > MAX_EVENTS)
            kept.removeAt(0)
        val builder = StringBuilder()
        for (event in kept) {
            if (builder.length > 0)
                builder.append('\n')
            builder.append(event.timestamp).append('|')
                .append(event.type!!.name).append('|')
                .append(if (event.targetKey == null) "" else event.targetKey)
                .append('|').append(event.value)
        }
        prefs.edit().putString(PREF_KEY, builder.toString()).apply()
    }
}
