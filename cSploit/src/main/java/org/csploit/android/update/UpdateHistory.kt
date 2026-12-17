package org.csploit.android.update

import android.content.SharedPreferences
import java.util.ArrayList
import java.util.HashMap
import java.util.regex.Pattern

/**
 * Historial persistente de actualizaciones y último resultado de
 * comprobación, en las preferencias de la app. Antes el historial
 * vivía solo en memoria de la pantalla: al salir se perdía y el
 * banner volvía a decir «sin manifiesto» sin haber comprobado.
 *
 * Formato del historial: una línea por evento,
 * `<millis>|<tipo>|<detalle>` (el detalle sin saltos de
 * línea), máximo [MAX_ENTRIES] eventos, el más reciente
 * al final. Los resúmenes compatible/no compatible, el estado y
 * las notas de cambios del último manifiesto verificado se
 * guardan aparte para que la pantalla muestre el último resultado
 * real al abrir, con su hora de comprobación.
 */
object UpdateHistory {

    const val PREF_HISTORY: String = "PREF_UPDATES_HISTORY"
    const val PREF_LAST_COMPATIBLE: String =
        "PREF_UPDATES_LAST_COMPATIBLE"
    const val PREF_LAST_INCOMPATIBLE: String =
        "PREF_UPDATES_LAST_INCOMPATIBLE"
    const val PREF_LAST_STATUS: String =
        "PREF_UPDATES_LAST_STATUS"
    const val PREF_LAST_CHANGELOGS: String =
        "PREF_UPDATES_LAST_CHANGELOGS"
    const val PREF_LAST_RESULT_AT: String =
        "PREF_UPDATES_LAST_RESULT_AT"

    /** Versión disponible por id según el último manifiesto. */
    const val PREF_LAST_OFFERED: String =
        "PREF_UPDATES_LAST_OFFERED"

    const val MAX_ENTRIES: Int = 50

    /** Registra un evento (check, descarga, activado, error...). */
    @JvmStatic
    fun record(
        prefs: SharedPreferences?,
        type: String?,
        detail: String?
    ) {
        if (prefs == null || type == null)
            return
        val entry = encodeEntry(
            java.lang.System.currentTimeMillis(), type,
            detail
        )
        val updated = appendEntry(
            prefs.getString(PREF_HISTORY, null),
            entry
        )
        prefs.edit().putString(PREF_HISTORY, updated).apply()
    }

    /** Eventos del más reciente al más antiguo, ya decodificados. */
    @JvmStatic
    fun entries(prefs: SharedPreferences?): List<Array<String>> {
        val result = ArrayList<Array<String>>()
        if (prefs == null)
            return result
        val stored = prefs.getString(PREF_HISTORY, null)
            ?: return result
        val lines = Pattern.compile("\n").split(stored)
        for (i in lines.size - 1 downTo 0) {
            val entry = decodeEntry(lines[i])
            if (entry != null)
                result.add(entry)
        }
        return result
    }

    /**
     * Guarda el resultado de una comprobación terminada para que la
     * pantalla lo muestre al abrir sin fingir un estado nuevo.
     */
    @JvmStatic
    fun saveLastResult(
        prefs: SharedPreferences?,
        compatibleSummary: String?,
        incompatibleSummary: String?,
        status: String?,
        changelogs: Map<String, String>?
    ) {
        saveLastResult(
            prefs, compatibleSummary, incompatibleSummary,
            status, changelogs, null
        )
    }

    /**
     * Igual, con las versiones disponibles del manifiesto firmado
     * (todas, también las ya instaladas): sin esto la tarjeta solo
     * conocía la versión ofrecida si salía compatible/no
     * compatible, y al estar al día no podía mostrar «Disponible».
     * Sin manifiesto verificado (offered null/vacío) se borra lo
     * anterior para no mostrar versiones ya no confirmadas.
     */
    @JvmStatic
    fun saveLastResult(
        prefs: SharedPreferences?,
        compatibleSummary: String?,
        incompatibleSummary: String?,
        status: String?,
        changelogs: Map<String, String>?,
        offered: Map<String, String>?
    ) {
        if (prefs == null)
            return
        val editor = prefs.edit()
        putOrRemove(editor, PREF_LAST_COMPATIBLE, compatibleSummary)
        putOrRemove(editor, PREF_LAST_INCOMPATIBLE, incompatibleSummary)
        putOrRemove(editor, PREF_LAST_STATUS, status)
        if (changelogs != null && changelogs.isNotEmpty())
            editor.putString(
                PREF_LAST_CHANGELOGS,
                encodeChangelogs(changelogs)
            )
        if (offered != null && offered.isNotEmpty())
            editor.putString(
                PREF_LAST_OFFERED, encodeChangelogs(offered)
            )
        else
            editor.remove(PREF_LAST_OFFERED)
        editor.putLong(
            PREF_LAST_RESULT_AT,
            java.lang.System.currentTimeMillis()
        )
        editor.apply()
    }

    /** Versiones disponibles del último manifiesto, por id. */
    @JvmStatic
    fun offeredVersions(
        prefs: SharedPreferences?
    ): Map<String, String> {
        if (prefs == null)
            return HashMap<String, String>()
        return decodeChangelogs(
            prefs.getString(
                PREF_LAST_OFFERED,
                null
            )
        )
    }

    /** Notas de cambios guardadas del último manifiesto, por id. */
    @JvmStatic
    fun changelogs(
        prefs: SharedPreferences?
    ): Map<String, String> {
        if (prefs == null)
            return HashMap<String, String>()
        return decodeChangelogs(
            prefs.getString(
                PREF_LAST_CHANGELOGS,
                null
            )
        )
    }

    private fun putOrRemove(
        editor: SharedPreferences.Editor,
        key: String,
        value: String?
    ) {
        if (value == null)
            editor.remove(key)
        else
            editor.putString(key, value)
    }

    // ---- Codificación (pura, testeable) ----

    @JvmStatic
    fun encodeEntry(when_: Long, type: String?, detail: String?): String {
        var clean = if (detail == null) ""
        else detail.replace('\n', ' ').replace('|', '/').trim()
        if (clean.length > 300)
            clean = clean.substring(0, 300)
        return when_.toString() + "|" + type + "|" + clean
    }

    /** @return {millis, tipo, detalle} o null si la línea es inválida */
    @JvmStatic
    fun decodeEntry(line: String?): Array<String>? {
        if (line == null)
            return null
        val parts = Pattern.compile("\\|").split(line, 3)
        if (parts.size < 2)
            return null
        try {
            parts[0].toLong()
        } catch (e: NumberFormatException) {
            return null
        }
        return arrayOf(
            parts[0], parts[1],
            if (parts.size > 2) parts[2] else ""
        )
    }

    @JvmStatic
    fun appendEntry(stored: String?, entry: String?): String {
        val lines = ArrayList<String?>()
        if (stored != null && stored.isNotEmpty())
            for (line in Pattern.compile("\n").split(stored))
                if (line.trim().isNotEmpty())
                    lines.add(line)
        lines.add(entry)
        while (lines.size > MAX_ENTRIES)
            lines.removeAt(0)
        val sb = StringBuilder()
        for (line in lines) {
            if (sb.isNotEmpty())
                sb.append('\n')
            sb.append(line)
        }
        return sb.toString()
    }

    @JvmStatic
    fun encodeChangelogs(changelogs: Map<String, String>): String {
        val sb = StringBuilder()
        for (entry in changelogs.entries) {
            if (entry.key == null || entry.value == null)
                continue
            if (sb.isNotEmpty())
                sb.append('\n')
            sb.append(entry.key).append('\t')
                .append(
                    entry.value.replace("\\", "\\\\")
                        .replace("\n", "\\n").replace("\t", " ")
                )
        }
        return sb.toString()
    }

    @JvmStatic
    fun decodeChangelogs(stored: String?): Map<String, String> {
        val result = HashMap<String, String>()
        if (stored == null)
            return result
        for (line in Pattern.compile("\n").split(stored)) {
            val tab = line.indexOf('\t')
            if (tab <= 0)
                continue
            val id = line.substring(0, tab)
            val text = line.substring(tab + 1)
                .replace("\\n", "\n").replace("\\\\", "\\")
            if (ComponentRegistry.isKnown(id)
                && text.trim().isNotEmpty()
            )
                result[id] = text
        }
        return result
    }
}
