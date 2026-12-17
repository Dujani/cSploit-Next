package org.csploit.android.gui

import android.app.Activity
import android.view.View
import android.widget.ScrollView
import android.widget.TextView

import org.csploit.android.R

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Registro en vivo compartido por los submenús de Herramientas:
 * panel consola verde/cian donde cada proceso va contando lo
 * que hace en tiempo real (inicio, hallazgos, progreso,
 * errores y resumen), con hora y autoscroll. Se enlaza a las
 * vistas `liveLog`/`liveLogScroll` del layout
 * `submenu_live_log`; si un layout no las trae, no hace
 * nada en vez de cerrar la pantalla.
 */
class LiveLog(activity: Activity) {

    private val activity: Activity = activity
    private val text: TextView?
    private val scroll: ScrollView?
    private var lines = 0

    init {
        val foundText = activity.findViewById<View>(R.id.liveLog)
        val foundScroll = activity.findViewById<View>(R.id.liveLogScroll)
        this.text = if (foundText is TextView) foundText else null
        this.scroll = if (foundScroll is ScrollView) foundScroll else null
    }

    /** Añade una línea con hora; seguro desde cualquier hilo. */
    fun log(message: String?) {
        val text = this.text
        if (text == null || message == null)
            return
        val stamp = SimpleDateFormat(
            "HH:mm:ss",
            Locale.ROOT
        ).format(Date())
        val scroll = this.scroll
        activity.runOnUiThread {
            if (lines >= MAX_LINES) {
                // Recorta la mitad antigua: el registro sigue
                // en vivo sin crecer sin límite.
                val current = text.text.toString()
                val cut = current.indexOf(
                    '\n',
                    current.length / 2
                )
                if (cut > 0)
                    text.text = current.substring(cut + 1)
                lines = MAX_LINES / 2
            }
            if (lines > 0)
                text.append("\n")
            text.append("[" + stamp + "] " + message)
            lines++
            if (scroll != null)
                scroll.post { scroll.fullScroll(View.FOCUS_DOWN) }
        }
    }

    /** Vacía el registro (al arrancar un proceso nuevo). */
    fun clear() {
        val text = this.text ?: return
        activity.runOnUiThread {
            text.text = ""
            lines = 0
        }
    }

    companion object {
        private const val MAX_LINES = 300
    }
}
