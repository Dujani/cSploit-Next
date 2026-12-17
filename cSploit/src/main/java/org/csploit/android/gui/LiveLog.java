package org.csploit.android.gui;

import android.app.Activity;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;

import org.csploit.android.R;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Registro en vivo compartido por los submenús de Herramientas:
 * panel consola verde/cian donde cada proceso va contando lo
 * que hace en tiempo real (inicio, hallazgos, progreso,
 * errores y resumen), con hora y autoscroll. Se enlaza a las
 * vistas {@code liveLog}/{@code liveLogScroll} del layout
 * {@code submenu_live_log}; si un layout no las trae, no hace
 * nada en vez de cerrar la pantalla.
 */
public final class LiveLog {

    private static final int MAX_LINES = 300;

    private final Activity activity;
    private final TextView text;
    private final ScrollView scroll;
    private int lines = 0;

    public LiveLog(Activity activity) {
        this.activity = activity;
        View foundText = activity.findViewById(R.id.liveLog);
        View foundScroll = activity.findViewById(R.id.liveLogScroll);
        this.text = foundText instanceof TextView
                ? (TextView) foundText : null;
        this.scroll = foundScroll instanceof ScrollView
                ? (ScrollView) foundScroll : null;
    }

    /** Añade una línea con hora; seguro desde cualquier hilo. */
    public void log(final String message) {
        if (text == null || message == null)
            return;
        final String stamp = new SimpleDateFormat("HH:mm:ss",
                Locale.ROOT).format(new Date());
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (lines >= MAX_LINES) {
                    // Recorta la mitad antigua: el registro sigue
                    // en vivo sin crecer sin límite.
                    String current = text.getText().toString();
                    int cut = current.indexOf('\n',
                            current.length() / 2);
                    if (cut > 0)
                        text.setText(current.substring(cut + 1));
                    lines = MAX_LINES / 2;
                }
                if (lines > 0)
                    text.append("\n");
                text.append("[" + stamp + "] " + message);
                lines++;
                if (scroll != null)
                    scroll.post(new Runnable() {
                        @Override
                        public void run() {
                            scroll.fullScroll(View.FOCUS_DOWN);
                        }
                    });
            }
        });
    }

    /** Vacía el registro (al arrancar un proceso nuevo). */
    public void clear() {
        if (text == null)
            return;
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                text.setText("");
                lines = 0;
            }
        });
    }
}
