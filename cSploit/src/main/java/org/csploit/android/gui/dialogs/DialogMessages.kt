package org.csploit.android.gui.dialogs

import android.content.Context
import android.util.TypedValue
import android.view.View
import android.widget.ScrollView
import android.widget.TextView
import kotlin.math.max

/**
 * Mensaje de diálogo desplazable y con altura acotada.
 *
 * Con `AlertDialog.setMessage` un texto enorme (la
 * lista de componentes compatibles/no compatibles puede pasar
 * de cuarenta líneas con motivos) hacía el diálogo más alto
 * que la pantalla y los botones SI/NO quedaban fuera o sin
 * responder. Aquí el mensaje va en un [ScrollView] que
 * nunca pasa del 60 % del alto de pantalla: título y botones
 * siempre visibles y pulsables, y el texto completo se lee
 * desplazando.
 */
internal object DialogMessages {

    fun scrollable(context: Context, message: CharSequence?): View {
        val maxHeight = max(
            1,
            (context.resources.displayMetrics.heightPixels * 0.6f).toInt()
        )
        val scroll = object : ScrollView(context) {
            override fun onMeasure(
                widthMeasureSpec: Int,
                heightMeasureSpec: Int
            ) {
                val capped = View.MeasureSpec.makeMeasureSpec(
                    maxHeight,
                    View.MeasureSpec.AT_MOST
                )
                super.onMeasure(widthMeasureSpec, capped)
            }
        }
        val text = TextView(context)
        text.text = message
        // Mismo aspecto que el mensaje estándar de AlertDialog.
        val appearance = TypedValue()
        if (context.theme.resolveAttribute(
                android.R.attr.textAppearanceMedium, appearance, true
            ) && appearance.resourceId != 0
        )
            text.setTextAppearance(context, appearance.resourceId)
        val padding = Math.round(
            24f * context.resources.displayMetrics.density
        )
        text.setPadding(padding, padding / 2, padding, padding / 2)
        scroll.addView(text)
        scroll.isFillViewport = true
        return scroll
    }
}
