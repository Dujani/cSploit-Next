package org.csploit.android.gui

import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.ReplacementSpan
import android.view.Gravity
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView

import androidx.appcompat.app.ActionBar
import androidx.appcompat.app.AppCompatActivity

import org.csploit.android.R

/**
 * Marca cSploit fiel a la imagen aprobada de Dujani: icono
 * hexágono blanco abierto con puntas y C verde fosforescente
 * sin fondo (ic_csploit_logo / ic_csploit_lockup, completos y
 * sin recorte), «c» verde fosforescente, «Sploit» blanco y
 * punto de la i verde fosforescente.
 */
class BrandHeader private constructor() {

    companion object {
        const val PHOSPHOR: Int = 0xFF35FF0A.toInt()

        /**
         * Aplica la marca a un TextView con «cSploit» (o solo
         * «Sploit»): c fosforescente, resto blanco y punto de la i
         * fosforescente.
         */
        @JvmStatic
        fun applyBrand(view: TextView?) {
            if (view == null)
                return
            view.paint.shader = null
            view.setTextColor(Color.WHITE)
            val text = view.text.toString()
            val i = text.indexOf('i')
            if (i < 0)
                return
            // i sin punto (U+0131) + punto fosforescente dibujado.
            val span = SpannableString(
                text.substring(0, i) + "ı" +
                        text.substring(i + 1)
            )
            if (text.startsWith("c"))
                span.setSpan(
                    ForegroundColorSpan(PHOSPHOR), 0, 1,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            span.setSpan(object : ReplacementSpan() {
                override fun getSize(
                    paint: Paint, text: CharSequence?,
                    start: Int, end: Int,
                    fm: Paint.FontMetricsInt?
                ): Int {
                    return Math.ceil(
                        paint.measureText(text, start, end).toDouble()
                    ).toInt()
                }

                override fun draw(
                    canvas: Canvas, text: CharSequence?,
                    start: Int, end: Int, x: Float, top: Int,
                    y: Int, bottom: Int, paint: Paint
                ) {
                    val old = paint.color
                    paint.color = Color.WHITE
                    canvas.drawText(text!!, start, end, x, y.toFloat(), paint)
                    val w = paint.measureText(text!!, start, end)
                    val r = paint.textSize * 0.11f
                    paint.color = PHOSPHOR
                    canvas.drawCircle(
                        x + w / 2f,
                        y - paint.textSize * 0.75f, r, paint
                    )
                    paint.color = old
                }
            }, i, i + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            view.text = span
        }

        /** Compatibilidad con el nombre anterior. */
        @JvmStatic
        fun applyGradient(view: TextView?) {
            applyBrand(view)
        }

        /**
         * Cabecera de marca para pantallas con ActionBar (módulos,
         * opciones y menús clásicos): solo el icono + nombre
         * cSploit completos (fitCenter, sin recorte), conservando
         * la flecha de volver. Nada al lado del nombre: el título
         * de la pantalla (p. ej. «IP > Escáner») no se añade junto
         * a la marca en ninguna herramienta; el parámetro se
         * conserva por compatibilidad con los llamantes y se
         * ignora a propósito.
         */
        @JvmStatic
        fun installActionBar(
            activity: AppCompatActivity?,
            title: CharSequence?
        ) {
            if (activity == null)
                return
            val bar = activity.supportActionBar ?: return
            val density = activity.resources
                .displayMetrics.density
            val row = LinearLayout(activity)
            row.orientation = LinearLayout.HORIZONTAL
            row.gravity = Gravity.CENTER_VERTICAL

            val lockup = ImageView(activity)
            // 108x30dp: misma proporción que ic_csploit_lockup
            // (1337x371), fitCenter para que nunca se recorte.
            lockup.layoutParams = LinearLayout.LayoutParams(
                Math.round(108 * density),
                Math.round(30 * density)
            )
            lockup.scaleType = ImageView.ScaleType.FIT_CENTER
            lockup.adjustViewBounds = true
            lockup.setImageResource(R.drawable.ic_csploit_lockup)
            lockup.contentDescription =
                activity.getString(R.string.app_name)
            row.addView(lockup)

            bar.setDisplayShowCustomEnabled(true)
            bar.setDisplayShowTitleEnabled(false)
            bar.setDisplayHomeAsUpEnabled(true)
            bar.setCustomView(
                row, ActionBar.LayoutParams(
                    ActionBar.LayoutParams.WRAP_CONTENT,
                    ActionBar.LayoutParams.MATCH_PARENT
                )
            )
        }
    }
}
