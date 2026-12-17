package org.csploit.android.gui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View

/**
 * Radar del héroe de Escaneo de puertos (imagen aprobada):
 * anillos concéntricos verde fosforescente sobre negro, barrido
 * que gira solo mientras el escaneo real está en marcha y un
 * punto por puerto abierto confirmado (máx. 12 visibles).
 */
open class RadarView(context: Context, attrs: AttributeSet?) :
    View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var running = false
    private var blips = 0
    private var angle = -45f

    open fun setRunning(value: Boolean) {
        if (running == value)
            return
        running = value
        invalidate()
    }

    open fun setBlips(count: Int) {
        blips = Math.max(0, Math.min(12, count))
        invalidate()
    }

    protected override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        val cx = w / 2f
        val cy = h / 2f
        val radius = Math.min(w, h) / 2f - 3f
        if (radius <= 0)
            return

        paint.style = Paint.Style.STROKE
        for (i in 1..4) {
            paint.strokeWidth = if (i == 4) 2f else 1.2f
            paint.color =
                if (i == 4) 0xFF39FF6A.toInt() else 0xFF1E7A35.toInt()
            canvas.drawCircle(cx, cy, radius * i / 4f, paint)
        }
        paint.strokeWidth = 1f
        paint.color = 0xFF14532D.toInt()
        canvas.drawLine(cx - radius, cy, cx + radius, cy, paint)
        canvas.drawLine(cx, cy - radius, cx, cy + radius, paint)

        // Barrido: sector translúcido + línea brillante.
        val oval = RectF(
            cx - radius, cy - radius,
            cx + radius, cy + radius
        )
        paint.style = Paint.Style.FILL
        paint.color = 0x3339FF6A
        canvas.drawArc(oval, angle - 42f, 42f, true, paint)
        val rad = Math.toRadians(angle.toDouble())
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2.4f
        paint.color = 0xFF39FF6A.toInt()
        canvas.drawLine(
            cx, cy,
            cx + Math.cos(rad).toFloat() * radius,
            cy + Math.sin(rad).toFloat() * radius, paint
        )

        // Puertos abiertos confirmados como puntos del radar.
        paint.style = Paint.Style.FILL
        for (i in 0 until blips) {
            val a = Math.toRadians((-80 + i * 47).toDouble())
            val d = radius * (0.35f + 0.18f * (i % 4))
            paint.color = 0xFF39FF6A.toInt()
            canvas.drawCircle(
                cx + Math.cos(a).toFloat() * d,
                cy + Math.sin(a).toFloat() * d, 3.2f, paint
            )
        }
        paint.color = 0xFF39FF6A.toInt()
        canvas.drawCircle(cx, cy, 3.6f, paint)

        if (running && isAttachedToWindow) {
            angle = (angle + 4f) % 360f
            postInvalidateDelayed(50L)
        }
    }
}
