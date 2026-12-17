package org.csploit.android.gui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View

/**
 * Barra de riesgo de Vulnerabilidades (imagen aprobada):
 * segmentos rojo/naranja/ámbar/verde proporcionales a los
 * hallazgos reales por severidad. Sin hallazgos, carril apagado.
 */
open class RiskBarView(context: Context, attrs: AttributeSet?) :
    View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var critical = 0
    private var high = 0
    private var medium = 0
    private var low = 0

    open fun setCounts(
        criticalCount: Int, highCount: Int,
        mediumCount: Int, lowCount: Int
    ) {
        critical = Math.max(0, criticalCount)
        high = Math.max(0, highCount)
        medium = Math.max(0, mediumCount)
        low = Math.max(0, lowCount)
        invalidate()
    }

    protected override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0 || h <= 0)
            return
        paint.style = Paint.Style.FILL
        paint.color = 0xFF12351C.toInt()
        canvas.drawRoundRect(
            RectF(0f, 0f, w, h), h / 2f,
            h / 2f, paint
        )
        val total = critical + high + medium + low
        if (total == 0)
            return
        val counts = intArrayOf(critical, high, medium, low)
        val colors = intArrayOf(
            0xFFFF3B30.toInt(), 0xFFFF6B35.toInt(),
            0xFFFFB020.toInt(), 0xFF39FF6A.toInt()
        )
        var x = 0f
        val gap = 3f
        for (i in counts.indices) {
            if (counts[i] == 0)
                continue
            val segment = w * counts[i] / total
            paint.color = colors[i]
            val right = Math.min(w, x + segment)
            canvas.drawRoundRect(
                RectF(x, 0f, Math.max(x + 4f, right - gap), h),
                h / 2f, h / 2f, paint
            )
            x += segment
        }
    }
}
