package org.csploit.android.gui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.util.AttributeSet
import android.view.View

/**
 * Anillo de confianza de Fingerprint (imagen aprobada): arco
 * verde fosforescente proporcional al porcentaje calculado con
 * las evidencias reales del objetivo. El texto va encima.
 */
open class ConfidenceRingView(context: Context, attrs: AttributeSet?) :
    View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var percent = 0

    open fun setPercent(value: Int) {
        percent = Math.max(0, Math.min(100, value))
        invalidate()
    }

    protected override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val size = Math.min(width, height).toFloat()
        val stroke = Math.max(5f, size * 0.09f)
        val inset = stroke / 2f + 2f
        val oval = RectF(
            (width - size) / 2f + inset,
            (height - size) / 2f + inset,
            (width + size) / 2f - inset,
            (height + size) / 2f - inset
        )
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        paint.strokeWidth = stroke
        paint.color = 0xFF12351C.toInt()
        canvas.drawArc(oval, 0f, 360f, false, paint)
        if (percent > 0) {
            paint.color = 0xFF39FF6A.toInt()
            canvas.drawArc(oval, -90f, percent * 3.6f, false, paint)
        }
    }
}
