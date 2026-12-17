package org.csploit.android.gui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.util.AttributeSet
import android.view.View

import java.util.ArrayList

/** Barras de latencia real por salto. */
open class TraceLatencyView(context: Context, attrs: AttributeSet?) :
    View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val values: MutableList<Float> = ArrayList()

    open fun setValues(newValues: List<Float>?) {
        values.clear()
        if (newValues != null)
            values.addAll(newValues)
        invalidate()
    }

    protected override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        paint.style = Paint.Style.FILL
        paint.color = 0xFF020A04.toInt()
        canvas.drawRect(0f, 0f, w, h, paint)
        paint.color = 0xFF14532D.toInt()
        canvas.drawRect(0f, h - 2f, w, h, paint)
        if (values.isEmpty()) {
            paint.color = 0xFF2F6B3E.toInt()
            for (i in 0 until 28) {
                val x = (i + 0.5f) * w / 28f
                canvas.drawRect(x - 2f, h - 8f, x + 2f, h - 3f, paint)
            }
            return
        }
        var max = 1f
        for (value in values)
            max = Math.max(max, value)
        val bars = Math.max(values.size, 18)
        val slot = w / bars
        for (i in values.indices) {
            val value = values[i]
            val barHeight = if (value <= 0) 4f
            else Math.max(5f, (h - 10f) * value / max)
            paint.color =
                if (value <= 0) 0xFF365B40.toInt() else 0xFF39FF6A.toInt()
            val left = i * slot + slot * 0.22f
            val right = (i + 1) * slot - slot * 0.22f
            canvas.drawRect(left, h - barHeight, right, h - 2f, paint)
        }
    }
}
