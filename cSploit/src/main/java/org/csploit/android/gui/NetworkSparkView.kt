package org.csploit.android.gui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.View

import java.util.ArrayList

/**
 * Mini-gráfica verde fosforescente de la imagen aprobada:
 * línea con puntos (Huella de red / servicios activos) o barras
 * (Resumen del escaneo). Solo dibuja valores reales que le pasa
 * la pantalla; sin valores, línea base apagada.
 */
open class NetworkSparkView(context: Context, attrs: AttributeSet?) :
    View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val values: MutableList<Float> = ArrayList()
    private var bars = false

    open fun setBars(value: Boolean) {
        bars = value
        invalidate()
    }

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
        if (w <= 0 || h <= 0)
            return
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1f
        paint.color = 0xFF14532D.toInt()
        canvas.drawLine(0f, h - 2f, w, h - 2f, paint)
        if (values.isEmpty()) {
            paint.color = 0xFF2F6B3E.toInt()
            canvas.drawLine(0f, h * 0.72f, w, h * 0.72f, paint)
            return
        }
        var max = 1f
        for (value in values)
            max = Math.max(max, value)
        if (bars) {
            paint.style = Paint.Style.FILL
            val count = Math.max(values.size, 8)
            val slot = w / count
            for (i in values.indices) {
                val value = values[i]
                val barHeight = if (value <= 0) 3f
                else Math.max(5f, (h - 8f) * value / max)
                paint.color = if (value <= 0)
                    0xFF365B40.toInt() else 0xFF39FF6A.toInt()
                val left = i * slot + slot * 0.24f
                val right = (i + 1) * slot - slot * 0.24f
                canvas.drawRect(
                    left, h - 2f - barHeight,
                    right, h - 2f, paint
                )
            }
            return
        }
        val count = values.size
        val path = Path()
        val xs: MutableList<Float> = ArrayList()
        val ys: MutableList<Float> = ArrayList()
        for (i in 0 until count) {
            val x = if (count == 1) w / 2f
            else 4f + (w - 8f) * i / (count - 1f)
            val y = h - 5f - (h - 12f) * values[i] / max
            xs.add(x)
            ys.add(y)
            if (i == 0)
                path.moveTo(x, y)
            else
                path.lineTo(x, y)
        }
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2.2f
        paint.color = 0xFF39FF6A.toInt()
        canvas.drawPath(path, paint)
        paint.style = Paint.Style.FILL
        for (i in 0 until count)
            canvas.drawCircle(xs[i], ys[i], 3f, paint)
    }
}
