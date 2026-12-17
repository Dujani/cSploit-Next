package org.csploit.android.gui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.View

import androidx.core.content.ContextCompat

import org.csploit.android.R

/**
 * Gráfica de línea del registro de actividad, como la de la imagen
 * de referencia: ejes sutiles, área degradada verde/cian y puntos
 * por día. Los valores son conteos reales de eventos por día
 * (ActivityLog.dailyCounts); sin actividad todos valen 0 y solo se
 * dibujan los ejes, sin curva inventada.
 */
open class ActivityChartView : View {

    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val pointPaint = Paint(Paint.ANTI_ALIAS_FLAG)

    private var values = IntArray(0)

    constructor(context: Context) : super(context) {
        init()
    }

    constructor(context: Context, attrs: AttributeSet?) :
            super(context, attrs) {
        init()
    }

    constructor(
        context: Context, attrs: AttributeSet?,
        defStyleAttr: Int
    ) : super(context, attrs, defStyleAttr) {
        init()
    }

    private fun init() {
        val density = resources.displayMetrics.density
        gridPaint.style = Paint.Style.STROKE
        gridPaint.strokeWidth = Math.max(1f, density)
        gridPaint.color = ContextCompat.getColor(
            context,
            R.color.md_outline_dark
        )

        linePaint.style = Paint.Style.STROKE
        linePaint.strokeWidth = 2.5f * density
        linePaint.strokeCap = Paint.Cap.ROUND
        linePaint.strokeJoin = Paint.Join.ROUND
        linePaint.color = ContextCompat.getColor(
            context,
            R.color.md_primary_dark
        )

        fillPaint.style = Paint.Style.FILL
        fillPaint.color = ContextCompat.getColor(
            context,
            R.color.md_secondary_dark
        )
        fillPaint.alpha = 46

        pointPaint.style = Paint.Style.FILL
        pointPaint.color = ContextCompat.getColor(
            context,
            R.color.md_primary_dark
        )
    }

    /** Conteos reales por día, del más antiguo al de hoy. */
    open fun setValues(values: IntArray?) {
        this.values = values?.clone() ?: IntArray(0)
        invalidate()
    }

    open fun hasActivity(): Boolean {
        for (value in values) {
            if (value > 0)
                return true
        }
        return false
    }

    protected override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val density = resources.displayMetrics.density
        val padLeft = 4f * density
        val padRight = 4f * density
        val padTop = 8f * density
        val padBottom = 6f * density
        val width = this.width - padLeft - padRight
        val height = this.height - padTop - padBottom
        if (width <= 0 || height <= 0)
            return
        val baseline = padTop + height

        // Ejes/rejilla: 3 líneas horizontales y la base.
        for (i in 0..3) {
            val y = padTop + height * i / 3f
            canvas.drawLine(padLeft, y, padLeft + width, y, gridPaint)
        }

        if (!hasActivity() || values.isEmpty())
            return

        var max = 1
        for (value in values)
            max = Math.max(max, value)

        val stepX = if (values.size > 1)
            width / (values.size - 1) else width
        val line = Path()
        val area = Path()
        for (i in values.indices) {
            val x = padLeft + stepX * i
            val y = baseline - height * values[i] / max.toFloat()
            if (i == 0) {
                line.moveTo(x, y)
                area.moveTo(x, baseline)
                area.lineTo(x, y)
            } else {
                line.lineTo(x, y)
                area.lineTo(x, y)
            }
        }
        area.lineTo(padLeft + stepX * (values.size - 1), baseline)
        area.close()
        canvas.drawPath(area, fillPaint)
        canvas.drawPath(line, linePaint)
        for (i in values.indices) {
            if (values[i] <= 0)
                continue
            val x = padLeft + stepX * i
            val y = baseline - height * values[i] / max.toFloat()
            canvas.drawCircle(x, y, 3f * density, pointPaint)
        }
    }
}
