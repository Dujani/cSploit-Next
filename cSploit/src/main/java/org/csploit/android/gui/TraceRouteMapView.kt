package org.csploit.android.gui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PointF
import android.util.AttributeSet
import android.view.View

import java.util.ArrayList
import java.util.Random

/** Mapa esquemático de ruta: arco y saltos reales, sin geolocalizar. */
open class TraceRouteMapView(context: Context, attrs: AttributeSet?) :
    View(context, attrs) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val dots: MutableList<PointF> = ArrayList()
    private var hopCount = 0

    init {
        val random = Random(72808L)
        for (i in 0 until 520) {
            val x = random.nextFloat()
            val y = 0.12f + random.nextFloat() * 0.72f
            // Silueta abstracta tipo mapa mundial, solo decorativa.
            val land = (x < 0.28f && y > 0.2f && y < 0.72f)
                    || (x > 0.38f && x < 0.62f && y > 0.16f && y < 0.62f)
                    || (x > 0.62f && y > 0.22f && y < 0.78f)
            if (land)
                dots.add(PointF(x, y))
        }
    }

    open fun setHopCount(hopCount: Int) {
        this.hopCount = Math.max(0, hopCount)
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
        val radius = Math.max(1.2f, w / 260f)
        for (dot in dots)
            canvas.drawCircle(dot.x * w, dot.y * h, radius, paint)

        val start = PointF(w * 0.10f, h * 0.42f)
        val control = PointF(w * 0.50f, h * 0.02f)
        val end = PointF(w * 0.88f, h * 0.74f)
        val arc = Path()
        arc.moveTo(start.x, start.y)
        arc.quadTo(control.x, control.y, end.x, end.y)

        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        paint.color = 0x5539FF6A
        paint.strokeWidth = Math.max(7f, w / 55f)
        canvas.drawPath(arc, paint)
        paint.color = 0xFF39FF6A.toInt()
        paint.strokeWidth = Math.max(2.5f, w / 150f)
        canvas.drawPath(arc, paint)

        val nodes = Math.max(2, Math.min(9, hopCount + 1))
        paint.textAlign = Paint.Align.CENTER
        paint.typeface = android.graphics.Typeface.DEFAULT_BOLD
        for (i in 0 until nodes) {
            val t = if (nodes == 1) 0f else i / (nodes - 1).toFloat()
            val x = (1 - t) * (1 - t) * start.x +
                    2 * (1 - t) * t * control.x + t * t * end.x
            val y = (1 - t) * (1 - t) * start.y +
                    2 * (1 - t) * t * control.y + t * t * end.y
            paint.style = Paint.Style.FILL
            paint.color = 0xFF021006.toInt()
            canvas.drawCircle(x, y, w / 34f, paint)
            paint.style = Paint.Style.STROKE
            paint.color = 0xFF39FF6A.toInt()
            paint.strokeWidth = 2f
            canvas.drawCircle(x, y, w / 34f, paint)
            paint.style = Paint.Style.FILL
            paint.color = 0xFFD9FFE2.toInt()
            paint.textSize = w / 34f
            val label = if (i == 0) "•" else (
                    if (hopCount == 0) i
                    else Math.max(1, Math.round(t * hopCount))
                    ).toString()
            canvas.drawText(label, x, y + w / 95f, paint)
        }

        paint.color = 0xFFD9FFE2.toInt()
        paint.textSize = w / 30f
        paint.textAlign = Paint.Align.LEFT
        canvas.drawText("Local", w * 0.045f, h * 0.72f, paint)
        paint.color = 0xFF7FA98A.toInt()
        paint.textSize = w / 38f
        canvas.drawText(
            if (hopCount == 0) "sin traza" else "origen",
            w * 0.045f, h * 0.84f, paint
        )
        paint.color = 0xFFD9FFE2.toInt()
        paint.textSize = w / 30f
        paint.textAlign = Paint.Align.RIGHT
        canvas.drawText("Destino", w * 0.96f, h * 0.88f, paint)
        paint.color = 0xFF7FA98A.toInt()
        paint.textSize = w / 38f
        canvas.drawText(
            hopCount.toString() + " salto(s)",
            w * 0.96f, h * 0.98f, paint
        )
    }
}
