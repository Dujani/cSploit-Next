package org.csploit.android.gui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PointF;
import android.util.AttributeSet;
import android.view.View;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/** Mapa esquemático de ruta: arco y saltos reales, sin geolocalizar. */
public class TraceRouteMapView extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final List<PointF> dots = new ArrayList<>();
    private int hopCount;

    public TraceRouteMapView(Context context, AttributeSet attrs) {
        super(context, attrs);
        Random random = new Random(72808L);
        for (int i = 0; i < 520; i++) {
            float x = random.nextFloat();
            float y = 0.12f + random.nextFloat() * 0.72f;
            // Silueta abstracta tipo mapa mundial, solo decorativa.
            boolean land = (x < 0.28f && y > 0.2f && y < 0.72f)
                    || (x > 0.38f && x < 0.62f && y > 0.16f && y < 0.62f)
                    || (x > 0.62f && y > 0.22f && y < 0.78f);
            if (land)
                dots.add(new PointF(x, y));
        }
    }

    public void setHopCount(int hopCount) {
        this.hopCount = Math.max(0, hopCount);
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(0xFF020A04);
        canvas.drawRect(0, 0, w, h, paint);

        paint.setColor(0xFF14532D);
        float radius = Math.max(1.2f, w / 260f);
        for (PointF dot : dots)
            canvas.drawCircle(dot.x * w, dot.y * h, radius, paint);

        PointF start = new PointF(w * 0.10f, h * 0.42f);
        PointF control = new PointF(w * 0.50f, h * 0.02f);
        PointF end = new PointF(w * 0.88f, h * 0.74f);
        Path arc = new Path();
        arc.moveTo(start.x, start.y);
        arc.quadTo(control.x, control.y, end.x, end.y);

        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeCap(Paint.Cap.ROUND);
        paint.setColor(0x5539FF6A);
        paint.setStrokeWidth(Math.max(7f, w / 55f));
        canvas.drawPath(arc, paint);
        paint.setColor(0xFF39FF6A);
        paint.setStrokeWidth(Math.max(2.5f, w / 150f));
        canvas.drawPath(arc, paint);

        int nodes = Math.max(2, Math.min(9, hopCount + 1));
        paint.setTextAlign(Paint.Align.CENTER);
        paint.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        for (int i = 0; i < nodes; i++) {
            float t = nodes == 1 ? 0f : i / (float) (nodes - 1);
            float x = (1 - t) * (1 - t) * start.x
                    + 2 * (1 - t) * t * control.x + t * t * end.x;
            float y = (1 - t) * (1 - t) * start.y
                    + 2 * (1 - t) * t * control.y + t * t * end.y;
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(0xFF021006);
            canvas.drawCircle(x, y, w / 34f, paint);
            paint.setStyle(Paint.Style.STROKE);
            paint.setColor(0xFF39FF6A);
            paint.setStrokeWidth(2f);
            canvas.drawCircle(x, y, w / 34f, paint);
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(0xFFD9FFE2);
            paint.setTextSize(w / 34f);
            String label = i == 0 ? "•" : String.valueOf(
                    hopCount == 0 ? i : Math.max(1,
                            Math.round(t * hopCount)));
            canvas.drawText(label, x, y + w / 95f, paint);
        }

        paint.setColor(0xFFD9FFE2);
        paint.setTextSize(w / 30f);
        paint.setTextAlign(Paint.Align.LEFT);
        canvas.drawText("Local", w * 0.045f, h * 0.72f, paint);
        paint.setColor(0xFF7FA98A);
        paint.setTextSize(w / 38f);
        canvas.drawText(hopCount == 0 ? "sin traza" : "origen",
                w * 0.045f, h * 0.84f, paint);
        paint.setColor(0xFFD9FFE2);
        paint.setTextSize(w / 30f);
        paint.setTextAlign(Paint.Align.RIGHT);
        canvas.drawText("Destino", w * 0.96f, h * 0.88f, paint);
        paint.setColor(0xFF7FA98A);
        paint.setTextSize(w / 38f);
        canvas.drawText(hopCount + " salto(s)", w * 0.96f, h * 0.98f, paint);
    }
}
