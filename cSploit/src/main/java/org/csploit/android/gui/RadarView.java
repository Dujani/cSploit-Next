package org.csploit.android.gui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;

/**
 * Radar del héroe de Escaneo de puertos (imagen aprobada):
 * anillos concéntricos verde fosforescente sobre negro, barrido
 * que gira solo mientras el escaneo real está en marcha y un
 * punto por puerto abierto confirmado (máx. 12 visibles).
 */
public class RadarView extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean running = false;
    private int blips = 0;
    private float angle = -45f;

    public RadarView(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    public void setRunning(boolean value) {
        if (running == value)
            return;
        running = value;
        invalidate();
    }

    public void setBlips(int count) {
        blips = Math.max(0, Math.min(12, count));
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        float cx = w / 2f;
        float cy = h / 2f;
        float radius = Math.min(w, h) / 2f - 3f;
        if (radius <= 0)
            return;

        paint.setStyle(Paint.Style.STROKE);
        for (int i = 1; i <= 4; i++) {
            paint.setStrokeWidth(i == 4 ? 2f : 1.2f);
            paint.setColor(i == 4 ? 0xFF39FF6A : 0xFF1E7A35);
            canvas.drawCircle(cx, cy, radius * i / 4f, paint);
        }
        paint.setStrokeWidth(1f);
        paint.setColor(0xFF14532D);
        canvas.drawLine(cx - radius, cy, cx + radius, cy, paint);
        canvas.drawLine(cx, cy - radius, cx, cy + radius, paint);

        // Barrido: sector translúcido + línea brillante.
        RectF oval = new RectF(cx - radius, cy - radius,
                cx + radius, cy + radius);
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(0x3339FF6A);
        canvas.drawArc(oval, angle - 42f, 42f, true, paint);
        double rad = Math.toRadians(angle);
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(2.4f);
        paint.setColor(0xFF39FF6A);
        canvas.drawLine(cx, cy,
                cx + (float) Math.cos(rad) * radius,
                cy + (float) Math.sin(rad) * radius, paint);

        // Puertos abiertos confirmados como puntos del radar.
        paint.setStyle(Paint.Style.FILL);
        for (int i = 0; i < blips; i++) {
            double a = Math.toRadians(-80 + i * 47);
            float d = radius * (0.35f + 0.18f * (i % 4));
            paint.setColor(0xFF39FF6A);
            canvas.drawCircle(cx + (float) Math.cos(a) * d,
                    cy + (float) Math.sin(a) * d, 3.2f, paint);
        }
        paint.setColor(0xFF39FF6A);
        canvas.drawCircle(cx, cy, 3.6f, paint);

        if (running && isAttachedToWindow()) {
            angle = (angle + 4f) % 360f;
            postInvalidateDelayed(50L);
        }
    }
}
