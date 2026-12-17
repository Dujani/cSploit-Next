package org.csploit.android.gui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;

/**
 * Anillo de confianza de Fingerprint (imagen aprobada): arco
 * verde fosforescente proporcional al porcentaje calculado con
 * las evidencias reales del objetivo. El texto va encima.
 */
public class ConfidenceRingView extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private int percent = 0;

    public ConfidenceRingView(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    public void setPercent(int value) {
        percent = Math.max(0, Math.min(100, value));
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float size = Math.min(getWidth(), getHeight());
        float stroke = Math.max(5f, size * 0.09f);
        float inset = stroke / 2f + 2f;
        RectF oval = new RectF(
                (getWidth() - size) / 2f + inset,
                (getHeight() - size) / 2f + inset,
                (getWidth() + size) / 2f - inset,
                (getHeight() + size) / 2f - inset);
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeCap(Paint.Cap.ROUND);
        paint.setStrokeWidth(stroke);
        paint.setColor(0xFF12351C);
        canvas.drawArc(oval, 0f, 360f, false, paint);
        if (percent > 0) {
            paint.setColor(0xFF39FF6A);
            canvas.drawArc(oval, -90f, percent * 3.6f, false, paint);
        }
    }
}
