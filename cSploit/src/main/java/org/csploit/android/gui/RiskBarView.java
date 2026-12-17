package org.csploit.android.gui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;

/**
 * Barra de riesgo de Vulnerabilidades (imagen aprobada):
 * segmentos rojo/naranja/ámbar/verde proporcionales a los
 * hallazgos reales por severidad. Sin hallazgos, carril apagado.
 */
public class RiskBarView extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private int critical = 0;
    private int high = 0;
    private int medium = 0;
    private int low = 0;

    public RiskBarView(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    public void setCounts(int criticalCount, int highCount,
                          int mediumCount, int lowCount) {
        critical = Math.max(0, criticalCount);
        high = Math.max(0, highCount);
        medium = Math.max(0, mediumCount);
        low = Math.max(0, lowCount);
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        if (w <= 0 || h <= 0)
            return;
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(0xFF12351C);
        canvas.drawRoundRect(new RectF(0, 0, w, h), h / 2f,
                h / 2f, paint);
        int total = critical + high + medium + low;
        if (total == 0)
            return;
        int[] counts = {critical, high, medium, low};
        int[] colors = {0xFFFF3B30, 0xFFFF6B35, 0xFFFFB020,
                0xFF39FF6A};
        float x = 0f;
        float gap = 3f;
        for (int i = 0; i < counts.length; i++) {
            if (counts[i] == 0)
                continue;
            float segment = w * counts[i] / total;
            paint.setColor(colors[i]);
            float right = Math.min(w, x + segment);
            canvas.drawRoundRect(
                    new RectF(x, 0, Math.max(x + 4f, right - gap), h),
                    h / 2f, h / 2f, paint);
            x += segment;
        }
    }
}
