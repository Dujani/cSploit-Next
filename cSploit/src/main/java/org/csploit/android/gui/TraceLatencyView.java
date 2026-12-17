package org.csploit.android.gui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.util.AttributeSet;
import android.view.View;

import java.util.ArrayList;
import java.util.List;

/** Barras de latencia real por salto. */
public class TraceLatencyView extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final List<Float> values = new ArrayList<>();

    public TraceLatencyView(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    public void setValues(List<Float> newValues) {
        values.clear();
        if (newValues != null)
            values.addAll(newValues);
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
        canvas.drawRect(0, h - 2f, w, h, paint);
        if (values.isEmpty()) {
            paint.setColor(0xFF2F6B3E);
            for (int i = 0; i < 28; i++) {
                float x = (i + 0.5f) * w / 28f;
                canvas.drawRect(x - 2f, h - 8f, x + 2f, h - 3f, paint);
            }
            return;
        }
        float max = 1f;
        for (float value : values)
            max = Math.max(max, value);
        int bars = Math.max(values.size(), 18);
        float slot = w / bars;
        for (int i = 0; i < values.size(); i++) {
            float value = values.get(i);
            float barHeight = value <= 0 ? 4f
                    : Math.max(5f, (h - 10f) * value / max);
            paint.setColor(value <= 0 ? 0xFF365B40 : 0xFF39FF6A);
            float left = i * slot + slot * 0.22f;
            float right = (i + 1) * slot - slot * 0.22f;
            canvas.drawRect(left, h - barHeight, right, h - 2f, paint);
        }
    }
}
