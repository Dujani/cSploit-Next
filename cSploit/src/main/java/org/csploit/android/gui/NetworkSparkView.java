package org.csploit.android.gui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.util.AttributeSet;
import android.view.View;

import java.util.ArrayList;
import java.util.List;

/**
 * Mini-gráfica verde fosforescente de la imagen aprobada:
 * línea con puntos (Huella de red / servicios activos) o barras
 * (Resumen del escaneo). Solo dibuja valores reales que le pasa
 * la pantalla; sin valores, línea base apagada.
 */
public class NetworkSparkView extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final List<Float> values = new ArrayList<>();
    private boolean bars = false;

    public NetworkSparkView(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    public void setBars(boolean value) {
        bars = value;
        invalidate();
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
        if (w <= 0 || h <= 0)
            return;
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(1f);
        paint.setColor(0xFF14532D);
        canvas.drawLine(0, h - 2f, w, h - 2f, paint);
        if (values.isEmpty()) {
            paint.setColor(0xFF2F6B3E);
            canvas.drawLine(0, h * 0.72f, w, h * 0.72f, paint);
            return;
        }
        float max = 1f;
        for (float value : values)
            max = Math.max(max, value);
        if (bars) {
            paint.setStyle(Paint.Style.FILL);
            int count = Math.max(values.size(), 8);
            float slot = w / count;
            for (int i = 0; i < values.size(); i++) {
                float value = values.get(i);
                float barHeight = value <= 0 ? 3f
                        : Math.max(5f, (h - 8f) * value / max);
                paint.setColor(value <= 0
                        ? 0xFF365B40 : 0xFF39FF6A);
                float left = i * slot + slot * 0.24f;
                float right = (i + 1) * slot - slot * 0.24f;
                canvas.drawRect(left, h - 2f - barHeight,
                        right, h - 2f, paint);
            }
            return;
        }
        int count = values.size();
        Path path = new Path();
        List<Float> xs = new ArrayList<>();
        List<Float> ys = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            float x = count == 1 ? w / 2f
                    : 4f + (w - 8f) * i / (count - 1f);
            float y = h - 5f - (h - 12f) * values.get(i) / max;
            xs.add(x);
            ys.add(y);
            if (i == 0)
                path.moveTo(x, y);
            else
                path.lineTo(x, y);
        }
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(2.2f);
        paint.setColor(0xFF39FF6A);
        canvas.drawPath(path, paint);
        paint.setStyle(Paint.Style.FILL);
        for (int i = 0; i < count; i++)
            canvas.drawCircle(xs.get(i), ys.get(i), 3f, paint);
    }
}
