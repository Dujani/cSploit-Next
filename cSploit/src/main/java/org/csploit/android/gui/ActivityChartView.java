package org.csploit.android.gui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.util.AttributeSet;
import android.view.View;

import androidx.core.content.ContextCompat;

import org.csploit.android.R;

/**
 * Gráfica de línea del registro de actividad, como la de la imagen
 * de referencia: ejes sutiles, área degradada verde/cian y puntos
 * por día. Los valores son conteos reales de eventos por día
 * (ActivityLog.dailyCounts); sin actividad todos valen 0 y solo se
 * dibujan los ejes, sin curva inventada.
 */
public class ActivityChartView extends View {

    private final Paint gridPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint linePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pointPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private int[] values = new int[0];

    public ActivityChartView(Context context) {
        super(context);
        init();
    }

    public ActivityChartView(Context context, AttributeSet attrs) {
        super(context, attrs);
        init();
    }

    public ActivityChartView(Context context, AttributeSet attrs,
                             int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        init();
    }

    private void init() {
        float density = getResources().getDisplayMetrics().density;
        gridPaint.setStyle(Paint.Style.STROKE);
        gridPaint.setStrokeWidth(Math.max(1f, density));
        gridPaint.setColor(ContextCompat.getColor(getContext(),
                R.color.md_outline_dark));

        linePaint.setStyle(Paint.Style.STROKE);
        linePaint.setStrokeWidth(2.5f * density);
        linePaint.setStrokeCap(Paint.Cap.ROUND);
        linePaint.setStrokeJoin(Paint.Join.ROUND);
        linePaint.setColor(ContextCompat.getColor(getContext(),
                R.color.md_primary_dark));

        fillPaint.setStyle(Paint.Style.FILL);
        fillPaint.setColor(ContextCompat.getColor(getContext(),
                R.color.md_secondary_dark));
        fillPaint.setAlpha(46);

        pointPaint.setStyle(Paint.Style.FILL);
        pointPaint.setColor(ContextCompat.getColor(getContext(),
                R.color.md_primary_dark));
    }

    /** Conteos reales por día, del más antiguo al de hoy. */
    public void setValues(int[] values) {
        this.values = values == null ? new int[0] : values.clone();
        invalidate();
    }

    public boolean hasActivity() {
        for (int value : values) {
            if (value > 0)
                return true;
        }
        return false;
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float density = getResources().getDisplayMetrics().density;
        float padLeft = 4f * density;
        float padRight = 4f * density;
        float padTop = 8f * density;
        float padBottom = 6f * density;
        float width = getWidth() - padLeft - padRight;
        float height = getHeight() - padTop - padBottom;
        if (width <= 0 || height <= 0)
            return;
        float baseline = padTop + height;

        // Ejes/rejilla: 3 líneas horizontales y la base.
        for (int i = 0; i <= 3; i++) {
            float y = padTop + height * i / 3f;
            canvas.drawLine(padLeft, y, padLeft + width, y, gridPaint);
        }

        if (!hasActivity() || values.length == 0)
            return;

        int max = 1;
        for (int value : values)
            max = Math.max(max, value);

        float stepX = values.length > 1
                ? width / (values.length - 1) : width;
        Path line = new Path();
        Path area = new Path();
        for (int i = 0; i < values.length; i++) {
            float x = padLeft + stepX * i;
            float y = baseline - height * values[i] / (float) max;
            if (i == 0) {
                line.moveTo(x, y);
                area.moveTo(x, baseline);
                area.lineTo(x, y);
            } else {
                line.lineTo(x, y);
                area.lineTo(x, y);
            }
        }
        area.lineTo(padLeft + stepX * (values.length - 1), baseline);
        area.close();
        canvas.drawPath(area, fillPaint);
        canvas.drawPath(line, linePaint);
        for (int i = 0; i < values.length; i++) {
            if (values[i] <= 0)
                continue;
            float x = padLeft + stepX * i;
            float y = baseline - height * values[i] / (float) max;
            canvas.drawCircle(x, y, 3f * density, pointPaint);
        }
    }
}
