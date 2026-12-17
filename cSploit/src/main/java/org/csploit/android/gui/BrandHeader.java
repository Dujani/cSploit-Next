package org.csploit.android.gui;

import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.ReplacementSpan;
import android.widget.TextView;

/**
 * Marca cSploit fiel a la foto de Dujani: icono hexágono blanco
 * abierto con puntas y C verde fosforescente sin fondo
 * (ic_csploit_logo), «c» verde fosforescente, «Sploit» blanco
 * y punto de la i verde fosforescente.
 */
public final class BrandHeader {

    public static final int PHOSPHOR = 0xFF35FF0A;

    private BrandHeader() {
    }

    /** «Sploit» blanco con el punto de la i fosforescente. */
    public static void applyGradient(TextView view) {
        if (view == null)
            return;
        view.getPaint().setShader(null);
        view.setTextColor(Color.WHITE);
        String text = view.getText().toString();
        int i = text.indexOf('i');
        if (i < 0)
            return;
        // i sin punto (U+0131) + punto fosforescente dibujado.
        SpannableString span = new SpannableString(
                text.substring(0, i) + "\u0131"
                        + text.substring(i + 1));
        span.setSpan(new ReplacementSpan() {
            @Override
            public int getSize(Paint paint, CharSequence text,
                               int start, int end,
                               Paint.FontMetricsInt fm) {
                return (int) Math.ceil(
                        paint.measureText(text, start, end));
            }

            @Override
            public void draw(Canvas canvas, CharSequence text,
                             int start, int end, float x, int top,
                             int y, int bottom, Paint paint) {
                int old = paint.getColor();
                paint.setColor(Color.WHITE);
                canvas.drawText(text, start, end, x, y, paint);
                float w = paint.measureText(text, start, end);
                float r = paint.getTextSize() * 0.11f;
                paint.setColor(PHOSPHOR);
                canvas.drawCircle(x + w / 2f,
                        y - paint.getTextSize() * 0.72f, r, paint);
                paint.setColor(old);
            }
        }, i, i + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        view.setText(span);
    }
}
