package org.csploit.android.gui;

import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.text.style.ReplacementSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AppCompatActivity;

import org.csploit.android.R;

/**
 * Marca cSploit fiel a la imagen aprobada de Dujani: icono
 * hexágono blanco abierto con puntas y C verde fosforescente
 * sin fondo (ic_csploit_logo / ic_csploit_lockup, completos y
 * sin recorte), «c» verde fosforescente, «Sploit» blanco y
 * punto de la i verde fosforescente.
 */
public final class BrandHeader {

    public static final int PHOSPHOR = 0xFF35FF0A;

    private BrandHeader() {
    }

    /**
     * Aplica la marca a un TextView con «cSploit» (o solo
     * «Sploit»): c fosforescente, resto blanco y punto de la i
     * fosforescente.
     */
    public static void applyBrand(TextView view) {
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
        if (text.startsWith("c"))
            span.setSpan(new ForegroundColorSpan(PHOSPHOR), 0, 1,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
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
                        y - paint.getTextSize() * 0.75f, r, paint);
                paint.setColor(old);
            }
        }, i, i + 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        view.setText(span);
    }

    /** Compatibilidad con el nombre anterior. */
    public static void applyGradient(TextView view) {
        applyBrand(view);
    }

    /**
     * Cabecera de marca para pantallas con ActionBar (módulos,
     * opciones y menús clásicos): icono + nombre cSploit
     * completos (fitCenter, sin recorte) junto al título real
     * de la pantalla, conservando la flecha de volver.
     */
    public static void installActionBar(AppCompatActivity activity,
                                        CharSequence title) {
        if (activity == null)
            return;
        ActionBar bar = activity.getSupportActionBar();
        if (bar == null)
            return;
        float density = activity.getResources()
                .getDisplayMetrics().density;
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        ImageView lockup = new ImageView(activity);
        // 108x30dp: misma proporción que ic_csploit_lockup
        // (1337x371), fitCenter para que nunca se recorte.
        lockup.setLayoutParams(new LinearLayout.LayoutParams(
                Math.round(108 * density),
                Math.round(30 * density)));
        lockup.setScaleType(ImageView.ScaleType.FIT_CENTER);
        lockup.setAdjustViewBounds(true);
        lockup.setImageResource(R.drawable.ic_csploit_lockup);
        lockup.setContentDescription(
                activity.getString(R.string.app_name));
        row.addView(lockup);

        if (title != null && title.length() > 0) {
            TextView label = new TextView(activity);
            LinearLayout.LayoutParams params =
                    new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT);
            params.leftMargin = Math.round(10 * density);
            label.setLayoutParams(params);
            label.setSingleLine(true);
            label.setEllipsize(TextUtils.TruncateAt.END);
            label.setText(title);
            label.setTextColor(Color.WHITE);
            label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
            row.addView(label);
        }

        bar.setDisplayShowCustomEnabled(true);
        bar.setDisplayShowTitleEnabled(false);
        bar.setDisplayHomeAsUpEnabled(true);
        bar.setCustomView(row, new ActionBar.LayoutParams(
                ActionBar.LayoutParams.WRAP_CONTENT,
                ActionBar.LayoutParams.MATCH_PARENT));
    }
}
