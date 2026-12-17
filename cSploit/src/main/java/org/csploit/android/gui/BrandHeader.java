package org.csploit.android.gui;

import android.graphics.LinearGradient;
import android.graphics.Shader;
import android.widget.TextView;

import androidx.core.content.ContextCompat;

import org.csploit.android.R;

/**
 * Marca cSploit de las cabeceras: «c» verde y «Sploit» con
 * degradado verde/cian, como la imagen de referencia. El icono
 * es el ojo de escaneo hexagonal transparente (ic_hex_logo).
 */
public final class BrandHeader {

    private BrandHeader() {
    }

    /** Aplica el degradado verde/cian al texto «Sploit». */
    public static void applyGradient(final TextView view) {
        if (view == null)
            return;
        view.post(new Runnable() {
            @Override
            public void run() {
                int width = view.getWidth();
                if (width <= 0)
                    width = (int) view.getPaint()
                            .measureText(view.getText().toString());
                if (width <= 0)
                    return;
                int green = ContextCompat.getColor(
                        view.getContext(), R.color.md_primary_dark);
                int cyan = ContextCompat.getColor(
                        view.getContext(), R.color.md_secondary_dark);
                view.getPaint().setShader(new LinearGradient(
                        0, 0, width, 0, green, cyan,
                        Shader.TileMode.CLAMP));
                view.invalidate();
            }
        });
    }
}
