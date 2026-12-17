package org.csploit.android.gui;

import android.graphics.Color;
import android.widget.TextView;

/**
 * Marca cSploit de las cabeceras, fiel a la foto de Dujani:
 * icono hexágono verde con C verde/blanca sin fondo
 * (ic_csploit_logo), «c» verde y «Sploit» blanco.
 */
public final class BrandHeader {

    private BrandHeader() {
    }

    /** «Sploit» en blanco, como la foto. */
    public static void applyGradient(TextView view) {
        if (view == null)
            return;
        view.getPaint().setShader(null);
        view.setTextColor(Color.WHITE);
    }
}
