package org.csploit.android.gui;

import android.app.Activity;
import android.graphics.drawable.Animatable;
import android.graphics.drawable.Drawable;
import android.content.Intent;
import android.view.View;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.core.content.ContextCompat;

import org.csploit.android.ActionActivity;
import org.csploit.android.MainActivity;
import org.csploit.android.R;
import org.csploit.android.SettingsUiActivity;
import org.csploit.android.WifiScannerActivity;
import org.csploit.android.core.AppLog;
import org.csploit.android.core.System;

/**
 * Barra de navegación inferior del diseño (Dispositivos / Red /
 * escaneo central / Herramientas / Ajustes), cableada siempre a
 * pantallas y acciones reales de la app.
 */
public final class BottomNav {

    public static final int DEVICES = 0;
    public static final int NETWORK = 1;
    public static final int TOOLS = 2;
    public static final int SETTINGS = 3;

    private BottomNav() {
    }

    /**
     * @param scanAction acción de escaneo de red de la pantalla
     *                   actual (solo Dispositivos, que ya muestra el
     *                   panel); si es null, el botón central lleva a
     *                   Dispositivos y arranca el escaneo de red
     *                   automáticamente allí.
     */
    public static void setup(final Activity activity, View root,
                             final int selected, final Runnable scanAction) {
        int[] ids = new int[]{R.id.navDevices, R.id.navNetwork,
                R.id.navTools, R.id.navSettings};
        for (int i = 0; i < ids.length; i++) {
            final int index = i;
            View item = root.findViewById(ids[i]);
            if (item == null)
                continue;
            if (index == selected) {
                item.setBackgroundResource(R.drawable.bg_nav_selected_ui);
                tint(item, R.color.md_primary_dark);
            }
            item.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (index == selected)
                        return;
                    String[] names = new String[]{"Dispositivos",
                            "Red", "Herramientas", "Ajustes"};
                    AppLog.navigation("Barra inferior → "
                            + names[index]);
                    switch (index) {
                        case DEVICES: {
                            Intent intent = new Intent(activity, MainActivity.class);
                            intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP
                                    | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                            activity.startActivity(intent);
                            break;
                        }
                        case NETWORK:
                            activity.startActivity(new Intent(activity,
                                    WifiScannerActivity.class));
                            break;
                        case TOOLS:
                            if (System.getCurrentTarget() != null) {
                                activity.startActivity(new Intent(activity,
                                        ActionActivity.class));
                            } else {
                                Toast.makeText(activity,
                                        R.string.select_target,
                                        Toast.LENGTH_SHORT).show();
                                Intent intent = new Intent(activity,
                                        MainActivity.class);
                                intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP
                                        | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                                activity.startActivity(intent);
                            }
                            break;
                        case SETTINGS:
                            activity.startActivity(new Intent(activity,
                                    SettingsUiActivity.class));
                            break;
                    }
                }
            });
        }
        View center = root.findViewById(R.id.navScanCenter);
        if (center != null) {
            center.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    AppLog.button("Barra inferior: escaneo central");
                    // El barrido del radar gira al pulsar, como
                    // escaneando de verdad; en Dispositivos sigue
                    // girando mientras el escaneo esté activo.
                    if (v instanceof ImageView) {
                        Drawable drawable =
                                ((ImageView) v).getDrawable();
                        if (drawable instanceof Animatable)
                            ((Animatable) drawable).start();
                    }
                    if (scanAction != null) {
                        scanAction.run();
                    } else {
                        Intent intent = new Intent(activity, MainActivity.class);
                        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP
                                | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                        intent.putExtra(
                                MainActivity.EXTRA_START_NETWORK_SCAN, true);
                        activity.startActivity(intent);
                    }
                }
            });
        }
    }

    private static void tint(View item, int colorRes) {
        if (!(item instanceof android.view.ViewGroup))
            return;
        android.view.ViewGroup group = (android.view.ViewGroup) item;
        int color = ContextCompat.getColor(item.getContext(), colorRes);
        for (int i = 0; i < group.getChildCount(); i++) {
            View child = group.getChildAt(i);
            if (child instanceof ImageView)
                // Icono hexagonal degradado: sin tinte, que lo aplanaria.
                ((ImageView) child).setColorFilter(null);
            else if (child instanceof TextView)
                ((TextView) child).setTextColor(color);
        }
    }
}
