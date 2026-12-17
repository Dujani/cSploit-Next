package org.csploit.android.gui;

import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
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
import org.csploit.android.services.LanSweepScanner;
import org.csploit.android.services.Services;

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
        final View center = root.findViewById(R.id.navScanCenter);
        if (center != null) {
            center.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    AppLog.button("Barra inferior: escaneo central");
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
                    // Sin fingir: la animación solo arranca si el
                    // escaneo real ya está confirmado en curso
                    // (barrido LAN o radar); si aún está
                    // «iniciando», el vigilante de abajo la
                    // arranca al confirmarse y la para al
                    // terminar o cancelarse.
                    syncCenterAnimation(center);
                }
            });
            // Estado real al entrar en cualquier pantalla y
            // vigilante mientras la barra se ve: barrido girando
            // + pulso solo escaneando; parado al terminar,
            // cancelar o fallar, también si acaba en otra
            // pantalla.
            syncCenterAnimation(center);
            center.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (!center.isAttachedToWindow())
                        return;
                    syncCenterAnimation(center);
                    center.postDelayed(this, 500L);
                }
            }, 500L);
        }
    }

    /** Escaneo real confirmado: radar del core o barrido LAN. */
    public static boolean isScanningReal() {
        try {
            return Services.getNetworkRadar()
                    .isUserScanConfirmed()
                    || LanSweepScanner.isRunning();
        } catch (Throwable t) {
            return LanSweepScanner.isRunning();
        }
    }

    /** Sincroniza la animación con el estado real. */
    public static void syncCenterAnimation(View center) {
        setCenterAnimation(center, isScanningReal());
    }

    /** Gira el barrido y pulsa el botón solo escaneando. */
    public static void setCenterAnimation(View center,
                                          boolean scanning) {
        if (!(center instanceof ImageView))
            return;
        Drawable drawable = ((ImageView) center).getDrawable();
        if (drawable instanceof Animatable) {
            Animatable animatable = (Animatable) drawable;
            if (scanning && !animatable.isRunning())
                animatable.start();
            else if (!scanning && animatable.isRunning())
                animatable.stop();
        }
        Object tag = center.getTag();
        ObjectAnimator pulse = tag instanceof ObjectAnimator
                ? (ObjectAnimator) tag : null;
        if (scanning && pulse == null) {
            pulse = ObjectAnimator.ofFloat(center, "scaleX",
                    1f, 1.07f);
            // scaleY acompaña con el mismo ritmo mediante
            // actualización del mismo animador.
            final View target = center;
            pulse.addUpdateListener(
                    new ValueAnimator.AnimatorUpdateListener() {
                        @Override
                        public void onAnimationUpdate(
                                ValueAnimator animation) {
                            target.setScaleY(target.getScaleX());
                        }
                    });
            pulse.setDuration(650L);
            pulse.setRepeatCount(ValueAnimator.INFINITE);
            pulse.setRepeatMode(ValueAnimator.REVERSE);
            center.setTag(pulse);
            pulse.start();
        } else if (!scanning && pulse != null) {
            pulse.cancel();
            center.setTag(null);
            center.setScaleX(1f);
            center.setScaleY(1f);
        }
        center.setContentDescription(center.getContext()
                .getString(scanning
                        ? R.string.ui_scanning
                        : R.string.ui_scan));
    }

    private static void tint(View item, int colorRes) {
        if (!(item instanceof android.view.ViewGroup))
            return;
        android.view.ViewGroup group = (android.view.ViewGroup) item;
        int color = ContextCompat.getColor(item.getContext(), colorRes);
        for (int i = 0; i < group.getChildCount(); i++) {
            View child = group.getChildAt(i);
            if (child instanceof ImageView)
                ((ImageView) child).setColorFilter(color);
            else if (child instanceof TextView)
                ((TextView) child).setTextColor(color);
        }
    }
}
