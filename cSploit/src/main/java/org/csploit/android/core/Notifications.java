package org.csploit.android.core;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;

import androidx.core.content.ContextCompat;

/** Publica notificaciones solo con POST_NOTIFICATIONS concedido (Android 13+). */
public final class Notifications {
    private Notifications() {}

    public static void post(Context context, NotificationManager manager, int id, Notification notification) {
        if (context == null || manager == null || notification == null) return;
        if (Build.VERSION.SDK_INT >= 33
                && ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        try { manager.notify(id, notification); } catch (Throwable ignored) {}
    }
}
