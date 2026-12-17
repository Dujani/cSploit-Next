package org.csploit.android.core;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;

import androidx.core.content.ContextCompat;

import org.csploit.android.BuildConfig;

import java.util.Iterator;

/**
 * Broadcasts internos de la app.
 *
 * Los receivers dinamicos internos se registran con RECEIVER_NOT_EXPORTED
 * y exigiendo un permiso signature
 * propio (declarado en el manifiesto): solo esta app (misma firma) puede
 * enviarles broadcasts. Los broadcasts protegidos del sistema
 * (android.*: CONNECTIVITY, SCAN_RESULTS, SUPPLICANT, ...) solo los puede
 * enviar el sistema, asi que esos se registran sin permiso; exigirlo
 * impediria recibirlos porque el sistema no posee nuestro permiso.
 */
public final class InternalBroadcasts {

  public static final String PERMISSION =
      BuildConfig.APPLICATION_ID + ".permission.INTERNAL";

  private InternalBroadcasts() {
  }

  /** true si la accion no es una accion protegida del sistema (android.*). */
  public static boolean isInternalAction(String action) {
    return action != null && !action.startsWith("android.");
  }

  /** true si todas las acciones del filtro son internas (y hay al menos una). */
  public static boolean isInternalFilter(IntentFilter filter) {
    if (filter == null)
      return false;
    Iterator<String> actions = filter.actionsIterator();
    boolean any = false;
    while (actions.hasNext()) {
      any = true;
      if (!isInternalAction(actions.next()))
        return false;
    }
    return any;
  }

  /**
   * Registra el receiver: con permiso signature si todas las acciones son
   * internas, sin permiso para broadcasts protegidos del sistema.
   */
  public static Intent register(Context context, BroadcastReceiver receiver, IntentFilter filter) {
    if (isInternalFilter(filter))
      return ContextCompat.registerReceiver(context, receiver, filter, PERMISSION, null,
          ContextCompat.RECEIVER_NOT_EXPORTED);
    // Broadcasts protegidos del sistema: solo el sistema puede enviarlos.
    return ContextCompat.registerReceiver(context, receiver, filter,
        ContextCompat.RECEIVER_EXPORTED);
  }

  /**
   * Envia un broadcast interno: restringido a nuestro paquete y solo
   * entregable a receivers que posean el permiso signature propio.
   */
  public static void send(Context context, Intent intent) {
    if (context == null || intent == null)
      return;
    intent.setPackage(context.getPackageName());
    context.sendBroadcast(intent, PERMISSION);
  }

  public static void send(Context context, String action) {
    send(context, new Intent(action));
  }
}
