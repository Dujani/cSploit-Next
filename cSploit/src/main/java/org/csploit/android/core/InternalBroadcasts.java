package org.csploit.android.core;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;

import java.util.Iterator;

/**
 * Broadcasts internos de la app.
 *
 * Con compileSdk/targetSdk 28 no existe RECEIVER_NOT_EXPORTED, asi que los
 * receivers dinamicos internos se registran exigiendo un permiso signature
 * propio (declarado en el manifiesto): solo esta app (misma firma) puede
 * enviarles broadcasts. Los broadcasts protegidos del sistema
 * (android.*: CONNECTIVITY, SCAN_RESULTS, SUPPLICANT, ...) solo los puede
 * enviar el sistema, asi que esos se registran sin permiso; exigirlo
 * impediria recibirlos porque el sistema no posee nuestro permiso.
 */
public final class InternalBroadcasts {

  public static final String PERMISSION = "org.csploit.android.permission.INTERNAL";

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
      return context.registerReceiver(receiver, filter, PERMISSION, null);
    return context.registerReceiver(receiver, filter);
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
