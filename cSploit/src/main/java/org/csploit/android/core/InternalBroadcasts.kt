package org.csploit.android.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import org.csploit.android.BuildConfig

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
object InternalBroadcasts {

    @JvmField
    val PERMISSION: String = BuildConfig.APPLICATION_ID + ".permission.INTERNAL"

    /** true si la accion no es una accion protegida del sistema (android.*). */
    @JvmStatic
    fun isInternalAction(action: String?): Boolean {
        return action != null && !action.startsWith("android.")
    }

    /** true si todas las acciones del filtro son internas (y hay al menos una). */
    @JvmStatic
    fun isInternalFilter(filter: IntentFilter?): Boolean {
        if (filter == null)
            return false
        val actions = filter.actionsIterator()
        var any = false
        while (actions.hasNext()) {
            any = true
            if (!isInternalAction(actions.next()))
                return false
        }
        return any
    }

    /**
     * Registra el receiver: con permiso signature si todas las acciones son
     * internas, sin permiso para broadcasts protegidos del sistema.
     */
    @JvmStatic
    fun register(context: Context?, receiver: BroadcastReceiver?, filter: IntentFilter?): Intent? {
        if (isInternalFilter(filter))
            return ContextCompat.registerReceiver(
                context!!, receiver!!, filter!!, PERMISSION, null,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
        // Broadcasts protegidos del sistema: solo el sistema puede enviarlos.
        return ContextCompat.registerReceiver(
            context!!, receiver!!, filter!!,
            ContextCompat.RECEIVER_EXPORTED
        )
    }

    /**
     * Envia un broadcast interno: restringido a nuestro paquete y solo
     * entregable a receivers que posean el permiso signature propio.
     */
    @JvmStatic
    fun send(context: Context?, intent: Intent?) {
        if (context == null || intent == null)
            return
        intent.setPackage(context.packageName)
        context.sendBroadcast(intent, PERMISSION)
    }

    @JvmStatic
    fun send(context: Context?, action: String?) {
        send(context, Intent(action))
    }
}
