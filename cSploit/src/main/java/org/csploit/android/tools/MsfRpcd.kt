package org.csploit.android.tools

import org.csploit.android.core.Child
import org.csploit.android.core.ChildManager
import org.csploit.android.core.System
import org.csploit.android.events.Event
import org.csploit.android.events.Ready

/**
 * MetaSploit RPC Daemon
 */
open class MsfRpcd : Msf() {

    abstract class MsfRpcdReceiver : Child.EventReceiver() {
        override fun onEvent(e: Event?) {
            if (e is Ready)
                onReady()
        }

        abstract fun onReady()
    }

    init {
        mHandler = "msfrpcd"
    }

    /**
     * Start an MsfRpcd bound to loopback only.
     *
     * <p>Fase 2: la contraseña nunca va en argv (visible en /proc y en
     * cualquier log del comando) ni en el entorno. Solo viaja la ruta de
     * un fichero 600 en filesDir con la contraseña aleatoria por
     * instalación (ver MsfCredentials).</p>
     *
     * <p>Contrato con el handler {@code msfrpcd} del core (frente
     * nativo/scripts), único formato que emite Java:
     * {@code --password-file '<ruta>' -U '<user>' -p '<port>'
     * -a 127.0.0.1 -n [-S] -t Msg -f}. El handler/wrapper debe aceptar
     * {@code --password-file <ruta>}, leer la contraseña de ese fichero
     * (una línea hex de 64 caracteres, sin registrarla en logs),
     * consumir ese argumento y arrancar el msfrpcd real con el resto
     * sin exponerla en argv del proceso final si es posible (p. ej.
     * cargando el framework en el propio proceso Ruby); si el wrapper
     * termina ejecutando {@code msfrpcd -P ...}, la contraseña quedará
     * visible en el argv de ese proceso para root y para el mismo uid:
     * riesgo residual a cerrar en el frente del core. Ojo: el
     * {@code msfrpcd} de Metasploit no conoce {@code --password-file};
     * hasta que el frente nativo/scripts ponga el wrapper que lo
     * consume (hoy el handler declara argv0="msfrpcd" a secas), el
     * arranque local fallará cerrado en vez de filtrar la contraseña
     * con {@code -P}. El bind debe seguir siendo 127.0.0.1 y SSL debe
     * quedar activado (sin {@code -S}); Java siempre pasa ssl=true.</p>
     *
     * @param passwordFile ruta del fichero 600 con la contraseña
     * @param receiver     notified when the daemon is ready
     */
    @Throws(ChildManager.ChildNotStartedException::class)
    open fun async(
        user: String?,
        passwordFile: String?,
        port: Int,
        ssl: Boolean,
        receiver: MsfRpcdReceiver?
    ): Child {
        if (user == null || !user.matches("[A-Za-z0-9._-]{1,64}".toRegex()))
            throw IllegalArgumentException("invalid msfrpcd user")
        if (passwordFile == null || !passwordFile.startsWith("/")
            || passwordFile.contains("'") || passwordFile.contains(" ")
            || passwordFile.contains("\n") || passwordFile.contains("\r")
        )
            throw IllegalArgumentException("invalid msfrpcd password file path")
        if (port <= 0 || port > 65535)
            throw IllegalArgumentException("invalid msfrpcd port")
        return async(
            String.format(
                "--password-file '%s' -U '%s' -p '%d' -a 127.0.0.1 -n %s -t Msg -f",
                passwordFile, user, port, if (ssl) "" else "-S"
            ),
            receiver
        )
    }

    /*public static boolean isLocal() {
      return System.getSettings().getString("MSF_RPC_HOST", "127.0.0.1").equals("127.0.0.1");
    }*/

    companion object {
        @JvmStatic
        fun isInstalled(): Boolean {
            return System.getLocalMsfVersion() != null
        }
    }
}
