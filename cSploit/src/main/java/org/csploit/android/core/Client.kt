package org.csploit.android.core

/**
 * the cSploitd client
 *
 * <p>Fase 2 - contrato JNI de autenticación (frente nativo/daemon):</p>
 *
 * <pre>
 *   native static boolean Login(String user, String secretHex);
 *   // JNI registrado con RegisterNatives como "Login"
 *   //      (Ljava/lang/String;Ljava/lang/String;)Z en cSploitClient
 * </pre>
 *
 * <p>{@code secretHex} es el secreto por instalación de
 * {@link DaemonSecret}: 32 bytes de SecureRandom en hex minúscula
 * (64 caracteres), sin hash previo ni credencial fija. El secreto
 * nunca cruza el socket: el cliente nativo responde al desafío del
 * daemon (nonce aleatorio de 32 bytes, un solo uso) con
 * HMAC-SHA256(secreto, "cSploitd-auth-v2" || 0 || user || 0 || nonce)
 * y el daemon lo verifica contra {@code <core>/users} (línea
 * {@code android:<secretoHex>}, fichero 600 escrito por Java al
 * instalar el core y antes de cada arranque). Además el daemon
 * comprueba SO_PEERCRED contra el uid pasado al arrancar con
 * {@code start_daemon.sh --app-uid=<Process.myUid()>}; ya no existe
 * {@code daemon.conf}. El secreto no debe registrarse en logs en
 * ningún lado.</p>
 *
 * <p>Se mantiene el nombre JNI histórico {@code Login} (es el que
 * registra el frente nativo), pero con semántica nueva: el segundo
 * argumento ya no es el hash fijo antiguo sino el secreto por
 * instalación, y un binario nativo antiguo ya no autentica contra un
 * daemon nuevo y viceversa, a proposito.</p>
 *
 * Nota de conversión: los métodos nativos eran package-private en Java;
 * en Kotlin pasan a públicos (@JvmStatic external en el companion, para
 * que sigan siendo `static native` en la clase Client y el registro JNI
 * no cambie). `internal` manglaría el nombre en bytecode y rompería a
 * los llamantes Java del mismo paquete.
 */
open class Client {

    companion object {
        init {
            java.lang.System.loadLibrary("cSploitCommon")
            java.lang.System.loadLibrary("cSploitClient")
        }

        /**
         * Autentica contra el daemon con el secreto por instalación.
         *
         * @param user      usuario del daemon ({@link DaemonSecret#DAEMON_USER})
         * @param secretHex 64 caracteres hex minúscula (32 bytes)
         * @return true si el daemon aceptó la autenticación
         */
        @JvmStatic
        external fun Login(user: String?, secretHex: String?): Boolean

        @JvmStatic
        external fun isAuthenticated(): Boolean

        @JvmStatic
        external fun LoadHandlers(): Boolean

        @JvmStatic
        external fun getHandlers(): Array<String>?

        @JvmStatic
        external fun StartCommand(handler: String?, cmd: String?, env: Array<String>?): Int

        @JvmStatic
        external fun Connect(path: String?): Boolean

        @JvmStatic
        external fun isConnected(): Boolean

        @JvmStatic
        external fun Disconnect()

        @JvmStatic
        external fun Shutdown()

        @JvmStatic
        external fun Kill(id: Int, signal: Int)

        @JvmStatic
        external fun SendTo(id: Int, array: ByteArray?): Boolean

        @JvmStatic
        external fun hadCrashed(): Boolean
    }
}
