package org.csploit.android.core;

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
 */
public class Client {

  static {
    java.lang.System.loadLibrary("cSploitCommon");
    java.lang.System.loadLibrary("cSploitClient");
  }

  /**
   * Autentica contra el daemon con el secreto por instalación.
   *
   * @param user      usuario del daemon ({@link DaemonSecret#DAEMON_USER})
   * @param secretHex 64 caracteres hex minúscula (32 bytes)
   * @return true si el daemon aceptó la autenticación
   */
  native static boolean Login(String user, String secretHex);

  native static boolean isAuthenticated();

  native static boolean LoadHandlers();

  native static String[] getHandlers();

  native static int StartCommand(String handler, String cmd, String[] env);

  native static boolean Connect(String path);

  native static boolean isConnected();

  native static void Disconnect();

  native static void Shutdown();

  native static void Kill(int id, int signal);

  native static boolean SendTo(int id, byte[] array);

  public native static boolean hadCrashed();
}
