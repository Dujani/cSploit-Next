package org.csploit.android.core;

/**
 * the cSploitd client
 *
 * <p>Fase 2 - contrato JNI de autenticación (frente nativo/daemon):</p>
 *
 * <pre>
 *   native static boolean Authenticate(String user, String secretHex);
 *   // JNI: Java_org_csploit_android_core_Client_Authenticate
 *   //      (JNIEnv*, jclass, jstring user, jstring secretHex) -&gt; jboolean
 * </pre>
 *
 * <p>{@code secretHex} es el secreto por instalación de
 * {@link DaemonSecret}: 32 bytes de SecureRandom en hex minúscula
 * (64 caracteres), sin hash previo ni credencial fija. El lado nativo
 * debe enviarlo al daemon por el socket Unix ya conectado
 * ({@link #Connect(String)}) y el daemon debe compararlo en tiempo
 * constante contra {@code <core>/users} (línea
 * {@code android:<secretoHex>}, fichero 600 escrito por Java al
 * instalar el core y antes de cada arranque), además de comprobar
 * SO_PEERCRED contra {@code allowed_uid} de {@code <core>/daemon.conf}
 * (600). El secreto no debe registrarse en logs en ningún lado.</p>
 *
 * <p>La antigua firma {@code Login(String, String)} con hash fijo se ha
 * retirado: un binario nativo antiguo ya no autentica contra un daemon
 * nuevo y viceversa, a proposito.</p>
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
  native static boolean Authenticate(String user, String secretHex);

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
