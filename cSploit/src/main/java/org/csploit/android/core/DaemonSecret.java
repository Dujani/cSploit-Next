package org.csploit.android.core;

import android.content.Context;

import java.io.File;
import java.io.IOException;

/**
 * Fase 2: secreto del daemon (cSploitd) único por instalación.
 *
 * <p>Sustituye la credencial fija que antes viajaba en el código Java
 * (usuario "android" con hash constante, igual en todas las
 * instalaciones y legible en el APK). Ahora:</p>
 *
 * <ul>
 *   <li>Se generan 32 bytes con SecureRandom, codificados en hex
 *       (64 caracteres), la primera vez que se necesitan.</li>
 *   <li>El secreto se guarda en {@code filesDir/daemon-secret} (600,
 *       dentro del directorio privado de la app) y persiste entre
 *       arranques; solo cambia si se borran los datos de la app o se
 *       desinstala.</li>
 *   <li>Al instalar el core y en cada arranque del daemon se escribe
 *       {@code <core>/users} (600) con una línea
 *       {@code android:<secretoHex>}. El uid de la app ya no va en
 *       ningún fichero de configuración (fuera {@code daemon.conf}):
 *       Java lo pasa al arrancar con
 *       {@code start_daemon.sh --app-uid=<Process.myUid()>} y el
 *       daemon (root) comprueba SO_PEERCRED contra ese uid además del
 *       secreto; el uid no es secreto, así que argv es un canal seguro
 *       y no puede quedar obsoleto como un fichero.</li>
 *   <li>El secreto se entrega al cliente nativo solo en memoria, vía
 *       {@link Client#Login(String, String)}; nunca se registra
 *       en logs ni cruza el socket (challenge-response HMAC).</li>
 * </ul>
 *
 * <p>Formato de {@code users}: una línea por usuario,
 * {@code <usuario>:<secretoHex>\n}. El daemon debe comparar el secreto
 * recibido en tiempo constante y rechazar cualquier otro usuario. Ver
 * el contrato JNI en {@link Client}.</p>
 */
public final class DaemonSecret {

  public static final String DAEMON_USER = "android";

  private static final String SECRET_FILENAME = "daemon-secret";
  private static final String USERS_FILENAME = "users";
  private static final int SECRET_BYTES = 32;
  private static final int SECRET_HEX_LENGTH = SECRET_BYTES * 2;

  private DaemonSecret() {
  }

  private static File secretFile(Context context) {
    return new File(context.getFilesDir(), SECRET_FILENAME);
  }

  /**
   * Devuelve el secreto de esta instalación, generándolo y guardándolo
   * (600) si aún no existe o si el guardado no tiene el formato válido.
   */
  public static synchronized String getOrCreate(Context context) throws IOException {
    File file = secretFile(context);
    if (file.isFile() && !PrivateFiles.isSymbolicLink(file)) {
      try {
        String existing = PrivateFiles.readTrimmed(file, 256);
        if (PrivateFiles.isHex(existing, SECRET_HEX_LENGTH)) {
          PrivateFiles.setOwnerOnly(file);
          return existing;
        }
      } catch (IOException ignored) {
        // Fichero ilegible o corrupto: se regenera abajo. El daemon
        // recibirá el nuevo secreto en el próximo arranque vía users.
      }
    }
    String secret = PrivateFiles.randomHex(SECRET_BYTES);
    PrivateFiles.writePrivateFile(file, (secret + "\n").getBytes("UTF-8"));
    return secret;
  }

  /**
   * Escribe {@code <corePath>/users} (600) con el secreto actual.
   * Debe llamarse tras instalar/actualizar el core y antes de arrancar
   * el daemon, para que una extracción del core nunca deje un
   * {@code users} ajeno o pre-plantado: aquí siempre se sobrescribe
   * con el secreto propio. También borra un {@code daemon.conf}
   * residual de versiones anteriores: el uid ya viaja en
   * {@code start_daemon.sh --app-uid=<Process.myUid()>} y ningún
   * componente debe volver a depender de ese fichero.
   *
   * @return el secreto vigente (solo para entregarlo al JNI en memoria)
   */
  public static synchronized String installIntoCore(Context context, String corePath)
          throws IOException {
    String secret = getOrCreate(context);
    File coreDir = new File(corePath);
    PrivateFiles.ensurePrivateDir(coreDir);

    String users = DAEMON_USER + ":" + secret + "\n";
    PrivateFiles.writePrivateFile(
            new File(coreDir, USERS_FILENAME), users.getBytes("UTF-8"));

    File staleConfig = new File(coreDir, "daemon.conf");
    if (staleConfig.exists() && !PrivateFiles.isSymbolicLink(staleConfig))
      staleConfig.delete();

    return secret;
  }
}
