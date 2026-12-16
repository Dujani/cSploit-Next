package org.csploit.android.core;

import android.content.Context;
import android.os.Process;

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
 *       {@code android:<secretoHex>} y {@code <core>/daemon.conf} (600)
 *       con {@code allowed_uid=<uid de la app>}, para que el daemon
 *       (root) pueda comprobar SO_PEERCRED contra ese uid además del
 *       secreto. El uid nunca va por argv ni por el entorno.</li>
 *   <li>El secreto se entrega al cliente nativo solo en memoria, vía
 *       {@link Client#Authenticate(String, String)}; nunca se registra
 *       en logs.</li>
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
  private static final String CONFIG_FILENAME = "daemon.conf";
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
   * Escribe {@code <corePath>/users} y {@code <corePath>/daemon.conf}
   * (ambos 600) con el secreto actual y el uid de la app. Debe llamarse
   * tras instalar/actualizar el core y antes de arrancar el daemon, para
   * que una extracción del core nunca deje un {@code users} ajeno o
   * pre-plantado: aquí siempre se sobrescribe con el secreto propio.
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

    String config = "allowed_uid=" + Process.myUid() + "\n"
            + "users_file=" + USERS_FILENAME + "\n";
    PrivateFiles.writePrivateFile(
            new File(coreDir, CONFIG_FILENAME), config.getBytes("UTF-8"));

    return secret;
  }
}
