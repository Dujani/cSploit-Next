package org.csploit.android.core;

import android.content.Context;

import java.io.File;
import java.io.IOException;

/**
 * Fase 2: contraseña del msfrpcd local única por instalación.
 *
 * <p>Sustituye el par fijo msf/msf que venía en preferencias. La
 * contraseña local son 32 bytes de SecureRandom en hex, guardados en
 * {@code filesDir/msf-rpc-password} (600). Nunca va en argv (visible en
 * /proc y en los logs de comandos), ni en logs, ni en
 * SharedPreferences: al proceso msfrpcd se le pasa solo la ruta del
 * fichero ({@code --password-file}, ver contrato en
 * {@code org.csploit.android.tools.MsfRpcd}) y a RPCClient se le entrega
 * en memoria para el login.</p>
 *
 * <p>Para un msfrpcd remoto configurado por el usuario, su contraseña
 * se migra de SharedPreferences a {@code filesDir/msf-rpc-remote-password}
 * (600) la primera vez que se usa y se borra de las preferencias.</p>
 */
public final class MsfCredentials {

  private static final String LOCAL_PASSWORD_FILENAME = "msf-rpc-password";
  private static final String REMOTE_PASSWORD_FILENAME = "msf-rpc-remote-password";
  private static final int PASSWORD_BYTES = 32;
  private static final int PASSWORD_HEX_LENGTH = PASSWORD_BYTES * 2;

  private MsfCredentials() {
  }

  public static File localPasswordFile(Context context) {
    return new File(context.getFilesDir(), LOCAL_PASSWORD_FILENAME);
  }

  /** Contraseña local vigente, generándola (600) si aún no existe. */
  public static synchronized String getOrCreateLocalPassword(Context context)
          throws IOException {
    File file = localPasswordFile(context);
    if (file.isFile() && !PrivateFiles.isSymbolicLink(file)) {
      try {
        String existing = PrivateFiles.readTrimmed(file, 256);
        if (PrivateFiles.isHex(existing, PASSWORD_HEX_LENGTH)) {
          PrivateFiles.setOwnerOnly(file);
          return existing;
        }
      } catch (IOException ignored) {
        // Ilegible/corrupta: se regenera; el próximo arranque de
        // msfrpcd leerá la nueva del mismo fichero.
      }
    }
    String password = PrivateFiles.randomHex(PASSWORD_BYTES);
    PrivateFiles.writePrivateFile(file, (password + "\n").getBytes("UTF-8"));
    return password;
  }

  /** Guarda la contraseña remota del usuario en fichero 600. */
  public static synchronized void storeRemotePassword(Context context, String password)
          throws IOException {
    PrivateFiles.writePrivateFile(
            new File(context.getFilesDir(), REMOTE_PASSWORD_FILENAME),
            (password + "\n").getBytes("UTF-8"));
  }

  /** Contraseña remota guardada, o null si no hay ninguna. */
  public static synchronized String getRemotePassword(Context context) {
    File file = new File(context.getFilesDir(), REMOTE_PASSWORD_FILENAME);
    if (!file.isFile())
      return null;
    try {
      if (PrivateFiles.isSymbolicLink(file))
        return null;
      String password = PrivateFiles.readTrimmed(file, 1024);
      return password.length() > 0 ? password : null;
    } catch (IOException e) {
      return null;
    }
  }
}
