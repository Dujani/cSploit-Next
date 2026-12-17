package org.csploit.android.core;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;

import androidx.core.content.FileProvider;

import org.csploit.android.BuildConfig;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;

/**
 * Fase 2: utilidades para ficheros sensibles dentro del almacenamiento
 * privado de la app (filesDir/cacheDir, modo 600) y para exportarlos solo
 * cuando el usuario lo pide explícitamente.
 *
 * <p>Android no ofrece una API portable (minSdk 14) para crear un fichero
 * con modo 0600 de forma atómica: {@code File.createNewFile()} usa el
 * umask del proceso y después hay que restringir permisos. Por eso estos
 * ficheros viven siempre dentro de filesDir (directorio privado de la
 * app, 0700 en la práctica), donde otra app sin root no puede ni entrar
 * durante esa ventana; el 600 explícito es defensa en profundidad frente
 * a procesos del mismo uid y a copias del árbol de datos.</p>
 */
public final class PrivateFiles {

  /** Debe coincidir con android:authorities del FileProvider. */
  public static final String FILE_PROVIDER_AUTHORITY =
          BuildConfig.APPLICATION_ID + ".fileprovider";

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final char[] HEX = "0123456789abcdef".toCharArray();

  private PrivateFiles() {
  }

  /** Hex minúscula de {@code numBytes} bytes de SecureRandom. */
  public static String randomHex(int numBytes) {
    byte[] bytes = new byte[numBytes];
    RANDOM.nextBytes(bytes);
    StringBuilder sb = new StringBuilder(numBytes * 2);
    for (byte b : bytes) {
      sb.append(HEX[(b >> 4) & 0xF]);
      sb.append(HEX[b & 0xF]);
    }
    return sb.toString();
  }

  /** true si {@code s} es hex minúscula de exactamente {@code hexLength}. */
  public static boolean isHex(String s, int hexLength) {
    if (s == null || s.length() != hexLength)
      return false;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
        return false;
    }
    return true;
  }

  /** Deja el fichero en 600 (rw solo propietario) en la medida de la API. */
  public static void setOwnerOnly(File file) {
    // Primero quitar todo a grupo/otros, luego dar rw al propietario.
    file.setReadable(false, false);
    file.setWritable(false, false);
    file.setExecutable(false, false);
    file.setReadable(true, true);
    file.setWritable(true, true);
  }

  /** Crea el directorio si falta y lo deja accesible solo al propietario. */
  public static File ensurePrivateDir(File dir) throws IOException {
    if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory())
      throw new IOException("cannot create private directory: " + dir);
    dir.setReadable(false, false);
    dir.setWritable(false, false);
    dir.setExecutable(false, false);
    dir.setReadable(true, true);
    dir.setWritable(true, true);
    dir.setExecutable(true, true);
    return dir;
  }

  /**
   * Escribe {@code content} en {@code file} con modo 600, vía fichero
   * temporal aleatorio en el mismo directorio + rename, para que un
   * lector (p. ej. el daemon root) nunca vea un fichero a medias y para
   * no seguir un symlink preexistente en el destino.
   */
  public static void writePrivateFile(File file, byte[] content) throws IOException {
    File parent = file.getParentFile();
    if (parent != null)
      ensurePrivateDir(parent);

    File tmp = new File(parent, ".tmp-" + randomHex(8));
    FileOutputStream out = null;
    boolean done = false;
    try {
      if (!tmp.createNewFile())
        throw new IOException("cannot create temporary private file");
      setOwnerOnly(tmp);
      out = new FileOutputStream(tmp);
      out.write(content);
      out.flush();
      out.getFD().sync();
      out.close();
      out = null;
      setOwnerOnly(tmp);

      // renameTo() sobre un destino existente no es fiable en todos los
      // sistemas de ficheros de Android; borrar antes (delete() sobre un
      // symlink borra el enlace, no el destino).
      if (file.exists() || isSymbolicLink(file)) {
        if (!file.delete())
          throw new IOException("cannot replace private file: " + file.getName());
      }
      if (!tmp.renameTo(file))
        throw new IOException("cannot move private file into place: " + file.getName());
      setOwnerOnly(file);
      done = true;
    } finally {
      if (out != null) {
        try {
          out.close();
        } catch (IOException ignored) {
        }
      }
      if (!done && tmp.exists())
        tmp.delete();
    }
  }

  /** Lee un fichero privado pequeño y devuelve su contenido sin espacios. */
  public static String readTrimmed(File file, int maxBytes) throws IOException {
    InputStream in = null;
    try {
      in = new FileInputStream(file);
      byte[] buffer = new byte[maxBytes + 1];
      int total = 0;
      int read;
      while (total < buffer.length
              && (read = in.read(buffer, total, buffer.length - total)) != -1) {
        total += read;
      }
      if (total > maxBytes)
        throw new IOException("private file too large: " + file.getName());
      return new String(buffer, 0, total, "UTF-8").trim();
    } finally {
      if (in != null) {
        try {
          in.close();
        } catch (IOException ignored) {
        }
      }
    }
  }

  /** true si el último componente de la ruta es un enlace simbólico. */
  public static boolean isSymbolicLink(File file) throws IOException {
    File absolute = file.getAbsoluteFile();
    File parent = absolute.getParentFile();
    if (parent == null)
      return false;
    File expected = new File(parent.getCanonicalFile(), absolute.getName());
    return !absolute.getCanonicalPath().equals(expected.getPath());
  }

  /**
   * Fase 2 (exportación explícita): copia un fichero privado al
   * directorio que el usuario haya elegido (p. ej. su carpeta de
   * guardado), sin sobrescribir nunca un fichero existente y sin seguir
   * symlinks en el destino. Es la única vía prevista para sacar datos
   * sensibles (pcap, contraseñas olfateadas, sesiones) del almacenamiento
   * privado; nada se exporta automáticamente.
   *
   * @return el fichero creado en {@code destDir}
   */
  public static File exportCopy(File src, File destDir) throws IOException {
    if (src == null || !src.isFile())
      throw new IOException("nothing to export");
    if (destDir == null)
      throw new IOException("no export directory chosen");
    if (!destDir.isDirectory() && !destDir.mkdirs() && !destDir.isDirectory())
      throw new IOException("cannot create export directory: " + destDir);

    String name = src.getName().replaceAll("[^A-Za-z0-9._-]", "_");
    if (name.length() == 0 || name.startsWith("."))
      name = "csploit-export-" + name;

    File dest = new File(destDir, name);
    int suffix = 1;
    while (dest.exists() || isSymbolicLink(dest)) {
      dest = new File(destDir, name + "." + suffix);
      suffix++;
    }

    InputStream in = null;
    OutputStream out = null;
    boolean done = false;
    try {
      in = new FileInputStream(src);
      out = new FileOutputStream(dest);
      byte[] buffer = new byte[8192];
      int read;
      while ((read = in.read(buffer)) != -1)
        out.write(buffer, 0, read);
      out.flush();
      done = true;
    } finally {
      if (in != null) {
        try {
          in.close();
        } catch (IOException ignored) {
        }
      }
      if (out != null) {
        try {
          out.close();
        } catch (IOException ignored) {
        }
      }
      if (!done && dest.exists())
        dest.delete();
    }
    return dest;
  }

  /**
   * Intent de compartir un fichero privado mediante FileProvider, con
   * permiso de lectura temporal solo para la app que el usuario elija.
   * Para usar desde la UI cuando el usuario pida exportar/compartir.
   */
  public static Intent buildShareIntent(Context context, File file, String mimeType) {
    Uri uri = FileProvider.getUriForFile(context, FILE_PROVIDER_AUTHORITY, file);
    Intent intent = new Intent(Intent.ACTION_SEND);
    intent.setType(mimeType != null ? mimeType : "application/octet-stream");
    intent.putExtra(Intent.EXTRA_STREAM, uri);
    intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
    return intent;
  }
}
