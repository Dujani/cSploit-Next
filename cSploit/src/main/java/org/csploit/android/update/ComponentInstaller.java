package org.csploit.android.update;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;

/**
 * Instalación de componentes versionados sin recompilar el APK:
 * cada versión vive en {@code <root>/<id>/<versión>} y un
 * puntero {@code <root>/<id>/current} (archivo con la versión)
 * se intercambia atómicamente escribiendo un temporal y
 * renombrando. La versión anterior se conserva: si el arranque
 * o el handshake fallan, {@link #rollback} restaura el puntero.
 *
 * <p>Solo java.io: testeable en JVM.</p>
 */
public final class ComponentInstaller {

  /** Comprobación de salud tras activar (arranque/handshake). */
  public interface HealthCheck {
    boolean check(String componentId, String version, File dir);
  }

  private final File root;

  public ComponentInstaller(File root) {
    this.root = root;
  }

  public File componentDir(String id) {
    return new File(root, id);
  }

  public File versionDir(String id, String version) {
    return new File(componentDir(id), version);
  }

  /** Versión activa según el puntero, o null si no hay ninguna. */
  public String currentVersion(String id) {
    File pointer = new File(componentDir(id), "current");
    if (!pointer.isFile())
      return null;
    try {
      BufferedReader reader = new BufferedReader(new FileReader(pointer));
      try {
        String line = reader.readLine();
        return line == null ? null : line.trim();
      } finally {
        reader.close();
      }
    } catch (IOException e) {
      return null;
    }
  }

  /** Versión instalada leyendo VERSION del directorio activo. */
  public String installedVersion(String id) {
    String current = currentVersion(id);
    if (current != null)
      return current;
    File versionFile = new File(componentDir(id), "VERSION");
    if (!versionFile.isFile())
      return null;
    try {
      BufferedReader reader =
              new BufferedReader(new FileReader(versionFile));
      try {
        String line = reader.readLine();
        return line == null ? null : line.trim();
      } finally {
        reader.close();
      }
    } catch (IOException e) {
      return null;
    }
  }

  /** SHA-256 hex de un archivo, para verificar la descarga. */
  public static String sha256Hex(File file) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    InputStream in = new FileInputStream(file);
    try {
      byte[] buffer = new byte[8192];
      int read;
      while ((read = in.read(buffer)) != -1)
        digest.update(buffer, 0, read);
    } finally {
      in.close();
    }
    StringBuilder sb = new StringBuilder();
    for (byte b : digest.digest())
      sb.append(String.format("%02x", b & 0xff));
    return sb.toString();
  }

  public static boolean verifySha256(File file, String expectedHex) {
    if (file == null || expectedHex == null)
      return false;
    try {
      return expectedHex.equalsIgnoreCase(sha256Hex(file));
    } catch (Exception e) {
      return false;
    }
  }

  /**
   * Activa una versión ya extraída en {@code stagingDir}:
   * la mueve a {@code <id>/<versión>}, intercambia el puntero
   * atómicamente y ejecuta la comprobación de salud; si falla,
   * rollback automático a la versión anterior.
   *
   * @return true si quedó activa la nueva versión
   */
  public boolean activate(String id, String version, File stagingDir,
                          HealthCheck healthCheck) throws IOException {
    if (!ComponentRegistry.isKnown(id)
            || !VersionCompare.isValid(version)
            || stagingDir == null || !stagingDir.isDirectory())
      return false;
    File dir = componentDir(id);
    if (!dir.isDirectory() && !dir.mkdirs())
      return false;
    File target = versionDir(id, version);
    if (target.exists())
      deleteRecursively(target);
    if (!stagingDir.renameTo(target)) {
      copyRecursively(stagingDir, target);
      deleteRecursively(stagingDir);
    }
    // VERSION dentro de la versión activa para el registro.
    writeText(new File(target, "VERSION"), version + "\n");

    String previous = currentVersion(id);
    writePointerAtomically(id, version);
    if (healthCheck != null
            && !healthCheck.check(id, version, target)) {
      // Rollback: restaurar puntero anterior (o quitarlo).
      if (previous != null)
        writePointerAtomically(id, previous);
      else
        new File(dir, "current").delete();
      return false;
    }
    if (previous != null && !previous.equals(version))
      writeText(new File(dir, "previous"), previous + "\n");
    return true;
  }

  /** Revierte a la versión anterior registrada, si existe. */
  public boolean rollback(String id) throws IOException {
    File previousFile = new File(componentDir(id), "previous");
    if (!previousFile.isFile())
      return false;
    BufferedReader reader =
            new BufferedReader(new FileReader(previousFile));
    String previous;
    try {
      previous = reader.readLine();
    } finally {
      reader.close();
    }
    if (previous == null)
      return false;
    previous = previous.trim();
    if (!versionDir(id, previous).isDirectory())
      return false;
    String current = currentVersion(id);
    writePointerAtomically(id, previous);
    if (current != null)
      writeText(previousFile, current + "\n");
    return true;
  }

  private void writePointerAtomically(String id, String version)
          throws IOException {
    File dir = componentDir(id);
    File tmp = new File(dir, "current.tmp");
    writeText(tmp, version + "\n");
    File pointer = new File(dir, "current");
    if (!tmp.renameTo(pointer)) {
      // renameTo puede fallar si el destino existe en algunos FS.
      pointer.delete();
      if (!tmp.renameTo(pointer))
        throw new IOException("no se pudo intercambiar el puntero de "
                + id);
    }
  }

  private static void writeText(File file, String text)
          throws IOException {
    FileOutputStream out = new FileOutputStream(file);
    try {
      out.write(text.getBytes("UTF-8"));
      out.flush();
    } finally {
      out.close();
    }
  }

  static void deleteRecursively(File file) {
    if (file == null || !file.exists())
      return;
    File[] children = file.listFiles();
    if (children != null)
      for (File child : children)
        deleteRecursively(child);
    file.delete();
  }

  private static void copyRecursively(File from, File to)
          throws IOException {
    if (from.isDirectory()) {
      if (!to.isDirectory() && !to.mkdirs())
        throw new IOException("no se pudo crear " + to);
      File[] children = from.listFiles();
      if (children != null)
        for (File child : children)
          copyRecursively(child, new File(to, child.getName()));
    } else {
      InputStream in = new FileInputStream(from);
      try {
        FileOutputStream out = new FileOutputStream(to);
        try {
          byte[] buffer = new byte[8192];
          int read;
          while ((read = in.read(buffer)) != -1)
            out.write(buffer, 0, read);
        } finally {
          out.close();
        }
      } finally {
        in.close();
      }
    }
  }
}
