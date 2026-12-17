package org.csploit.android.update;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Instalación real del núcleo completo (core-2.0.1.tar.xz,
 * 43.739 entradas, 863 MB descomprimidos, medido sobre el asset
 * firmado de core-v2.0.1).
 *
 * <p>Antes el paquete se extraía directamente sobre
 * {@code filesDir} en uso: {@code extract()} llamaba a
 * {@code wipe()} (rm -rf de todo filesDir vía daemon, o borrado
 * recursivo parcial en Java) y luego truncaba cada archivo en
 * sitio. Con el daemon apagado el rm por raw fallaba y el
 * borrado quedaba a medias; al sobrescribir archivos creados
 * por root (logs, datos de herramientas) o binarios en uso, la
 * extracción moría a mitad con permiso denegado/texto ocupado.
 * Como {@code ./VERSION} es la penúltima entrada del tar
 * (43.738 de 43.739), cualquier fallo anterior dejaba la
 * versión vieja: se descargaba pero no se actualizaba.</p>
 *
 * <p>Ahora: extracción a staging
 * ({@code components/core/.staging-<versión>}), validación del
 * staging (cSploitd, handlers/, tools/ y su VERSION igual a la
 * versión pedida) y overlay archivo a archivo sobre filesDir
 * con temporal + rename en el mismo directorio. Renombrar
 * sustituye también archivos de root o en ejecución (el proceso
 * viejo conserva su inode) sin truncarlos, y no se borra el
 * estado de la app (components/, updates/, secretos, datos).
 * Los archivos del núcleo anterior que ya no vienen se retiran
 * según el manifiesto de la instalación anterior
 * ({@code components/core/installed-files.txt}). VERSION se
 * escribe al final, atómicamente, y se relee para verificarla:
 * si algo falla antes, VERSION sigue en la versión anterior y
 * el error dice qué archivo y por qué; reintentar completa la
 * instalación porque el overlay es idempotente.</p>
 *
 * <p>Solo java.io más {@code android.system.Os} para symlinks
 * (con fallback a copia en JVM): testeable en JVM.</p>
 */
public final class CoreInstaller {

  /** Resultado de una instalación verificada. */
  public static final class Result {
    public final int applied;
    public final int removedStale;
    public final String version;

    Result(int applied, int removedStale, String version) {
      this.applied = applied;
      this.removedStale = removedStale;
      this.version = version;
    }
  }

  private CoreInstaller() {
  }

  static File installedFilesManifest(File filesDir) {
    return new File(filesDir,
            "components/core/installed-files.txt");
  }

  /** true si la ruta relativa es estado de la app, no del core. */
  static boolean isReserved(String rel) {
    return rel.equals("components")
            || rel.startsWith("components/")
            || rel.equals("updates")
            || rel.startsWith("updates/")
            || rel.startsWith(".csploit-component-");
  }

  /**
   * Aplica el staging del núcleo sobre filesDir y deja VERSION
   * verificada. Lanza IOException con la causa concreta (qué
   * archivo, cuántos iban aplicados y que VERSION no cambió).
   */
  public static Result install(File filesDir, File stagingDir,
                               String version) throws IOException {
    if (filesDir == null || stagingDir == null
            || !stagingDir.isDirectory() || version == null)
      throw new IOException("staging del núcleo no disponible");
    String stagedVersion = readFirstLine(
            new File(stagingDir, "VERSION"));
    if (!version.equals(stagedVersion))
      throw new IOException("el paquete del núcleo declara VERSION="
              + stagedVersion + " y se esperaba " + version
              + "; no se instala");
    if (!new File(stagingDir, "cSploitd").isFile()
            || !new File(stagingDir, "handlers").isDirectory()
            || !new File(stagingDir, "tools").isDirectory())
      throw new IOException("el paquete del núcleo está incompleto"
              + " (faltan cSploitd, handlers/ o tools/);"
              + " no se instala");
    String previousVersion = readFirstLine(
            new File(filesDir, "VERSION"));

    List<String> entries = new ArrayList<String>();
    collect(stagingDir, stagingDir, entries);
    Collections.sort(entries);
    if (entries.isEmpty())
      throw new IOException("el staging del núcleo está vacío");

    int applied = 0;
    try {
      for (String rel : entries) {
        if (rel.equals("VERSION"))
          continue; // al final, tras aplicar todo lo demás
        applyEntry(filesDir, stagingDir, rel);
        applied++;
      }
    } catch (IOException e) {
      throw new IOException("no se pudo aplicar el núcleo "
              + version + ": " + e.getMessage()
              + " (aplicados " + applied + " de "
              + (entries.size() - 1) + " archivos; VERSION sigue"
              + " en " + (previousVersion != null
                      ? previousVersion : "sin instalar")
              + ". Pulsa Reintentar para completar la"
              + " instalación.)");
    }

    int removedStale = removeStale(filesDir,
            new HashSet<String>(entries));
    writeInstalledFilesManifest(filesDir, entries);

    // VERSION al final y verificada releyéndola de disco: el
    // estado «Instalada» sale de este archivo, no de un aviso.
    writeAtomically(new File(filesDir, "VERSION"),
            (version + "\n").getBytes("UTF-8"));
    String installed = readFirstLine(new File(filesDir, "VERSION"));
    if (!version.equals(installed))
      throw new IOException("VERSION quedó en " + installed
              + " tras instalar el núcleo " + version
              + "; no se da por instalado");
    return new Result(applied, removedStale, version);
  }

  /** Rutas relativas de archivos y symlinks del staging. */
  private static void collect(File root, File dir,
                              List<String> entries)
          throws IOException {
    File[] children = dir.listFiles();
    if (children == null)
      throw new IOException("no se puede leer " + dir);
    for (File child : children) {
      String rel = root.toURI().relativize(child.toURI()).getPath();
      if (rel.endsWith("/"))
        rel = rel.substring(0, rel.length() - 1);
      if (isReserved(rel))
        throw new IOException("ruta reservada en el paquete del"
                + " núcleo: " + rel);
      if (isSymlink(child) || child.isFile()) {
        entries.add(rel);
      } else if (child.isDirectory()) {
        collect(root, child, entries);
      }
    }
  }

  private static void applyEntry(File filesDir, File stagingDir,
                                 String rel) throws IOException {
    File source = new File(stagingDir, rel);
    File dest = safeChild(filesDir, rel);
    if (dest == null)
      throw new IOException("ruta fuera de filesDir: " + rel);
    if (isSymlink(source)) {
      applySymlink(source, dest, rel);
      return;
    }
    File parent = dest.getParentFile();
    if (parent != null && !parent.isDirectory()
            && !parent.mkdirs())
      throw new IOException("no se pudo crear el directorio de '"
              + rel + "'");
    if (dest.isDirectory() && !isSymlink(dest))
      throw new IOException("'" + rel
              + "' es un directorio en el núcleo instalado");
    // Temporal + rename: sustituye archivos de root o en uso
    // sin truncarlos en sitio.
    File tmp = new File(parent, dest.getName() + ".tmp-"
            + System.nanoTime());
    try {
      InputStream in = new FileInputStream(source);
      try {
        OutputStream out = new FileOutputStream(tmp);
        try {
          byte[] buffer = new byte[65536];
          int read;
          while ((read = in.read(buffer)) != -1)
            out.write(buffer, 0, read);
        } finally {
          out.close();
        }
      } finally {
        in.close();
      }
      if (source.canExecute())
        tmp.setExecutable(true, false);
      if (!tmp.renameTo(dest)) {
        if ((dest.exists() || isSymlink(dest)) && !dest.delete())
          throw new IOException("no se pudo sustituir '" + rel
                  + "' (¿archivo de root en un directorio sin"
                  + " permiso de escritura?)");
        if (!tmp.renameTo(dest))
          throw new IOException("no se pudo aplicar '" + rel + "'");
      }
    } finally {
      tmp.delete();
    }
    if (source.canExecute())
      dest.setExecutable(true, false);
  }

  private static void applySymlink(File source, File dest,
                                   String rel) throws IOException {
    String target = readLinkTarget(source);
    if (target == null || !linkStaysInside(rel, target))
      throw new IOException("enlace inseguro en el núcleo: '"
              + rel + "' -> '" + target + "'");
    File parent = dest.getParentFile();
    if (parent != null && !parent.isDirectory()
            && !parent.mkdirs())
      throw new IOException("no se pudo crear el directorio de '"
              + rel + "'");
    if (dest.isDirectory() && !isSymlink(dest))
      throw new IOException("enlace '" + rel
              + "' sobre un directorio existente");
    if ((dest.exists() || isSymlink(dest)) && !dest.delete())
      throw new IOException("no se pudo sustituir '" + rel + "'");
    try {
      android.system.Os.symlink(target, dest.getAbsolutePath());
    } catch (Throwable e) {
      // Sin symlinks (JVM): materializar el contenido apuntado.
      File resolved = source.getCanonicalFile();
      if (!resolved.isFile())
        throw new IOException("no se pudo crear el enlace '"
                + rel + "' -> '" + target + "'");
      applyEntryCopy(resolved, dest, rel);
    }
  }

  private static void applyEntryCopy(File source, File dest,
                                     String rel) throws IOException {
    File parent = dest.getParentFile();
    File tmp = new File(parent, dest.getName() + ".tmp-"
            + System.nanoTime());
    try {
      InputStream in = new FileInputStream(source);
      try {
        OutputStream out = new FileOutputStream(tmp);
        try {
          byte[] buffer = new byte[65536];
          int read;
          while ((read = in.read(buffer)) != -1)
            out.write(buffer, 0, read);
        } finally {
          out.close();
        }
      } finally {
        in.close();
      }
      if (!tmp.renameTo(dest))
        throw new IOException("no se pudo aplicar '" + rel + "'");
    } finally {
      tmp.delete();
    }
  }

  /**
   * Retira archivos que traía el núcleo anterior (según su
   * manifiesto) y ya no vienen en el nuevo. Sin manifiesto
   * anterior no se borra nada: no se adivina qué es del core y
   * qué es estado de la app.
   */
  private static int removeStale(File filesDir,
                                 Set<String> current) {
    File manifest = installedFilesManifest(filesDir);
    if (!manifest.isFile())
      return 0;
    int removed = 0;
    for (String rel : readLines(manifest)) {
      if (current.contains(rel) || rel.equals("VERSION")
              || isReserved(rel))
        continue;
      try {
        File dest = safeChild(filesDir, rel);
        if (dest != null && (dest.isFile() || isSymlink(dest))
                && dest.delete()) {
          removed++;
          pruneEmptyParents(filesDir, dest.getParentFile());
        }
      } catch (IOException ignored) {
        // Un resto que no se deja borrar no invalida el núcleo
        // nuevo ya aplicado; queda registrado en el conteo.
      }
    }
    return removed;
  }

  private static void pruneEmptyParents(File filesDir, File dir) {
    while (dir != null && !dir.equals(filesDir)) {
      String[] children = dir.list();
      if (children == null || children.length > 0)
        return;
      if (!dir.delete())
        return;
      dir = dir.getParentFile();
    }
  }

  private static void writeInstalledFilesManifest(File filesDir,
                                                  List<String> entries)
          throws IOException {
    StringBuilder sb = new StringBuilder();
    for (String rel : entries)
      sb.append(rel).append('\n');
    writeAtomically(installedFilesManifest(filesDir),
            sb.toString().getBytes("UTF-8"));
  }

  private static void writeAtomically(File dest, byte[] content)
          throws IOException {
    File parent = dest.getParentFile();
    if (parent != null && !parent.isDirectory()
            && !parent.mkdirs())
      throw new IOException("no se pudo crear " + parent);
    File tmp = new File(parent, dest.getName() + ".tmp-"
            + System.nanoTime());
    try {
      OutputStream out = new FileOutputStream(tmp);
      try {
        out.write(content);
        out.flush();
      } finally {
        out.close();
      }
      if (!tmp.renameTo(dest)) {
        dest.delete();
        if (!tmp.renameTo(dest))
          throw new IOException("no se pudo escribir " + dest);
      }
    } finally {
      tmp.delete();
    }
  }

  private static File safeChild(File base, String rel)
          throws IOException {
    if (rel == null || rel.length() == 0 || rel.startsWith("/")
            || rel.contains("\\"))
      return null;
    for (String segment : rel.split("/"))
      if (segment.equals(".."))
        return null;
    File child = new File(base, rel);
    String basePath = base.getCanonicalPath();
    // El padre puede contener symlinks del propio core
    // (include/mysql -> mariadb): se exige que el destino
    // canonicalizado siga dentro de filesDir.
    String parentPath = child.getParentFile() != null
            ? child.getParentFile().getCanonicalPath() : basePath;
    if (!parentPath.equals(basePath)
            && !parentPath.startsWith(basePath + File.separator))
      return null;
    return child;
  }

  private static boolean linkStaysInside(String rel,
                                         String linkTarget) {
    if (linkTarget == null || linkTarget.length() == 0
            || linkTarget.startsWith("/")
            || linkTarget.indexOf('\\') >= 0)
      return false;
    java.util.ArrayDeque<String> stack =
            new java.util.ArrayDeque<String>();
    String[] parent = rel.split("/");
    for (int i = 0; i + 1 < parent.length; i++)
      if (parent[i].length() > 0)
        stack.addLast(parent[i]);
    for (String segment : linkTarget.split("/")) {
      if (segment.length() == 0 || segment.equals("."))
        continue;
      if (segment.equals("..")) {
        if (stack.isEmpty())
          return false;
        stack.removeLast();
      } else {
        stack.addLast(segment);
      }
    }
    return !stack.isEmpty();
  }

  private static boolean isSymlink(File file) throws IOException {
    try {
      return android.system.OsConstants.S_ISLNK(
              android.system.Os.lstat(
                      file.getAbsolutePath()).st_mode);
    } catch (Throwable e) {
      // Sin Os (JVM) o ruta inexistente: fallback canónico.
    }
    File absolute = file.getAbsoluteFile();
    File parent = absolute.getParentFile();
    if (parent == null)
      return false;
    File expected = new File(parent.getCanonicalFile(),
            absolute.getName());
    return !absolute.getCanonicalPath().equals(expected.getPath());
  }

  private static String readLinkTarget(File child) {
    try {
      return android.system.Os.readlink(child.getAbsolutePath());
    } catch (Throwable e) {
      // Sin Os (JVM): derivar del destino canonicalizado.
    }
    try {
      File parent = child.getAbsoluteFile().getParentFile();
      if (parent == null)
        return null;
      return relativePath(parent.getCanonicalPath(),
              child.getCanonicalPath());
    } catch (IOException e) {
      return null;
    }
  }

  private static String relativePath(String fromDir, String to) {
    String[] from = fromDir.split("/");
    String[] dest = to.split("/");
    int common = 0;
    while (common < from.length && common < dest.length
            && from[common].equals(dest[common]))
      common++;
    StringBuilder rel = new StringBuilder();
    for (int i = common; i < from.length; i++) {
      if (from[i].length() == 0)
        continue;
      if (rel.length() > 0)
        rel.append('/');
      rel.append("..");
    }
    for (int i = common; i < dest.length; i++) {
      if (dest[i].length() == 0)
        continue;
      if (rel.length() > 0)
        rel.append('/');
      rel.append(dest[i]);
    }
    return rel.length() == 0 ? null : rel.toString();
  }

  public static String readFirstLine(File file) {
    return ComponentOverlay.readFirstLine(file);
  }

  private static List<String> readLines(File file) {
    List<String> lines = new ArrayList<String>();
    try {
      BufferedReader reader =
              new BufferedReader(new FileReader(file));
      try {
        String line;
        while ((line = reader.readLine()) != null)
          if (line.trim().length() > 0)
            lines.add(line.trim());
      } finally {
        reader.close();
      }
    } catch (IOException e) {
      // Sin manifiesto legible no se retira nada.
    }
    return lines;
  }
}
