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
import java.util.List;

/**
 * Consumo real de un componente activado en
 * {@code components/<id>/current}: sus archivos se aplican como
 * overlay (copia que fusiona, archivo a archivo) sobre el
 * directorio del core del que la ejecución lee de verdad. Los
 * paquetes del core traen la disposición de {@code filesDir}
 * ({@code cSploitd}, {@code handlers/*.so}, {@code lib/},
 * {@code tools/<herramienta>/}), así que su destino es
 * {@code "."} (= filesDir); los datos de nmap/ettercap van sobre
 * su carpeta. Sin esto, activar el puntero no cambiaba nada en
 * ejecución.
 *
 * <p>Seguridad y reversibilidad:</p>
 * <ul>
 *   <li>Antes de sobrescribir un archivo del core se guarda su
 *   copia en {@code components/<id>/.overlay-backup/} y se anota
 *   en {@code overlay-manifest.txt} ({@code R} = reemplazado,
 *   {@code A} = añadido). {@link #rollback} restaura los
 *   originales y borra los añadidos: fallback al core.</li>
 *   <li>Aplicar una versión nueva primero revierte el overlay
 *   anterior, así el backup siempre es el core original.</li>
 *   <li>No se siguen symlinks del paquete ni se escriben rutas
 *   fuera del destino (comprobación canónica).</li>
 *   <li>Un marcador {@code .csploit-component-<id>-version} en el
 *   destino indica qué versión está aplicada; si el core se
 *   actualiza y lo borra, {@link #reapplyAll} reaplica el
 *   componente activado al arrancar.</li>
 * </ul>
 *
 * <p>java.io más {@code android.system.Os} (API 21, minSdk 24)
 * para leer/crear symlinks, con fallback canónico/copia si no
 * está disponible (p. ej. tests JVM): testeable en JVM. Nada de
 * {@code java.nio.file}: es API 26 y lint lo rechaza con
 * minSdk 24.</p>
 */
public final class ComponentOverlay {

  private ComponentOverlay() {
  }

  public static String markerName(String id) {
    return ".csploit-component-" + id + "-version";
  }

  private static File backupDir(File filesDir, String id) {
    return new File(filesDir, "components/" + id + "/.overlay-backup");
  }

  private static File manifestFile(File filesDir, String id) {
    return new File(filesDir,
            "components/" + id + "/overlay-manifest.txt");
  }

  private static File targetDir(File filesDir,
                                ComponentRegistry.Info info) {
    if (info.overlayTarget == null)
      return null;
    // "." = filesDir: el paquete ya trae su ruta real dentro
    // (cSploitd, handlers/, lib/, tools/<id>/).
    return ".".equals(info.overlayTarget) ? filesDir
            : new File(filesDir, info.overlayTarget);
  }

  /** Versión aplicada como overlay según el marcador, o null. */
  public static String appliedVersion(File filesDir, String id) {
    ComponentRegistry.Info info = ComponentRegistry.get(id);
    if (info == null || info.overlayTarget == null)
      return null;
    return readFirstLine(new File(targetDir(filesDir, info),
            markerName(id)));
  }

  /**
   * Aplica el contenido de {@code versionDir} sobre el destino
   * real del componente. Devuelve false (sin dejar el overlay a
   * medias: se revierte lo aplicado) si el componente no es
   * consumible por overlay o algo falla.
   */
  public static boolean apply(File filesDir, String id,
                              File versionDir, String version) {
    ComponentRegistry.Info info = ComponentRegistry.get(id);
    if (info == null || !info.consumable
            || info.overlayTarget == null || versionDir == null
            || !versionDir.isDirectory() || version == null)
      return false;
    List<String> entries = new ArrayList<String>();
    try {
      // El backup debe ser siempre el core vigente. Si el
      // marcador sigue, hay overlay anterior y se revierte. Si
      // el marcador ya no está (el core se actualizó y sobrescribió
      // el destino), el manifest/backup anteriores están caducos:
      // se descartan sin restaurar, para que el backup nuevo sea
      // el core nuevo y el rollback devuelva ese, no el antiguo.
      if (appliedVersion(filesDir, id) != null) {
        rollback(filesDir, id);
      } else {
        manifestFile(filesDir, id).delete();
        deleteRecursively(backupDir(filesDir, id));
      }
      File target = targetDir(filesDir, info);
      if (!target.isDirectory() && !target.mkdirs())
        return false;
      copyTree(versionDir, versionDir, target, backupDir(filesDir, id),
              entries);
      if (entries.isEmpty())
        return false;
      writeLines(manifestFile(filesDir, id), entries);
      writeText(new File(target, markerName(id)), version + "\n");
      return version.equals(appliedVersion(filesDir, id));
    } catch (IOException e) {
      // Dejar constancia de lo ya aplicado para poder revertirlo.
      try {
        if (!entries.isEmpty())
          writeLines(manifestFile(filesDir, id), entries);
      } catch (IOException ignored) {
      }
      rollback(filesDir, id);
      return false;
    }
  }

  /**
   * Revierte el overlay: restaura los archivos originales del
   * core y borra los añadidos. Sin overlay aplicado, no hace
   * nada y devuelve true.
   */
  public static boolean rollback(File filesDir, String id) {
    ComponentRegistry.Info info = ComponentRegistry.get(id);
    if (info == null || info.overlayTarget == null)
      return false;
    File manifest = manifestFile(filesDir, id);
    File target = targetDir(filesDir, info);
    boolean ok = true;
    if (manifest.isFile()) {
      List<String> entries = readLines(manifest);
      // En orden inverso por si hubiera rutas anidadas repetidas.
      for (int i = entries.size() - 1; i >= 0; i--) {
        String entry = entries.get(i);
        if (entry.length() < 3)
          continue;
        char type = entry.charAt(0);
        String rel = entry.substring(2);
        try {
          File dest = safeChild(target, rel);
          if (dest == null) {
            ok = false;
            continue;
          }
          if (type == 'R') {
            File backup = safeChild(backupDir(filesDir, id), rel);
            if (backup != null && backup.isFile())
              copyFile(backup, dest);
            else
              ok = false;
          } else if (type == 'A') {
            // exists() es false en un enlace roto: isSymlink lo
            // detecta igual para poder borrarlo.
            boolean present = dest.exists() || isSymlink(dest);
            if (present && !dest.delete())
              ok = false;
          }
        } catch (IOException e) {
          ok = false;
        }
      }
      manifest.delete();
    }
    deleteRecursively(backupDir(filesDir, id));
    new File(target, markerName(id)).delete();
    return ok;
  }

  /**
   * Reaplica cada componente consumible cuya versión activada no
   * esté aplicada (p. ej. tras actualizar el core, que sobrescribe
   * {@code filesDir}). Devuelve cuántos se reaplicaron.
   */
  public static int reapplyAll(File filesDir) {
    ComponentInstaller installer = new ComponentInstaller(
            new File(filesDir, "components"));
    int reapplied = 0;
    for (ComponentRegistry.Info info : ComponentRegistry.all()) {
      if (!info.consumable || info.overlayTarget == null)
        continue;
      String current = installer.currentVersion(info.id);
      if (current == null
              || current.equals(appliedVersion(filesDir, info.id)))
        continue;
      File versionDir = installer.versionDir(info.id, current);
      if (versionDir.isDirectory()
              && apply(filesDir, info.id, versionDir, current))
        reapplied++;
    }
    return reapplied;
  }

  private static void copyTree(File root, File dir, File target,
                               File backup, List<String> entries)
          throws IOException {
    File[] children = dir.listFiles();
    if (children == null)
      throw new IOException("no se puede leer " + dir);
    for (File child : children) {
      // Symlinks del paquete (libraries trae 11): se recrean en
      // el destino si apuntan dentro del paquete; nunca se
      // siguen para copiar contenido de fuera.
      if (isSymlink(child)) {
        applySymlink(root, child, target, backup, entries);
        continue;
      }
      String rel = root.toURI().relativize(child.toURI()).getPath();
      if (rel.endsWith("/"))
        rel = rel.substring(0, rel.length() - 1);
      if ("VERSION".equals(rel))
        continue; // lo escribe el instalador; no es del core
      if (rel.equals("components")
              || rel.startsWith("components/")
              || rel.startsWith(".csploit-component-"))
        // Con destino "." un paquete no puede pisar el estado del
        // instalador (punteros, backups, marcadores de overlay).
        throw new IOException("ruta reservada en el paquete: "
                + rel);
      if (child.isDirectory()) {
        copyTree(root, child, target, backup, entries);
      } else if (child.isFile()) {
        File dest = safeChild(target, rel);
        if (dest == null)
          throw new IOException("ruta fuera del destino: " + rel);
        if (dest.isFile()) {
          File backupFile = safeChild(backup, rel);
          if (backupFile == null)
            throw new IOException("ruta de backup inválida: " + rel);
          copyFile(dest, backupFile);
          entries.add("R " + rel);
        } else {
          entries.add("A " + rel);
        }
        copyFile(child, dest);
        if (child.canExecute())
          dest.setExecutable(true, false);
      }
    }
  }

  /**
   * Recrea en el destino un symlink del paquete cuyo destino
   * relativo queda dentro del propio paquete. Si la plataforma
   * no permite crear symlinks, materializa el contenido.
   */
  private static void applySymlink(File root, File child,
                                   File target, File backup,
                                   List<String> entries)
          throws IOException {
    String rel = root.toURI().relativize(child.toURI()).getPath();
    if (rel.endsWith("/"))
      rel = rel.substring(0, rel.length() - 1);
    if ("VERSION".equals(rel) || rel.equals("components")
            || rel.startsWith("components/")
            || rel.startsWith(".csploit-component-"))
      throw new IOException("ruta reservada en el paquete: " + rel);
    String linkTarget = readLinkTarget(child);
    if (linkTarget == null
            || !linkStaysInside(rel, linkTarget))
      throw new IOException("enlace inseguro en el paquete: "
              + rel + " -> " + linkTarget);
    File dest = new File(target, rel);
    // Sustituir un enlace anterior sin seguirlo.
    if (isSymlink(dest))
      dest.delete();
    dest = safeChild(target, rel);
    if (dest == null)
      throw new IOException("ruta fuera del destino: " + rel);
    if (dest.isFile()) {
      File backupFile = safeChild(backup, rel);
      if (backupFile == null)
        throw new IOException("ruta de backup inválida: " + rel);
      copyFile(dest, backupFile);
      entries.add("R " + rel);
      dest.delete();
    } else if (dest.isDirectory()) {
      throw new IOException(
              "enlace sobre un directorio existente: " + rel);
    } else {
      entries.add("A " + rel);
    }
    File parent = dest.getParentFile();
    if (parent != null && !parent.isDirectory()
            && !parent.mkdirs())
      throw new IOException("no se pudo crear " + parent);
    try {
      // Os.symlink es API 21 (minSdk 24); el equivalente
      // java.nio.file es API 26 y lint lo rechaza.
      android.system.Os.symlink(linkTarget,
              dest.getAbsolutePath());
    } catch (Throwable e) {
      // Sin symlinks: copiar el contenido apuntado si es archivo.
      File resolved = child.getCanonicalFile();
      if (!resolved.isFile())
        throw new IOException("no se pudo crear el enlace "
                + rel + " -> " + linkTarget);
      copyFile(resolved, dest);
    }
  }

  /** true si el destino relativo del enlace queda en la raíz. */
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

  /**
   * true si el último componente de la ruta es un enlace
   * simbólico (también roto, y también si apunta a un archivo
   * del mismo directorio). En Android, {@code Os.lstat} +
   * {@code S_ISLNK} (API 21): exacto incluso con enlaces
   * rotos, que la comparación canónica no ve (la ruta
   * canonicalizada de un enlace roto puede coincidir con la
   * esperada). Sin Os (tests JVM), fallback canónico como
   * UpdateService.isSymbolicLink: detecta enlaces válidos.
   * Sin java.nio.file (API 26) por minSdk 24.
   */
  private static boolean isSymlink(File file) throws IOException {
    try {
      return android.system.OsConstants.S_ISLNK(
              android.system.Os.lstat(
                      file.getAbsolutePath()).st_mode);
    } catch (Throwable e) {
      // Sin Os (JVM) o ruta inexistente: fallback canónico.
      // Una ruta que no existe tampoco es enlace: la
      // comparación de abajo da false para ella.
    }
    File absolute = file.getAbsoluteFile();
    File parent = absolute.getParentFile();
    if (parent == null)
      return false;
    File expected = new File(parent.getCanonicalFile(),
            absolute.getName());
    return !absolute.getCanonicalPath()
            .equals(expected.getPath());
  }

  /**
   * Destino tal cual de un symlink, o null si no se puede leer.
   * En Android, {@code Os.readlink} (API 21). Sin él (tests
   * JVM), se deriva relativizando la ruta canonicalizada del
   * enlace contra su directorio padre canonicalizado: apunta
   * al mismo archivo y {@link #linkStaysInside} sigue
   * rechazando lo que salga del paquete.
   */
  private static String readLinkTarget(File child) {
    try {
      return android.system.Os.readlink(
              child.getAbsolutePath());
    } catch (Throwable e) {
      // Sin Os (JVM) o enlace ilegible: fallback canónico.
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

  /** Ruta de {@code to} relativa a {@code fromDir}, con '/'. */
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

  /** Hijo de {@code base} si la ruta relativa no se sale de él. */
  private static File safeChild(File base, String rel)
          throws IOException {
    if (rel == null || rel.length() == 0 || rel.startsWith("/")
            || rel.contains("\\"))
      return null;
    File child = new File(base, rel);
    String basePath = base.getCanonicalPath();
    String childPath = child.getCanonicalPath();
    return childPath.startsWith(basePath + File.separator)
            ? child : null;
  }

  private static void copyFile(File from, File to) throws IOException {
    File parent = to.getParentFile();
    if (parent != null && !parent.isDirectory() && !parent.mkdirs())
      throw new IOException("no se pudo crear " + parent);
    // Temporal + rename: no se trunca en sitio un binario/.so
    // que pueda estar en ejecución/cargado (daemon, handlers,
    // cliente, librerías); el proceso viejo conserva su inode.
    File tmp = new File(parent, to.getName() + ".tmp-"
            + System.nanoTime());
    try {
      InputStream in = new FileInputStream(from);
      try {
        OutputStream out = new FileOutputStream(tmp);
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
      if (from.canExecute())
        tmp.setExecutable(true, false);
      if (!tmp.renameTo(to)) {
        to.delete();
        if (!tmp.renameTo(to))
          throw new IOException("no se pudo aplicar " + to);
      }
    } finally {
      tmp.delete();
    }
    if (from.canExecute())
      to.setExecutable(true, false);
  }

  static String readFirstLine(File file) {
    if (file == null || !file.isFile())
      return null;
    try {
      BufferedReader reader = new BufferedReader(new FileReader(file));
      try {
        String line = reader.readLine();
        if (line == null)
          return null;
        line = line.trim();
        return line.length() == 0 ? null : line;
      } finally {
        reader.close();
      }
    } catch (IOException e) {
      return null;
    }
  }

  private static List<String> readLines(File file) {
    List<String> lines = new ArrayList<String>();
    try {
      BufferedReader reader = new BufferedReader(new FileReader(file));
      try {
        String line;
        while ((line = reader.readLine()) != null)
          if (line.trim().length() > 0)
            lines.add(line.trim());
      } finally {
        reader.close();
      }
    } catch (IOException e) {
      // Sin manifiesto legible no hay nada que revertir.
    }
    return lines;
  }

  private static void writeLines(File file, List<String> lines)
          throws IOException {
    StringBuilder sb = new StringBuilder();
    for (String line : lines)
      sb.append(line).append('\n');
    writeText(file, sb.toString());
  }

  private static void writeText(File file, String text)
          throws IOException {
    File parent = file.getParentFile();
    if (parent != null && !parent.isDirectory() && !parent.mkdirs())
      throw new IOException("no se pudo crear " + parent);
    OutputStream out = new FileOutputStream(file);
    try {
      out.write(text.getBytes("UTF-8"));
      out.flush();
    } finally {
      out.close();
    }
  }

  private static void deleteRecursively(File file) {
    if (file == null || !file.exists())
      return;
    File[] children = file.listFiles();
    if (children != null)
      for (File child : children)
        deleteRecursively(child);
    file.delete();
  }
}
