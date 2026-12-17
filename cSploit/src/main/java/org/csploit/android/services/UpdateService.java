/*
 * This file is part of the cSploit.
 *
 * Copyleft of Massimo Dragano aka tux_mind <tux_mind@csploit.org>
 *
 * cSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * cSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with cSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.services;

import org.csploit.android.BuildConfig;

import android.app.IntentService;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import androidx.core.app.NotificationCompat;

import org.apache.commons.compress.archivers.ArchiveEntry;
import org.apache.commons.compress.archivers.ArchiveInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveInputStream;
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream;
import org.apache.commons.compress.utils.CountingInputStream;
import org.apache.commons.compress.utils.IOUtils;
import org.csploit.android.MainActivity;
import org.csploit.android.R;
import org.csploit.android.core.Notifications;
import org.csploit.android.core.*;
import org.csploit.android.net.GitHubParser;
import org.csploit.android.update.ComponentUpdate;
import org.csploit.android.update.CoreUpdate;
import org.csploit.android.update.UpdateHistory;
import org.csploit.android.update.MsfUpdate;
import org.csploit.android.update.Update;
import org.csploit.android.update.UpdateManifest;
import org.csploit.android.update.Update.archiveAlgorithm;
import org.csploit.android.core.System;
import org.csploit.android.tools.Raw;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.KeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.concurrent.CancellationException;

public class UpdateService extends IntentService
{
  // Intent defines
  public static final String START    = BuildConfig.APPLICATION_ID + ".UpdateService.action.START";
  public static final String ERROR    = BuildConfig.APPLICATION_ID + ".UpdateService.action.ERROR";
  public static final String DONE     = BuildConfig.APPLICATION_ID + ".UpdateService.action.DONE";
  public static final String UPDATE   = "UpdateService.data.UPDATE";
  public static final String MESSAGE  = "UpdateService.data.MESSAGE";
  /** Progreso real 0-100 para la pantalla de Actualizaciones. */
  public static final String PROGRESS = BuildConfig.APPLICATION_ID + ".UpdateService.action.PROGRESS";
  public static final String PERCENT  = "UpdateService.data.PERCENT";
  public static final String PHASE    = "UpdateService.data.PHASE";
  /** Causa concreta en español (componente + motivo + reintento). */
  public static final String MESSAGE_TEXT =
          "UpdateService.data.MESSAGE_TEXT";

  // notification defines
  private static final int NOTIFICATION_ID = 1;
  private static final int DOWNLOAD_COMPLETE_CODE = 1;
  private static final int CANCEL_CODE = 2;
  private static final String NOTIFICATION_CANCELLED =
      BuildConfig.APPLICATION_ID + ".services.UpdateService.CANCELLED";

  // Fase 1: permiso signature para los broadcasts internos. Se usa el
  // literal a propósito: el helper/manifest que lo define puede venir de
  // otro frente y este código no debe depender de él.
  private static final String INTERNAL_PERMISSION =
      BuildConfig.APPLICATION_ID + ".permission.INTERNAL";

  // Fase 1: límites duros de descarga y extracción.
  private static final int MAX_REDIRECTS = 5;
  private static final int CONNECT_TIMEOUT_MS = 15000;
  private static final int READ_TIMEOUT_MS = 60000;
  private static final long MAX_DOWNLOAD_BYTES = 1024L * 1024L * 1024L;        // 1 GiB
  // Entradas reales del core firmado core-v2.0.0 (contadas sobre
  // los assets publicados): msf 18.007, msf-gems-pure 18.166,
  // msf-gems 4.443, ruby 1.674, libraries 477. El límite anterior
  // (20.000) quedaba a un suspiro de rechazar msf/gemas en cuanto
  // crecieran; 60.000 da margen sin abrir la puerta a una bomba
  // de entradas, que además acotan los bytes descomprimidos y la
  // ratio de compresión de abajo.
  private static final int MAX_ARCHIVE_ENTRIES = 60000;
  private static final long MAX_EXTRACTED_BYTES = 2L * 1024L * 1024L * 1024L;   // 2 GiB
  // Anti zip-bomb: lo descomprimido no puede pasar de 32 veces lo
  // descargado (el core real va de 2,9x en gemas puras a ~3,6x en
  // hydra), con un suelo para componentes pequeños.
  private static final long MAX_COMPRESSION_RATIO = 32L;
  private static final long MIN_EXTRACTED_ALLOWANCE =
          256L * 1024L * 1024L;

  /** Techo de bytes descomprimidos para un archivo dado. */
  private static long extractedLimitFor(long compressedBytes) {
    long byRatio = compressedBytes > 0
            ? compressedBytes * MAX_COMPRESSION_RATIO : 0;
    return Math.min(MAX_EXTRACTED_BYTES,
            Math.max(MIN_EXTRACTED_ALLOWANCE, byRatio));
  }

  /** Archivo de actualización rechazado por peligroso (Fase 1). */
  private static class UnsafeArchiveException extends IOException {
    UnsafeArchiveException(String message) {
      super(message);
    }
  }

  private boolean
          mRunning                    = false;
  private Update
          mCurrentTask                = null;
  final private StringBuffer
          mErrorOutput                = new StringBuffer();
  private Raw.RawReceiver
          mErrorReceiver              = null;

  private NotificationManager mNotificationManager = null;
  private NotificationCompat.Builder mBuilder = null;
  private BroadcastReceiver mReceiver = null;

  public UpdateService(){
    super("UpdateService");
    // prepare error receiver
    mErrorReceiver = new Raw.RawReceiver() {
      @Override
      public void onStart(String command) {
        mErrorOutput.delete(0, mErrorOutput.length());
        mErrorOutput.append("running: ");
        mErrorOutput.append(command);
        mErrorOutput.append("\n");
      }

      @Override
      public void onNewLine(String line) {
        mErrorOutput.append(line);
        mErrorOutput.append("\n");
      }

      @Override
      public void onStderr(String line) {
        mErrorOutput.append(line);
        mErrorOutput.append("\n");
      }

      @Override
      public void onEnd(int exitCode) {
        mErrorOutput.append("exitValue: ");
        mErrorOutput.append(exitCode);
      }
    };
  }

  /**
   * notify activities that some error occurred
   * @param message an error message
   */
  private void sendError(int message) {
    sendError(message, null);
  }

  /**
   * Error con causa concreta en español: qué componente, por qué
   * falló y que se puede reintentar. Nada de un genérico
   * "File is corrupted" sin decir de qué archivo ni por qué.
   */
  private void sendError(int message, String detail) {
    String component = mCurrentTask != null
            ? UpdateFlow.componentIdOf(mCurrentTask) : null;
    String text = detail != null ? detail : getString(message);
    if (mCurrentTask != null)
      UpdateHistory.record(System.getSettings(), "error",
              component + " " + mCurrentTask.version + ": " + text);
    Intent i = new Intent(ERROR);
    i.putExtra(MESSAGE, message);
    i.putExtra(MESSAGE_TEXT, text);
    if (mCurrentTask != null)
      i.putExtra(UPDATE, mCurrentTask);
    // Fase 1: broadcast solo para esta app y solo para quien tenga el
    // permiso signature interno; nunca un broadcast implícito abierto.
    i.setPackage(getPackageName());
    sendBroadcast(i, INTERNAL_PERMISSION);
  }

  /** Nombre visible del componente en curso, para los errores. */
  private String currentComponentLabel() {
    if (mCurrentTask == null)
      return "actualización";
    String id = UpdateFlow.componentIdOf(mCurrentTask);
    return (id != null ? id : mCurrentTask.name) + " "
            + mCurrentTask.version;
  }

  private int mLastProgressSent = -1;
  private String mLastPhaseSent = null;

  /** Progreso real 0-100 (descarga/comprobación/instalación). */
  private void sendProgress(int percent, String phase) {
    if (percent < 0)
      percent = 0;
    if (percent > 100)
      percent = 100;
    if (percent == mLastProgressSent
            && phase.equals(mLastPhaseSent))
      return;
    mLastProgressSent = percent;
    mLastPhaseSent = phase;
    Intent i = new Intent(PROGRESS);
    i.putExtra(PERCENT, percent);
    i.putExtra(PHASE, phase);
    if (mCurrentTask != null)
      i.putExtra(UPDATE, mCurrentTask);
    i.setPackage(getPackageName());
    sendBroadcast(i, INTERNAL_PERMISSION);
  }

  /**
   * notify activities that we finished our job
   */
  private void sendDone() {
    if (mCurrentTask != null
            && !(mCurrentTask instanceof ComponentUpdate))
      UpdateHistory.record(System.getSettings(), "instalado",
              UpdateFlow.componentIdOf(mCurrentTask) + " "
                      + mCurrentTask.version);
    Intent i = new Intent(DONE);
    i.putExtra(UPDATE, mCurrentTask);
    i.setPackage(getPackageName());
    sendBroadcast(i, INTERNAL_PERMISSION);
  }

  /**
   * convert a byte array to it's hexadecimal string representation
   * @param digest the byte array to convert
   * @return the hexadecimal string that represent the given array
   */
  private String digest2string(byte[] digest) {
    StringBuilder sb = new StringBuilder();
    for (byte b : digest) {
      sb.append(String.format("%02x", b));
    }
    return sb.toString();
  }

  // ------------------------------------------------------------------
  // Fase 1: validación de rutas y entradas de archivo (anti zip/tar-slip)
  // ------------------------------------------------------------------

  private static boolean isInsideDirectory(String canonicalDir, String canonicalPath) {
    String prefix = canonicalDir.endsWith(File.separator)
            ? canonicalDir : canonicalDir + File.separator;
    return canonicalPath.equals(canonicalDir) || canonicalPath.startsWith(prefix);
  }

  /**
   * Valida el nombre crudo de una entrada: rechaza nombres absolutos,
   * unidades tipo "C:", barras invertidas, caracteres de control y
   * cualquier segmento "..". Debe llamarse sobre el nombre original y
   * también sobre el nombre resultante tras aplicar skipRoot.
   */
  private static void validateEntryName(String name) throws UnsafeArchiveException {
    if (name == null || name.length() == 0)
      throw new UnsafeArchiveException("archive entry with empty name");
    if (name.startsWith("/") || name.startsWith("\\")
            || (name.length() >= 2 && name.charAt(1) == ':'
                && ((name.charAt(0) >= 'A' && name.charAt(0) <= 'Z')
                    || (name.charAt(0) >= 'a' && name.charAt(0) <= 'z'))))
      throw new UnsafeArchiveException("archive entry with absolute name: '" + name + "'");
    for (int i = 0; i < name.length(); i++) {
      char c = name.charAt(i);
      if (c < 0x20 || c == 0x7F || c == '\\')
        throw new UnsafeArchiveException("archive entry with illegal character in name: '" + name + "'");
    }
    String[] segments = name.split("/");
    for (String segment : segments) {
      if (segment.equals(".."))
        throw new UnsafeArchiveException("archive entry escapes destination: '" + name + "'");
    }
  }

  /**
   * Enlaces del tar: el core firmado los trae de verdad
   * (libraries: 11 symlinks, p. ej. {@code lib/terminfo ->
   * ../share/terminfo}, {@code include/mysql -> mariadb}), así
   * que rechazarlos todos hacía imposible instalar ese
   * componente. Se acepta un enlace solo si su destino es
   * relativo y, normalizado desde el directorio de la entrada
   * (symlink) o desde la raíz del archivo (hardlink), queda
   * dentro del destino de extracción. Absolutos o que escapen
   * se rechazan. En zip se sigue rechazando el symlink (ningún
   * componente firmado va en zip).
   *
   * @param relativeName nombre de la entrada ya sin raíz (skipRoot)
   */
  private static void validateEntryType(ArchiveEntry entry,
                                        String relativeName)
          throws UnsafeArchiveException {
    if (entry instanceof TarArchiveEntry) {
      TarArchiveEntry tarEntry = (TarArchiveEntry) entry;
      if (tarEntry.isSymbolicLink() || tarEntry.isLink()) {
        String target = tarEntry.getLinkName();
        if (!isSafeLinkTarget(relativeName, target,
                tarEntry.isLink()))
          throw new UnsafeArchiveException(
                  "enlace inseguro en el paquete: '"
                          + entry.getName() + "' -> '" + target
                          + "' (solo se aceptan destinos relativos "
                          + "dentro del directorio de instalación)");
      }
    } else if (entry instanceof ZipArchiveEntry) {
      int unixMode = ((ZipArchiveEntry) entry).getUnixMode();
      if ((unixMode & 0170000) == 0120000)
        throw new UnsafeArchiveException(
                "enlace simbólico no aceptado en zip: '"
                        + entry.getName() + "'");
    }
  }

  /** true si el destino del enlace queda dentro de la raíz. */
  static boolean isSafeLinkTarget(String relativeName,
                                  String target, boolean hardLink) {
    if (target == null || target.length() == 0
            || target.startsWith("/") || target.startsWith("\\")
            || target.indexOf('\\') >= 0)
      return false;
    for (int i = 0; i < target.length(); i++) {
      char c = target.charAt(i);
      if (c < 0x20 || c == 0x7F)
        return false;
    }
    java.util.ArrayDeque<String> stack =
            new java.util.ArrayDeque<String>();
    if (!hardLink && relativeName != null) {
      // El symlink se resuelve desde su directorio padre.
      String[] parent = relativeName.split("/");
      for (int i = 0; i + 1 < parent.length; i++)
        if (parent[i].length() > 0 && !parent[i].equals("."))
          stack.addLast(parent[i]);
    }
    for (String segment : target.split("/")) {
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
   * Resuelve el destino de una entrada dentro de {@code canonicalOutputDir}
   * (ya canonicalizado) y garantiza que:
   *  - el destino canonicalizado queda dentro del directorio de salida, y
   *  - ningún componente ya existente del destino (ni el propio archivo ni
   *    un directorio padre por debajo de la salida) es un enlace
   *    simbólico, aunque apunte dentro: no se siguen symlinks previos.
   *
   * La detección de symlink compara, componente a componente desde la
   * raíz canonicalizada, la ruta canonicalizada con la absoluta: si
   * difieren, ese componente es un enlace (también si está roto).
   * minSdk 14 impide usar java.nio.file.Files.isSymbolicLink (API 26).
   */
  private static File resolveEntryDestination(File canonicalOutputDir, String relativeName)
          throws IOException {
    File current = canonicalOutputDir;
    String[] segments = relativeName.split("/");
    for (String segment : segments) {
      if (segment.length() == 0 || segment.equals("."))
        continue;
      current = new File(current, segment);
      if (!current.getCanonicalPath().equals(current.getAbsolutePath()))
        throw new UnsafeArchiveException(
                "destination path contains a symbolic link: '" + current.getAbsolutePath() + "'");
    }
    File destination = new File(canonicalOutputDir, relativeName);
    if (!isInsideDirectory(canonicalOutputDir.getPath(), destination.getCanonicalPath()))
      throw new UnsafeArchiveException(
              "archive entry escapes destination directory: '" + relativeName + "'");
    return destination;
  }

  /**
   * Borra un symlink preexistente en el propio destino (p. ej. de
   * una versión anterior del componente) para sustituirlo sin
   * seguirlo jamás. Los directorios padre deben ser reales: si
   * alguno es un enlace, no se toca nada y la resolución
   * posterior rechazará la entrada.
   */
  private static void deleteExistingLink(File canonicalOutputDir,
                                         String relativeName)
          throws IOException {
    String[] segments = relativeName.split("/");
    File current = canonicalOutputDir;
    for (int i = 0; i + 1 < segments.length; i++) {
      if (segments[i].length() == 0 || segments[i].equals("."))
        continue;
      current = new File(current, segments[i]);
      if (!current.getCanonicalPath()
              .equals(current.getAbsolutePath()))
        return;
    }
    File destination = new File(canonicalOutputDir, relativeName);
    if (isSymbolicLink(destination))
      destination.delete();
  }

  /**
   * Crea un enlace del tar ya validado: symlink tal cual (destino
   * relativo dentro de la instalación) y hardlink como copia del
   * archivo ya extraído dentro del destino.
   */
  private void extractLink(File canonicalOutputDir, String name,
                           TarArchiveEntry entry)
          throws IOException {
    File destination = resolveEntryDestination(
            canonicalOutputDir, name);
    File parent = destination.getParentFile();
    if (parent != null && !parent.exists() && !parent.mkdirs())
      throw new IOException(
              "no se pudo crear el directorio '" + parent + "'");
    destination = resolveEntryDestination(canonicalOutputDir, name);
    if (destination.isDirectory())
      throw new UnsafeArchiveException(
              "enlace sobre un directorio existente: '" + name + "'");
    if (destination.exists() && !destination.delete())
      throw new IOException(
              "no se pudo sustituir '" + name + "'");
    String target = entry.getLinkName();
    if (entry.isSymbolicLink()) {
      try {
        android.system.Os.symlink(target,
                destination.getAbsolutePath());
      } catch (Exception e) {
        throw new IOException("no se pudo crear el enlace '"
                + name + "' -> '" + target + "': "
                + e.getMessage());
      }
      return;
    }
    // Hardlink: copiar el contenido del destino ya extraído.
    String sourceName = target.replaceFirst("^\\./", "");
    if (mCurrentTask.skipRoot && sourceName.contains("/"))
      sourceName = sourceName.substring(
              sourceName.indexOf('/') + 1);
    validateEntryName(sourceName);
    File source = resolveEntryDestination(
            canonicalOutputDir, sourceName);
    if (!source.isFile())
      throw new UnsafeArchiveException(
              "enlace duro a un archivo aún no extraído: '"
                      + name + "' -> '" + target + "'");
    InputStream in = new FileInputStream(source);
    try {
      OutputStream out = new FileOutputStream(destination);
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
    if (source.canExecute())
      destination.setExecutable(true, false);
  }

  /**
   * Canonicaliza el directorio de salida y rechaza que el propio
   * directorio sea un enlace simbólico preexistente. Los ancestros por
   * encima de él sí pueden ser enlaces del sistema (p. ej. /data/data ->
   * /data/user/0 en Android antiguo): por eso se compara contra el padre
   * ya canonicalizado y no contra la ruta absoluta original.
   */
  private static File canonicalOutputDirectory(String outputDir) throws IOException {
    if (outputDir == null || outputDir.length() == 0
            || outputDir.contains("/../") || outputDir.endsWith("/..")
            || outputDir.equals(".."))
      throw new UnsafeArchiveException("invalid output directory: '" + outputDir + "'");
    File absolute = new File(outputDir).getAbsoluteFile();
    File parent = absolute.getParentFile();
    if (parent != null) {
      File expected = new File(parent.getCanonicalFile(), absolute.getName());
      if (!absolute.getCanonicalPath().equals(expected.getPath()))
        throw new UnsafeArchiveException(
                "output directory is a symbolic link: '" + outputDir + "'");
    }
    return absolute.getCanonicalFile();
  }

  /**
   * true si el último componente de la ruta es un enlace simbólico
   * (también roto), comparando su ruta canonicalizada con la esperada
   * bajo el padre ya canonicalizado. Sin java.nio.file por minSdk 14.
   */
  private static boolean isSymbolicLink(File file) throws IOException {
    File absolute = file.getAbsoluteFile();
    File parent = absolute.getParentFile();
    if (parent == null)
      return false;
    File expected = new File(parent.getCanonicalFile(), absolute.getName());
    return !absolute.getCanonicalPath().equals(expected.getPath());
  }

  /**
   * Fase 2: Update.path es una ruta privada aleatoria bajo
   * filesDir/updates (ver Update.privateDownloadPath). Se exige que la
   * ruta canonicalizada quede bajo filesDir/cacheDir propios; el
   * almacenamiento compartido ya no es raíz válida, para que nada
   * pre-plantado por otra app pueda colarse como actualización.
   */
  private boolean isAllowedLocalPath(File file) throws IOException {
    String canonicalPath = file.getCanonicalPath();
    String[] roots = new String[] {
            getFilesDir() != null ? getFilesDir().getAbsolutePath() : null,
            getCacheDir() != null ? getCacheDir().getAbsolutePath() : null
    };
    for (String root : roots) {
      if (root == null || root.length() == 0)
        continue;
      String canonicalRoot = new File(root).getCanonicalPath();
      String prefix = canonicalRoot.endsWith(File.separator)
              ? canonicalRoot : canonicalRoot + File.separator;
      if (canonicalPath.startsWith(prefix))
        return true;
    }
    return false;
  }

  /**
   * open a compressed InputStream
   * @param in the InputStream to decompress
   * @return the InputStream to read from
   * @throws IOException if an I/O error occurs
   */
  private InputStream openCompressedStream(InputStream in) throws IOException {
    if(mCurrentTask.compression==null)
      return in;
    switch(mCurrentTask.compression) {
      default:
      case none:
        return in;
      case gzip:
        return new GzipCompressorInputStream(in);
      case bzip:
        return new BZip2CompressorInputStream(in);
      case xz:
        return new XZCompressorInputStream(in);
    }
  }

  /**
   * open an Archive InputStream
   * @param in the InputStream to the archive
   * @return the ArchiveInputStream to read from
   * @throws IOException if an I/O error occurs
   * @throws java.lang.IllegalStateException if no archive method has been choose
   */
  private ArchiveInputStream openArchiveStream(InputStream in) throws IOException, IllegalStateException {
    switch (mCurrentTask.archiver) {
      case tar:
        return new TarArchiveInputStream(new BufferedInputStream(openCompressedStream(in)));
      case zip:
        return new ZipArchiveInputStream(new BufferedInputStream(openCompressedStream(in)));
      default:
        throw new IllegalStateException("trying to open an archive, but no archive algorithm selected.");
    }
  }

  /**
   * Limpia el directorio destino antes de extraer. Solo si es
   * un directorio dedicado dentro de filesDir (staging de
   * componente/núcleo, ruby, msf): nunca filesDir entero ni un
   * ancestro de la descarga. Antes, con el núcleo extrayendo
   * sobre filesDir, esto era un rm -rf de todo filesDir vía
   * daemon (o un borrado parcial si el daemon estaba apagado),
   * que se llevaba por delante estado de la app y dejaba la
   * extracción a medias. Sin raw/root: borrado Java de mejor
   * esfuerzo, archivo a archivo.
   */
  private void wipe() {
    File outputFile;
    if(mCurrentTask==null||mCurrentTask.outputDir==null||mCurrentTask.outputDir.isEmpty()||
            !(outputFile = new File(mCurrentTask.outputDir)).exists())
      return;
    try {
      File filesDir = getFilesDir().getCanonicalFile();
      File target = outputFile.getCanonicalFile();
      String filesPath = filesDir.getPath();
      if (target.getPath().equals(filesPath)
              || !target.getPath().startsWith(
                      filesPath + File.separator)) {
        Logger.warning("wipe rechazado fuera de un directorio"
                + " dedicado: " + target);
        return;
      }
      if (mCurrentTask.path != null) {
        String download = new File(mCurrentTask.path)
                .getCanonicalPath();
        if (download.startsWith(target.getPath()
                + File.separator)) {
          Logger.warning("wipe rechazado: contiene la descarga");
          return;
        }
      }
    } catch (IOException e) {
      System.errorLogging(e);
      return;
    }
    deleteRecursivelyQuietly(outputFile);
  }

  /** Borrado recursivo de mejor esfuerzo: sigue tras un fallo. */
  static void deleteRecursivelyQuietly(File file) {
    if (file == null)
      return;
    File[] children = file.listFiles();
    if (children != null)
      for (File child : children)
        deleteRecursivelyQuietly(child);
    if (!file.delete() && file.exists())
      Logger.warning("no se pudo borrar " + file);
  }

  /**
   * connect to the notification manager and create a notification builder.
   * it also setup the cancellation Intent for get notified when our notification got cancelled.
   */
  private void setupNotification() {
    // get notification manager
    mNotificationManager = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
    // get notification builder
    mBuilder = new NotificationCompat.Builder(this, "csploit_updates_silent");
    mBuilder.setOnlyAlertOnce(true).setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW);
    // create a broadcast receiver to get actions
    // performed on the notification by the user
    mReceiver = new BroadcastReceiver() {
      @Override
      public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if(action==null)
          return;
        // user cancelled our notification
        if(action.equals(NOTIFICATION_CANCELLED)) {
          mRunning=false;
        }
      }
    };
    // register our receiver
    InternalBroadcasts.register(this, mReceiver, new IntentFilter(NOTIFICATION_CANCELLED));
    // set common notification actions
    Intent cancelIntent = new Intent(NOTIFICATION_CANCELLED);
    cancelIntent.setPackage(getPackageName());
    mBuilder.setDeleteIntent(PendingIntent.getBroadcast(this, CANCEL_CODE, cancelIntent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
    mBuilder.setContentIntent(PendingIntent.getActivity(this, 0,
            new Intent(this, MainActivity.class),
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
  }

  /**
   * if mContentIntent is null delete our notification,
   * else assign it to the notification onClick
   */
  private void finishNotification() {
    boolean errorOccurred;
    Intent contentIntent;

    errorOccurred = mCurrentTask.errorOccurred;
    contentIntent = mCurrentTask.haveIntent() ? mCurrentTask.buildIntent() : null;

    if(errorOccurred || contentIntent==null){
      Logger.debug("deleting notifications");
      if(mNotificationManager!=null)
        mNotificationManager.cancel(NOTIFICATION_ID);
    } else {
      Logger.debug("assign '"+contentIntent.toString()+"' to notification");
     if(mBuilder!=null&&mNotificationManager!=null) {
       mBuilder.setContentIntent(PendingIntent.getActivity(this, DOWNLOAD_COMPLETE_CODE, contentIntent,
               PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE))
               .setChannelId("csploit_updates_silent");
       Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
     }
    }
    if(mReceiver!=null)
      unregisterReceiver(mReceiver);
    mReceiver             = null;
    mBuilder              = null;
    mNotificationManager  = null;
  }

  /**
   * wait that a shell terminate or user cancel the notification.
   * @param child the Child returned by {@link org.csploit.android.tools.Tool#async(String)}
   * @param cancellationMessage the message of the CancellationException
   * @throws java.io.IOException when cannot execute shell
   * @throws java.util.concurrent.CancellationException when user cancelled the notification
   */
  private int execShell(Child child, String cancellationMessage) throws IOException, CancellationException, InterruptedException {
    while(mRunning && child.running)
      Thread.sleep(10);
    if(!mRunning) {
      child.kill();
      throw new CancellationException(cancellationMessage);
    }

    if((child.exitValue!=0 || child.signal >= 0) && mErrorOutput.length() > 0)
      for(String line : mErrorOutput.toString().split("\n"))
        if(line.length()>0)
          Logger.error(line);

    if(child.signal>=0) {
      return 128 + child.signal;
    }
    return child.exitValue;
  }

  /**
   * check if an archive is valid by reading it.
   *
   * Fase 1: además de consumir el archivo entero, se valida cada entrada
   * (nombre sin absolutos ni "..", sin enlaces simbólicos/duros, límites
   * de número de entradas y de bytes descomprimidos contados al leer) para
   * no aceptar como bueno un archivo que la extracción rechazaría o que
   * sería peligroso extraer. Un archivo peligroso se rechaza con
   * IOException; uno corrupto, con KeyException como antes.
   *
   * @throws RuntimeException if trying to run this with no archive
   * @throws IOException if the archive contains unsafe entries or exceeds limits
   */
  private void verifyArchiveIntegrity() throws RuntimeException, KeyException, IOException {
    File f;
    long total;
    short old_percentage,percentage;
    CountingInputStream counter;
    ArchiveInputStream is;
    byte[] buffer;
    String rootDirectory;

    Logger.info("verifying archive integrity");

    if(mCurrentTask==null||mCurrentTask.path==null)
      throw new RuntimeException("no archive to test");

    if(mBuilder!=null&&mNotificationManager!=null) {
      mBuilder.setContentTitle(getString(R.string.checking))
              .setSmallIcon(R.drawable.ic_hex_updates)
              .setContentText("")
              .setContentInfo("")
              .setProgress(100, 0, true)
              .setChannelId("csploit_updates_silent");
      Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
    }

    f = new File(mCurrentTask.path);
    try {
      counter = new CountingInputStream(new FileInputStream(f));
    } catch (FileNotFoundException e) {
      throw new RuntimeException(String.format("archive '%s' does not exists", mCurrentTask.path));
    }

    try {
      is = openArchiveStream(counter);
      ArchiveEntry entry;
      int entryCount = 0;
      long extractedBytes = 0;
      int read;
      buffer = new byte[8192];
      total = f.length();
      long extractedLimit = extractedLimitFor(total);
      old_percentage = -1;
      rootDirectory = null;

      // consume and validate the whole archive, entry by entry
      while (mRunning && (entry = is.getNextEntry()) != null) {
        entryCount++;
        if(entryCount > MAX_ARCHIVE_ENTRIES)
          throw new UnsafeArchiveException(
                  "archive has more than " + MAX_ARCHIVE_ENTRIES + " entries");

        String name = entry.getName();
        // "." / "./" es la entrada raíz habitual de tar: no es un destino.
        if(!name.equals(".") && !name.equals("./")) {
          validateEntryName(name);

          String relativeName = name.replaceFirst("^\\./", "");
          if(mCurrentTask.skipRoot) {
            if(rootDirectory == null) {
              if(relativeName.contains("/")) {
                rootDirectory = relativeName.substring(0, relativeName.indexOf('/'));
              } else if(entry.isDirectory()) {
                rootDirectory = relativeName;
              } else {
                throw new UnsafeArchiveException(String.format(
                        "archive '%s' contains files under it's root", mCurrentTask.path));
              }
            } else if(!relativeName.equals(rootDirectory)
                    && !relativeName.startsWith(rootDirectory + "/")) {
              throw new UnsafeArchiveException(
                      "multiple directories found in the archive root");
            }
            if(relativeName.contains("/"))
              relativeName = relativeName.substring(relativeName.indexOf('/') + 1);
            else if(entry.isDirectory())
              relativeName = "";
            // el nombre tras skipRoot también debe ser seguro por sí solo
            if(relativeName.length() > 0)
              validateEntryName(relativeName);
          }
          // Enlaces solo con destino relativo dentro del destino.
          validateEntryType(entry, relativeName);
        }

        if(entry.getSize() > extractedLimit - extractedBytes)
          throw new UnsafeArchiveException(
                  "archive decompressed size exceeds " + extractedLimit + " bytes");

        // leer la entrada entera contando bytes reales, no el tamaño
        // declarado: un tamaño mentiroso no debe saltarse el límite.
        while (mRunning && (read = is.read(buffer)) != -1) {
          if (read == 0)
            continue;
          extractedBytes += read;
          if(extractedBytes > extractedLimit)
            throw new UnsafeArchiveException(
                    "archive decompressed size exceeds " + extractedLimit + " bytes");
          if(total > 0) {
            percentage = (short) (((double) counter.getBytesRead() / total) * 100);
            sendProgress(percentage, "Comprobando");
            if (percentage != old_percentage && mBuilder!=null && mNotificationManager!=null) {
              mBuilder.setProgress(100, percentage, false)
                      .setContentInfo(percentage + "%")
                      .setChannelId("csploit_updates_silent");
              Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
              old_percentage = percentage;
            }
          }
        }
      }
    } catch (UnsafeArchiveException e) {
      // archivo peligroso: se rechaza tal cual, no como "corrupto"
      throw e;
    } catch (IOException e) {
      throw new KeyException("el archivo descargado está dañado o incompleto ("+e.getMessage()+")");
    } finally {
      try {
        counter.close();
      } catch (IOException ignore) { }
    }

    if(!mRunning)
      throw new CancellationException("archive integrity check cancelled");

    if(mCurrentTask.skipRoot && rootDirectory == null)
      throw new KeyException("el paquete descargado está vacío");
  }

  /**
   * Fase 2: nunca se reutiliza un archivo ya presente. Antes, sin
   * checksum, un archivo pre-plantado en almacenamiento compartido se
   * aceptaba como actualización; ahora cada actualización se descarga
   * de nuevo a una ruta privada aleatoria y se verifica contra el
   * manifiesto firmado (SHA-256). Si quedara un archivo en la ruta de
   * esta tarea, se borra sin leerlo.
   *
   * @return siempre false (hay que descargar)
   */
  private boolean haveLocalFile() throws IOException {
    if (mCurrentTask.path == null)
      return false;
    File file = new File(mCurrentTask.path);
    if (!isAllowedLocalPath(file))
      throw new SecurityException(String.format(
              "local update file outside private directories: '%s'",
              mCurrentTask.path));
    if ((file.exists() || isSymbolicLink(file)) && !file.delete())
      throw new IOException(String.format(
              "cannot delete stale local file '%s'", mCurrentTask.path));
    return false;
  }

  /**
   * Fase 2: descarga y verifica el manifiesto firmado Ed25519
   * (mCurrentTask.manifestUrl, https GitHub como la descarga) y
   * comprueba que nombre/versión coinciden con la actualización
   * pedida. Sin manifiesto válido no hay descarga ni instalación.
   */
  private UpdateManifest fetchVerifiedManifest()
          throws IOException, KeyException {
    if (mCurrentTask.manifestUrl == null)
      throw new KeyException("update without signed manifest URL");
    if (!UpdateManifest.isPublicKeyConfigured())
      throw new KeyException(
              "update public key not configured (TODO-DUJANI): "
                      + "refusing unsigned updates");

    URL url;
    try {
      url = new URL(mCurrentTask.manifestUrl);
    } catch (IOException e) {
      throw new IOException("invalid manifest URL");
    }
    if (!GitHubParser.isAllowedDownloadUrl(url))
      throw new IOException("manifest URL not allowed (host: "
              + url.getHost() + ")");

    HttpURLConnection connection = null;
    InputStream reader = null;
    try {
      int responseCode = -1;
      for (int redirect = 0; ; redirect++) {
        connection = (HttpURLConnection) url.openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
        connection.setReadTimeout(READ_TIMEOUT_MS);
        responseCode = connection.getResponseCode();
        if (responseCode == 301 || responseCode == 302 || responseCode == 303
                || responseCode == 307 || responseCode == 308) {
          if (redirect >= MAX_REDIRECTS)
            throw new IOException("too many redirects downloading manifest");
          String location = connection.getHeaderField("Location");
          connection.disconnect();
          connection = null;
          if (location == null || location.length() == 0)
            throw new IOException("redirect without Location downloading manifest");
          URL next = new URL(url, location);
          if (!GitHubParser.isAllowedDownloadUrl(next))
            throw new IOException("manifest redirect to not allowed URL (host: "
                    + next.getHost() + ")");
          url = next;
          continue;
        }
        break;
      }
      if (responseCode != 200)
        throw new IOException("cannot download update manifest: responseCode: "
                + responseCode);

      reader = connection.getInputStream();
      ByteArrayOutputStream content = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      int read;
      while ((read = reader.read(buffer)) != -1) {
        content.write(buffer, 0, read);
        if (content.size() > 8192)
          throw new IOException("update manifest too large");
      }

      UpdateManifest manifest =
              UpdateManifest.parseAndVerify(content.toByteArray());
      if (manifest == null)
        throw new KeyException(
                "la firma del manifiesto de '"
                        + mCurrentTask.name + "' no verifica");
      // El manifiesto firmado nombra el asset real
      // (hydra-9.9.tar.xz), no un nombre genérico: comparar
      // contra el nombre real de la URL. Antes se comparaba
      // contra "hydra.tar.xz" y TODA instalación de componente
      // caía aquí como "File is corrupted".
      String assetName = Update.assetNameFor(mCurrentTask.url,
              mCurrentTask.name);
      if (!manifest.name.equals(assetName)
              && !manifest.name.equals(mCurrentTask.name))
        throw new KeyException(
                "el manifiesto firmado es de '" + manifest.name
                        + "' y se esperaba '" + assetName + "'");
      // Si el manifiesto de release firmado ya fijó hash/tamaño,
      // el manifiesto por asset debe coincidir con ellos; la
      // versión puede venir con sufijo de empaquetado
      // (6.5.14-ruby3.4.13) y no manda sobre el hash firmado.
      if (mCurrentTask.expectedSha256 != null
              && !mCurrentTask.expectedSha256
                      .equalsIgnoreCase(manifest.sha256))
        throw new KeyException(
                "el SHA-256 firmado de '" + assetName
                        + "' no coincide con el manifiesto de "
                        + "la release");
      if (mCurrentTask.expectedSize > 0
              && manifest.size != mCurrentTask.expectedSize)
        throw new KeyException(
                "el tamaño firmado de '" + assetName
                        + "' no coincide con el manifiesto de "
                        + "la release");
      if (mCurrentTask.expectedSha256 == null
              && mCurrentTask.version != null
              && !manifest.version.equals(mCurrentTask.version))
        throw new KeyException(
                "la versión firmada de '" + assetName + "' es "
                        + manifest.version + " y se esperaba "
                        + mCurrentTask.version);

      mCurrentTask.sha256 = manifest.sha256;
      Logger.info("update manifest verified for '" + manifest.name
              + "' version " + manifest.version);
      return manifest;
    } finally {
      try {
        if (reader != null)
          reader.close();
        if (connection != null)
          connection.disconnect();
      } catch (IOException e) {
        System.errorLogging(e);
      }
    }
  }

  /**
   * download mCurrentTask.url to mCurrentTask.path
   *
   * Fase 1: solo https y hosts GitHub permitidos (misma regla que
   * GitHubParser.isAllowedDownloadUrl) en la URL inicial y en cada
   * redirección, seguidas a mano con un máximo de 5; timeouts de
   * conexión/lectura; límite de 1 GiB contando bytes realmente
   * recibidos; el código de respuesta se comprueba antes de crear el
   * archivo destino. En los logs solo van host y nombre de archivo,
   * nunca la URL completa (puede llevar tokens de descarga firmados).
   *
   * @throws KeyException when the signed manifest or SHA-256 fails
   * @throws IOException when IOError occurs or the URL/redirect is not allowed
   * @throws NoSuchAlgorithmException when required digest algorithm is not available
   * @throws CancellationException when user cancelled the download via notification
   */
  private void downloadFile() throws SecurityException, KeyException, IOException, NoSuchAlgorithmException, CancellationException {
    if(mCurrentTask.url==null||mCurrentTask.path==null)
      return;

    File file = null;
    FileOutputStream writer = null;
    InputStream reader = null;
    HttpURLConnection connection = null;
    boolean exitForError = true;
    // Fase 1: no borrar en el finally una ruta que no se validó como propia.
    boolean mayDeleteFile = false;

    try
    {
      MessageDigest sha256;
      UpdateManifest manifest;
      URL url;
      byte[] buffer;
      int read;
      int responseCode;
      short percentage,previous_percentage;
      long downloaded,total;

      mBuilder.setContentTitle(getString(R.string.downloading_update))
              .setContentText(getString(R.string.connecting))
              .setSmallIcon(R.drawable.ic_hex_download)
              .setProgress(100, 0, true)
              .setChannelId("csploit_updates_silent");
      Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());

      // Fase 2: primero el manifiesto firmado; sin firma válida ni
      // se descarga el archivo. El SHA-256 esperado sale de ahí.
      manifest = fetchVerifiedManifest();
      sha256 = MessageDigest.getInstance("SHA-256");
      buffer = new byte[4096];
      file = new File(mCurrentTask.path);

      // Fase 2: el destino canonicalizado debe quedar bajo
      // filesDir/cacheDir privados, igual que en haveLocalFile().
      if(!isAllowedLocalPath(file)) {
        exitForError = false;
        throw new SecurityException(String.format(
                "download destination outside allowed directories: '%s'", mCurrentTask.path));
      }
      mayDeleteFile = true;

      try {
        url = new URL(mCurrentTask.url);
      } catch (IOException e) {
        throw new IOException("invalid download URL");
      }
      if(!GitHubParser.isAllowedDownloadUrl(url))
        throw new IOException("download URL not allowed (host: " + url.getHost() + ")");

      // Seguir redirecciones a mano validando cada Location: el
      // seguimiento automático de HttpURLConnection aceptaría bajar a
      // http o saltar a cualquier host.
      responseCode = -1;
      for(int redirect = 0; ; redirect++) {
        connection = (HttpURLConnection) url.openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
        connection.setReadTimeout(READ_TIMEOUT_MS);

        responseCode = connection.getResponseCode();

        if(responseCode == 301 || responseCode == 302 || responseCode == 303
                || responseCode == 307 || responseCode == 308) {
          if(redirect >= MAX_REDIRECTS)
            throw new IOException("too many redirects downloading '" + file.getName()
                    + "' from " + url.getHost());
          String location = connection.getHeaderField("Location");
          connection.disconnect();
          connection = null;
          if(location == null || location.length() == 0)
            throw new IOException("redirect without Location downloading '"
                    + file.getName() + "' from " + url.getHost());
          URL next = new URL(url, location);
          if(!GitHubParser.isAllowedDownloadUrl(next))
            throw new IOException("redirect to not allowed URL (host: "
                    + next.getHost() + ")");
          url = next;
          continue;
        }
        break;
      }

      // Comprobar la respuesta antes de abrir/crear el archivo destino.
      if(responseCode != 200)
        throw new IOException(String.format("cannot download '%s' from %s: responseCode: %d",
                file.getName(), url.getHost(), responseCode));

      total = connection.getContentLength();
      if(total > MAX_DOWNLOAD_BYTES)
        throw new IOException("download of '" + file.getName() + "' exceeds "
                + MAX_DOWNLOAD_BYTES + " bytes");

      // Borrar cualquier archivo o enlace preexistente sin seguirlo:
      // File.delete() sobre un symlink borra el enlace, no el destino.
      if(file.exists() || isSymbolicLink(file)) {
        if(!file.delete())
          throw new IOException(String.format(
                  "cannot delete existing file '%s'", mCurrentTask.path));
      }
      File parent = file.getParentFile();
      if(parent != null && !parent.exists() && !parent.mkdirs())
        throw new IOException(String.format(
                "cannot create directory '%s'", parent.getAbsolutePath()));
      if(!isAllowedLocalPath(file)) {
        exitForError = false;
        throw new SecurityException(String.format(
                "download destination outside allowed directories: '%s'", mCurrentTask.path));
      }

      writer = new FileOutputStream(file);
      reader = connection.getInputStream();

      downloaded=0;
      previous_percentage=-1;

      mBuilder.setContentText(file.getName())
              .setChannelId("csploit_updates_silent");
      Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());

      Logger.info(String.format("downloading '%s' from %s to '%s'",
              file.getName(), url.getHost(), mCurrentTask.path));

      while( mRunning && (read = reader.read(buffer)) != -1 ) {
        downloaded += read;
        if(downloaded > MAX_DOWNLOAD_BYTES)
          throw new IOException("download of '" + file.getName() + "' exceeds "
                  + MAX_DOWNLOAD_BYTES + " bytes");
        writer.write(buffer, 0, read);
        sha256.update(buffer, 0, read);

        if(total>0) {
          percentage = (short) (((double) downloaded / total) * 100);

          sendProgress(percentage, "Descargando");
          if (percentage != previous_percentage) {
            mBuilder.setProgress(100, percentage, false)
                    .setContentInfo(percentage + "%")
                    .setChannelId("csploit_updates_silent");
            Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
            previous_percentage = percentage;
          }
        }
      }

      if(!mRunning)
        throw new CancellationException("download cancelled");

      writer.flush();
      writer.close();
      writer = null;

      Logger.info("download finished successfully");

      // Fase 2: tamaño y SHA-256 deben coincidir con el manifiesto
      // firmado; si no, el archivo se borra en el finally.
      if (downloaded != manifest.size)
        throw new KeyException("el tamaño descargado no coincide con el manifiesto firmado");
      if (!manifest.sha256.equals(digest2string(sha256.digest())))
        throw new KeyException("el SHA-256 descargado no coincide con el manifiesto firmado");
      Logger.info("SHA-256 ok against signed manifest: '" + file.getName() + "'");

      if(mCurrentTask.archiver != null) {
        verifyArchiveIntegrity();
      }

      exitForError=false;

    } finally {
      if(exitForError&&mayDeleteFile&&file!=null&&file.exists()&&!file.delete())
          Logger.error(String.format("cannot delete file '%s'", mCurrentTask.path));
      try {
        if(writer!=null)
          writer.close();
        if(reader!=null)
          reader.close();
        if(connection!=null)
          connection.disconnect();
      } catch (IOException e) {
        System.errorLogging(e);
      }
    }
  }

  /**
   * extract an archive into a directory
   *
   * Fase 1 (anti zip/tar-slip): el directorio destino se canonicaliza y
   * cada entrada debe quedar dentro de él tras canonicalizarla; se
   * rechazan nombres absolutos y con ".." (también tras skipRoot),
   * enlaces simbólicos/duros del archivo y symlinks ya existentes en el
   * destino o en un padre por debajo de la salida. Límites: 20000
   * entradas y 2 GiB descomprimidos contando los bytes realmente
   * escritos; superarlos aborta con IOException. Se crean los
   * directorios padre que falten.
   *
   * @throws IOException if some I/O error occurs or the archive is unsafe
   * @throws java.util.concurrent.CancellationException if task is cancelled by user
   * @throws java.lang.InterruptedException when the the running thread get cancelled.
   */
  private void extract() throws RuntimeException, IOException, InterruptedException, ChildManager.ChildNotStartedException {
    ArchiveInputStream is = null;
    ArchiveEntry entry;
    CountingInputStream counter;
    OutputStream outputStream = null;
    File tmpEntryFile = null;
    File f,inFile;
    File canonicalOutputDir;
    File[] list;
    String name;
    String envPath;
    final StringBuffer sb = new StringBuffer();
    int mode;
    int count;
    int entryCount;
    long total;
    long extractedBytes;
    boolean isTar, r,w,x, isElf, isScript;
    short percentage,old_percentage;
    Child which;

    if(mCurrentTask.path==null||mCurrentTask.outputDir==null)
      return;

    mBuilder.setContentTitle(getString(R.string.extracting))
            .setContentText("")
            .setContentInfo("")
            .setSmallIcon(R.drawable.ic_hex_updates)
            .setProgress(100, 0, false)
            .setChannelId("csploit_updates_silent");
    Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());

    Logger.info(String.format("extracting '%s' to '%s'", mCurrentTask.path, mCurrentTask.outputDir));

    envPath = null;
    which = null;

    try {
      // Sin daemon/root: env del core si existe, si no el del
      // sistema. Antes se pedía por raw al daemon y sin core
      // instalado la instalación de ruby moría con
      // "cannot start commands".
      if (mCurrentTask.fixShebang) {
        File coreEnv = new File(getFilesDir(), "tools/env");
        envPath = coreEnv.isFile() ? coreEnv.getAbsolutePath()
                : "/system/bin/env";
      }

      // Fase 1: destino canonicalizado y sin ser él mismo un symlink.
      canonicalOutputDir = canonicalOutputDirectory(mCurrentTask.outputDir);
      if (!canonicalOutputDir.exists()) {
        if (!canonicalOutputDir.mkdirs())
          throw new IOException(String.format(
                  "Couldn't create directory '%s'.", canonicalOutputDir.getAbsolutePath()));
      } else if (!canonicalOutputDir.isDirectory()) {
        throw new IOException(String.format(
                "output path is not a directory: '%s'", mCurrentTask.outputDir));
      }

      inFile = new File(mCurrentTask.path);
      total = inFile.length();
      long extractedLimit = extractedLimitFor(total);
      counter = new CountingInputStream(new FileInputStream(inFile));
      is = openArchiveStream(counter);
      isTar = mCurrentTask.archiver.equals(archiveAlgorithm.tar);
      old_percentage = -1;
      entryCount = 0;
      extractedBytes = 0;

      f = canonicalOutputDir;
      if (f.exists() && f.isDirectory() && (list = f.listFiles()) != null && list.length > 2)
        wipe();


      while (mRunning && (entry = is.getNextEntry()) != null) {
        entryCount++;
        if (entryCount > MAX_ARCHIVE_ENTRIES)
          throw new UnsafeArchiveException(
                  "el paquete tiene más de " + MAX_ARCHIVE_ENTRIES
                          + " entradas");

        String rawName = entry.getName();
        // "." / "./" es la entrada raíz habitual de tar: no es un destino.
        if (rawName.equals(".") || rawName.equals("./"))
          continue;
        validateEntryName(rawName);

        name = rawName.replaceFirst("^\\./", "");
        if (name.length() == 0)
          continue;

        if (mCurrentTask.skipRoot) {
          if(name.contains("/"))
            name = name.substring(name.indexOf('/') + 1);
          else if(entry.isDirectory())
            continue;
        }
        if (name.length() == 0)
          continue;

        // el nombre tras skipRoot también debe ser seguro por sí solo
        validateEntryName(name);
        validateEntryType(entry, name);

        // Un enlace anterior en el propio destino se sustituye,
        // nunca se sigue (los padres sí deben ser reales).
        deleteExistingLink(canonicalOutputDir, name);
        f = resolveEntryDestination(canonicalOutputDir, name);

        isElf = isScript = false;

        if (isTar && (((TarArchiveEntry) entry).isSymbolicLink()
                || ((TarArchiveEntry) entry).isLink())) {
          extractLink(canonicalOutputDir, name,
                  (TarArchiveEntry) entry);
          continue;
        }

        if (entry.isDirectory()) {
          if (f.exists()) {
            if (!f.isDirectory())
              throw new UnsafeArchiveException(String.format(
                      "archive directory entry over existing file: '%s'", name));
          } else if (!f.mkdirs()) {
            throw new IOException(String.format("Couldn't create directory '%s'.", f.getAbsolutePath()));
          }
          // revalidar tras crear: ningún componente puede ser un symlink
          f = resolveEntryDestination(canonicalOutputDir, name);
        } else {
          byte[] buffer = null;
          byte[] writeMe = null;

          if (entry.getSize() > extractedLimit - extractedBytes)
            throw new UnsafeArchiveException(
                    "archive decompressed size exceeds " + extractedLimit + " bytes");

          // crear directorios padre que el archivo no traiga como entradas
          File parent = f.getParentFile();
          if (parent != null && !parent.exists() && !parent.mkdirs())
            throw new IOException(String.format(
                    "Couldn't create directory '%s'.", parent.getAbsolutePath()));
          // revalidar tras crear los padres y antes de abrir el destino
          f = resolveEntryDestination(canonicalOutputDir, name);
          if (f.isDirectory())
            throw new UnsafeArchiveException(String.format(
                    "archive file entry over existing directory: '%s'", name));

          // Temporal + rename al cerrar: nunca truncar en sitio
          // un archivo de root o en ejecución (eso hacía fallar
          // la extracción del núcleo a mitad); renombrar lo
          // sustituye conservando el inode viejo para quien lo
          // tenga abierto.
          tmpEntryFile = new File(parent, f.getName()
                  + ".tmp-" + java.lang.System.nanoTime());
          outputStream = new FileOutputStream(tmpEntryFile);

          // check il file is an ELF or a script
          if((!isTar || mCurrentTask.fixShebang) && entry.getSize() > 4) {
            writeMe = buffer = new byte[4];

            IOUtils.readFully(is, buffer);

            if (buffer[0] == 0x7F && buffer[1] == 0x45 && buffer[2] == 0x4C && buffer[3] == 0x46) {
              isElf = true;
            } else if (buffer[0] == '#' && buffer[1] == '!') {
              isScript = true;

              ByteArrayOutputStream firstLine = new ByteArrayOutputStream();
              int newline = -1;

              // assume that '\n' is more far then 4 chars.
              firstLine.write(buffer);
              buffer = new byte[1024];
              count = 0;

              while (mRunning && (count = is.read(buffer)) >= 0 &&
                      (newline = Arrays.binarySearch(buffer, 0, count, (byte) 0x0A)) < 0) {
                firstLine.write(buffer, 0, count);
                // Fase 1: la primera línea se carga en memoria; acotarla
                // para que un script sin saltos de línea no la agote.
                if (firstLine.size() > 1024 * 1024)
                  throw new UnsafeArchiveException(
                          "script first line too long in entry: '" + name + "'");
              }

              if (!mRunning) {
                throw new CancellationException("cancelled while searching for newline.");
              } else if(count < 0) {
                newline = count = 0;
              } else if(newline < 0) {
                newline = count;
              }

              firstLine.write(buffer, 0, newline);
              firstLine.close();

              byte[] newFirstLine = new String(firstLine.toByteArray()).replace("/usr/bin/env", envPath).getBytes();

              writeMe = new byte[newFirstLine.length + (count - newline)];

              java.lang.System.arraycopy(newFirstLine, 0, writeMe, 0, newFirstLine.length);
              java.lang.System.arraycopy(buffer, newline, writeMe, newFirstLine.length, count - newline);
            }
          }

          if(writeMe != null) {
            extractedBytes += writeMe.length;
            if (extractedBytes > extractedLimit)
              throw new UnsafeArchiveException(
                      "archive decompressed size exceeds " + extractedLimit + " bytes");
            outputStream.write(writeMe);
          }

          // copia contando bytes realmente escritos, no el tamaño
          // declarado por la entrada
          byte[] copyBuffer = new byte[8192];
          int read;
          while (mRunning && (read = is.read(copyBuffer)) != -1) {
            if (read == 0)
              continue;
            extractedBytes += read;
            if (extractedBytes > extractedLimit)
              throw new UnsafeArchiveException(
                      "archive decompressed size exceeds " + extractedLimit + " bytes");
            outputStream.write(copyBuffer, 0, read);
          }
          if (!mRunning)
            throw new CancellationException("extraction cancelled.");

          outputStream.close();
          outputStream = null;
          if (!tmpEntryFile.renameTo(f)) {
            if ((f.exists() || isSymbolicLink(f)) && !f.delete())
              throw new IOException(
                      "no se pudo sustituir '" + name + "'");
            if (!tmpEntryFile.renameTo(f))
              throw new IOException(
                      "no se pudo aplicar '" + name + "'");
          }

          if (total > 0) {
            percentage = (short) (((double) counter.getBytesRead() / total) * 100);
            sendProgress(percentage, "Instalando");
            if (percentage != old_percentage) {
              mBuilder.setProgress(100, percentage, false)
                      .setContentInfo(percentage + "%")
                      .setChannelId("csploit_updates_silent");
              Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
              old_percentage = percentage;
            }
          }
        }
        // Zip does not store file permissions.
        if (isTar) {
          mode = ((TarArchiveEntry) entry).getMode();

          r = (mode & 0400) > 0;
          w = (mode & 0200) > 0;
          x = (mode & 0100) > 0;
        } else if( isElf || isScript) {
          r = w = x = true;
        } else {
          continue;
        }

        if(!f.setExecutable(x, true)) {
          Logger.warning(String.format("cannot set executable permission of '%s'",name));
        }

        if(!f.setWritable(w, true)) {
          Logger.warning(String.format("cannot set writable permission of '%s'",name));
        }

        if(!f.setReadable(r, true)) {
          Logger.warning(String.format("cannot set readable permission of '%s'",name));
        }
      }

      if (!mRunning)
        throw new CancellationException("extraction cancelled.");

      Logger.info("extraction completed");

      if (!canonicalOutputDir.exists())
        //noinspection ResultOfMethodCallIgnored
        canonicalOutputDir.mkdirs();
      // sin seguir un posible symlink preexistente llamado .nomedia
      f = resolveEntryDestination(canonicalOutputDir, ".nomedia");
      if (!f.exists() && f.createNewFile())
        Logger.info(".nomedia created");

      mBuilder.setContentInfo("")
              .setProgress(100, 100, true)
              .setChannelId("csploit_updates_silent");
      Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
    } finally {
      if(is != null)
        is.close();
      if(outputStream != null)
        outputStream.close();
      if(tmpEntryFile != null)
        tmpEntryFile.delete();
    }
  }

  /**
   * install gems required by the MSF
   */
  private void installGems() throws RuntimeException, IOException, InterruptedException, ChildManager.ChildNotStartedException, ChildManager.ChildDiedException {
    String msfPath = System.getMsfPath();

    mBuilder.setContentTitle(getString(R.string.installing_gems))
            .setContentText(getString(R.string.installing_bundle))
            .setContentInfo("")
            .setSmallIcon(R.drawable.ic_hex_download)
            .setProgress(100, 0, true)
            .setChannelId("csploit_updates_silent");
    Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
    Child bundleInstallTask;

    bundleInstallTask = null;

    try {
      // install bundle gem, required for install msf
      if (System.getTools().ruby.run("which bundle") != 0) {
        bundleInstallTask = System.getTools().ruby.async("gem install bundle", mErrorReceiver);
      }

      mBuilder.setContentText(getString(R.string.installing_msf_gems))
              .setChannelId("csploit_updates_silent");
      Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());

      // remove cache version file
      new File(msfPath, "Gemfile.lock").delete();

      if (bundleInstallTask != null && execShell(bundleInstallTask, "cancelled while install bundle") != 0)
        throw new RuntimeException("cannot install bundle");

      bundleInstallTask = System.getTools().ruby.async(
              String.format("bundle install --verbose --local --gemfile '%s/Gemfile' --without development test", msfPath),
              mErrorReceiver);

      // install gem required by msf using bundle
      if (execShell(bundleInstallTask, "cancelled on bundle install") != 0)
        throw new RuntimeException("cannot install msf gems");
    } finally {
      if(bundleInstallTask != null && bundleInstallTask.running)
        bundleInstallTask.kill(2);
    }
  }

  private void clearGemsCache() {

    if(!System.getSettings().getBoolean("MSF_ENABLED", true))
      return;

    try {
      System.getTools().raw.run(String.format("rm -rf '%s/lib/ruby/gems/1.9.1/cache/'", System.getRubyPath()));
    } catch (Exception e) {
      System.errorLogging(e);
    }
  }

  private void deleteTemporaryFiles() {
    if(mCurrentTask.outputDir==null||mCurrentTask.path==null||mCurrentTask.path.isEmpty())
      return;
    if(!(new File(mCurrentTask.path)).delete())
      Logger.error(String.format("cannot delete temporary file '%s'", mCurrentTask.path));
  }

  private void createVersionFile() throws IOException {
    File f;
    FileOutputStream fos = null;

    if(mCurrentTask.outputDir==null)
      return;

    if(mCurrentTask.version == null || mCurrentTask.version.isEmpty()) {
      Logger.warning("version string not found");
      return;
    }

    try {
        // Fase 1: no seguir un posible symlink preexistente llamado VERSION
        f = resolveEntryDestination(
                canonicalOutputDirectory(mCurrentTask.outputDir), "VERSION");
        fos = new FileOutputStream(f);
        fos.write(mCurrentTask.version.getBytes());
    } catch (Exception e) {
      System.errorLogging(e);
      throw new IOException("cannot create VERSION file");
    } finally {
      if(fos!=null) {
        try { fos.close(); }
        catch (Exception e) {
          // ignored
        }
      }
    }
  }

  /**
   * El núcleo se extrae a staging (863 MB descomprimidos en
   * core-2.0.1) y luego se aplica sobre el instalado: sin
   * espacio libre suficiente se dice antes de descargar,
   * con las cifras, en vez de fallar a mitad.
   */
  private void checkCoreInstallSpace() throws IOException {
    long archiveBytes = mCurrentTask.expectedSize > 0
            ? mCurrentTask.expectedSize
            : new File(mCurrentTask.path).length();
    if (archiveBytes <= 0)
      return; // sin tamaño firmado no se inventa una cifra
    // Descarga + descomprimido medido (3,65x el .tar.xz en
    // staging) + margen para temporales del overlay.
    long needed = archiveBytes * 5;
    long available = new android.os.StatFs(
            getFilesDir().getAbsolutePath()).getAvailableBytes();
    if (available < needed)
      throw new IOException("espacio insuficiente para instalar"
              + " el núcleo " + mCurrentTask.version + ": quedan "
              + (available / (1024 * 1024)) + " MB libres y hacen"
              + " falta unos " + (needed / (1024 * 1024))
              + " MB (descarga + extracción en staging). Libera"
              + " espacio y pulsa Reintentar.");
  }

  @Override
  protected void onHandleIntent(Intent intent) {
    mCurrentTask = (Update) intent.getSerializableExtra(UPDATE);
    boolean exitForError=true;

    if(mCurrentTask==null) {
      Logger.error("received null update");
      return;
    }

    mRunning = true;
    mLastProgressSent = -1;
    mLastPhaseSent = null;

    try {
      setupNotification();
      sendProgress(0, "Descargando");

      mCurrentTask.errorOccurred = true;
      if (mCurrentTask.url == null)
        throw new KeyException(
                "update without download URL (local pre-planted files "
                        + "are not accepted)");
      if (mCurrentTask instanceof CoreUpdate)
        checkCoreInstallSpace();
      if (!haveLocalFile())
        downloadFile();

      if (mCurrentTask instanceof CoreUpdate)
        System.shutdownCoreDaemon();

      extract();

      if (mCurrentTask instanceof MsfUpdate)
        installGems();

      // Núcleo completo: overlay desde staging y VERSION
      // verificada antes de anunciar DONE. Si falla, el error
      // dice qué archivo y VERSION sigue en la anterior.
      if (mCurrentTask instanceof CoreUpdate) {
        sendProgress(95, "Aplicando núcleo");
        UpdateFlow.activateCore(this,
                (CoreUpdate) mCurrentTask);
      }

      deleteTemporaryFiles();
      // La VERSION del núcleo la escribe y verifica
      // CoreInstaller en filesDir; createVersionFile escribiría
      // en el staging, que se limpia al terminar.
      if (!(mCurrentTask instanceof CoreUpdate))
        createVersionFile();

      // Único camino de activación: el componente queda activo y
      // aplicado (overlay) antes de anunciar DONE; si la salud
      // falla, UpdateFlow revierte y esto salta como error.
      if (mCurrentTask instanceof ComponentUpdate)
        UpdateFlow.activateComponent(this,
                (ComponentUpdate) mCurrentTask);

      mCurrentTask.errorOccurred = exitForError = false;

      sendProgress(100, "Instalado");
      sendDone();
    } catch ( SecurityException e) {
      sendError(R.string.bad_permissions,
              "No se pudo instalar " + currentComponentLabel()
                      + ": " + e.getMessage()
                      + ". Pulsa Reintentar para volver a "
                      + "descargarlo.");
      Logger.warning(e.getClass().getName() + ": " + e.getMessage());
    } catch (KeyException e) {
      // Firma/hash/tamaño: causa exacta, no un genérico
      // "File is corrupted".
      sendError(R.string.checksum_failed,
              "No se instaló " + currentComponentLabel()
                      + " porque no pasó la verificación: "
                      + e.getMessage()
                      + ". Pulsa Reintentar para descargarlo "
                      + "de nuevo.");
      Logger.warning(e.getClass().getName() + ": " + e.getMessage());
    } catch (CancellationException e) {
      sendError(R.string.update_cancelled,
              "Descarga de " + currentComponentLabel()
                      + " cancelada. Pulsa Actualizar cuando "
                      + "quieras reintentarlo.");
      Logger.warning(e.getClass().getName() + ": " + e.getMessage());
    } catch (UnsafeArchiveException e) {
      sendError(R.string.error_occured,
              "No se instaló " + currentComponentLabel()
                      + " porque el paquete no es seguro o no "
                      + "cabe en los límites: " + e.getMessage()
                      + ". Pulsa Reintentar; si se repite, el "
                      + "paquete publicado hay que corregirlo.");
      System.errorLogging(e);
    } catch (NoSuchAlgorithmException | RuntimeException | ChildManager.ChildDiedException | ChildManager.ChildNotStartedException | InterruptedException | IOException e) {
      sendError(R.string.error_occured,
              "No se pudo descargar o instalar "
                      + currentComponentLabel() + ": "
                      + (e.getMessage() != null ? e.getMessage()
                              : e.getClass().getSimpleName())
                      + ". Comprueba la conexión y pulsa "
                      + "Reintentar.");
      System.errorLogging(e);
    } finally {
      if(exitForError) {
        if(mCurrentTask instanceof MsfUpdate)
          clearGemsCache();
        if(!(mCurrentTask instanceof CoreUpdate))
          wipe();
      }
      // El staging del núcleo (863 MB) no se queda ocupando
      // espacio ni tras instalar ni tras fallar: reintentar
      // vuelve a descargar y extraer.
      if(mCurrentTask instanceof CoreUpdate
              && mCurrentTask.outputDir != null)
        deleteRecursivelyQuietly(
                new File(mCurrentTask.outputDir));
      stopSelf();
      mRunning = false;
    }
  }

  @Override
  public void onDestroy() {
    finishNotification();
    super.onDestroy();
  }
}
