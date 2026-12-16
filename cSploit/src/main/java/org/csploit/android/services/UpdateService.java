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
  public static final String START    = "UpdateService.action.START";
  public static final String ERROR    = "UpdateService.action.ERROR";
  public static final String DONE     = "UpdateService.action.DONE";
  public static final String UPDATE   = "UpdateService.data.UPDATE";
  public static final String MESSAGE  = "UpdateService.data.MESSAGE";

  // notification defines
  private static final int NOTIFICATION_ID = 1;
  private static final int DOWNLOAD_COMPLETE_CODE = 1;
  private static final int CANCEL_CODE = 2;
  private static final String NOTIFICATION_CANCELLED = "org.csploit.android.services.UpdateService.CANCELLED";

  // Fase 1: permiso signature para los broadcasts internos. Se usa el
  // literal a propósito: el helper/manifest que lo define puede venir de
  // otro frente y este código no debe depender de él.
  private static final String INTERNAL_PERMISSION = "org.csploit.android.permission.INTERNAL";

  // Fase 1: límites duros de descarga y extracción.
  private static final int MAX_REDIRECTS = 5;
  private static final int CONNECT_TIMEOUT_MS = 15000;
  private static final int READ_TIMEOUT_MS = 60000;
  private static final long MAX_DOWNLOAD_BYTES = 1024L * 1024L * 1024L;        // 1 GiB
  private static final int MAX_ARCHIVE_ENTRIES = 20000;
  private static final long MAX_EXTRACTED_BYTES = 2L * 1024L * 1024L * 1024L;   // 2 GiB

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
    if (mCurrentTask != null)
      UpdateHistory.record(System.getSettings(), "error",
              UpdateFlow.componentIdOf(mCurrentTask) + " "
                      + mCurrentTask.version + ": "
                      + getString(message));
    Intent i = new Intent(ERROR);
    i.putExtra(MESSAGE, message);
    // Fase 1: broadcast solo para esta app y solo para quien tenga el
    // permiso signature interno; nunca un broadcast implícito abierto.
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
   * Rechaza enlaces simbólicos y duros: en tar por su tipo de entrada y
   * en zip por el modo Unix almacenado (0120000 = symlink). Extraerlos
   * como archivos normales o seguirlos permitiría escribir fuera del
   * directorio destino con entradas posteriores.
   */
  private static void validateEntryType(ArchiveEntry entry) throws UnsafeArchiveException {
    if (entry instanceof TarArchiveEntry) {
      TarArchiveEntry tarEntry = (TarArchiveEntry) entry;
      if (tarEntry.isSymbolicLink() || tarEntry.isLink())
        throw new UnsafeArchiveException(
                "archive contains a symbolic/hard link entry: '" + entry.getName() + "'");
    } else if (entry instanceof ZipArchiveEntry) {
      int unixMode = ((ZipArchiveEntry) entry).getUnixMode();
      if ((unixMode & 0170000) == 0120000)
        throw new UnsafeArchiveException(
                "archive contains a symbolic link entry: '" + entry.getName() + "'");
    }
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
   * delete a directory recursively
   * @param f the file/directory to delete
   * @throws IOException if cannot delete something
   */
  private void deleteRecursively(File f) throws IOException {
    File[] files = f.listFiles();

    if(files != null) {
      for( File c : files) {
        deleteRecursively(c);
      }
    }
    if (!f.delete())
      throw new IOException("Failed to delete file: " + f);
  }

  /**
   * wipe the destination dir ( rm -rf )
   */
  private void wipe() {
    File outputFile;
    if(mCurrentTask==null||mCurrentTask.outputDir==null||mCurrentTask.outputDir.isEmpty()||
            !(outputFile = new File(mCurrentTask.outputDir)).exists())
      return;

    try {
      System.getTools().raw.run("rm -rf '" + mCurrentTask.outputDir + "'");
      return;
    } catch (Exception e) {
      System.errorLogging(e);
    }

    try {
      deleteRecursively(outputFile);
    } catch (IOException e) {
      System.errorLogging(e);
    }
  }

  /**
   * connect to the notification manager and create a notification builder.
   * it also setup the cancellation Intent for get notified when our notification got cancelled.
   */
  private void setupNotification() {
    // get notification manager
    mNotificationManager = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
    // get notification builder
    mBuilder = new NotificationCompat.Builder(this, getBaseContext().getString(R.string.csploitChannelId));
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
               .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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
              .setSmallIcon(android.R.drawable.ic_popup_sync)
              .setContentText("")
              .setContentInfo("")
              .setProgress(100, 0, true)
              .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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
      old_percentage = -1;
      rootDirectory = null;

      // consume and validate the whole archive, entry by entry
      while (mRunning && (entry = is.getNextEntry()) != null) {
        entryCount++;
        if(entryCount > MAX_ARCHIVE_ENTRIES)
          throw new UnsafeArchiveException(
                  "archive has more than " + MAX_ARCHIVE_ENTRIES + " entries");

        String name = entry.getName();
        validateEntryType(entry);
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
        }

        if(entry.getSize() > MAX_EXTRACTED_BYTES - extractedBytes)
          throw new UnsafeArchiveException(
                  "archive decompressed size exceeds " + MAX_EXTRACTED_BYTES + " bytes");

        // leer la entrada entera contando bytes reales, no el tamaño
        // declarado: un tamaño mentiroso no debe saltarse el límite.
        while (mRunning && (read = is.read(buffer)) != -1) {
          if (read == 0)
            continue;
          extractedBytes += read;
          if(extractedBytes > MAX_EXTRACTED_BYTES)
            throw new UnsafeArchiveException(
                    "archive decompressed size exceeds " + MAX_EXTRACTED_BYTES + " bytes");
          if(total > 0 && mBuilder!=null && mNotificationManager!=null) {
            percentage = (short) (((double) counter.getBytesRead() / total) * 100);
            if (percentage != old_percentage) {
              mBuilder.setProgress(100, percentage, false)
                      .setContentInfo(percentage + "%")
                      .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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
      throw new KeyException("corrupted archive: "+e.getMessage());
    } finally {
      try {
        counter.close();
      } catch (IOException ignore) { }
    }

    if(!mRunning)
      throw new CancellationException("archive integrity check cancelled");

    if(mCurrentTask.skipRoot && rootDirectory == null)
      throw new KeyException(String.format("archive '%s' is empty", mCurrentTask.path));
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
        throw new KeyException("update manifest signature verification failed");
      if (!manifest.name.equals(mCurrentTask.name))
        throw new KeyException("update manifest name mismatch");
      if (mCurrentTask.version != null
              && !manifest.version.equals(mCurrentTask.version))
        throw new KeyException("update manifest version mismatch");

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
              .setSmallIcon(android.R.drawable.stat_sys_download)
              .setProgress(100, 0, true)
              .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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
              .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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

          if (percentage != previous_percentage) {
            mBuilder.setProgress(100, percentage, false)
                    .setContentInfo(percentage + "%")
                    .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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
        throw new KeyException("update size does not match signed manifest");
      if (!manifest.sha256.equals(digest2string(sha256.digest())))
        throw new KeyException("wrong SHA-256 (signed manifest mismatch)");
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
            .setSmallIcon(android.R.drawable.ic_popup_sync)
            .setProgress(100, 0, false)
            .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
    Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());

    Logger.info(String.format("extracting '%s' to '%s'", mCurrentTask.path, mCurrentTask.outputDir));

    envPath = null;
    which = null;

    try {
      if (mCurrentTask.fixShebang) {
        which = System.getTools().raw.async("which env", new Raw.RawReceiver() {
          @Override
          public void onNewLine(String line) {
            sb.delete(0, sb.length());
            sb.append(line);
          }
        });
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
      counter = new CountingInputStream(new FileInputStream(inFile));
      is = openArchiveStream(counter);
      isTar = mCurrentTask.archiver.equals(archiveAlgorithm.tar);
      old_percentage = -1;
      entryCount = 0;
      extractedBytes = 0;

      f = canonicalOutputDir;
      if (f.exists() && f.isDirectory() && (list = f.listFiles()) != null && list.length > 2)
        wipe();

      if (mCurrentTask.fixShebang) {
        if(execShell(which, "cancelled while retrieving env path") != 0) {
          throw new RuntimeException("cannot find 'env' executable");
        }
        envPath = sb.toString();
      }

      while (mRunning && (entry = is.getNextEntry()) != null) {
        entryCount++;
        if (entryCount > MAX_ARCHIVE_ENTRIES)
          throw new UnsafeArchiveException(
                  "archive has more than " + MAX_ARCHIVE_ENTRIES + " entries");

        validateEntryType(entry);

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

        f = resolveEntryDestination(canonicalOutputDir, name);

        isElf = isScript = false;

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

          if (entry.getSize() > MAX_EXTRACTED_BYTES - extractedBytes)
            throw new UnsafeArchiveException(
                    "archive decompressed size exceeds " + MAX_EXTRACTED_BYTES + " bytes");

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

          outputStream = new FileOutputStream(f);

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
            if (extractedBytes > MAX_EXTRACTED_BYTES)
              throw new UnsafeArchiveException(
                      "archive decompressed size exceeds " + MAX_EXTRACTED_BYTES + " bytes");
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
            if (extractedBytes > MAX_EXTRACTED_BYTES)
              throw new UnsafeArchiveException(
                      "archive decompressed size exceeds " + MAX_EXTRACTED_BYTES + " bytes");
            outputStream.write(copyBuffer, 0, read);
          }
          if (!mRunning)
            throw new CancellationException("extraction cancelled.");

          outputStream.close();
          outputStream = null;

          if (total > 0) {
            percentage = (short) (((double) counter.getBytesRead() / total) * 100);
            if (percentage != old_percentage) {
              mBuilder.setProgress(100, percentage, false)
                      .setContentInfo(percentage + "%")
                      .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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
              .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
      Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
    } finally {
      if(is != null)
        is.close();
      if(outputStream != null)
        outputStream.close();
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
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setProgress(100, 0, true)
            .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
    Notifications.post(this, mNotificationManager, NOTIFICATION_ID, mBuilder.build());
    Child bundleInstallTask;

    bundleInstallTask = null;

    try {
      // install bundle gem, required for install msf
      if (System.getTools().ruby.run("which bundle") != 0) {
        bundleInstallTask = System.getTools().ruby.async("gem install bundle", mErrorReceiver);
      }

      mBuilder.setContentText(getString(R.string.installing_msf_gems))
              .setChannelId(getBaseContext().getString(R.string.csploitChannelId));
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

  @Override
  protected void onHandleIntent(Intent intent) {
    mCurrentTask = (Update) intent.getSerializableExtra(UPDATE);
    boolean exitForError=true;

    if(mCurrentTask==null) {
      Logger.error("received null update");
      return;
    }

    mRunning = true;

    try {
      setupNotification();

      mCurrentTask.errorOccurred = true;
      if (mCurrentTask.url == null)
        throw new KeyException(
                "update without download URL (local pre-planted files "
                        + "are not accepted)");
      if (!haveLocalFile())
        downloadFile();

      if (mCurrentTask instanceof CoreUpdate)
        System.shutdownCoreDaemon();

      extract();

      if (mCurrentTask instanceof MsfUpdate)
        installGems();

      deleteTemporaryFiles();
      createVersionFile();

      // Único camino de activación: el componente queda activo y
      // aplicado (overlay) antes de anunciar DONE; si la salud
      // falla, UpdateFlow revierte y esto salta como error.
      if (mCurrentTask instanceof ComponentUpdate)
        UpdateFlow.activateComponent(this,
                (ComponentUpdate) mCurrentTask);

      mCurrentTask.errorOccurred = exitForError = false;

      sendDone();
    } catch ( SecurityException e) {
      sendError(R.string.bad_permissions);
      Logger.warning(e.getClass().getName() + ": " + e.getMessage());
    } catch (KeyException e) {
      sendError(R.string.checksum_failed);
      Logger.warning(e.getClass().getName() + ": " + e.getMessage());
    } catch (CancellationException e) {
      sendError(R.string.update_cancelled);
      Logger.warning(e.getClass().getName() + ": " + e.getMessage());
    } catch (NoSuchAlgorithmException | RuntimeException | ChildManager.ChildDiedException | ChildManager.ChildNotStartedException | InterruptedException | IOException e) {
      sendError(R.string.error_occured);
      System.errorLogging(e);
    } finally {
      if(exitForError) {
        if(mCurrentTask instanceof MsfUpdate)
          clearGemsCache();
        if(!(mCurrentTask instanceof CoreUpdate))
          wipe();
      }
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
