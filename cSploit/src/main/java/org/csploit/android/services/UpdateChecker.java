/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.services;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

import com.github.zafarkhaja.semver.Version;

import org.csploit.android.R;
import org.csploit.android.core.*;
import org.csploit.android.core.System;
import org.csploit.android.net.GitHubParser;
import org.csploit.android.services.UpdateService;
import org.csploit.android.update.ApkUpdate;
import org.csploit.android.update.CoreUpdate;
import org.csploit.android.update.MsfUpdate;
import org.csploit.android.update.RubyUpdate;
import org.csploit.android.update.CompatibilityChecker;
import org.csploit.android.update.ComponentInstaller;
import org.csploit.android.update.ComponentNames;
import org.csploit.android.update.ComponentRegistry;
import org.csploit.android.update.ComponentUpdate;
import org.csploit.android.update.ReleaseManifest;
import org.csploit.android.update.Update;
import org.csploit.android.update.UpdateManifest;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;


public class UpdateChecker extends Thread
{
  public static final String UPDATE_CHECKING = "UpdateChecker.action.CHECKING";
  public static final String UPDATE_AVAILABLE = "UpdateChecker.action.UPDATE_AVAILABLE";
  public static final String UPDATE_NOT_AVAILABLE = "UpdateChecker.action.UPDATE_NOT_AVAILABLE";
  /** Hay versión más nueva pero incompatible: solo aviso, no instalar. */
  public static final String UPDATE_INCOMPATIBLE = "UpdateChecker.action.UPDATE_INCOMPATIBLE";
  /** Resumen legible de actualizaciones compatibles (actual -> nueva). */
  public static final String EXTRA_COMPATIBLE_SUMMARY = "compatible_summary";
  /** Resumen legible de versiones nuevas incompatibles y motivo. */
  public static final String EXTRA_INCOMPATIBLE_SUMMARY = "incompatible_summary";
  /** Estado cuando no hay manifiesto/clave: texto claro para la UI. */
  public static final String EXTRA_STATUS = "update_status";

  /** Manifiesto de release firmado publicado junto a los assets. */
  public static final String DEFAULT_RELEASE_MANIFEST_URL =
          "https://github.com/Dujani/cSploit-Next/releases/latest/download/release-manifest.txt";

  /** Intervalo mínimo entre comprobaciones automáticas (6 h). */
  static final long CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L;
  private static final String PREF_LAST_CHECK = "PREF_UPDATES_LAST_CHECK";

  private Context mContext = null;
  private final boolean mForce;

  public UpdateChecker(Context context){
    this(context, false);
  }

  /** @param force true para ignorar el intervalo entre comprobaciones */
  public UpdateChecker(Context context, boolean force){
    super("UpdateChecker");

    mContext = context;
    mForce = force;
  }

  private void send(String msg, Update update) {
    Intent intent = new Intent(msg);

    if(update != null)
      intent.putExtra(UpdateService.UPDATE, update);

    InternalBroadcasts.send(mContext, intent);
  }

  private void send(String msg) {
    send(msg, null);
  }

  private void send(String msg, Update update, String compatibleSummary,
                    String incompatibleSummary, String status) {
    Intent intent = new Intent(msg);
    if(update != null)
      intent.putExtra(UpdateService.UPDATE, update);
    if(compatibleSummary != null)
      intent.putExtra(EXTRA_COMPATIBLE_SUMMARY, compatibleSummary);
    if(incompatibleSummary != null)
      intent.putExtra(EXTRA_INCOMPATIBLE_SUMMARY, incompatibleSummary);
    if(status != null)
      intent.putExtra(EXTRA_STATUS, status);
    InternalBroadcasts.send(mContext, intent);
  }

  /**
   * is version {@code a} newer than {@code b} ?
   */
  private boolean isNewerThan(String a, String b) {
    return Version.valueOf(a).compareTo(Version.valueOf(b)) > 0;
  }

  private Update getApkUpdate() {
    String localVersion = org.csploit.android.core.System.getAppVersionName();
    String remoteVersion, remoteURL;
    Update update;

    // cannot retrieve installed apk version
    if(localVersion==null)
      return null;

    try {
      remoteVersion = GitHubParser.getcSploitRepo().getLastReleaseVersion();

      if(remoteVersion == null)
        return null;

      remoteURL = GitHubParser.getcSploitRepo().getLastReleaseAssetUrl();

      Logger.debug(String.format("localVersion   = %s", localVersion));
      Logger.debug(String.format("remoteVersion  = %s", remoteVersion));

      update = new ApkUpdate(mContext, remoteURL, remoteVersion);

      if(isNewerThan(remoteVersion, localVersion ))
        return update;
    } catch(Exception e){
      System.errorLogging(e);
    }
    return null;
  }

  private Update getCoreUpdate() {
    String localVersion = System.getCoreVersion();
    String platform = System.getPlatform();
    String remoteVersion, remoteURL;
    Update update;

    try {

      remoteVersion = GitHubParser.getCoreRepo().getLastReleaseVersion();

      if(remoteVersion == null)
        return null;

      remoteURL = GitHubParser.getCoreRepo().getLastReleaseAssetUrl(platform + ".");

      if(remoteURL == null) {
        Logger.warning(String.format("unsupported platform ( %s )", platform));
        platform = System.getCompatiblePlatform();
        Logger.debug(String.format("trying with '%s'", platform));

        remoteURL = GitHubParser.getCoreRepo().getLastReleaseAssetUrl(platform + ".");
      }

      Logger.debug(String.format("localVersion   = %s", localVersion));
      Logger.debug(String.format("remoteVersion  = %s", remoteVersion));

      if(remoteURL == null) {
        Logger.warning(String.format("unsupported platform ( %s )", platform));
        return null;
      }

      update = new CoreUpdate(mContext, remoteURL, remoteVersion);

      if(localVersion == null)
        return update;

      if(isNewerThan(remoteVersion, localVersion ))
        return update;
    } catch(Exception e){
      System.errorLogging(e);
    }

    return null;
  }

  private Update getRubyUpdate() {
    String localVersion = System.getLocalRubyVersion();
    String platform = System.getPlatform();
    String remoteVersion, remoteURL;
    Update update;

    try {
      remoteVersion = GitHubParser.getRubyRepo().getLastReleaseVersion();

      if(remoteVersion == null)
        return null;

      remoteURL = GitHubParser.getRubyRepo().getLastReleaseAssetUrl(platform + ".");

      if(remoteURL == null) {
        Logger.warning(String.format("unsupported platform ( %s )", platform));

        platform = System.getCompatiblePlatform();
        Logger.debug(String.format("trying with '%s'", platform));

        remoteURL = GitHubParser.getRubyRepo().getLastReleaseAssetUrl(platform + ".");
      }

      Logger.debug(String.format("localVersion   = %s", localVersion));
      Logger.debug(String.format("remoteVersion  = %s", remoteVersion));

      if(remoteURL == null) {
        Logger.warning(String.format("unsupported platform ( %s )", platform));
        return null;
      }

      update = new RubyUpdate(mContext, remoteURL, remoteVersion);

      if(localVersion == null)
        return update;

      if(isNewerThan(remoteVersion, localVersion ))
        return update;
    } catch(Exception e){
      System.errorLogging(e);
    }
    return null;
  }

  private Update getMsfUpdate() {
    String localVersion = System.getLocalMsfVersion();
    GitHubParser msfRepo = GitHubParser.getMsfRepo();
    Update update;

    try {

      String remoteUrl = msfRepo.getLastReleaseAssetUrl();
      String remoteVerison = msfRepo.getLastReleaseVersion();

      if(remoteUrl == null || remoteVerison == null)
        return null;

      update = new MsfUpdate(mContext, remoteUrl, remoteVerison);

      // Fase 2: nada de reutilizar un msf.tar.xz ya presente en
      // almacenamiento compartido (podía estar pre-plantado por otra
      // app). Toda actualización se descarga a privado y se verifica
      // contra su manifiesto firmado Ed25519.

      return update.version.equals(localVersion) ? null : update;
    } catch (Exception e) {
      System.errorLogging(e);
    }
    return null;
  }

  /** Descarga acotada siguiendo solo redirecciones HTTPS de GitHub. */
  private byte[] fetchManifest(String urlString) throws Exception {
    if (!GitHubParser.isAllowedDownloadUrl(urlString))
      return null;
    URL url = new URL(urlString);
    for (int redirect = 0; redirect <= 5; redirect++) {
      HttpURLConnection connection =
              (HttpURLConnection) url.openConnection();
      connection.setInstanceFollowRedirects(false);
      connection.setConnectTimeout(15000);
      connection.setReadTimeout(15000);
      try {
        int code = connection.getResponseCode();
        if (code >= 300 && code < 400) {
          String location = connection.getHeaderField("Location");
          if (location == null)
            return null;
          URL next = new URL(url, location);
          if (!GitHubParser.isAllowedDownloadUrl(next))
            return null;
          url = next;
          continue;
        }
        if (code != HttpURLConnection.HTTP_OK)
          return null;
        InputStream in = connection.getInputStream();
        try {
          ByteArrayOutputStream out = new ByteArrayOutputStream();
          byte[] buffer = new byte[4096];
          int read;
          while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
            if (out.size() > 65536)
              return null;
          }
          return out.toByteArray();
        } finally {
          in.close();
        }
      } finally {
        connection.disconnect();
      }
    }
    return null;
  }

  private Update buildUpdate(CompatibilityChecker.Decision decision) {
    ReleaseManifest.Component component = decision.component;
    if ("apk".equals(component.id))
      return new ApkUpdate(mContext, component.url, component.version);
    if ("core".equals(component.id))
      return new CoreUpdate(mContext, component.url, component.version);
    if ("ruby".equals(component.id))
      return new RubyUpdate(mContext, component.url, component.version);
    if ("msf".equals(component.id))
      return new MsfUpdate(mContext, component.url, component.version);
    // Cualquier otra pieza del registro: daemon, handlers,
    // herramientas, librerías y fuentes de datos.
    if (ComponentRegistry.isKnown(component.id))
      return new ComponentUpdate(mContext, component.id,
              component.url, component.version);
    return null;
  }

  private String summarize(
          List<CompatibilityChecker.Decision> decisions,
          boolean withReason) {
    StringBuilder sb = new StringBuilder();
    for (CompatibilityChecker.Decision decision : decisions) {
      if (sb.length() > 0)
        sb.append('\n');
      // Nombre visible localizado + (id) entre paréntesis: el id
      // sigue siendo la clave que parsea UpdatesSettingsActivity.
      ComponentRegistry.Info info =
              ComponentRegistry.get(decision.componentId);
      String name = info != null
              ? ComponentNames.displayName(mContext, info)
              : decision.componentId;
      sb.append('[').append(mContext.getString(withReason
                      ? R.string.update_mark_incompatible
                      : R.string.update_mark_compatible)).append("] ")
              .append(name).append(" (").append(decision.componentId)
              .append("): ")
              .append(decision.currentVersion == null
                      ? mContext.getString(R.string.ui_not_installed)
                      : decision.currentVersion)
              .append(" -> ").append(decision.offeredVersion);
      if (withReason && decision.reason != null)
        sb.append(" (").append(decision.reason).append(')');
    }
    return sb.length() == 0 ? null : sb.toString();
  }

  /**
   * Comprobación principal: manifiesto de release firmado.
   * Devuelve true si el manifiesto se pudo verificar y ya se
   * envió el resultado; false si no hay manifiesto/clave/red y
   * toca el camino heredado (que UpdateService sigue verificando
   * por firma antes de instalar nada).
   */
  private boolean checkSignedReleaseManifest(SharedPreferences prefs,
                                             Set<String> enabled) {
    if (!UpdateManifest.isPublicKeyConfigured()) {
      Logger.warning("UpdateChecker: clave de firma sin configurar; "
              + "no se pueden verificar actualizaciones compatibles");
      return false;
    }
    String manifestUrl = prefs.getString("PREF_RELEASE_MANIFEST_URL",
            DEFAULT_RELEASE_MANIFEST_URL);
    ReleaseManifest manifest;
    try {
      byte[] bytes = fetchManifest(manifestUrl);
      if (bytes == null)
        return false;
      manifest = ReleaseManifest.parseAndVerify(bytes);
    } catch (Exception e) {
      System.errorLogging(e);
      return false;
    }
    if (manifest == null) {
      Logger.warning("UpdateChecker: manifiesto de release no válido "
              + "o firma incorrecta; se rechaza");
      return false;
    }

    Map<String, String> current = new HashMap<String, String>();
    current.put("apk", System.getAppVersionName());
    current.put("core", System.getCoreVersion());
    current.put("ruby", System.getLocalRubyVersion());
    current.put("msf", System.getLocalMsfVersion());
    // Resto del registro: versión activa en components/<id>.
    ComponentInstaller installer = new ComponentInstaller(
            new java.io.File(mContext.getFilesDir(), "components"));
    for (String id : ComponentRegistry.ids())
      if (!current.containsKey(id))
        current.put(id, installer.installedVersion(id));

    String abi = android.os.Build.SUPPORTED_ABIS.length > 0
            ? android.os.Build.SUPPORTED_ABIS[0] : null;
    CompatibilityChecker.DeviceProfile device =
            new CompatibilityChecker.DeviceProfile(abi,
                    android.os.Build.VERSION.SDK_INT,
                    System.getAppVersionName());

    List<CompatibilityChecker.Decision> decisions =
            CompatibilityChecker.evaluate(current, manifest, enabled,
                    device);
    List<CompatibilityChecker.Decision> compatible =
            CompatibilityChecker.compatible(decisions);
    List<CompatibilityChecker.Decision> incompatible =
            CompatibilityChecker.incompatible(decisions);
    String compatibleSummary = summarize(compatible, false);
    String incompatibleSummary = summarize(incompatible, true);

    if (!compatible.isEmpty()) {
      // Se instala de uno en uno: al terminar, MainFragment
      // relanza el comprobador y ofrece el siguiente.
      Update update = buildUpdate(compatible.get(0));
      if (update != null) {
        send(UPDATE_AVAILABLE, update, compatibleSummary,
                incompatibleSummary, null);
        return true;
      }
    }
    if (!incompatible.isEmpty()) {
      send(UPDATE_INCOMPATIBLE, null, null, incompatibleSummary, null);
      return true;
    }
    send(UPDATE_NOT_AVAILABLE, null, null, null, null);
    return true;
  }

  public void run(){

    send(UPDATE_CHECKING);

    Logger.debug("Service started.");

    SharedPreferences prefs = System.getSettings();

    // Periódica razonable: al abrir y como mucho cada 6 h,
    // salvo forzado (tras actualizar) o core sin instalar.
    long now = java.lang.System.currentTimeMillis();
    long lastCheck = prefs.getLong(PREF_LAST_CHECK, 0);
    if (!mForce && System.isCoreInstalled()
            && now - lastCheck < CHECK_INTERVAL_MS) {
      Logger.debug("UpdateChecker: comprobación reciente, se omite");
      send(UPDATE_NOT_AVAILABLE);
      return;
    }
    prefs.edit().putLong(PREF_LAST_CHECK, now).apply();

    boolean checkApp = prefs.getBoolean("PREF_UPDATES_APP", true);

    boolean checkCore = prefs.getBoolean("PREF_UPDATES_CORE", true);

    boolean canCheckMsf = System.isCoreInitialized() && prefs.getBoolean("MSF_ENABLED", true);

    boolean checkRuby = canCheckMsf && prefs.getBoolean("PREF_UPDATES_RUBY", true);

    boolean checkMsf = canCheckMsf && prefs.getBoolean("PREF_UPDATES_MSF", true) &&
            System.getLocalRubyVersion() != null;

    Set<String> enabled = new HashSet<String>(
            ComponentRegistry.ids());
    if (!checkApp)
      enabled.remove("apk");
    if (!checkCore)
      enabled.remove("core");
    if (!checkRuby)
      enabled.remove("ruby");
    if (!checkMsf)
      enabled.remove("msf");

    if (checkSignedReleaseManifest(prefs, enabled)) {
      Logger.debug("Service stopped.");
      return;
    }

    // Sin manifiesto firmado verificable (sin clave real, sin
    // release publicada o sin red): estado claro y camino
    // heredado. Nada se instala sin firma: UpdateService lo
    // rechaza antes de extraer/instalar.
    String status = UpdateManifest.isPublicKeyConfigured()
            ? "Sin manifiesto de actualizaciones firmado disponible"
            : "Clave de firma de actualizaciones sin configurar";

    Update update = null;

    if(checkApp)
      update = getApkUpdate();

    if(update == null && checkCore)
      update = getCoreUpdate();

    if(update == null && checkRuby)
      update = getRubyUpdate();

    if(update == null && checkMsf)
      update = getMsfUpdate();

    if(update != null) {
      send(UPDATE_AVAILABLE, update, null, null, status);
    } else {
      send(UPDATE_NOT_AVAILABLE, null, null, null, status);
    }

    Logger.debug("Service stopped.");
  }
}
