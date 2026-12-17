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

import org.csploit.android.BuildConfig;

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
import org.csploit.android.update.ComponentNames;
import org.csploit.android.update.ComponentRegistry;
import org.csploit.android.update.ComponentUpdate;
import org.csploit.android.update.ReleaseManifest;
import org.csploit.android.update.Update;
import org.csploit.android.update.InstalledVersions;
import org.csploit.android.update.UpdateHistory;
import org.csploit.android.update.UpdateManifest;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;


public class UpdateChecker extends Thread
{
  public static final String UPDATE_CHECKING = BuildConfig.APPLICATION_ID + ".UpdateChecker.action.CHECKING";
  public static final String UPDATE_AVAILABLE = BuildConfig.APPLICATION_ID + ".UpdateChecker.action.UPDATE_AVAILABLE";
  public static final String UPDATE_NOT_AVAILABLE = BuildConfig.APPLICATION_ID + ".UpdateChecker.action.UPDATE_NOT_AVAILABLE";
  /** Hay versión más nueva pero incompatible: solo aviso, no instalar. */
  public static final String UPDATE_INCOMPATIBLE = BuildConfig.APPLICATION_ID + ".UpdateChecker.action.UPDATE_INCOMPATIBLE";
  /** Resumen legible de actualizaciones compatibles (actual -> nueva). */
  public static final String EXTRA_COMPATIBLE_SUMMARY = "compatible_summary";
  /** Resumen legible de versiones nuevas incompatibles y motivo. */
  public static final String EXTRA_INCOMPATIBLE_SUMMARY = "incompatible_summary";
  /** Estado cuando no hay manifiesto/clave: texto claro para la UI. */
  public static final String EXTRA_STATUS = "update_status";
  /** Notas de cambios firmadas por componente (HashMap id->texto). */
  public static final String EXTRA_CHANGELOGS = "changelogs";
  /**
   * Todos los compatibles instalables (ArrayList&lt;Update&gt;),
   * en orden de instalación (APK al final): al aceptar se
   * instalan todos seguidos, no solo el primero re-preguntando.
   */
  public static final String EXTRA_UPDATES = "compatible_updates";

  /** Manifiesto de release firmado publicado junto a los assets. */
  public static final String DEFAULT_RELEASE_MANIFEST_URL =
          "https://github.com/Dujani/android.native/releases/download/core-v2.0.1/release-manifest.txt";

  /**
   * Valor por defecto erróneo que preferences.xml persistía en
   * instalaciones anteriores (repo cSploit-Next, sin ese asset:
   * 404). Tapaba la URL correcta del código y la app decía «Aún
   * no hay manifiesto firmado disponible» aunque el manifiesto
   * firmado sí existe. Se migra al correcto; una URL distinta
   * puesta por el usuario se respeta.
   */
  static final String LEGACY_WRONG_MANIFEST_URL =
          "https://github.com/Dujani/cSploit-Next/releases/latest/download/release-manifest.txt";

  /**
   * Default anterior (core-v2.0.0): su manifiesto no traía apk,
   * core ni datos de nmap/ettercap. Quien lo tenga persistido
   * como default se migra al de core-v2.0.1; una URL distinta
   * puesta por el usuario se respeta.
   */
  static final String LEGACY_CORE_200_MANIFEST_URL =
          "https://github.com/Dujani/android.native/releases/download/core-v2.0.0/release-manifest.txt";

  /** URL efectiva del manifiesto: migra el default erróneo. */
  public static String resolveManifestUrl(String stored) {
    if (stored == null || stored.trim().length() == 0
            || LEGACY_WRONG_MANIFEST_URL.equals(stored.trim())
            || LEGACY_CORE_200_MANIFEST_URL.equals(stored.trim()))
      return DEFAULT_RELEASE_MANIFEST_URL;
    return stored.trim();
  }

  /** Intervalo mínimo entre comprobaciones automáticas (6 h). */
  static final long CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L;
  private static final String PREF_LAST_CHECK = "PREF_UPDATES_LAST_CHECK";

  private Context mContext = null;
  private final boolean mForce;
  /**
   * Motivo concreto de que el manifiesto firmado no cargara
   * (HTTP, redirección, red, firma...). Antes todo caía en el
   * genérico «Sin manifiesto...» y en pantalla no se sabía si
   * era la URL, la red o la firma; ahora el estado lo dice.
   */
  private String mManifestFailure;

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

  /**
   * Resultado terminal de una comprobación real: se persiste
   * (último resultado + historial) antes de anunciar, para que la
   * pantalla de Actualizaciones muestre lo último comprobado al
   * abrir sin fingir un estado nuevo.
   */
  private void sendResult(String msg, Update update,
                          String compatibleSummary,
                          String incompatibleSummary, String status,
                          HashMap<String, String> changelogs) {
    sendResult(msg, update, compatibleSummary,
            incompatibleSummary, status, changelogs, null);
  }

  private void sendResult(String msg, Update update,
                          String compatibleSummary,
                          String incompatibleSummary, String status,
                          HashMap<String, String> changelogs,
                          ArrayList<Update> updates) {
    sendResult(msg, update, compatibleSummary,
            incompatibleSummary, status, changelogs, updates, null);
  }

  private void sendResult(String msg, Update update,
                          String compatibleSummary,
                          String incompatibleSummary, String status,
                          HashMap<String, String> changelogs,
                          ArrayList<Update> updates,
                          HashMap<String, String> offered) {
    UpdateHistory.saveLastResult(System.getSettings(),
            compatibleSummary, incompatibleSummary, status,
            changelogs, offered);
    String detail = status != null ? status
            : compatibleSummary != null ? compatibleSummary
            : incompatibleSummary != null ? incompatibleSummary
            : "sin actualizaciones";
    UpdateHistory.record(System.getSettings(), "comprobacion",
            detail.replace('\n', ';'));
    Intent intent = new Intent(msg);
    if (update != null)
      intent.putExtra(UpdateService.UPDATE, update);
    if (compatibleSummary != null)
      intent.putExtra(EXTRA_COMPATIBLE_SUMMARY, compatibleSummary);
    if (incompatibleSummary != null)
      intent.putExtra(EXTRA_INCOMPATIBLE_SUMMARY,
              incompatibleSummary);
    if (status != null)
      intent.putExtra(EXTRA_STATUS, status);
    if (changelogs != null && !changelogs.isEmpty())
      intent.putExtra(EXTRA_CHANGELOGS, changelogs);
    if (updates != null && !updates.isEmpty())
      intent.putExtra(EXTRA_UPDATES, updates);
    InternalBroadcasts.send(mContext, intent);
  }

  /**
   * is version {@code a} newer than {@code b} ?
   */
  private boolean isNewerThan(String a, String b) {
    return Version.valueOf(a).compareTo(Version.valueOf(b)) > 0;
  }

  /** Notas de la release de GitHub, o null si no se pueden leer. */
  private String releaseChangelog(GitHubParser repo, String version) {
    try {
      String body = repo.getReleaseBody(version);
      return body != null && body.trim().length() > 0
              ? body.trim() : null;
    } catch (Exception e) {
      return null;
    }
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
      update.changelog = releaseChangelog(
              GitHubParser.getcSploitRepo(), remoteVersion);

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
      update.changelog = releaseChangelog(
              GitHubParser.getCoreRepo(), remoteVersion);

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
      update.changelog = releaseChangelog(
              GitHubParser.getRubyRepo(), remoteVersion);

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
      update.changelog = releaseChangelog(msfRepo, remoteVerison);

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
    if (!GitHubParser.isAllowedDownloadUrl(urlString)) {
      mManifestFailure = "URL de manifiesto no permitida: "
              + urlString;
      Logger.warning("UpdateChecker: " + mManifestFailure);
      return null;
    }
    URL url = new URL(urlString);
    for (int redirect = 0; redirect <= 5; redirect++) {
      HttpURLConnection connection =
              (HttpURLConnection) url.openConnection();
      connection.setInstanceFollowRedirects(false);
      connection.setConnectTimeout(15000);
      connection.setReadTimeout(15000);
      connection.setRequestProperty("User-Agent", "cSploit-Next");
      connection.setRequestProperty("Accept", "text/plain");
      try {
        int code = connection.getResponseCode();
        if (code >= 300 && code < 400) {
          String location = connection.getHeaderField("Location");
          if (location == null) {
            mManifestFailure = "redirección del manifiesto sin "
                    + "destino (HTTP " + code + ")";
            Logger.warning("UpdateChecker: " + mManifestFailure);
            return null;
          }
          URL next = new URL(url, location);
          // GitHub redirige a release-assets.githubusercontent.com,
          // permitido por isAllowedDownloadUrl (*.githubusercontent.com).
          if (!GitHubParser.isAllowedDownloadUrl(next)) {
            mManifestFailure = "redirección del manifiesto a un "
                    + "host no permitido: " + next.getHost();
            Logger.warning("UpdateChecker: " + mManifestFailure);
            return null;
          }
          url = next;
          continue;
        }
        if (code != HttpURLConnection.HTTP_OK) {
          mManifestFailure = "HTTP " + code + " al descargar el "
                  + "manifiesto de " + url.getHost() + url.getPath();
          Logger.warning("UpdateChecker: " + mManifestFailure);
          return null;
        }
        InputStream in = connection.getInputStream();
        try {
          ByteArrayOutputStream out = new ByteArrayOutputStream();
          byte[] buffer = new byte[4096];
          int read;
          while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
            if (out.size() > 65536) {
              mManifestFailure = "manifiesto demasiado grande";
              return null;
            }
          }
          return out.toByteArray();
        } finally {
          in.close();
        }
      } finally {
        connection.disconnect();
      }
    }
    mManifestFailure = "demasiadas redirecciones del manifiesto";
    return null;
  }

  private Update buildUpdate(CompatibilityChecker.Decision decision) {
    ReleaseManifest.Component component = decision.component;
    Update update = null;
    if ("apk".equals(component.id))
      update = new ApkUpdate(mContext, component.url, component.version);
    else if ("core".equals(component.id))
      update = new CoreUpdate(mContext, component.url, component.version);
    // Ruby/MSF del manifiesto firmado también van como
    // componente con overlay sobre filesDir: su paquete trae
    // tools/ruby y tools/msf, mientras que Ruby/MsfUpdate
    // extraían en filesDir/ruby|msf y quedaba
    // filesDir/ruby/tools/ruby (no consumible de verdad). El
    // camino heredado de GitHub sigue usando Ruby/MsfUpdate.
    // Igual el resto de piezas consumibles (daemon, cliente,
    // handlers, herramientas, librerías, gemas y datos con
    // overlay); las no consumibles ya vienen marcadas no
    // compatibles y nunca llegan aquí.
    else if (ComponentRegistry.isKnown(component.id))
      update = new ComponentUpdate(mContext, component.id,
              component.url, component.version);
    if (update != null) {
      update.changelog = component.changelog;
      // Hash/tamaño del manifiesto de release firmado: la
      // descarga debe coincidir con ellos además de con el
      // manifiesto por asset.
      update.expectedSha256 = component.sha256;
      update.expectedSize = component.size;
    }
    return update;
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
      mManifestFailure = "clave de firma sin configurar";
      Logger.warning("UpdateChecker: clave de firma sin configurar; "
              + "no se pueden verificar actualizaciones compatibles");
      return false;
    }
    String storedUrl = prefs.getString("PREF_RELEASE_MANIFEST_URL",
            DEFAULT_RELEASE_MANIFEST_URL);
    String manifestUrl = resolveManifestUrl(storedUrl);
    if (!manifestUrl.equals(storedUrl))
      // Corregir también el valor persistido para que Ajustes
      // muestre la URL real que se está usando.
      prefs.edit().putString("PREF_RELEASE_MANIFEST_URL",
              manifestUrl).apply();
    ReleaseManifest manifest;
    try {
      byte[] bytes = fetchManifest(manifestUrl);
      if (bytes == null)
        return false;
      manifest = ReleaseManifest.parseAndVerify(bytes);
    } catch (Exception e) {
      // Sin red/DNS/TLS: el motivo real, no un genérico.
      mManifestFailure = "no se pudo descargar el manifiesto ("
              + e.getClass().getSimpleName()
              + (e.getMessage() != null
                      ? ": " + e.getMessage() : "") + ")";
      System.errorLogging(e);
      return false;
    }
    if (manifest == null) {
      mManifestFailure = "manifiesto descargado pero no válido "
              + "o firma incorrecta; se rechaza";
      Logger.warning("UpdateChecker: " + mManifestFailure);
      return false;
    }
    mManifestFailure = null;

    // Versiones instaladas reales: VERSION de core/ruby/msf,
    // puntero current, overlay aplicado, VERSION de cada
    // herramienta y manifiesto local del core si existe.
    Map<String, String> current = InstalledVersions.readAll(
            mContext.getFilesDir(),
            new java.io.File(System.getRubyPath()),
            new java.io.File(System.getMsfPath()),
            System.getAppVersionName());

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

    HashMap<String, String> changelogs =
            new HashMap<String, String>();
    // Versión disponible de todo lo que trae el manifiesto,
    // también lo ya instalado/al día: la tarjeta la muestra
    // junto a la instalada real o «No descargado».
    HashMap<String, String> offered =
            new HashMap<String, String>();
    for (CompatibilityChecker.Decision decision : decisions) {
      offered.put(decision.componentId,
              decision.component.version);
      if (decision.component.changelog != null)
        changelogs.put(decision.componentId,
                decision.component.changelog);
    }
    if (!compatible.isEmpty()) {
      // Todos los compatibles en una cola (APK al final, para
      // que el instalador del sistema no corte el resto): al
      // aceptar el diálogo se instalan seguidos sin re-preguntar
      // por cada uno. El Update suelto es el primero de la cola.
      ArrayList<Update> updates = new ArrayList<Update>();
      Update apkUpdate = null;
      for (CompatibilityChecker.Decision decision : compatible) {
        Update candidate = buildUpdate(decision);
        if (candidate == null)
          continue;
        if ("apk".equals(decision.componentId))
          apkUpdate = candidate;
        else
          updates.add(candidate);
      }
      if (apkUpdate != null)
        updates.add(apkUpdate);
      if (!updates.isEmpty()) {
        sendResult(UPDATE_AVAILABLE, updates.get(0),
                compatibleSummary, incompatibleSummary, null,
                changelogs, updates, offered);
        return true;
      }
    }
    if (!incompatible.isEmpty()) {
      sendResult(UPDATE_INCOMPATIBLE, null, null,
              incompatibleSummary, null, changelogs, null, offered);
      return true;
    }
    sendResult(UPDATE_NOT_AVAILABLE, null, null, null, null,
            changelogs, null, offered);
    return true;
  }

  public void run(){
    try { runCheck(); } catch (Throwable t) {
      try { System.errorLogging(t instanceof Exception ? (Exception) t : new Exception(t)); } catch (Throwable ignored) {}
      try { send(UPDATE_NOT_AVAILABLE); } catch (Throwable ignored) {}
    }
  }

  private void runCheck(){

    send(UPDATE_CHECKING);

    Logger.debug("Service started.");

    SharedPreferences prefs = System.getSettings();

    // Periódica razonable: al abrir y como mucho cada 6 h,
    // salvo forzado (tras actualizar) o core sin instalar.
    long now = java.lang.java.lang.System.currentTimeMillis();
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

    // Manifiesto firmado: ruby/msf/gemas se evalúan en conjunto
    // por sus requires, sin exigir core inicializado ni ruby ya
    // instalado (si no, en una instalación nueva ruby/msf
    // quedaban desactivados y las gemas salían no compatibles
    // por requerirlos). Solo mandan los ajustes del usuario.
    // El camino heredado conserva sus requisitos de siempre.
    boolean checkRuby = prefs.getBoolean("PREF_UPDATES_RUBY", true);

    boolean checkMsf = prefs.getBoolean("MSF_ENABLED", true)
            && prefs.getBoolean("PREF_UPDATES_MSF", true);

    boolean legacyCheckRuby = canCheckMsf && checkRuby;

    boolean legacyCheckMsf = canCheckMsf && checkMsf &&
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
    // PREF_UPDATES_GEMS excluye las gemas de la comprobación
    // (msf-gems{,-pure}). Ojo: si
    // msf las requiere y están desactivadas, el conjunto
    // ruby/msf/gemas se marca no compatible con ese motivo.
    if (!prefs.getBoolean("PREF_UPDATES_GEMS", true)) {
      enabled.remove("msf-gems");
      enabled.remove("msf-gems-pure");
    }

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
                    + (mManifestFailure != null
                            ? ": " + mManifestFailure : "")
            : "Clave de firma de actualizaciones sin configurar";

    Update update = null;

    if(checkApp)
      update = getApkUpdate();

    if(update == null && checkCore)
      update = getCoreUpdate();

    if(update == null && legacyCheckRuby)
      update = getRubyUpdate();

    if(update == null && legacyCheckMsf)
      update = getMsfUpdate();

    HashMap<String, String> changelogs =
            new HashMap<String, String>();
    if (update != null && update.changelog != null) {
      String id = UpdateFlow.componentIdOf(update);
      if (id != null)
        changelogs.put(id, update.changelog);
    }
    if(update != null) {
      sendResult(UPDATE_AVAILABLE, update, null, null, status,
              changelogs);
    } else {
      sendResult(UPDATE_NOT_AVAILABLE, null, null, null, status,
              changelogs);
    }

    Logger.debug("Service stopped.");
  }
}
