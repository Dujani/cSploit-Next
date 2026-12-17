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
package org.csploit.android.core;

import android.app.ActivityManager;
import android.app.ActivityManager.RunningServiceInfo;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PackageManager.NameNotFoundException;
import android.net.wifi.WifiManager;
import android.net.wifi.WifiManager.WifiLock;
import android.os.Build;
import android.os.Environment;
import android.os.PowerManager;
import android.os.PowerManager.WakeLock;
import android.preference.PreferenceManager;
import androidx.annotation.Nullable;
import androidx.fragment.app.FragmentActivity;
import androidx.appcompat.app.AppCompatActivity;
import android.util.SparseIntArray;

import org.apache.commons.compress.utils.IOUtils;
import org.csploit.android.R;
import org.csploit.android.WifiScannerFragment;
import org.csploit.android.gui.dialogs.FatalDialog;
import org.csploit.android.helpers.NetworkHelper;
import org.csploit.android.helpers.ThreadHelper;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.GitHubParser;
import org.csploit.android.net.Network;
import org.csploit.android.net.RemoteReader;
import org.csploit.android.net.Target;
import org.csploit.android.net.Target.Exploit;
import org.csploit.android.net.http.proxy.HTTPSRedirector;
import org.csploit.android.net.http.proxy.Proxy;
import org.csploit.android.net.http.server.Server;
import org.csploit.android.net.metasploit.MsfExploit;
import org.csploit.android.net.metasploit.Payload;
import org.csploit.android.net.metasploit.RPCClient;
import org.csploit.android.net.metasploit.Session;
import org.csploit.android.services.Services;
import org.csploit.android.tools.ToolBox;
import org.csploit.android.update.ComponentOverlay;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.Reader;
import java.io.StringWriter;
import java.io.Writer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.Socket;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Observer;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

public class System {
  public static final String SESSION_MAGIC = "cSploitSession";

  private static final String ERROR_LOG_FILENAME = "csploit-debug-error.log";
  private static final Pattern SERVICE_PARSER = Pattern.compile("^([^\\s]+)\\s+(\\d+).*$", Pattern.CASE_INSENSITIVE);
  public static int HTTP_PROXY_PORT = 8080;
  public static int HTTP_SERVER_PORT = 8081;
  public static int HTTPS_REDIR_PORT = 8082;
  public static int MSF_RPC_PORT = 55553;

  public static final String IPV4_FORWARD_FILEPATH = "/proc/sys/net/ipv4/ip_forward";

  private static boolean mInitialized = false;
  private static String mLastError = "";
  private static Context mContext = null;
  private static volatile WifiLock mWifiLock = null;
  private static volatile WakeLock mWakeLock = null;
  private static Network mNetwork = null;
  private static final SortedSet<Target> mTargets = new TreeSet<>();
  private static Target mCurrentTarget = null;
  private static Map<String, String> mServices = null;
  private static Map<String, String> mPorts = null;
  private static Map<Integer, String> mVendors = null;
  private static SparseIntArray mOpenPorts = null;

  // registered plugins
  private static ArrayList<Plugin> mPlugins = null;
  private static Plugin mCurrentPlugin = null;
  // toolbox singleton
  private static ToolBox mTools = null;

  private static volatile HTTPSRedirector mRedirector = null;
  private static volatile Proxy mProxy = null;
  private static volatile Server mServer = null;

  private static String mIfname = null;
  private static String mStoragePath = null;
  private static String mSessionName = null;

  private static String mApkVersion = null;

  private static Object mCustomData = null;

  private static RPCClient mMsfRpc = null;
  private static Exploit mExploit = null;
  private static Payload mPayload = null;
  private static Session mMsfSession = null;

  private static boolean mCoreInitialized = false;

  private static KnownIssues mKnownIssues = null;

  private static Observer targetListObserver = null;

  private final static LinkedList<SettingReceiver> mSettingReceivers = new LinkedList<SettingReceiver>();

  public static void init(Context context) throws Exception {
    mContext = context;
    try {
      Logger.debug("initializing System...");
      mStoragePath = getSettings().getString("PREF_SAVE_PATH", Environment.getExternalStorageDirectory().toString());
      mSessionName = "csploit-session-" + java.lang.java.lang.System.currentTimeMillis();
      mKnownIssues = new KnownIssues();
      mPlugins = new ArrayList<>();
      mOpenPorts = new SparseIntArray(3);
      mServices = new HashMap<>();
      mPorts = new HashMap<>();

      // if we are here, network initialization didn't throw any error, lock wifi
      WifiManager wifiManager = (WifiManager) mContext.getSystemService(Context.WIFI_SERVICE);

      if (mWifiLock == null)
        mWifiLock = wifiManager.createWifiLock(WifiManager.WIFI_MODE_FULL, "wifiLock");

      if (!mWifiLock.isHeld())
        mWifiLock.acquire();

      // wake lock if enabled
      if (getSettings().getBoolean("PREF_WAKE_LOCK", true)) {
        PowerManager powerManager = (PowerManager) mContext.getSystemService(Context.POWER_SERVICE);

        if (mWakeLock == null)
          mWakeLock = powerManager.newWakeLock(PowerManager.FULL_WAKE_LOCK, "csploit:wakeLock");

        if (!mWakeLock.isHeld())
          mWakeLock.acquire();
      }

      // set ports
      try {
        HTTP_PROXY_PORT = Integer.parseInt(getSettings().getString("PREF_HTTP_PROXY_PORT", "8080"));
        HTTP_SERVER_PORT = Integer.parseInt(getSettings().getString("PREF_HTTP_SERVER_PORT", "8081"));
        HTTPS_REDIR_PORT = Integer.parseInt(getSettings().getString("PREF_HTTPS_REDIRECTOR_PORT", "8082"));
        MSF_RPC_PORT = Integer.parseInt(getSettings().getString("MSF_RPC_PORT", "55553"));
      } catch (NumberFormatException e) {
        HTTP_PROXY_PORT = 8080;
        HTTP_SERVER_PORT = 8081;
        HTTPS_REDIR_PORT = 8082;
        MSF_RPC_PORT = 55553;
      }

      // initialize network data at the end
      uncaughtReloadNetworkMapping();

      if(isCoreInstalled()) {
        // Fase 2: mantener users (600) sincronizado con el secreto por
        // instalación en cada arranque de la app.
        try {
          DaemonSecret.installIntoCore(mContext, getCorePath());
        } catch (IOException e) {
          Logger.error("cannot prepare daemon secret: " + e.getMessage());
        }
        reapplyComponentOverlays();
        beginLoadServicesAndVendors();
      }
    } catch (Exception e) {
      if (!(e instanceof NoRouteToHostException))
        errorLogging(e);

      throw e;
    }
  }

  /**
   * Reaplica los componentes activados (overlay sobre tools/) si
   * el core los sobrescribió o es el primer arranque tras
   * activarlos: la ejecución consume la versión activada, con el
   * core como fallback si el overlay falla.
   */
  private static void reapplyComponentOverlays() {
    try {
      int reapplied = ComponentOverlay.reapplyAll(
              mContext.getFilesDir());
      if (reapplied > 0)
        Logger.debug("component overlays reapplied: " + reapplied);
    } catch (Exception e) {
      errorLogging(e);
    }
  }

  private static void beginLoadServicesAndVendors() {
    ThreadHelper.getSharedExecutor().execute(new Runnable() {
      @Override
      public void run() {
        preloadVendors();
        preloadServices();
      }
    });
  }

  public static void onCoreInstalled() {
    // Fase 2: tras instalar/actualizar el core, sobrescribir cualquier
    // users que trajera el archivo extraído con el secreto por
    // instalación (600) y borrar un daemon.conf residual.
    try {
      DaemonSecret.installIntoCore(mContext, getCorePath());
    } catch (IOException e) {
      Logger.error("cannot prepare daemon secret: " + e.getMessage());
    }
    // El core nuevo sobrescribe tools/: reaplicar encima los
    // componentes activados antes de leer datos de nmap.
    reapplyComponentOverlays();
    beginLoadServicesAndVendors();
  }

  public static void reloadTools() {
    getTools().reload();
  }

  public static class SuException extends Exception {
    public SuException() {
      super("super user access denied");
    }
  }

  public static class DaemonException extends Exception {
    public DaemonException(String message) {
      super(message);
    }
  }

  private static void startCoreDaemon() throws SuException, DaemonException {
    boolean access_granted = false;
    DataOutputStream writer = null;
    BufferedReader reader = null;
    String line;
    int ret = -1;

    try {
      // Fase 2: users (600) con el secreto por instalación, escrito
      // antes de que el daemon root arranque y lo lea. El secreto nunca
      // va por argv ni por el entorno; el uid de la app sí va por argv
      // (--app-uid), porque no es secreto y así no puede quedar
      // obsoleto en un fichero (fuera daemon.conf).
      DaemonSecret.installIntoCore(mContext, getCorePath());

      Process shell = Runtime.getRuntime().exec("su");
      writer = new DataOutputStream(shell.getOutputStream());
      String cmd;

      cmd = String.format("{ echo 'ACCESS GRANTED' >&2; cd '%s' && exec ./start_daemon.sh --app-uid=%d ;} || exit 1\n",
              System.getCorePath(), android.os.Process.myUid());

      writer.write(cmd.getBytes());
      writer.flush();

      ret = shell.waitFor();

      if (ret != 0) {
        reader = new BufferedReader(new InputStreamReader(shell.getErrorStream()));

        while ((line = reader.readLine()) != null) {
          if (line.equals("ACCESS GRANTED")) {
            access_granted = true;
            Logger.debug("'ACCESS GRANTED' found");
          } else
            Logger.warning("STDERR: " + line);
        }
      } else
        access_granted = true;

    } catch (IOException e) {
      // command "su" not found or cannot write to it's stdin
      Logger.error(e.getMessage());
    } catch (InterruptedException e) {
      // interrupted while waiting for shell exit value
      Logger.error(e.getMessage());
    } finally {
      if (writer != null)
        try {
          writer.close();
        } catch (IOException ignored) {
        }
      if (reader != null)
        try {
          reader.close();
        } catch (IOException ignored) {
        }
    }

    mKnownIssues.fromFile(String.format("%s/issues", getCorePath()));

    if (!access_granted)
      throw new SuException();

    if (ret != 0) {
      File log = new File(System.getCorePath(), "cSploitd.log");
      DaemonException daemonException = new DaemonException("core daemon returned " + ret);
   /*   if (log.exists() && log.canRead()) {
        ACRAConfiguration conf = ACRA.getConfig();
        conf.setApplicationLogFile(log.getAbsolutePath());
        ACRA.setConfig(conf);
        ACRA.getErrorReporter().handleException(daemonException, false);
      }*/
      throw daemonException;
    }
  }

  /**
   * Fase 2: autentica contra el daemon con el secreto por instalación
   * (DaemonSecret) vía Client.Login, nunca con una credencial fija.
   * Antes de autenticar reescribe <core>/users (600) con el secreto;
   * el daemon root comprueba el HMAC del desafío y SO_PEERCRED contra
   * el --app-uid con el que arrancó. Si el daemon ya estaba corriendo
   * con un users anterior (p. ej. tras borrar datos de la app), la
   * autenticación fallará y el llamante debe reiniciarlo; no hay
   * fallback a ninguna clave fija.
   */
  private static boolean authenticateDaemon() {
    if (Client.isAuthenticated())
      return true;
    try {
      String secret = DaemonSecret.installIntoCore(mContext, getCorePath());
      return Client.Login(DaemonSecret.DAEMON_USER, secret);
    } catch (IOException e) {
      Logger.error("cannot prepare daemon secret: " + e.getMessage());
      return false;
    }
  }

  /**
   * shutdown the core daemon
   */
  public static void shutdownCoreDaemon() {
    if (!Client.isConnected() && !Client.Connect(getCorePath() + "/cSploitd.sock")) {
      return; // daemon is not running
    }
    // Shutdown exige sesión autenticada (Login con el secreto por
    // instalación): sin ella el daemon lo rechazaría, así que no se
    // finge un apagado que no ha ocurrido.
    if (!authenticateDaemon()) {
      Logger.error("cannot login to daemon, not shutting it down");
      Client.Disconnect();
      mCoreInitialized = false;
      return;
    }
    Client.Shutdown();
    Client.Disconnect();

    mCoreInitialized = false;
    Services.getNetworkRadar().onAutoScanChanged();
  }

  public static void initCore() throws DaemonException, SuException {

    if (mCoreInitialized)
      return;

    String socket_path = getCorePath() + "/cSploitd.sock";

    if (!Client.isConnected()) {
      if (!Client.Connect(socket_path)) {
        startCoreDaemon();
        if (!Client.Connect(socket_path))
          throw new DaemonException("cannot connect to core daemon");
      }
    }

    if (!authenticateDaemon()) {
      throw new DaemonException("cannot login to core daemon");
    }

    if (!Client.LoadHandlers()) {
      throw new DaemonException("cannot load handlers");
    }

    ChildManager.storeHandlers();

    reloadTools();

    mCoreInitialized = true;
    Services.getNetworkRadar().onAutoScanChanged();
    if (getNetwork() != null)
      getNetwork().onCoreAttached();
  }

  public static void setIfname(String ifname) {
    mIfname = ifname;
  }

  public static String getIfname() {
    return mIfname;
  }

  public static boolean reloadNetworkMapping() {
    try {
      uncaughtReloadNetworkMapping();
      return true;
    } catch (NoRouteToHostException nrthe) {
      // Sin WiFi/LAN real: uncaughtReloadNetworkMapping ya dejo la
      // app sin red local ni dispositivos sembrados.
    } catch (Exception e) {
      errorLogging(e);
    }
    return false;
  }

  private static void uncaughtReloadNetworkMapping() throws UnknownHostException, SocketException {
    Network network;
    try {
      network = new Network(mContext, mIfname);
    } catch (NoRouteToHostException nrthe) {
      // Solo datos moviles/VPN o sin conexion: no hay red local.
      // Se retira cualquier red anterior y sus objetivos para no
      // mostrar una «red local» que ya no existe (ni sembrar la
      // interfaz movil con puerta 0.0.0.0).
      mNetwork = null;
      mIfname = null;
      mInitialized = false;
      synchronized (mTargets) {
        mTargets.clear();
      }
      notifyTargetListChanged();
      throw nrthe;
    }
    mNetwork = network;
    mIfname = mNetwork.getInterface().getName();

    reset();

    mInitialized = true;
  }

  public static boolean checkNetworking(final FragmentActivity current) {
    if (mNetwork == null || !mNetwork.isConnected()) {

      Intent intent = new Intent();
      intent.putExtra(WifiScannerFragment.CONNECTED, false);
      current.setResult(AppCompatActivity.RESULT_OK, intent);

      String title = current.getString(R.string.error);
      String message = current.getString(R.string.wifi_went_down);

      new FatalDialog(title, message, current).show();

      return false;
    }

    return true;
  }

  public synchronized static void setTargetListObserver(Observer targetListObserver) {
    System.targetListObserver = targetListObserver;
  }

  /**
   * notify that a specific target of the list has been changed
   *
   * @param target the changed target
   */
  public static void notifyTargetListChanged(Target target) {
    Observer o;
    synchronized (System.class) {
      o = targetListObserver;
    }

    if (o == null)
      return;

    o.update(null, target);
  }

  /**
   * notify that the targets list has been changed
   */
  public static void notifyTargetListChanged() {
    notifyTargetListChanged(null);
  }

  public static void setLastError(String error) {
    mLastError = error;
  }

  public static String getLastError() {
    return mLastError;
  }

  public static synchronized void errorLogging(Throwable e) {
    String message = "Unknown error.",
            trace = "Unknown trace.",
            // Fase 2: el log de errores (puede llevar rutas/datos) va
            // al directorio privado, no al almacenamiento compartido.
            filename = (mContext != null
                    ? new File(mContext.getFilesDir(), ERROR_LOG_FILENAME)
                    : new File(ERROR_LOG_FILENAME)).getAbsolutePath();

    if (e != null) {
      if (e.getMessage() != null && !e.getMessage().isEmpty())
        message = e.getMessage();

      else if (e.toString() != null)
        message = e.toString();

      if (message.equals(mLastError))
        return;

      Writer sWriter = new StringWriter();
      PrintWriter pWriter = new PrintWriter(sWriter);

      e.printStackTrace(pWriter);

      trace = sWriter.toString();

      if (mContext != null && getSettings().getBoolean("PREF_DEBUG_ERROR_LOGGING", false)) {
        try {
          FileWriter fWriter = new FileWriter(filename, true);
          BufferedWriter bWriter = new BufferedWriter(fWriter);

          bWriter.write(trace);

          bWriter.close();
        } catch (IOException ioe) {
          Logger.error(ioe.toString());
        }
      }
    }

    setLastError(message);
    // Logger.error anota mensaje y traza en el registro
    // persistente (AppLog, con redacción).
    Logger.error(message);
    Logger.error(trace);
  }

  public static String getPlatform() {
    int api = Build.VERSION.SDK_INT;
    String abi = Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "unknown";

    return String.format("android%d.%s", api, abi);
  }

  public static String getCompatiblePlatform() {
    int api = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN ?
            Build.VERSION_CODES.JELLY_BEAN : Build.VERSION_CODES.GINGERBREAD);
    String abi = Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "unknown";

    return String.format("android%d.%s", api, abi);
  }

  public static boolean isARM() {
    String abi = Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "unknown";

    Logger.debug("primary ABI = " + abi);

    return abi.startsWith("arm64") || abi.startsWith("armeabi");
  }

  public static synchronized void setCustomData(Object data) {
    mCustomData = data;
  }

  public static Object getCustomData() {
    return mCustomData;
  }

  public static InputStream getRawResource(int id) {
    return mContext.getResources().openRawResource(id);
  }

  public static String getDefaultRubyPath() {
    return mContext.getFilesDir().getAbsolutePath() + "/tools/ruby";
  }

  public static String getRubyPath() {
    return getSettings().getString("RUBY_DIR", getDefaultRubyPath());
  }

  public static String getDefaultMsfPath() {
    return mContext.getFilesDir().getAbsolutePath() + "/tools/msf";
  }

  public static String getMsfPath() {
    return getSettings().getString("MSF_DIR", getDefaultMsfPath());
  }

  public static String getToolsPath() {
    return mContext.getFilesDir().getAbsolutePath() + "/tools/";
  }

  public static String getCorePath() {
    return mContext.getFilesDir().getAbsolutePath();
  }

  public static void registerSettingListener(SettingReceiver receiver) {
    if (mSettingReceivers != null) {
      synchronized (mSettingReceivers) {
        if (!mSettingReceivers.contains(receiver)) {
          mSettingReceivers.add(receiver);
        }
      }
    }
  }

  public static void onSettingChanged(String key) {
    synchronized (mSettingReceivers) {
      for (SettingReceiver r : mSettingReceivers) {
        if (r.getFilter().contains(key))
          r.onSettingChanged(key);
      }
    }
  }

  public static void unregisterSettingListener(SettingReceiver receiver) {
    synchronized (mSettingReceivers) {
      mSettingReceivers.remove(receiver);
    }
  }

  public static void preloadServices() {
    if (!mServices.isEmpty())
      return;

    FileReader fr = null;
    BufferedReader reader = null;
    try {
      // preload network service and ports map

      fr = new FileReader(mContext.getFilesDir().getAbsolutePath() + "/tools/nmap/nmap-services");
      reader = new BufferedReader(fr);
      String line;
      Matcher matcher;
      String port, proto;

      while ((line = reader.readLine()) != null) {
        if ((matcher = SERVICE_PARSER.matcher(line)) != null && matcher.find()) {
          proto = matcher.group(1);
          port = matcher.group(2);

          mServices.put(proto, port);
          mPorts.put(port, proto);
        }
      }

    } catch (Exception e) {
      mServices.clear();
      mPorts.clear();

      errorLogging(e);
    } finally {
      IOUtils.closeQuietly(reader);
      IOUtils.closeQuietly(fr);
    }
  }

  private static synchronized void preloadVendors() {
    if (mVendors == null) {
      FileInputStream fstream = null;
      DataInputStream in = null;
      BufferedReader reader = null;
      try {
        mVendors = new HashMap<>();

        fstream = new FileInputStream(
        mContext.getFilesDir().getAbsolutePath() + "/tools/nmap/nmap-mac-prefixes");

        in = new DataInputStream(fstream);
        reader = new BufferedReader(new InputStreamReader(in));
        String line;

        while ((line = reader.readLine()) != null) {
          line = line.trim();
          if (!line.startsWith("#") && !line.isEmpty()) {
            String[] tokens = line.split(" ", 2);

            if (tokens.length == 2)
              mVendors.put(NetworkHelper.getOUICode(tokens[0]), tokens[1]);
          }
        }

        in.close();
      } catch (Exception e) {
        errorLogging(e);
      } finally {
        try {
          if (fstream != null) fstream.close();
          if (in != null) in.close();
          if (reader != null) reader.close();
        } catch (IOException e) {
          // Nothing else matters
        }



      }
    }
  }

  public static String getSessionName() {
    return mSessionName;
  }

  /**
   * Carpeta de EXPORTACIÓN elegida por el usuario (PREF_SAVE_PATH,
   * almacenamiento compartido por defecto). Fase 2: ya no es donde se
   * guardan los datos sensibles; solo es el destino cuando el usuario
   * pide exportar explícitamente (ver exportSensitiveFile).
   */
  public static String getStoragePath() {
    return mStoragePath;
  }

  /**
   * Fase 2: directorio privado (filesDir/sensitive, solo propietario)
   * para datos sensibles: sesiones (.dss/.dhs con cookies), pcap y
   * contraseñas olfateadas. Nada de esto va ya al almacenamiento
   * compartido por defecto.
   */
  public static File getSensitiveDir() throws IOException {
    return PrivateFiles.ensurePrivateDir(
            new File(mContext.getFilesDir(), "sensitive"));
  }

  public static String getSensitivePath() {
    try {
      return getSensitiveDir().getAbsolutePath();
    } catch (IOException e) {
      return new File(mContext.getFilesDir(), "sensitive").getAbsolutePath();
    }
  }

  /**
   * Fase 2 (exportación explícita): copia un fichero sensible privado
   * a la carpeta de exportación del usuario, sin sobrescribir. Solo
   * debe llamarse desde una acción explícita del usuario en la UI.
   */
  public static File exportSensitiveFile(File src) throws IOException {
    return PrivateFiles.exportCopy(src, new File(mStoragePath));
  }

  public static SharedPreferences getSettings() {
    return PreferenceManager.getDefaultSharedPreferences(mContext);
  }

  public static String getAppVersionName() {
    if (mApkVersion != null)
      return mApkVersion;
    try {
      PackageManager manager = mContext.getPackageManager();
      PackageInfo info = manager != null ? manager.getPackageInfo(mContext.getPackageName(), 0) : null;

      if (info != null)
        return (mApkVersion = info.versionName);
    } catch (NameNotFoundException e) {
      errorLogging(e);
    }

    return "0.0.1";
  }

  /**
   * reade the first line of a file
   *
   * @param filePath path of the file to read from
   * @return the first line of the file or {@code null} if an error occurs
   */
  private static String readFirstLine(String filePath) {
    BufferedReader reader = null;

    if (filePath == null)
      return null;

    try {
      reader = new BufferedReader(new FileReader(filePath));
      return reader.readLine().trim();
    } catch (IOException e) {
      Logger.debug(e.getMessage());
    } finally {
      try {
        if (reader != null)
          reader.close();
      } catch (IOException e) {
        //ignored
      }
    }
    return null;
  }

  /**
   * get currently installed core version
   *
   * @return the version of the core, null if not present.
   */
  public static String getCoreVersion() {
    String version = readFirstLine(getCorePath() + "/VERSION");
    if (version != null)
      return version;
    // Core instalado por componentes (overlay sobre filesDir):
    // no hay un paquete "core" único que escriba filesDir/VERSION
    // (la release core-v2.0.1 publica apk/core/daemon/client/herramientas
    // por separado), así que la versión del core es la del daemon
    // aplicado/activado. Sin esto, con todo instalado la app
    // seguía diciendo "cannot find a core for this device".
    return componentCoreVersion();
  }

  /**
   * Versión del core instalado por componentes: marcador del
   * overlay del daemon en filesDir o puntero
   * {@code components/daemon/current}; como reserva, el cliente.
   * Null si no hay core por componentes.
   */
  public static String componentCoreVersion() {
    if (mContext == null)
      return null;
    File filesDir = mContext.getFilesDir();
    String[] ids = new String[]{"daemon", "client"};
    for (String id : ids) {
      String version = readFirstLine(new File(filesDir,
              ComponentOverlay.markerName(id)).getAbsolutePath());
      if (version != null)
        return version;
      version = readFirstLine(new File(filesDir,
              "components/" + id + "/current").getAbsolutePath());
      if (version != null)
        return version;
    }
    return null;
  }

  /**
   * get version of installed ruby
   *
   * @return the installed version of ruby
   */
  public static String getLocalRubyVersion() {
    return readFirstLine(getRubyPath() + "/VERSION");
  }

  /**
   * get version of installed MetaSploit Framework
   *
   * @return the version of installed MetaSploit Framework
   */
  public static String getLocalMsfVersion() {
    return readFirstLine(getMsfPath() + "/VERSION");
  }

  public static boolean isServiceRunning(String name) {
    ActivityManager manager = (ActivityManager) mContext.getSystemService(Context.ACTIVITY_SERVICE);

    //noinspection ConstantConditions
    for (RunningServiceInfo service : manager.getRunningServices(Integer.MAX_VALUE)) {
      if (name.equals(service.service.getClassName()))
        return true;
    }

    return false;
  }

  public static boolean isPortAvailable(int port) {
    boolean available = true;

    int available_code = mOpenPorts.get(port);

    if (available_code != 0)
      return available_code != 1;

    try {
      // attempt 3 times since proxy and server could be still releasing
      // their ports
      for (int i = 0; i < 3; i++) {
        Socket channel = new Socket();
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName(mNetwork.getLocalAddressAsString()), port);

        channel.connect(address, 200);

        available = !channel.isConnected();

        channel.close();

        if (available)
          break;

        Thread.sleep(200);
      }
    } catch (Exception e) {
      available = true;
    }

    mOpenPorts.put(port, available ? 2 : 1);

    return available;
  }

  public static ArrayList<String> getAvailableSessionFiles() {
    return listSessionFiles(".dss");
  }

  /**
   * Fase 2: las sesiones viven en el directorio privado; se siguen
   * listando las antiguas del almacenamiento compartido para poder
   * cargarlas (lectura heredada), pero al guardar van siempre a privado.
   */
  private static ArrayList<String> listSessionFiles(String extension) {
    ArrayList<String> files = new ArrayList<String>();
    File[] dirs = new File[] {
            new File(getSensitivePath()),
            mStoragePath != null ? new File(mStoragePath) : null
    };
    for (File dir : dirs) {
      if (dir == null || !dir.exists())
        continue;
      String[] children = dir.list();
      if (children == null)
        continue;
      for (String child : children) {
        if (child.endsWith(extension) && !files.contains(child))
          files.add(child);
      }
    }
    return files;
  }

  private static final long MAX_SESSION_FILE_SIZE = 10L * 1024 * 1024;
  private static final int MAX_SESSION_TARGETS = 4096;
  private static final int MAX_SESSION_LINE_LENGTH = 8192;
  private static final long MAX_SESSION_DECOMPRESSED_CHARS = 32L * 1024 * 1024;
  private static final Pattern SESSION_NAME_PATTERN =
    Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

  /**
   * BufferedReader that refuses over-long lines and unbounded decompressed
   * input, so a crafted (gzip) session file cannot exhaust memory with a
   * single huge line or a decompression bomb. The cap is enforced while
   * reading, before the line is fully allocated.
   */
  public static class LimitedLineReader extends BufferedReader {
    private final int mMaxLineLength;
    private final long mMaxTotalChars;
    private long mTotalChars = 0;

    public LimitedLineReader(Reader in, int maxLineLength, long maxTotalChars) {
      super(in);
      mMaxLineLength = maxLineLength;
      mMaxTotalChars = maxTotalChars;
    }

    @Override
    public String readLine() throws IOException {
      StringBuilder builder = new StringBuilder();
      int c;
      boolean any = false;

      while ((c = read()) != -1) {
        any = true;

        if (++mTotalChars > mMaxTotalChars)
          throw new IOException("Session file exceeds the maximum decompressed size of "
            + mMaxTotalChars + " characters.");

        if (c == '\n')
          break;

        if (c == '\r') {
          // Consume a following '\n' if present, push back anything else.
          mark(1);
          int next = read();
          if (next != '\n' && next != -1)
            reset();
          break;
        }

        builder.append((char) c);

        if (builder.length() > mMaxLineLength)
          throw new IOException("Session file line exceeds the maximum length of "
            + mMaxLineLength + " characters.");
      }

      return any ? builder.toString() : null;
    }
  }

  public static LimitedLineReader newSessionReader(Reader in) {
    return new LimitedLineReader(in, MAX_SESSION_LINE_LENGTH,
      MAX_SESSION_DECOMPRESSED_CHARS);
  }

  /**
   * Resolves a user-supplied session name to a file directly inside the
   * storage directory. The name (without the extension, which is appended
   * here and may already be present on input, as when loading from the
   * file listing) must be a plain basename: 1-64 letters, digits, '.',
   * '_' or '-', not starting or ending with '.', and without "..", '/' or
   * '\'. The canonical path is verified to be a direct child of the
   * canonical storage directory, which also defeats symlinks pointing out.
   */
  public static File resolveSessionFile(String name, String extension) throws IOException {
    // Fase 2: destino siempre en el directorio privado sensible.
    return resolveSessionFileIn(getSensitiveDir(), name, extension);
  }

  /**
   * Como resolveSessionFile pero para cargar: si el fichero no está en
   * privado y existe uno heredado en la carpeta compartida antigua, se
   * devuelve ese (solo lectura heredada; al guardar irá a privado).
   */
  public static File resolveExistingSessionFile(String name, String extension)
          throws IOException {
    File file = resolveSessionFile(name, extension);
    if (file.isFile())
      return file;
    if (mStoragePath != null && !mStoragePath.isEmpty()) {
      File legacy = resolveSessionFileIn(new File(mStoragePath), name, extension);
      if (legacy.isFile())
        return legacy;
    }
    return file;
  }

  private static File resolveSessionFileIn(File dir, String name, String extension)
          throws IOException {

    if (name == null)
      throw new IOException("Invalid session name: name is missing.");

    String base = name.trim();
    String suffix = extension == null ? "" : extension;

    if (!suffix.isEmpty() && base.endsWith(suffix))
      base = base.substring(0, base.length() - suffix.length());

    if (base.contains("/") || base.contains("\\") || base.contains("..")
        || base.startsWith(".") || base.endsWith(".")
        || !SESSION_NAME_PATTERN.matcher(base).matches())
      throw new IOException("Invalid session name: '" + name
        + "'. Use 1-64 letters, digits, '.', '_' or '-', without path separators.");

    File storage = dir.getCanonicalFile();
    File file = new File(storage, base + suffix).getCanonicalFile();

    if (!storage.equals(file.getParentFile()))
      throw new IOException("Invalid session name: '" + name
        + "' resolves outside the storage directory.");

    return file;
  }

  public static String saveSession(String sessionName) throws IOException {
    File file = resolveSessionFile(sessionName, ".dss");
    StringBuilder builder = new StringBuilder();
    String session;

    builder.append(SESSION_MAGIC + "\n");

    // skip the network target; count what is actually written
    synchronized (mTargets) {
      int count = 0;
      for (Target target : mTargets) {
        if (target.getType() != Target.Type.NETWORK)
          count++;
      }

      builder.append(count).append("\n");
      for (Target target : mTargets) {
        if (target.getType() != Target.Type.NETWORK)
          target.serialize(builder);
      }
    }

    session = builder.toString();

    try (GZIPOutputStream gzip =
           new GZIPOutputStream(new FileOutputStream(file))) {
      gzip.write(session.getBytes());
    }
    PrivateFiles.setOwnerOnly(file);

    String filename = file.getPath();
    mSessionName = file.getName().substring(0,
      file.getName().length() - ".dss".length());

    return filename;
  }

  public static ArrayList<String> getAvailableHijackerSessionFiles() {
    return listSessionFiles(".dhs");
  }

  public static void loadSession(String filename) throws Exception {
    File file = resolveExistingSessionFile(filename, ".dss");

    if (!file.isFile() || file.length() == 0)
      throw new Exception(filename + " does not exists or is empty.");

    if (file.length() > MAX_SESSION_FILE_SIZE)
      throw new Exception(filename + " exceeds the maximum session file size of "
        + MAX_SESSION_FILE_SIZE + " bytes.");

    BufferedReader reader = null;

    // begin decoding procedure
    try {
      reader = newSessionReader(new InputStreamReader(
        new GZIPInputStream(new FileInputStream(file))));

      String line = reader.readLine();
      if (line == null || !line.equals(SESSION_MAGIC))
        throw new Exception("Not a cSploit session file.");

      String countLine = reader.readLine();
      if (countLine == null)
        throw new Exception("Truncated session file: missing target count.");

      int targets;
      try {
        targets = Integer.parseInt(countLine.trim());
      } catch (NumberFormatException e) {
        throw new Exception("Invalid session file: target count is not a number: '"
          + countLine + "'.");
      }

      if (targets < 0 || targets > MAX_SESSION_TARGETS)
        throw new Exception("Invalid session file: target count " + targets
          + " is outside the allowed range 0.." + MAX_SESSION_TARGETS + ".");

      reset();

      synchronized (mTargets) {
        for (int i = 0; i < targets; i++) {
          Target target = new Target(reader);
          DeviceState.applyPersistentAlias(target);
          mTargets.add(target);
        }
      }
    } catch (Exception e) {
      reset();
      throw e;
    } finally {
      if (reader != null) {
        try {
          reader.close();
        } catch (IOException e) {
          // nothing useful to do while already finishing the load
        }
      }
      notifyTargetListChanged();
    }
  }

  public synchronized static ToolBox getTools() {
    if (mTools == null) {
      mTools = new ToolBox();
      mTools.reload();
    }
    return mTools;
  }

  public static RPCClient getMsfRpc() {
    return mMsfRpc;
  }

  public static void setMsfRpc(RPCClient value) {
    if (value == mMsfRpc)
      return;
    RPCClient old = mMsfRpc;
    mMsfRpc = value;
    // Fase 2: al desconectar/sustituir, logout y token fuera de memoria.
    if (old != null)
      old.close();
    // refresh all exploits
    // NOTE: this method is usually called by the RPCServer Thread, which will not block the UI
    for (Target t : getTargets()) { // use a copy of the targets to avoid deadlocks.
      for (Exploit e : t.getExploits()) {
        if (e instanceof MsfExploit) {
          ((MsfExploit) e).refresh();
        }
      }
    }
    for (Plugin plugin : getPluginsForTarget()) {
      plugin.onRpcChange(value);
    }

  }

  public static Proxy getProxy() {
    try {
      if (mProxy == null)
        mProxy = new Proxy(getNetwork().getLocalAddress(), HTTP_PROXY_PORT);
    } catch (Exception e) {
      errorLogging(e);
    }

    return mProxy;
  }

  public static HTTPSRedirector getHttpsRedirector() {
    try {
      if (mRedirector == null)
        mRedirector = new HTTPSRedirector(mContext, getNetwork().getLocalAddress(), HTTPS_REDIR_PORT);
    } catch (Exception e) {
      errorLogging(e);
    }

    return mRedirector;
  }

  public static Server getServer() {
    try {
      if (mServer == null)
        mServer = new Server(getNetwork().getLocalAddress(), HTTP_SERVER_PORT);
    } catch (Exception e) {
      errorLogging(e);
    }

    return mServer;
  }

  public static String getImageMimeType(String fileName) {
    String type = "image/jpeg",
            name = fileName.toLowerCase();

    if (name.endsWith(".jpeg") || name.endsWith(".jpg"))
      type = "image/jpeg";

    else if (name.endsWith(".png"))
      type = "image/png";

    else if (name.endsWith(".gif"))
      type = "image/gif";

    else if (name.endsWith(".tiff"))
      type = "image/tiff";

    return type;
  }

  public static void reset() {
    mCurrentTarget = null;

    synchronized (mTargets) {
      mTargets.clear();

      Target network, gateway, device;

      network = new Target(mNetwork);
      device = new Target(mNetwork.getLocalAddress(), mNetwork.getLocalHardware());


      device.setAlias(android.os.Build.MODEL);
      String deviceAlias = DeviceState.persistentAlias(device);
      if (deviceAlias != null)
        device.setAlias(deviceAlias);

      mTargets.add(network);

      if(mNetwork.haveGateway()) {
        gateway = new Target(mNetwork.getGatewayAddress(), mNetwork.getGatewayHardware());
        if (!mNetwork.getSSID().isEmpty())
          gateway.setAlias(mNetwork.getSSID());
        String gatewayAlias = DeviceState.persistentAlias(gateway);
        if (gatewayAlias != null)
          gateway.setAlias(gatewayAlias);
        mTargets.add(gateway);
      }

      mTargets.add(device);

      scanThemAll();
    }

    notifyTargetListChanged();
  }

  public static void scanThemAll() {
    if (!Services.getNetworkRadar().isAutoScanEnabled()) {
      return;
    }
    synchronized (mTargets) {
      for (Target t : mTargets) {
        Services.getNetworkRadar().onNewTargetFound(t);
      }
    }
  }

  public static void markNetworkAsDisconnected() {
    synchronized (mTargets) {
      for (Target t : mTargets) {
        switch (t.getType()) {
          case NETWORK:
            if (t.getNetwork() == mNetwork) {
              t.setConneced(false);
            }
            break;
          case ENDPOINT:
            if (mNetwork == null || mNetwork.isInternal(t.getAddress())) {
              t.setConneced(false);
            }
            break;
        }
      }
    }
    notifyTargetListChanged();
  }

  public static void markInitialNetworkTargetsAsConnected() {
    if (mNetwork == null)
      return;
    InetAddress localAddress = mNetwork.getLocalAddress();
    boolean haveGateway = mNetwork.haveGateway();
    InetAddress gatewayAddress = mNetwork.getGatewayAddress();

    synchronized (mTargets) {
      for (Target t : mTargets) {
        switch (t.getType()) {
          case NETWORK:
            if (t.getNetwork() == mNetwork) {
              t.setConneced(true);
            }
          default:
            if (localAddress.equals(t.getAddress()) ||
                    (haveGateway && gatewayAddress.equals(t.getAddress()))) {
              t.setConneced(true);
            }
            break;
        }
      }
    }
    notifyTargetListChanged();
  }

  public static boolean isInitialized() {
    return mInitialized;
  }

  public static boolean isCoreInstalled() {
    if (new File(getCorePath() + "/VERSION").isFile())
      return true;
    // Core por componentes: el daemon aplicado como overlay en
    // filesDir (cSploitd presente) y su marcador/puntero de
    // versión. Exigir ambas cosas evita dar por instalado un
    // resto suelto sin versión conocida.
    return new File(getCorePath(), "cSploitd").isFile()
            && componentCoreVersion() != null;
  }

  public static boolean isCoreInitialized() {
    return mCoreInitialized;
  }

  public static KnownIssues getKnownIssues() {
    return mKnownIssues;
  }

  public static String getMacVendor(@Nullable byte[] mac) {
    if (mac != null && mVendors != null && mac.length >= 3)
      return mVendors.get(NetworkHelper.getOUICode(mac));
    else
      return null;
  }

  public static String getProtocolByPort(String port) {

    return mPorts.containsKey(port) ? mPorts.get(port) : null;
  }

  public static String getProtocolByPort(int port) {
    return getProtocolByPort(Integer.toString(port));
  }

  public static int getPortByProtocol(String protocol) {

    return mServices.containsKey(protocol) ? Integer.parseInt(mServices.get(protocol)) : 0;
  }

  public static Context getContext() {
    return mContext;
  }

  public static Network getNetwork() {
    return mNetwork;
  }

  /**
   * get a copy of the current targets
   *
   * @return a copy of the target list
   */
  public static List<Target> getTargets() {
    synchronized (mTargets) {
      return new ArrayList<>(mTargets);
    }
  }

  /**
   * add a target to the list keeping it sorted.
   *
   * @param target the target to add
   * @return true if target is added, false if already present
   */
  public static boolean addOrderedTarget(Target target) {
    if (target == null)
      return false;

    boolean changed;

    DeviceState.applyPersistentAlias(target);
    synchronized (mTargets) {
      changed = mTargets.add(target);
      if(changed) {
        Services.getNetworkRadar().onNewTargetFound(target);
        notifyTargetListChanged();
      }
    }
    return changed;
  }

  public static boolean hasTarget(Target target) {
    synchronized (mTargets) {
      return mTargets.contains(target);
    }
  }

  public static void setCurrentTarget(Target target) {
    mCurrentTarget = target;
  }

  public static Target getCurrentTarget() {
    return mCurrentTarget;
  }

  public static Target getTargetByAddress(String address) {
    try {
      return getTargetByAddress(InetAddress.getByName(address));
    } catch (UnknownHostException e) {
      Logger.error("cannot convert '" + address + "' to InetAddress: " + e.getMessage());
    }
    return null;
  }

  public static Target getTargetByAddress(InetAddress address) {
    synchronized (mTargets) {
      for(Target t : mTargets) {
        if (t != null && t.getAddress() != null && t.getAddress().equals(address)) {
          return t;
        }
      }
    }

    return null;
  }

  public static void registerPlugin(Plugin plugin) {
    if (mPlugins.contains(plugin)) {
      Logger.warning("registerPlugin() plugin " + plugin.getName() + " already added");
    } else
      mPlugins.add(plugin);
  }

  public static ArrayList<Plugin> getPlugins() {
    return mPlugins;
  }

  public static ArrayList<Plugin> getPluginsForTarget(Target target) {
    ArrayList<Plugin> filtered = new ArrayList<Plugin>();

    if (target != null) {
      for (Plugin plugin : mPlugins)
        if (plugin.isAllowedTarget(target))
          filtered.add(plugin);
    }

    return filtered;
  }

  public static ArrayList<Plugin> getPluginsForTarget() {
    return getPluginsForTarget(getCurrentTarget());
  }

  public static void setCurrentPlugin(Plugin plugin) {
    Logger.debug("Setting current plugin : " + mContext.getString(plugin.getName()));

    mCurrentPlugin = plugin;
  }

  public static Plugin getCurrentPlugin() {
    return mCurrentPlugin;
  }

  public static void setCurrentExploit(Exploit exploit) {
    mExploit = exploit;
  }

  public static Exploit getCurrentExploit() {
    return mExploit;
  }

  public static void setCurrentPayload(Payload payload) {
    mPayload = payload;
  }

  public static Payload getCurrentPayload() {
    return mPayload;
  }

  public static void setCurrentSession(Session s) {
    mMsfSession = s;
  }

  public static Session getCurrentSession() {
    return mMsfSession;
  }

  public static Collection<Exploit> getCurrentExploits() {
    return getCurrentTarget().getExploits();
  }

  public static boolean isForwardingEnabled() {
    boolean forwarding = false;
    BufferedReader reader;
    String line;

    try {
      reader = new BufferedReader(new FileReader(IPV4_FORWARD_FILEPATH));
      line = reader.readLine().trim();
      forwarding = line.equals("1");

      reader.close();

    } catch (IOException e) {
      Logger.warning(e.toString());
    }

    return forwarding;
  }

  public static void setForwarding(boolean enabled) {
    Logger.debug("Setting ipv4 forwarding to " + enabled);

    // Fase 2: sin sh en el daemon (raw con allowlist); sysctl está en
    // la allowlist y sustituye al antiguo "echo N > /proc/...".
    String status = (enabled ? "1" : "0"),
            cmd = "sysctl -w net.ipv4.ip_forward=" + status;

    try {
      getTools().raw.run(cmd);
    } catch (Exception e) {
      Logger.error(e.getMessage());
    }
  }

  public static void clean(boolean releaseLocks) {
    setForwarding(false);

    try {
      if (releaseLocks) {
        Logger.debug("Releasing locks.");

        if (mWifiLock != null && mWifiLock.isHeld())
          mWifiLock.release();

        if (mWakeLock != null && mWakeLock.isHeld())
          mWakeLock.release();
      }

      RemoteReader.terminateAll();

      GitHubParser.resetAll();

      synchronized (mTargets) {

        for (Target t : mTargets)
          for (Session s : t.getSessions())
            s.stopSession();

        mTargets.clear();
      }

      Client.Disconnect();
      mCoreInitialized = false;
      mInitialized = false;
      Services.getNetworkRadar().onAutoScanChanged();
    } catch (Exception e) {
      errorLogging(e);
    }
  }

}
