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
package org.csploit.android.core

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.preference.PreferenceManager
import android.util.SparseIntArray
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.FragmentActivity
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FileReader
import java.io.FileWriter
import java.io.IOException
import java.io.InputStream
import java.io.InputStreamReader
import java.io.PrintWriter
import java.io.Reader
import java.io.StringWriter
import java.io.Writer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketException
import java.net.UnknownHostException
import java.util.ArrayList
import java.util.HashMap
import java.util.LinkedList
import java.util.Locale
import java.util.Observer
import java.util.SortedSet
import java.util.TreeSet
import java.util.regex.Pattern
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import org.apache.commons.compress.utils.IOUtils
import org.csploit.android.R
import org.csploit.android.WifiScannerFragment
import org.csploit.android.gui.dialogs.FatalDialog
import org.csploit.android.helpers.NetworkHelper
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.net.DeviceState
import org.csploit.android.net.GitHubParser
import org.csploit.android.net.Network
import org.csploit.android.net.RemoteReader
import org.csploit.android.net.Target
import org.csploit.android.net.Target.Exploit
import org.csploit.android.net.http.proxy.HTTPSRedirector
import org.csploit.android.net.http.proxy.Proxy
import org.csploit.android.net.http.server.Server
import org.csploit.android.net.metasploit.MsfExploit
import org.csploit.android.net.metasploit.Payload
import org.csploit.android.net.metasploit.RPCClient
import org.csploit.android.net.metasploit.Session
import org.csploit.android.services.Services
import org.csploit.android.tools.ToolBox
import org.csploit.android.update.ComponentOverlay

open class System {

    open class SuException : Exception("super user access denied")

    open class DaemonException(message: String?) : Exception(message)

    /**
     * BufferedReader that refuses over-long lines and unbounded decompressed
     * input, so a crafted (gzip) session file cannot exhaust memory with a
     * single huge line or a decompression bomb. The cap is enforced while
     * reading, before the line is fully allocated.
     */
    open class LimitedLineReader(
        `in`: Reader?,
        private val mMaxLineLength: Int,
        private val mMaxTotalChars: Long
    ) : BufferedReader(`in`) {

        private var mTotalChars: Long = 0

        @Throws(IOException::class)
        override fun readLine(): String? {
            val builder = StringBuilder()
            var c: Int
            var any = false

            while (read().also { c = it } != -1) {
                any = true

                if (++mTotalChars > mMaxTotalChars)
                    throw IOException(
                        "Session file exceeds the maximum decompressed size of "
                            + mMaxTotalChars + " characters."
                    )

                if (c == '\n'.code)
                    break

                if (c == '\r'.code) {
                    // Consume a following '\n' if present, push back anything else.
                    mark(1)
                    val next = read()
                    if (next != '\n'.code && next != -1)
                        reset()
                    break
                }

                builder.append(c.toChar())

                if (builder.length > mMaxLineLength)
                    throw IOException(
                        "Session file line exceeds the maximum length of "
                            + mMaxLineLength + " characters."
                    )
            }

            return if (any) builder.toString() else null
        }
    }

    companion object {
        const val SESSION_MAGIC = "cSploitSession"

        private const val ERROR_LOG_FILENAME = "csploit-debug-error.log"
        private val SERVICE_PARSER =
            Pattern.compile("^([^\\s]+)\\s+(\\d+).*$", Pattern.CASE_INSENSITIVE)

        @JvmField
        var HTTP_PROXY_PORT = 8080

        @JvmField
        var HTTP_SERVER_PORT = 8081

        @JvmField
        var HTTPS_REDIR_PORT = 8082

        @JvmField
        var MSF_RPC_PORT = 55553

        const val IPV4_FORWARD_FILEPATH = "/proc/sys/net/ipv4/ip_forward"

        private var mInitialized = false
        private var mLastError: String? = ""
        private var mContext: Context? = null

        @Volatile
        private var mWifiLock: WifiManager.WifiLock? = null

        @Volatile
        private var mWakeLock: PowerManager.WakeLock? = null

        private var mNetwork: Network? = null
        private val mTargets: SortedSet<Target> = TreeSet()
        private var mCurrentTarget: Target? = null
        private var mServices: MutableMap<String, String>? = null
        private var mPorts: MutableMap<String, String>? = null
        private var mVendors: MutableMap<Int, String>? = null
        private var mOpenPorts: SparseIntArray? = null

        // registered plugins
        private var mPlugins: ArrayList<Plugin>? = null
        private var mCurrentPlugin: Plugin? = null

        // toolbox singleton
        private var mTools: ToolBox? = null

        @Volatile
        private var mRedirector: HTTPSRedirector? = null

        @Volatile
        private var mProxy: Proxy? = null

        @Volatile
        private var mServer: Server? = null

        private var mIfname: String? = null
        private var mStoragePath: String? = null
        private var mSessionName: String? = null

        private var mApkVersion: String? = null

        private var mCustomData: Any? = null

        private var mMsfRpc: RPCClient? = null
        private var mExploit: Exploit? = null
        private var mPayload: Payload? = null
        private var mMsfSession: Session? = null

        private var mCoreInitialized = false

        private var mKnownIssues: KnownIssues? = null

        private var targetListObserver: Observer? = null

        private val mSettingReceivers = LinkedList<SettingReceiver>()

        private const val MAX_SESSION_FILE_SIZE = 10L * 1024 * 1024
        private const val MAX_SESSION_TARGETS = 4096
        private const val MAX_SESSION_LINE_LENGTH = 8192
        private const val MAX_SESSION_DECOMPRESSED_CHARS = 32L * 1024 * 1024
        private val SESSION_NAME_PATTERN =
            Pattern.compile("^[A-Za-z0-9._-]{1,64}$")

        @JvmStatic
        @Throws(Exception::class)
        fun init(context: Context?) {
            mContext = context
            try {
                Logger.debug("initializing System...")
                mStoragePath = getSettings().getString(
                    "PREF_SAVE_PATH",
                    Environment.getExternalStorageDirectory().toString()
                )
                mSessionName = "csploit-session-" + java.lang.System.currentTimeMillis()
                mKnownIssues = KnownIssues()
                mPlugins = ArrayList()
                mOpenPorts = SparseIntArray(3)
                mServices = HashMap()
                mPorts = HashMap()

                // if we are here, network initialization didn't throw any error, lock wifi
                val wifiManager =
                    mContext!!.getSystemService(Context.WIFI_SERVICE) as WifiManager?

                if (mWifiLock == null)
                    mWifiLock =
                        wifiManager!!.createWifiLock(WifiManager.WIFI_MODE_FULL, "wifiLock")

                if (!mWifiLock!!.isHeld)
                    mWifiLock!!.acquire()

                // wake lock if enabled
                if (getSettings().getBoolean("PREF_WAKE_LOCK", true)) {
                    val powerManager =
                        mContext!!.getSystemService(Context.POWER_SERVICE) as PowerManager?

                    if (mWakeLock == null)
                        mWakeLock = powerManager!!.newWakeLock(
                            PowerManager.FULL_WAKE_LOCK, "csploit:wakeLock"
                        )

                    if (!mWakeLock!!.isHeld)
                        mWakeLock!!.acquire()
                }

                // set ports
                try {
                    HTTP_PROXY_PORT =
                        Integer.parseInt(getSettings().getString("PREF_HTTP_PROXY_PORT", "8080"))
                    HTTP_SERVER_PORT =
                        Integer.parseInt(getSettings().getString("PREF_HTTP_SERVER_PORT", "8081"))
                    HTTPS_REDIR_PORT = Integer.parseInt(
                        getSettings().getString("PREF_HTTPS_REDIRECTOR_PORT", "8082")
                    )
                    MSF_RPC_PORT =
                        Integer.parseInt(getSettings().getString("MSF_RPC_PORT", "55553"))
                } catch (e: NumberFormatException) {
                    HTTP_PROXY_PORT = 8080
                    HTTP_SERVER_PORT = 8081
                    HTTPS_REDIR_PORT = 8082
                    MSF_RPC_PORT = 55553
                }

                // initialize network data at the end
                uncaughtReloadNetworkMapping()

                if (isCoreInstalled()) {
                    // Fase 2: mantener users (600) sincronizado con el secreto por
                    // instalación en cada arranque de la app.
                    try {
                        DaemonSecret.installIntoCore(mContext, getCorePath())
                    } catch (e: IOException) {
                        Logger.error("cannot prepare daemon secret: " + e.message)
                    }
                    reapplyComponentOverlays()
                    beginLoadServicesAndVendors()
                }
            } catch (e: Exception) {
                if (e !is NoRouteToHostException)
                    errorLogging(e)

                throw e
            }
        }

        /**
         * Reaplica los componentes activados (overlay sobre tools/) si
         * el core los sobrescribió o es el primer arranque tras
         * activarlos: la ejecución consume la versión activada, con el
         * core como fallback si el overlay falla.
         */
        private fun reapplyComponentOverlays() {
            try {
                val reapplied = ComponentOverlay.reapplyAll(
                    mContext!!.filesDir
                )
                if (reapplied > 0)
                    Logger.debug("component overlays reapplied: " + reapplied)
            } catch (e: Exception) {
                errorLogging(e)
            }
        }

        private fun beginLoadServicesAndVendors() {
            ThreadHelper.getSharedExecutor().execute {
                preloadVendors()
                preloadServices()
            }
        }

        @JvmStatic
        fun onCoreInstalled() {
            // Fase 2: tras instalar/actualizar el core, sobrescribir cualquier
            // users que trajera el archivo extraído con el secreto por
            // instalación (600) y borrar un daemon.conf residual.
            try {
                DaemonSecret.installIntoCore(mContext, getCorePath())
            } catch (e: IOException) {
                Logger.error("cannot prepare daemon secret: " + e.message)
            }
            // El core nuevo sobrescribe tools/: reaplicar encima los
            // componentes activados antes de leer datos de nmap.
            reapplyComponentOverlays()
            beginLoadServicesAndVendors()
        }

        @JvmStatic
        fun reloadTools() {
            getTools().reload()
        }

        @Throws(SuException::class, DaemonException::class)
        private fun startCoreDaemon() {
            var access_granted = false
            var writer: DataOutputStream? = null
            var reader: BufferedReader? = null
            var line: String?
            var ret = -1

            try {
                // Fase 2: users (600) con el secreto por instalación, escrito
                // antes de que el daemon root arranque y lo lea. El secreto nunca
                // va por argv ni por el entorno; el uid de la app sí va por argv
                // (--app-uid), porque no es secreto y así no puede quedar
                // obsoleto en un fichero (fuera daemon.conf).
                DaemonSecret.installIntoCore(mContext, getCorePath())

                val shell = Runtime.getRuntime().exec("su")
                writer = DataOutputStream(shell.outputStream)
                val cmd: String

                cmd = String.format(
                    "{ echo 'ACCESS GRANTED' >&2; cd '%s' && exec ./start_daemon.sh --app-uid=%d ;} || exit 1\n",
                    System.getCorePath(), android.os.Process.myUid()
                )

                writer.write(cmd.toByteArray())
                writer.flush()

                ret = shell.waitFor()

                if (ret != 0) {
                    reader = BufferedReader(InputStreamReader(shell.errorStream))

                    while (reader.readLine().also { line = it } != null) {
                        if (line == "ACCESS GRANTED") {
                            access_granted = true
                            Logger.debug("'ACCESS GRANTED' found")
                        } else
                            Logger.warning("STDERR: " + line)
                    }
                } else
                    access_granted = true

            } catch (e: IOException) {
                // command "su" not found or cannot write to it's stdin
                Logger.error(e.message)
            } catch (e: InterruptedException) {
                // interrupted while waiting for shell exit value
                Logger.error(e.message)
            } finally {
                if (writer != null)
                    try {
                        writer.close()
                    } catch (ignored: IOException) {
                    }
                if (reader != null)
                    try {
                        reader.close()
                    } catch (ignored: IOException) {
                    }
            }

            mKnownIssues!!.fromFile(String.format("%s/issues", getCorePath()))

            if (!access_granted)
                throw SuException()

            if (ret != 0) {
                val log = File(System.getCorePath(), "cSploitd.log")
                val daemonException = DaemonException("core daemon returned " + ret)
                /*   if (log.exists() && log.canRead()) {
                       ACRAConfiguration conf = ACRA.getConfig();
                       conf.setApplicationLogFile(log.getAbsolutePath());
                       ACRA.setConfig(conf);
                       ACRA.getErrorReporter().handleException(daemonException, false);
                     }*/
                throw daemonException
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
        private fun authenticateDaemon(): Boolean {
            if (Client.isAuthenticated())
                return true
            try {
                val secret = DaemonSecret.installIntoCore(mContext, getCorePath())
                return Client.Login(DaemonSecret.DAEMON_USER, secret)
            } catch (e: IOException) {
                Logger.error("cannot prepare daemon secret: " + e.message)
                return false
            }
        }

        /**
         * shutdown the core daemon
         */
        @JvmStatic
        fun shutdownCoreDaemon() {
            if (!Client.isConnected() && !Client.Connect(getCorePath() + "/cSploitd.sock")) {
                return // daemon is not running
            }
            // Shutdown exige sesión autenticada (Login con el secreto por
            // instalación): sin ella el daemon lo rechazaría, así que no se
            // finge un apagado que no ha ocurrido.
            if (!authenticateDaemon()) {
                Logger.error("cannot login to daemon, not shutting it down")
                Client.Disconnect()
                mCoreInitialized = false
                return
            }
            Client.Shutdown()
            Client.Disconnect()

            mCoreInitialized = false
            Services.getNetworkRadar().onAutoScanChanged()
        }

        @JvmStatic
        @Throws(DaemonException::class, SuException::class)
        fun initCore() {

            if (mCoreInitialized)
                return

            val socket_path = getCorePath() + "/cSploitd.sock"

            if (!Client.isConnected()) {
                if (!Client.Connect(socket_path)) {
                    startCoreDaemon()
                    if (!Client.Connect(socket_path))
                        throw DaemonException("cannot connect to core daemon")
                }
            }

            if (!authenticateDaemon()) {
                throw DaemonException("cannot login to core daemon")
            }

            if (!Client.LoadHandlers()) {
                throw DaemonException("cannot load handlers")
            }

            ChildManager.storeHandlers()

            reloadTools()

            mCoreInitialized = true
            Services.getNetworkRadar().onAutoScanChanged()
            if (getNetwork() != null)
                getNetwork()!!.onCoreAttached()
        }

        @JvmStatic
        fun setIfname(ifname: String?) {
            mIfname = ifname
        }

        @JvmStatic
        fun getIfname(): String? {
            return mIfname
        }

        @JvmStatic
        fun reloadNetworkMapping(): Boolean {
            try {
                uncaughtReloadNetworkMapping()
                return true
            } catch (nrthe: NoRouteToHostException) {
                // Sin WiFi/LAN real: uncaughtReloadNetworkMapping ya dejo la
                // app sin red local ni dispositivos sembrados.
            } catch (e: Exception) {
                errorLogging(e)
            }
            return false
        }

        @Throws(UnknownHostException::class, SocketException::class)
        private fun uncaughtReloadNetworkMapping() {
            val network: Network
            try {
                network = Network(mContext, mIfname)
            } catch (nrthe: NoRouteToHostException) {
                // Solo datos moviles/VPN o sin conexion: no hay red local.
                // Se retira cualquier red anterior y sus objetivos para no
                // mostrar una «red local» que ya no existe (ni sembrar la
                // interfaz movil con puerta 0.0.0.0).
                mNetwork = null
                mIfname = null
                mInitialized = false
                synchronized(mTargets) {
                    mTargets.clear()
                }
                notifyTargetListChanged()
                throw nrthe
            }
            mNetwork = network
            mIfname = network.getInterface()?.name

            reset()

            mInitialized = true
        }

        @JvmStatic
        fun checkNetworking(current: FragmentActivity?): Boolean {
            if (mNetwork == null || !mNetwork!!.isConnected()) {

                val intent = Intent()
                intent.putExtra(WifiScannerFragment.CONNECTED, false)
                current!!.setResult(AppCompatActivity.RESULT_OK, intent)

                val title = current.getString(R.string.error)
                val message = current.getString(R.string.wifi_went_down)

                FatalDialog(title, message, current).show()

                return false
            }

            return true
        }

        @JvmStatic
        fun setTargetListObserver(targetListObserver: Observer?) {
            // synchronized static en Java = lock de la clase; se conserva.
            synchronized(System::class.java) {
                System.targetListObserver = targetListObserver
            }
        }

        /**
         * notify that a specific target of the list has been changed
         *
         * @param target the changed target
         */
        @JvmStatic
        fun notifyTargetListChanged(target: Target?) {
            val o: Observer?
            synchronized(System::class.java) {
                o = targetListObserver
            }

            if (o == null)
                return

            o.update(null, target)
        }

        /**
         * notify that the targets list has been changed
         */
        @JvmStatic
        fun notifyTargetListChanged() {
            notifyTargetListChanged(null)
        }

        @JvmStatic
        fun setLastError(error: String?) {
            mLastError = error
        }

        @JvmStatic
        fun getLastError(): String? {
            return mLastError
        }

        @JvmStatic
        fun errorLogging(e: Throwable?) {
            synchronized(System::class.java) {
                var message = "Unknown error."
                var trace = "Unknown trace."
                // Fase 2: el log de errores (puede llevar rutas/datos) va
                // al directorio privado, no al almacenamiento compartido.
                val filename = (if (mContext != null)
                    File(mContext!!.filesDir, ERROR_LOG_FILENAME)
                else
                    File(ERROR_LOG_FILENAME)).absolutePath

                if (e != null) {
                    if (e.message != null && e.message!!.isNotEmpty())
                        message = e.message!!

                    else if (e.toString() != null)
                        message = e.toString()

                    if (message == mLastError)
                        return

                    val sWriter: Writer = StringWriter()
                    val pWriter = PrintWriter(sWriter)

                    e.printStackTrace(pWriter)

                    trace = sWriter.toString()

                    if (mContext != null
                        && getSettings().getBoolean("PREF_DEBUG_ERROR_LOGGING", false)
                    ) {
                        try {
                            val fWriter = FileWriter(filename, true)
                            val bWriter = BufferedWriter(fWriter)

                            bWriter.write(trace)

                            bWriter.close()
                        } catch (ioe: IOException) {
                            Logger.error(ioe.toString())
                        }
                    }
                }

                setLastError(message)
                // Logger.error anota mensaje y traza en el registro
                // persistente (AppLog, con redacción).
                Logger.error(message)
                Logger.error(trace)
            }
        }

        @JvmStatic
        fun getPlatform(): String {
            val api = Build.VERSION.SDK_INT
            val abi = if (Build.SUPPORTED_ABIS.size > 0) Build.SUPPORTED_ABIS[0] else "unknown"

            return String.format("android%d.%s", api, abi)
        }

        @JvmStatic
        fun getCompatiblePlatform(): String {
            val api = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN)
                Build.VERSION_CODES.JELLY_BEAN else Build.VERSION_CODES.GINGERBREAD)
            val abi = if (Build.SUPPORTED_ABIS.size > 0) Build.SUPPORTED_ABIS[0] else "unknown"

            return String.format("android%d.%s", api, abi)
        }

        @JvmStatic
        fun isARM(): Boolean {
            val abi = if (Build.SUPPORTED_ABIS.size > 0) Build.SUPPORTED_ABIS[0] else "unknown"

            Logger.debug("primary ABI = " + abi)

            return abi.startsWith("arm64") || abi.startsWith("armeabi")
        }

        @JvmStatic
        fun setCustomData(data: Any?) {
            synchronized(System::class.java) {
                mCustomData = data
            }
        }

        @JvmStatic
        fun getCustomData(): Any? {
            return mCustomData
        }

        @JvmStatic
        fun getRawResource(id: Int): InputStream {
            return mContext!!.resources.openRawResource(id)
        }

        @JvmStatic
        fun getDefaultRubyPath(): String {
            return mContext!!.filesDir.absolutePath + "/tools/ruby"
        }

        @JvmStatic
        fun getRubyPath(): String? {
            return getSettings().getString("RUBY_DIR", getDefaultRubyPath())
        }

        @JvmStatic
        fun getDefaultMsfPath(): String {
            return mContext!!.filesDir.absolutePath + "/tools/msf"
        }

        @JvmStatic
        fun getMsfPath(): String? {
            return getSettings().getString("MSF_DIR", getDefaultMsfPath())
        }

        @JvmStatic
        fun getToolsPath(): String {
            return mContext!!.filesDir.absolutePath + "/tools/"
        }

        @JvmStatic
        fun getCorePath(): String {
            return mContext!!.filesDir.absolutePath
        }

        @JvmStatic
        fun registerSettingListener(receiver: SettingReceiver?) {
            if (mSettingReceivers != null) {
                synchronized(mSettingReceivers) {
                    @Suppress("UNCHECKED_CAST")
                    val receivers = mSettingReceivers as LinkedList<SettingReceiver?>
                    if (!receivers.contains(receiver)) {
                        receivers.add(receiver)
                    }
                }
            }
        }

        @JvmStatic
        fun onSettingChanged(key: String?) {
            synchronized(mSettingReceivers) {
                for (r in mSettingReceivers) {
                    if (r.getFilter()!!.contains(key))
                        r.onSettingChanged(key)
                }
            }
        }

        @JvmStatic
        fun unregisterSettingListener(receiver: SettingReceiver?) {
            synchronized(mSettingReceivers) {
                @Suppress("UNCHECKED_CAST")
                (mSettingReceivers as LinkedList<SettingReceiver?>).remove(receiver)
            }
        }

        @JvmStatic
        fun preloadServices() {
            if (mServices!!.isNotEmpty())
                return

            var fr: FileReader? = null
            var reader: BufferedReader? = null
            try {
                // preload network service and ports map

                fr = FileReader(
                    mContext!!.filesDir.absolutePath + "/tools/nmap/nmap-services"
                )
                reader = BufferedReader(fr)
                var line: String?
                var port: String?
                var proto: String?

                while (reader.readLine().also { line = it } != null) {
                    val matcher = SERVICE_PARSER.matcher(line!!)
                    if (matcher != null && matcher.find()) {
                        proto = matcher.group(1)
                        port = matcher.group(2)

                        mServices!![proto!!] = port!!
                        mPorts!![port] = proto
                    }
                }

            } catch (e: Exception) {
                mServices!!.clear()
                mPorts!!.clear()

                errorLogging(e)
            } finally {
                IOUtils.closeQuietly(reader)
                IOUtils.closeQuietly(fr)
            }
        }

        private fun preloadVendors() {
            synchronized(System::class.java) {
                if (mVendors == null) {
                    var fstream: FileInputStream? = null
                    var `in`: DataInputStream? = null
                    var reader: BufferedReader? = null
                    try {
                        mVendors = HashMap()

                        fstream = FileInputStream(
                            mContext!!.filesDir.absolutePath
                                + "/tools/nmap/nmap-mac-prefixes"
                        )

                        `in` = DataInputStream(fstream)
                        reader = BufferedReader(InputStreamReader(`in`))
                        var line: String?

                        while (reader.readLine().also { line = it } != null) {
                            line = line!!.trim()
                            if (!line!!.startsWith("#") && line!!.isNotEmpty()) {
                                val tokens = Pattern.compile(" ").split(line, 2)

                                if (tokens.size == 2)
                                    mVendors!![NetworkHelper.getOUICode(tokens[0])] = tokens[1]
                            }
                        }

                        `in`.close()
                    } catch (e: Exception) {
                        errorLogging(e)
                    } finally {
                        try {
                            if (fstream != null) fstream.close()
                            if (`in` != null) `in`.close()
                            if (reader != null) reader.close()
                        } catch (e: IOException) {
                            // Nothing else matters
                        }
                    }
                }
            }
        }

        @JvmStatic
        fun getSessionName(): String? {
            return mSessionName
        }

        /**
         * Carpeta de EXPORTACIÓN elegida por el usuario (PREF_SAVE_PATH,
         * almacenamiento compartido por defecto). Fase 2: ya no es donde se
         * guardan los datos sensibles; solo es el destino cuando el usuario
         * pide exportar explícitamente (ver exportSensitiveFile).
         */
        @JvmStatic
        fun getStoragePath(): String? {
            return mStoragePath
        }

        /**
         * Fase 2: directorio privado (filesDir/sensitive, solo propietario)
         * para datos sensibles: sesiones (.dss/.dhs con cookies), pcap y
         * contraseñas olfateadas. Nada de esto va ya al almacenamiento
         * compartido por defecto.
         */
        @JvmStatic
        @Throws(IOException::class)
        fun getSensitiveDir(): File {
            return PrivateFiles.ensurePrivateDir(
                File(mContext!!.filesDir, "sensitive")
            )
        }

        @JvmStatic
        fun getSensitivePath(): String {
            try {
                return getSensitiveDir().absolutePath
            } catch (e: IOException) {
                return File(mContext!!.filesDir, "sensitive").absolutePath
            }
        }

        /**
         * Fase 2 (exportación explícita): copia un fichero sensible privado
         * a la carpeta de exportación del usuario, sin sobrescribir. Solo
         * debe llamarse desde una acción explícita del usuario en la UI.
         */
        @JvmStatic
        @Throws(IOException::class)
        fun exportSensitiveFile(src: File?): File {
            return PrivateFiles.exportCopy(src, File(mStoragePath))
        }

        @JvmStatic
        fun getSettings(): SharedPreferences {
            return PreferenceManager.getDefaultSharedPreferences(mContext!!)
        }

        @JvmStatic
        fun getAppVersionName(): String? {
            if (mApkVersion != null)
                return mApkVersion
            try {
                val manager: PackageManager? = mContext!!.packageManager
                val info: PackageInfo? =
                    if (manager != null)
                        manager.getPackageInfo(mContext!!.packageName, 0)
                    else null

                if (info != null) {
                    mApkVersion = info.versionName
                    return mApkVersion
                }
            } catch (e: PackageManager.NameNotFoundException) {
                errorLogging(e)
            }

            return "0.0.1"
        }

        /**
         * reade the first line of a file
         *
         * @param filePath path of the file to read from
         * @return the first line of the file or {@code null} if an error occurs
         */
        private fun readFirstLine(filePath: String?): String? {
            var reader: BufferedReader? = null

            if (filePath == null)
                return null

            try {
                reader = BufferedReader(FileReader(filePath))
                return reader.readLine().trim()
            } catch (e: IOException) {
                Logger.debug(e.message)
            } finally {
                try {
                    if (reader != null)
                        reader.close()
                } catch (e: IOException) {
                    //ignored
                }
            }
            return null
        }

        /**
         * get currently installed core version
         *
         * @return the version of the core, null if not present.
         */
        @JvmStatic
        fun getCoreVersion(): String? {
            val version = readFirstLine(getCorePath() + "/VERSION")
            if (version != null)
                return version
            // Core instalado por componentes (overlay sobre filesDir):
            // no hay un paquete "core" único que escriba filesDir/VERSION
            // (la release core-v2.0.1 publica apk/core/daemon/client/herramientas
            // por separado), así que la versión del core es la del daemon
            // aplicado/activado. Sin esto, con todo instalado la app
            // seguía diciendo "cannot find a core for this device".
            return componentCoreVersion()
        }

        /**
         * Versión del core instalado por componentes: marcador del
         * overlay del daemon en filesDir o puntero
         * {@code components/daemon/current}; como reserva, el cliente.
         * Null si no hay core por componentes.
         */
        @JvmStatic
        fun componentCoreVersion(): String? {
            if (mContext == null)
                return null
            val filesDir = mContext!!.filesDir
            val ids = arrayOf("daemon", "client")
            for (id in ids) {
                var version = readFirstLine(
                    File(
                        filesDir,
                        ComponentOverlay.markerName(id)
                    ).absolutePath
                )
                if (version != null)
                    return version
                version = readFirstLine(
                    File(
                        filesDir,
                        "components/" + id + "/current"
                    ).absolutePath
                )
                if (version != null)
                    return version
            }
            return null
        }

        /**
         * get version of installed ruby
         *
         * @return the installed version of ruby
         */
        @JvmStatic
        fun getLocalRubyVersion(): String? {
            return readFirstLine(getRubyPath() + "/VERSION")
        }

        /**
         * get version of installed MetaSploit Framework
         *
         * @return the installed version of MetaSploit Framework
         */
        @JvmStatic
        fun getLocalMsfVersion(): String? {
            return readFirstLine(getMsfPath() + "/VERSION")
        }

        @JvmStatic
        fun isServiceRunning(name: String?): Boolean {
            val manager =
                mContext!!.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager?

            //noinspection ConstantConditions
            for (service in manager!!.getRunningServices(Int.MAX_VALUE)) {
                if (name!!.equals(service.service.className))
                    return true
            }

            return false
        }

        @JvmStatic
        fun isPortAvailable(port: Int): Boolean {
            var available = true

            val available_code = mOpenPorts!!.get(port)

            if (available_code != 0)
                return available_code != 1

            try {
                // attempt 3 times since proxy and server could be still releasing
                // their ports
                for (i in 0 until 3) {
                    val channel = Socket()
                    val address = InetSocketAddress(
                        InetAddress.getByName(mNetwork!!.getLocalAddressAsString()), port
                    )

                    channel.connect(address, 200)

                    available = !channel.isConnected

                    channel.close()

                    if (available)
                        break

                    Thread.sleep(200)
                }
            } catch (e: Exception) {
                available = true
            }

            mOpenPorts!!.put(port, if (available) 2 else 1)

            return available
        }

        @JvmStatic
        fun getAvailableSessionFiles(): ArrayList<String> {
            return listSessionFiles(".dss")
        }

        /**
         * Fase 2: las sesiones viven en el directorio privado; se siguen
         * listando las antiguas del almacenamiento compartido para poder
         * cargarlas (lectura heredada), pero al guardar van siempre a privado.
         */
        private fun listSessionFiles(extension: String?): ArrayList<String> {
            val files = ArrayList<String>()
            val dirs = arrayOf(
                File(getSensitivePath()),
                if (mStoragePath != null) File(mStoragePath) else null
            )
            for (dir in dirs) {
                if (dir == null || !dir.exists())
                    continue
                val children = dir.list()
                if (children == null)
                    continue
                for (child in children) {
                    if (child.endsWith(extension!!) && !files.contains(child))
                        files.add(child)
                }
            }
            return files
        }

        @JvmStatic
        fun newSessionReader(`in`: Reader?): LimitedLineReader {
            return LimitedLineReader(
                `in`, MAX_SESSION_LINE_LENGTH,
                MAX_SESSION_DECOMPRESSED_CHARS
            )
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
        @JvmStatic
        @Throws(IOException::class)
        fun resolveSessionFile(name: String?, extension: String?): File {
            // Fase 2: destino siempre en el directorio privado sensible.
            return resolveSessionFileIn(getSensitiveDir(), name, extension)
        }

        /**
         * Como resolveSessionFile pero para cargar: si el fichero no está en
         * privado y existe uno heredado en la carpeta compartida antigua, se
         * devuelve ese (solo lectura heredada; al guardar irá a privado).
         */
        @JvmStatic
        @Throws(IOException::class)
        fun resolveExistingSessionFile(name: String?, extension: String?): File {
            val file = resolveSessionFile(name, extension)
            if (file.isFile)
                return file
            if (mStoragePath != null && mStoragePath!!.isNotEmpty()) {
                val legacy = resolveSessionFileIn(File(mStoragePath), name, extension)
                if (legacy.isFile)
                    return legacy
            }
            return file
        }

        @Throws(IOException::class)
        private fun resolveSessionFileIn(dir: File?, name: String?, extension: String?): File {

            if (name == null)
                throw IOException("Invalid session name: name is missing.")

            var base = name.trim()
            val suffix = extension ?: ""

            if (suffix.isNotEmpty() && base.endsWith(suffix))
                base = base.substring(0, base.length - suffix.length)

            if (base.contains("/") || base.contains("\\") || base.contains("..")
                || base.startsWith(".") || base.endsWith(".")
                || !SESSION_NAME_PATTERN.matcher(base).matches()
            )
                throw IOException(
                    "Invalid session name: '" + name
                        + "'. Use 1-64 letters, digits, '.', '_' or '-', without path separators."
                )

            val storage = dir!!.canonicalFile
            val file = File(storage, base + suffix).canonicalFile

            if (storage != file.parentFile)
                throw IOException(
                    "Invalid session name: '" + name
                        + "' resolves outside the storage directory."
                )

            return file
        }

        @JvmStatic
        @Throws(IOException::class)
        fun saveSession(sessionName: String?): String {
            val file = resolveSessionFile(sessionName, ".dss")
            val builder = StringBuilder()
            val session: String

            builder.append(SESSION_MAGIC + "\n")

            // skip the network target; count what is actually written
            synchronized(mTargets) {
                var count = 0
                for (target in mTargets) {
                    if (target.getType() != Target.Type.NETWORK)
                        count++
                }

                builder.append(count).append("\n")
                for (target in mTargets) {
                    if (target.getType() != Target.Type.NETWORK)
                        target.serialize(builder)
                }
            }

            session = builder.toString()

            GZIPOutputStream(FileOutputStream(file)).use { gzip ->
                gzip.write(session.toByteArray())
            }
            PrivateFiles.setOwnerOnly(file)

            val filename = file.path
            mSessionName = file.name.substring(
                0,
                file.name.length - ".dss".length
            )

            return filename
        }

        @JvmStatic
        fun getAvailableHijackerSessionFiles(): ArrayList<String> {
            return listSessionFiles(".dhs")
        }

        @JvmStatic
        @Throws(Exception::class)
        fun loadSession(filename: String?) {
            val file = resolveExistingSessionFile(filename, ".dss")

            if (!file.isFile || file.length() == 0L)
                throw Exception(filename + " does not exists or is empty.")

            if (file.length() > MAX_SESSION_FILE_SIZE)
                throw Exception(
                    filename + " exceeds the maximum session file size of "
                        + MAX_SESSION_FILE_SIZE + " bytes."
                )

            var reader: BufferedReader? = null

            // begin decoding procedure
            try {
                reader = newSessionReader(
                    InputStreamReader(
                        GZIPInputStream(FileInputStream(file))
                    )
                )

                val line = reader.readLine()
                if (line == null || line != SESSION_MAGIC)
                    throw Exception("Not a cSploit session file.")

                val countLine = reader.readLine()
                if (countLine == null)
                    throw Exception("Truncated session file: missing target count.")

                val targets: Int
                try {
                    targets = Integer.parseInt(countLine.trim())
                } catch (e: NumberFormatException) {
                    throw Exception(
                        "Invalid session file: target count is not a number: '"
                            + countLine + "'."
                    )
                }

                if (targets < 0 || targets > MAX_SESSION_TARGETS)
                    throw Exception(
                        "Invalid session file: target count " + targets
                            + " is outside the allowed range 0.." + MAX_SESSION_TARGETS + "."
                    )

                reset()

                synchronized(mTargets) {
                    for (i in 0 until targets) {
                        val target = Target(reader)
                        DeviceState.applyPersistentAlias(target)
                        mTargets.add(target)
                    }
                }
            } catch (e: Exception) {
                reset()
                throw e
            } finally {
                if (reader != null) {
                    try {
                        reader.close()
                    } catch (e: IOException) {
                        // nothing useful to do while already finishing the load
                    }
                }
                notifyTargetListChanged()
            }
        }

        @JvmStatic
        fun getTools(): ToolBox {
            synchronized(System::class.java) {
                if (mTools == null) {
                    mTools = ToolBox()
                    mTools!!.reload()
                }
                return mTools!!
            }
        }

        @JvmStatic
        fun getMsfRpc(): RPCClient? {
            return mMsfRpc
        }

        @JvmStatic
        fun setMsfRpc(value: RPCClient?) {
            if (value == mMsfRpc)
                return
            val old = mMsfRpc
            mMsfRpc = value
            // Fase 2: al desconectar/sustituir, logout y token fuera de memoria.
            if (old != null)
                old.close()
            // refresh all exploits
            // NOTE: this method is usually called by the RPCServer Thread, which will not block the UI
            for (t in getTargets()) { // use a copy of the targets to avoid deadlocks.
                for (e in t.getExploits()) {
                    if (e is MsfExploit) {
                        e.refresh()
                    }
                }
            }
            for (plugin in getPluginsForTarget()) {
                plugin.onRpcChange(value)
            }
        }

        @JvmStatic
        fun getProxy(): Proxy? {
            try {
                if (mProxy == null)
                    mProxy = Proxy(getNetwork()!!.getLocalAddress(), HTTP_PROXY_PORT)
            } catch (e: Exception) {
                errorLogging(e)
            }

            return mProxy
        }

        @JvmStatic
        fun getHttpsRedirector(): HTTPSRedirector? {
            try {
                if (mRedirector == null)
                    mRedirector = HTTPSRedirector(
                        mContext, getNetwork()!!.getLocalAddress(), HTTPS_REDIR_PORT
                    )
            } catch (e: Exception) {
                errorLogging(e)
            }

            return mRedirector
        }

        @JvmStatic
        fun getServer(): Server? {
            try {
                if (mServer == null)
                    mServer = Server(getNetwork()!!.getLocalAddress(), HTTP_SERVER_PORT)
            } catch (e: Exception) {
                errorLogging(e)
            }

            return mServer
        }

        @JvmStatic
        fun getImageMimeType(fileName: String?): String {
            var type = "image/jpeg"
            val name = fileName!!.lowercase(Locale.getDefault())

            if (name.endsWith(".jpeg") || name.endsWith(".jpg"))
                type = "image/jpeg"

            else if (name.endsWith(".png"))
                type = "image/png"

            else if (name.endsWith(".gif"))
                type = "image/gif"

            else if (name.endsWith(".tiff"))
                type = "image/tiff"

            return type
        }

        @JvmStatic
        fun reset() {
            mCurrentTarget = null

            synchronized(mTargets) {
                mTargets.clear()

                val network: Target
                val gateway: Target
                val device: Target

                network = Target(mNetwork)
                device = Target(mNetwork!!.getLocalAddress(), mNetwork!!.getLocalHardware())


                device.setAlias(Build.MODEL)
                val deviceAlias = DeviceState.persistentAlias(device)
                if (deviceAlias != null)
                    device.setAlias(deviceAlias)

                mTargets.add(network)

                if (mNetwork!!.haveGateway()) {
                    gateway =
                        Target(mNetwork!!.getGatewayAddress(), mNetwork!!.getGatewayHardware())
                    if (mNetwork!!.getSSID().isNotEmpty())
                        gateway.setAlias(mNetwork!!.getSSID())
                    val gatewayAlias = DeviceState.persistentAlias(gateway)
                    if (gatewayAlias != null)
                        gateway.setAlias(gatewayAlias)
                    mTargets.add(gateway)
                }

                mTargets.add(device)

                scanThemAll()
            }

            notifyTargetListChanged()
        }

        @JvmStatic
        fun scanThemAll() {
            if (!Services.getNetworkRadar().isAutoScanEnabled()) {
                return
            }
            synchronized(mTargets) {
                for (t in mTargets) {
                    Services.getNetworkRadar().onNewTargetFound(t)
                }
            }
        }

        @JvmStatic
        fun markNetworkAsDisconnected() {
            synchronized(mTargets) {
                for (t in mTargets) {
                    when (t.getType()) {
                        Target.Type.NETWORK -> {
                            if (t.getNetwork() == mNetwork) {
                                t.setConneced(false)
                            }
                        }
                        Target.Type.ENDPOINT -> {
                            if (mNetwork == null || mNetwork!!.isInternal(t.getAddress())) {
                                t.setConneced(false)
                            }
                        }
                        else -> {
                        }
                    }
                }
            }
            notifyTargetListChanged()
        }

        @JvmStatic
        fun markInitialNetworkTargetsAsConnected() {
            if (mNetwork == null)
                return
            val localAddress = mNetwork!!.getLocalAddress()
            val haveGateway = mNetwork!!.haveGateway()
            val gatewayAddress = mNetwork!!.getGatewayAddress()

            synchronized(mTargets) {
                for (t in mTargets) {
                    when (t.getType()) {
                        Target.Type.NETWORK -> {
                            if (t.getNetwork() == mNetwork) {
                                t.setConneced(true)
                            }
                            if (localAddress!!.equals(t.getAddress()) ||
                                (haveGateway && gatewayAddress!!.equals(t.getAddress()))
                            ) {
                                t.setConneced(true)
                            }
                        }
                        else -> {
                            if (localAddress!!.equals(t.getAddress()) ||
                                (haveGateway && gatewayAddress!!.equals(t.getAddress()))
                            ) {
                                t.setConneced(true)
                            }
                        }
                    }
                }
            }
            notifyTargetListChanged()
        }

        @JvmStatic
        fun isInitialized(): Boolean {
            return mInitialized
        }

        @JvmStatic
        fun isCoreInstalled(): Boolean {
            if (File(getCorePath() + "/VERSION").isFile)
                return true
            // Core por componentes: el daemon aplicado como overlay en
            // filesDir (cSploitd presente) y su marcador/puntero de
            // versión. Exigir ambas cosas evita dar por instalado un
            // resto suelto sin versión conocida.
            return File(getCorePath(), "cSploitd").isFile
                && componentCoreVersion() != null
        }

        @JvmStatic
        fun isCoreInitialized(): Boolean {
            return mCoreInitialized
        }

        @JvmStatic
        fun getKnownIssues(): KnownIssues? {
            return mKnownIssues
        }

        @JvmStatic
        fun getMacVendor(mac: ByteArray?): String? {
            return if (mac != null && mVendors != null && mac.size >= 3)
                mVendors!![NetworkHelper.getOUICode(mac)]
            else
                null
        }

        @JvmStatic
        fun getProtocolByPort(port: String?): String? {
            @Suppress("UNCHECKED_CAST")
            val ports = mPorts as MutableMap<String?, String?>?
            return if (ports!!.containsKey(port)) ports[port] else null
        }

        @JvmStatic
        fun getProtocolByPort(port: Int): String? {
            return getProtocolByPort(Integer.toString(port))
        }

        @JvmStatic
        fun getPortByProtocol(protocol: String?): Int {
            @Suppress("UNCHECKED_CAST")
            val services = mServices as MutableMap<String?, String?>?
            return if (services!!.containsKey(protocol))
                Integer.parseInt(services[protocol])
            else 0
        }

        @JvmStatic
        fun getContext(): Context? {
            return mContext
        }

        @JvmStatic
        fun getNetwork(): Network? {
            return mNetwork
        }

        /**
         * get a copy of the current targets
         *
         * @return a copy of the target list
         */
        @JvmStatic
        fun getTargets(): MutableList<Target> {
            synchronized(mTargets) {
                return ArrayList(mTargets)
            }
        }

        /**
         * add a target to the list keeping it sorted.
         *
         * @param target the target to add
         * @return true if target is added, false if already present
         */
        @JvmStatic
        fun addOrderedTarget(target: Target?): Boolean {
            if (target == null)
                return false

            val changed: Boolean

            DeviceState.applyPersistentAlias(target)
            synchronized(mTargets) {
                changed = mTargets.add(target)
                if (changed) {
                    Services.getNetworkRadar().onNewTargetFound(target)
                    notifyTargetListChanged()
                }
            }
            return changed
        }

        @JvmStatic
        fun hasTarget(target: Target?): Boolean {
            synchronized(mTargets) {
                return mTargets.contains(target!!)
            }
        }

        @JvmStatic
        fun setCurrentTarget(target: Target?) {
            mCurrentTarget = target
        }

        @JvmStatic
        fun getCurrentTarget(): Target? {
            return mCurrentTarget
        }

        @JvmStatic
        fun getTargetByAddress(address: String?): Target? {
            try {
                return getTargetByAddress(InetAddress.getByName(address))
            } catch (e: UnknownHostException) {
                Logger.error(
                    "cannot convert '" + address + "' to InetAddress: " + e.message
                )
            }
            return null
        }

        @JvmStatic
        fun getTargetByAddress(address: InetAddress?): Target? {
            synchronized(mTargets) {
                for (t in mTargets) {
                    if (t != null && t.getAddress() != null
                        && t.getAddress()!!.equals(address)
                    ) {
                        return t
                    }
                }
            }

            return null
        }

        @JvmStatic
        fun registerPlugin(plugin: Plugin?) {
            @Suppress("UNCHECKED_CAST")
            val plugins = mPlugins as ArrayList<Plugin?>?
            if (plugins!!.contains(plugin)) {
                Logger.warning(
                    "registerPlugin() plugin " + plugin!!.getName() + " already added"
                )
            } else
                plugins.add(plugin)
        }

        @JvmStatic
        fun getPlugins(): ArrayList<Plugin>? {
            return mPlugins
        }

        @JvmStatic
        fun getPluginsForTarget(target: Target?): ArrayList<Plugin> {
            val filtered = ArrayList<Plugin>()

            if (target != null) {
                for (plugin in mPlugins!!)
                    if (plugin.isAllowedTarget(target))
                        filtered.add(plugin)
            }

            return filtered
        }

        @JvmStatic
        fun getPluginsForTarget(): ArrayList<Plugin> {
            return getPluginsForTarget(getCurrentTarget())
        }

        @JvmStatic
        fun setCurrentPlugin(plugin: Plugin?) {
            Logger.debug("Setting current plugin : " + mContext!!.getString(plugin!!.getName()))

            mCurrentPlugin = plugin
        }

        @JvmStatic
        fun getCurrentPlugin(): Plugin? {
            return mCurrentPlugin
        }

        @JvmStatic
        fun setCurrentExploit(exploit: Exploit?) {
            mExploit = exploit
        }

        @JvmStatic
        fun getCurrentExploit(): Exploit? {
            return mExploit
        }

        @JvmStatic
        fun setCurrentPayload(payload: Payload?) {
            mPayload = payload
        }

        @JvmStatic
        fun getCurrentPayload(): Payload? {
            return mPayload
        }

        @JvmStatic
        fun setCurrentSession(s: Session?) {
            mMsfSession = s
        }

        @JvmStatic
        fun getCurrentSession(): Session? {
            return mMsfSession
        }

        @JvmStatic
        fun getCurrentExploits(): Collection<Exploit> {
            return getCurrentTarget()!!.getExploits()
        }

        @JvmStatic
        fun isForwardingEnabled(): Boolean {
            var forwarding = false
            val reader: BufferedReader
            val line: String

            try {
                reader = BufferedReader(FileReader(IPV4_FORWARD_FILEPATH))
                line = reader.readLine().trim()
                forwarding = line == "1"

                reader.close()

            } catch (e: IOException) {
                Logger.warning(e.toString())
            }

            return forwarding
        }

        @JvmStatic
        fun setForwarding(enabled: Boolean) {
            Logger.debug("Setting ipv4 forwarding to " + enabled)

            // Fase 2: sin sh en el daemon (raw con allowlist); sysctl está en
            // la allowlist y sustituye al antiguo "echo N > /proc/...".
            val status = if (enabled) "1" else "0"
            val cmd = "sysctl -w net.ipv4.ip_forward=" + status

            try {
                getTools().raw.run(cmd)
            } catch (e: Exception) {
                Logger.error(e.message)
            }
        }

        @JvmStatic
        fun clean(releaseLocks: Boolean) {
            setForwarding(false)

            try {
                if (releaseLocks) {
                    Logger.debug("Releasing locks.")

                    if (mWifiLock != null && mWifiLock!!.isHeld)
                        mWifiLock!!.release()

                    if (mWakeLock != null && mWakeLock!!.isHeld)
                        mWakeLock!!.release()
                }

                RemoteReader.terminateAll()

                GitHubParser.resetAll()

                synchronized(mTargets) {

                    for (t in mTargets)
                        for (s in t.getSessions())
                            s.stopSession()

                    mTargets.clear()
                }

                Client.Disconnect()
                mCoreInitialized = false
                mInitialized = false
                Services.getNetworkRadar().onAutoScanChanged()
            } catch (e: Exception) {
                errorLogging(e)
            }
        }
    }
}
