package org.csploit.android.core

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.IBinder
import android.preference.PreferenceManager
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.csploit.android.BuildConfig
import org.csploit.android.helpers.ThreadHelper
import rikka.shizuku.Shizuku

/**
 * Proveedor unico de privilegios de cSploit.
 *
 * Prioridad: Root (daemon cSploitd autenticado, maquinaria existente
 * de System/Client/DaemonSecret, sin tocar su seguridad) por encima
 * de Shizuku (API oficial dev.rikka.shizuku 13.1.5, Apache-2.0, con
 * UserService propio de lista blanca) y por encima del nivel normal
 * sin privilegios. Root y Shizuku pueden estar activados a la vez sin
 * interferir: cada uno tiene su preferencia y su estado real, y el
 * nivel en uso es el mayor disponible.
 *
 * Limite honesto: Shizuku arrancado por ADB corre como shell
 * (uid 2000), sin CAP_NET_RAW ni CAP_NET_ADMIN. Sirve para
 * diagnosticos de red reales (rutas, vecinos, dumpsys, ping) pero
 * MITM/ARP spoofing/sniffing/inyeccion siguen exigiendo root; ver
 * {@link #requiresRoot(String)}. Nunca se finge un nivel que no se
 * haya comprobado: cada estado sale de una comprobacion real
 * (daemon inicializado, pingBinder, checkSelfPermission).
 */
object PrivilegeProvider {

    /** Nivel de privilegio en uso. */
    enum class Level { ROOT, SHIZUKU, NORMAL }

    /** Estado real del root (daemon cSploitd). */
    enum class RootState {
        NOT_CHECKED, CHECKING, ACTIVE, DENIED, UNAVAILABLE, DISABLED
    }

    /** Estado real de Shizuku. */
    enum class ShizukuState {
        NOT_CHECKED, CHECKING, ACTIVE, NO_PERMISSION, DENIED,
        NOT_RUNNING, NOT_INSTALLED, DISABLED, UNAVAILABLE_PRE_V11
    }

    fun interface Listener {
        fun onPrivilegeChanged()
    }

    /** Activar root al arrancar (comportamiento historico: si). */
    const val PREF_ROOT_ENABLED = "PREF_ROOT_ENABLED"

    /** Usar Shizuku cuando este concedido (por defecto: no). */
    const val PREF_SHIZUKU_ENABLED = "PREF_SHIZUKU_ENABLED"

    const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"

    private const val SHIZUKU_PERMISSION_CODE = 0x5A17

    private val LISTENERS = CopyOnWriteArrayList<Listener>()

    private var mAppContext: Context? = null
    private var mShizukuListenersRegistered = false

    @Volatile
    private var mRootState = RootState.NOT_CHECKED

    @Volatile
    private var mShizukuState = ShizukuState.NOT_CHECKED

    @Volatile
    private var mShellService: IShizukuShellService? = null

    @Volatile
    private var mShellBindLatch: CountDownLatch? = null

    private var mShellArgs: Shizuku.UserServiceArgs? = null

    private val SHELL_CONNECTION = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            mShellService = IShizukuShellService.Stub.asInterface(binder)
            val latch = mShellBindLatch
            if (latch != null)
                latch.countDown()
            notifyListeners()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            mShellService = null
            notifyListeners()
        }
    }

    private val PERMISSION_LISTENER =
        Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
            if (requestCode != SHIZUKU_PERMISSION_CODE)
                return@OnRequestPermissionResultListener
            if (grantResult == PackageManager.PERMISSION_GRANTED) {
                setShizukuEnabled(true)
                mShizukuState = ShizukuState.ACTIVE
                bindShellService()
            } else {
                setShizukuEnabled(false)
                mShizukuState = ShizukuState.DENIED
            }
            notifyListeners()
        }

    /** Prepara el proveedor y los listeners de vida del binder. */
    @JvmStatic
    @Synchronized
    fun init(context: Context?) {
        if (context != null)
            mAppContext = context.applicationContext
        if (mShizukuListenersRegistered)
            return
        mShizukuListenersRegistered = true
        try {
            // Sticky: si el binder ya llego (el provider se crea antes
            // que Application), el listener se dispara igualmente.
            Shizuku.addBinderReceivedListenerSticky {
                refresh()
                if (isShizukuEnabled()
                    && isShizukuPermissionGranted()
                )
                    bindShellService()
            }
            Shizuku.addBinderDeadListener {
                mShellService = null
                refresh()
            }
            Shizuku.addRequestPermissionResultListener(PERMISSION_LISTENER)
        } catch (e: RuntimeException) {
            Logger.error(
                "cannot register Shizuku listeners: " + e.message
            )
        }
    }

    @JvmStatic
    fun addListener(listener: Listener?) {
        if (listener != null && !LISTENERS.contains(listener))
            LISTENERS.add(listener)
    }

    @JvmStatic
    fun removeListener(listener: Listener?) {
        LISTENERS.remove(listener)
    }

    private fun notifyListeners() {
        for (listener in LISTENERS)
            listener.onPrivilegeChanged()
    }

    private fun prefs(): SharedPreferences? {
        var context = mAppContext
        if (context == null)
            context = System.getContext()
        return if (context == null) null
        else PreferenceManager.getDefaultSharedPreferences(context)
    }

    // ------------------------------------------------------------------
    // Estado y nivel en uso
    // ------------------------------------------------------------------

    @JvmStatic
    fun getRootState(): RootState {
        return mRootState
    }

    @JvmStatic
    fun getShizukuState(): ShizukuState {
        return mShizukuState
    }

    /** Root real: el daemon cSploitd esta inicializado y autenticado. */
    @JvmStatic
    fun isRootActive(): Boolean {
        return System.isCoreInitialized()
    }

    @JvmStatic
    fun isRootEnabled(): Boolean {
        val prefs = prefs()
        return prefs == null || prefs.getBoolean(PREF_ROOT_ENABLED, true)
    }

    @JvmStatic
    fun isShizukuEnabled(): Boolean {
        val prefs = prefs()
        return prefs != null
            && prefs.getBoolean(PREF_SHIZUKU_ENABLED, false)
    }

    private fun setRootEnabled(enabled: Boolean) {
        val prefs = prefs()
        if (prefs != null)
            prefs.edit().putBoolean(PREF_ROOT_ENABLED, enabled).apply()
    }

    private fun setShizukuEnabled(enabled: Boolean) {
        val prefs = prefs()
        if (prefs != null)
            prefs.edit().putBoolean(PREF_SHIZUKU_ENABLED, enabled).apply()
    }

    /** Shizuku en uso: activado en la app, corriendo y concedido. */
    @JvmStatic
    fun isShizukuActive(): Boolean {
        return isShizukuEnabled() && isShizukuRunning()
            && isShizukuPermissionGranted()
    }

    /** Nivel en uso segun la prioridad Root > Shizuku > normal. */
    @JvmStatic
    fun getLevel(): Level {
        if (isRootActive())
            return Level.ROOT
        if (isShizukuActive())
            return Level.SHIZUKU
        return Level.NORMAL
    }

    /**
     * Modulos que exigen root de verdad (CAP_NET_RAW/CAP_NET_ADMIN):
     * MITM (ARP spoofing, sniffing, iptables) y PacketForger
     * (inyeccion de paquetes crudos). Con solo Shizuku (shell) no se
     * pueden ejecutar y hay que decirlo, no fingirlo.
     */
    @JvmStatic
    fun requiresRoot(pluginClassName: String?): Boolean {
        return "MITM" == pluginClassName
            || "PacketForger" == pluginClassName
    }

    /**
     * Relee el estado real de ambos sin pedir nada al usuario (ni su
     * ni permiso de Shizuku): seguro al abrir Ajustes.
     */
    @JvmStatic
    fun refresh() {
        if (isRootActive()) {
            mRootState = RootState.ACTIVE
        } else if (!isRootEnabled()) {
            mRootState = RootState.DISABLED
        } else if (mRootState == RootState.ACTIVE
            || mRootState == RootState.DISABLED
        ) {
            mRootState = RootState.NOT_CHECKED
        }
        // DENIED/UNAVAILABLE/CHECKING se conservan hasta reintentar.

        if (!isShizukuRunning()) {
            mShizukuState = if (isShizukuInstalled())
                ShizukuState.NOT_RUNNING
            else
                ShizukuState.NOT_INSTALLED
        } else if (isShizukuPermissionGranted()) {
            mShizukuState = if (isShizukuEnabled())
                ShizukuState.ACTIVE else ShizukuState.DISABLED
        } else if (mShizukuState != ShizukuState.DENIED) {
            mShizukuState = ShizukuState.NO_PERMISSION
        }
        notifyListeners()
    }

    // ------------------------------------------------------------------
    // Root: su + daemon existente
    // ------------------------------------------------------------------

    /**
     * Solicita su y arranca/comprueba el daemon cSploitd con la
     * maquinaria existente (System.initCore: secreto por instalacion,
     * socket y handlers tal cual). Asincrono; el resultado llega por
     * el estado y los listeners. Sin fingir: denegado es DENIED y
     * daemon que no responde es UNAVAILABLE.
     */
    @JvmStatic
    fun activateRoot() {
        if (mRootState == RootState.CHECKING)
            return
        if (isRootActive()) {
            setRootEnabled(true)
            mRootState = RootState.ACTIVE
            notifyListeners()
            return
        }
        mRootState = RootState.CHECKING
        notifyListeners()
        ThreadHelper.getSharedExecutor().execute {
            try {
                if (!System.isCoreInstalled()) {
                    mRootState = RootState.UNAVAILABLE
                } else {
                    System.initCore()
                    setRootEnabled(true)
                    mRootState = RootState.ACTIVE
                }
            } catch (e: System.SuException) {
                // Denegado: no volver a pedir su en cada arranque;
                // el usuario puede reintentarlo desde Ajustes.
                setRootEnabled(false)
                mRootState = RootState.DENIED
            } catch (e: System.DaemonException) {
                Logger.error(
                    "core daemon unavailable: " + e.message
                )
                mRootState = RootState.UNAVAILABLE
            } catch (e: Exception) {
                Logger.error(
                    "cannot activate root: " + e.message
                )
                mRootState = RootState.UNAVAILABLE
            }
            notifyListeners()
        }
    }

    /** Apaga el daemon root y deja de pedir su al arrancar. */
    @JvmStatic
    fun deactivateRoot() {
        setRootEnabled(false)
        mRootState = RootState.CHECKING
        notifyListeners()
        ThreadHelper.getSharedExecutor().execute {
            try {
                System.shutdownCoreDaemon()
            } catch (e: Exception) {
                Logger.error(
                    "cannot shutdown core daemon: " + e.message
                )
            }
            mRootState = if (isRootActive())
                RootState.ACTIVE else RootState.DISABLED
            notifyListeners()
        }
    }

    /** Anota un su denegado en el arranque sin volver a pedirlo. */
    @JvmStatic
    fun onRootDeniedAtStartup() {
        setRootEnabled(false)
        mRootState = RootState.DENIED
        notifyListeners()
    }

    // ------------------------------------------------------------------
    // Shizuku: binder, permiso y UserService
    // ------------------------------------------------------------------

    /** Shizuku esta corriendo (binder vivo). */
    @JvmStatic
    fun isShizukuRunning(): Boolean {
        try {
            return Shizuku.pingBinder()
        } catch (e: RuntimeException) {
            return false
        }
    }

    /** La app de Shizuku esta instalada (aunque no este corriendo). */
    @JvmStatic
    fun isShizukuInstalled(): Boolean {
        var context = mAppContext
        if (context == null)
            context = System.getContext()
        if (context == null)
            return false
        try {
            context.packageManager.getPackageInfo(SHIZUKU_PACKAGE, 0)
            return true
        } catch (e: PackageManager.NameNotFoundException) {
            return false
        }
    }

    @JvmStatic
    fun isShizukuPermissionGranted(): Boolean {
        try {
            return isShizukuRunning() && !Shizuku.isPreV11() &&
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        } catch (e: RuntimeException) {
            return false
        }
    }

    /** Uid con el que corre Shizuku (0 root, 2000 shell) o -1. */
    @JvmStatic
    fun getShizukuUid(): Int {
        try {
            return if (isShizukuRunning()) Shizuku.getUid() else -1
        } catch (e: RuntimeException) {
            return -1
        }
    }

    /**
     * Activa Shizuku: si ya esta concedido, lo habilita y enlaza el
     * UserService; si no, pide el permiso con su listener. Si Shizuku
     * no corre o no esta instalado, deja el estado real y devuelve
     * false para que la UI ofrezca abrir su app o explique el error.
     */
    @JvmStatic
    fun activateShizuku(): Boolean {
        if (!isShizukuRunning()) {
            mShizukuState = if (isShizukuInstalled())
                ShizukuState.NOT_RUNNING
            else
                ShizukuState.NOT_INSTALLED
            notifyListeners()
            return false
        }
        try {
            if (Shizuku.isPreV11()) {
                mShizukuState = ShizukuState.UNAVAILABLE_PRE_V11
                notifyListeners()
                return false
            }
            if (Shizuku.checkSelfPermission()
                == PackageManager.PERMISSION_GRANTED
            ) {
                setShizukuEnabled(true)
                mShizukuState = ShizukuState.ACTIVE
                bindShellService()
                notifyListeners()
                return true
            }
            if (Shizuku.shouldShowRequestPermissionRationale()) {
                // Denego y marco no volver a preguntar: solo puede
                // concederlo desde la app de Shizuku.
                mShizukuState = ShizukuState.DENIED
                notifyListeners()
                return false
            }
            mShizukuState = ShizukuState.CHECKING
            notifyListeners()
            Shizuku.requestPermission(SHIZUKU_PERMISSION_CODE)
            return true
        } catch (e: RuntimeException) {
            Logger.error("cannot activate Shizuku: " + e.message)
            mShizukuState = ShizukuState.NOT_RUNNING
            notifyListeners()
            return false
        }
    }

    /** Deja de usar Shizuku (el permiso concedido no se puede revocar). */
    @JvmStatic
    fun deactivateShizuku() {
        setShizukuEnabled(false)
        unbindShellService()
        refresh()
    }

    /**
     * Abre la app de Shizuku para que el usuario lo arranque.
     * Devuelve false si no esta instalada.
     */
    @JvmStatic
    fun openShizukuApp(context: Context?): Boolean {
        if (context == null)
            return false
        val intent = context.packageManager
            .getLaunchIntentForPackage(SHIZUKU_PACKAGE)
        if (intent == null)
            return false
        if (context !is Activity)
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(intent)
            return true
        } catch (e: RuntimeException) {
            return false
        }
    }

    @Synchronized
    private fun shellArgs(): Shizuku.UserServiceArgs {
        if (mShellArgs == null) {
            var context = mAppContext
            if (context == null)
                context = System.getContext()
            val packageName = if (context == null)
                "org.csploit.android" else context.packageName
            mShellArgs = Shizuku.UserServiceArgs(
                ComponentName(
                    packageName, ShizukuShellService::class.java.name
                )
            )
                .daemon(false)
                .processNameSuffix("shizuku")
                .tag("csploit-shell-v1")
                .version(1)
                .debuggable(BuildConfig.DEBUG)
        }
        return mShellArgs!!
    }

    private fun bindShellService() {
        if (mShellService != null || !isShizukuActive())
            return
        try {
            mShellBindLatch = CountDownLatch(1)
            Shizuku.bindUserService(shellArgs(), SHELL_CONNECTION)
        } catch (e: RuntimeException) {
            Logger.error(
                "cannot bind Shizuku UserService: " + e.message
            )
        }
    }

    private fun unbindShellService() {
        mShellService = null
        try {
            if (isShizukuRunning())
                Shizuku.unbindUserService(
                    shellArgs(), SHELL_CONNECTION,
                    true
                )
        } catch (e: RuntimeException) {
            Logger.error(
                "cannot unbind Shizuku UserService: " + e.message
            )
        }
    }

    /**
     * Ejecuta un comando de diagnostico de la lista blanca a traves
     * del UserService de Shizuku. Llamar fuera del hilo principal
     * (puede esperar a que el servicio enlace). Devuelve la salida
     * real o null si Shizuku no esta activo, el comando no esta en
     * la lista blanca o el servicio no responde.
     */
    @JvmStatic
    fun execShell(cmd: Array<String>?): String? {
        if (!ShizukuShellService.isAllowed(cmd) || !isShizukuActive())
            return null
        if (mShellService == null) {
            bindShellService()
            if (ThreadHelper.isOnMainThread())
                return null // enlazando en segundo plano; no bloquear UI
            val latch = mShellBindLatch
            if (latch != null) {
                try {
                    latch.await(6, TimeUnit.SECONDS)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return null
                }
            }
        }
        val service = mShellService
        if (service == null)
            return null
        try {
            return service.exec(cmd)
        } catch (e: Exception) {
            Logger.error(
                "Shizuku shell command failed: " + e.message
            )
            return null
        }
    }

    /**
     * Shell de la Terminal vía Shizuku: solo cuando el usuario
     * elige el shell de Shizuku y teclea el comando. Llamar fuera
     * del hilo principal. Null si Shizuku no está activo o el
     * servicio no enlaza; nunca se sustituye por otro shell.
     */
    @JvmStatic
    fun execTerminalShell(command: String?): String? {
        if (command == null || !isShizukuActive())
            return null
        if (mShellService == null) {
            bindShellService()
            if (ThreadHelper.isOnMainThread())
                return null
            val latch = mShellBindLatch
            if (latch != null) {
                try {
                    latch.await(6, TimeUnit.SECONDS)
                } catch (e: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return null
                }
            }
        }
        val service = mShellService
        if (service == null)
            return null
        try {
            return service.execShell(command)
        } catch (e: Exception) {
            Logger.error(
                "Shizuku terminal shell failed: " + e.message
            )
            return null
        }
    }

    /**
     * Dispara un escaneo WiFi desde shell/root con el comando fijo
     * {@code cmd wifi start-scan}: el limite de escaneos de Android
     * es por uid, asi que el escaneo de shell/root no consume la
     * cuota de la app ni queda bloqueado por ella. Los resultados
     * se leen despues de la cache de WifiManager. Prioridad root y
     * despues Shizuku; si ninguno esta activo o el comando no es
     * viable en esta version de Android, devuelve false y el
     * llamante usa WifiManager.startScan() como siempre.
     * Llamar fuera del hilo principal.
     */
    @JvmStatic
    fun startWifiScanViaShell(): Boolean {
        if (isRootActive() && startWifiScanViaRoot())
            return true
        if (isShizukuActive()) {
            val output = execShell(arrayOf("cmd", "wifi", "start-scan"))
            if (output != null) {
                val lower = output.lowercase(Locale.US)
                if (!lower.contains("[exit") && !lower.contains("[error")
                    && !lower.contains("exception")
                    && !lower.contains("permission denied")
                    && !lower.contains("unknown command")
                )
                    return true
            }
        }
        return false
    }

    /** Solo con el daemon root ya activo: su ya concedido, sin pedirlo. */
    private fun startWifiScanViaRoot(): Boolean {
        var process: Process? = null
        try {
            // Comando fijo, sin datos del usuario ni de la red.
            process = Runtime.getRuntime().exec(
                arrayOf(
                    "su", "-c", "cmd wifi start-scan >/dev/null 2>&1"
                )
            )
            val deadline = java.lang.System.currentTimeMillis() + 10000L
            while (java.lang.System.currentTimeMillis() < deadline) {
                try {
                    return process.exitValue() == 0
                } catch (e: IllegalThreadStateException) {
                    Thread.sleep(100L)
                }
            }
            Logger.warning("root wifi scan timed out")
            return false
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            return false
        } catch (e: Exception) {
            Logger.warning("root wifi scan failed: " + e.message)
            return false
        } finally {
            if (process != null)
                process.destroy()
        }
    }
}
