package org.csploit.android.core;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.IBinder;
import android.preference.PreferenceManager;

import org.csploit.android.BuildConfig;
import org.csploit.android.helpers.ThreadHelper;

import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import rikka.shizuku.Shizuku;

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
public final class PrivilegeProvider {

    /** Nivel de privilegio en uso. */
    public enum Level {ROOT, SHIZUKU, NORMAL}

    /** Estado real del root (daemon cSploitd). */
    public enum RootState {
        NOT_CHECKED, CHECKING, ACTIVE, DENIED, UNAVAILABLE, DISABLED
    }

    /** Estado real de Shizuku. */
    public enum ShizukuState {
        NOT_CHECKED, CHECKING, ACTIVE, NO_PERMISSION, DENIED,
        NOT_RUNNING, NOT_INSTALLED, DISABLED, UNAVAILABLE_PRE_V11
    }

    public interface Listener {
        void onPrivilegeChanged();
    }

    /** Activar root al arrancar (comportamiento historico: si). */
    public static final String PREF_ROOT_ENABLED = "PREF_ROOT_ENABLED";
    /** Usar Shizuku cuando este concedido (por defecto: no). */
    public static final String PREF_SHIZUKU_ENABLED = "PREF_SHIZUKU_ENABLED";

    public static final String SHIZUKU_PACKAGE = "moe.shizuku.privileged.api";

    private static final int SHIZUKU_PERMISSION_CODE = 0x5A17;

    private static final CopyOnWriteArrayList<Listener> LISTENERS =
            new CopyOnWriteArrayList<Listener>();

    private static Context appContext = null;
    private static boolean shizukuListenersRegistered = false;

    private static volatile RootState rootState = RootState.NOT_CHECKED;
    private static volatile ShizukuState shizukuState =
            ShizukuState.NOT_CHECKED;

    private static volatile IShizukuShellService shellService = null;
    private static volatile CountDownLatch shellBindLatch = null;
    private static Shizuku.UserServiceArgs shellArgs = null;

    private static final ServiceConnection SHELL_CONNECTION =
            new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name,
                                               IBinder binder) {
                    shellService = IShizukuShellService.Stub
                            .asInterface(binder);
                    CountDownLatch latch = shellBindLatch;
                    if (latch != null)
                        latch.countDown();
                    notifyListeners();
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {
                    shellService = null;
                    notifyListeners();
                }
            };

    private static final Shizuku.OnRequestPermissionResultListener
            PERMISSION_LISTENER =
            new Shizuku.OnRequestPermissionResultListener() {
                @Override
                public void onRequestPermissionResult(int requestCode,
                                                      int grantResult) {
                    if (requestCode != SHIZUKU_PERMISSION_CODE)
                        return;
                    if (grantResult == PackageManager.PERMISSION_GRANTED) {
                        setShizukuEnabled(true);
                        shizukuState = ShizukuState.ACTIVE;
                        bindShellService();
                    } else {
                        setShizukuEnabled(false);
                        shizukuState = ShizukuState.DENIED;
                    }
                    notifyListeners();
                }
            };

    private PrivilegeProvider() {
    }

    /** Prepara el proveedor y los listeners de vida del binder. */
    public static synchronized void init(Context context) {
        if (context != null)
            appContext = context.getApplicationContext();
        if (shizukuListenersRegistered)
            return;
        shizukuListenersRegistered = true;
        try {
            // Sticky: si el binder ya llego (el provider se crea antes
            // que Application), el listener se dispara igualmente.
            Shizuku.addBinderReceivedListenerSticky(
                    new Shizuku.OnBinderReceivedListener() {
                        @Override
                        public void onBinderReceived() {
                            refresh();
                            if (isShizukuEnabled()
                                    && isShizukuPermissionGranted())
                                bindShellService();
                        }
                    });
            Shizuku.addBinderDeadListener(
                    new Shizuku.OnBinderDeadListener() {
                        @Override
                        public void onBinderDead() {
                            shellService = null;
                            refresh();
                        }
                    });
            Shizuku.addRequestPermissionResultListener(PERMISSION_LISTENER);
        } catch (RuntimeException e) {
            Logger.error("cannot register Shizuku listeners: "
                    + e.getMessage());
        }
    }

    public static void addListener(Listener listener) {
        if (listener != null && !LISTENERS.contains(listener))
            LISTENERS.add(listener);
    }

    public static void removeListener(Listener listener) {
        LISTENERS.remove(listener);
    }

    private static void notifyListeners() {
        for (Listener listener : LISTENERS)
            listener.onPrivilegeChanged();
    }

    private static SharedPreferences prefs() {
        Context context = appContext;
        if (context == null)
            context = System.getContext();
        return context == null ? null
                : PreferenceManager.getDefaultSharedPreferences(context);
    }

    // ------------------------------------------------------------------
    // Estado y nivel en uso
    // ------------------------------------------------------------------

    public static RootState getRootState() {
        return rootState;
    }

    public static ShizukuState getShizukuState() {
        return shizukuState;
    }

    /** Root real: el daemon cSploitd esta inicializado y autenticado. */
    public static boolean isRootActive() {
        return System.isCoreInitialized();
    }

    public static boolean isRootEnabled() {
        SharedPreferences prefs = prefs();
        return prefs == null || prefs.getBoolean(PREF_ROOT_ENABLED, true);
    }

    public static boolean isShizukuEnabled() {
        SharedPreferences prefs = prefs();
        return prefs != null
                && prefs.getBoolean(PREF_SHIZUKU_ENABLED, false);
    }

    private static void setRootEnabled(boolean enabled) {
        SharedPreferences prefs = prefs();
        if (prefs != null)
            prefs.edit().putBoolean(PREF_ROOT_ENABLED, enabled).apply();
    }

    private static void setShizukuEnabled(boolean enabled) {
        SharedPreferences prefs = prefs();
        if (prefs != null)
            prefs.edit().putBoolean(PREF_SHIZUKU_ENABLED, enabled).apply();
    }

    /** Shizuku en uso: activado en la app, corriendo y concedido. */
    public static boolean isShizukuActive() {
        return isShizukuEnabled() && isShizukuRunning()
                && isShizukuPermissionGranted();
    }

    /** Nivel en uso segun la prioridad Root > Shizuku > normal. */
    public static Level getLevel() {
        if (isRootActive())
            return Level.ROOT;
        if (isShizukuActive())
            return Level.SHIZUKU;
        return Level.NORMAL;
    }

    /**
     * Modulos que exigen root de verdad (CAP_NET_RAW/CAP_NET_ADMIN):
     * MITM (ARP spoofing, sniffing, iptables) y PacketForger
     * (inyeccion de paquetes crudos). Con solo Shizuku (shell) no se
     * pueden ejecutar y hay que decirlo, no fingirlo.
     */
    public static boolean requiresRoot(String pluginClassName) {
        return "MITM".equals(pluginClassName)
                || "PacketForger".equals(pluginClassName);
    }

    /**
     * Relee el estado real de ambos sin pedir nada al usuario (ni su
     * ni permiso de Shizuku): seguro al abrir Ajustes.
     */
    public static void refresh() {
        if (isRootActive()) {
            rootState = RootState.ACTIVE;
        } else if (!isRootEnabled()) {
            rootState = RootState.DISABLED;
        } else if (rootState == RootState.ACTIVE
                || rootState == RootState.DISABLED) {
            rootState = RootState.NOT_CHECKED;
        }
        // DENIED/UNAVAILABLE/CHECKING se conservan hasta reintentar.

        if (!isShizukuRunning()) {
            shizukuState = isShizukuInstalled()
                    ? ShizukuState.NOT_RUNNING
                    : ShizukuState.NOT_INSTALLED;
        } else if (isShizukuPermissionGranted()) {
            shizukuState = isShizukuEnabled()
                    ? ShizukuState.ACTIVE : ShizukuState.DISABLED;
        } else if (shizukuState != ShizukuState.DENIED) {
            shizukuState = ShizukuState.NO_PERMISSION;
        }
        notifyListeners();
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
    public static void activateRoot() {
        if (rootState == RootState.CHECKING)
            return;
        if (isRootActive()) {
            setRootEnabled(true);
            rootState = RootState.ACTIVE;
            notifyListeners();
            return;
        }
        rootState = RootState.CHECKING;
        notifyListeners();
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                try {
                    if (!System.isCoreInstalled()) {
                        rootState = RootState.UNAVAILABLE;
                    } else {
                        System.initCore();
                        setRootEnabled(true);
                        rootState = RootState.ACTIVE;
                    }
                } catch (System.SuException e) {
                    // Denegado: no volver a pedir su en cada arranque;
                    // el usuario puede reintentarlo desde Ajustes.
                    setRootEnabled(false);
                    rootState = RootState.DENIED;
                } catch (System.DaemonException e) {
                    Logger.error("core daemon unavailable: "
                            + e.getMessage());
                    rootState = RootState.UNAVAILABLE;
                } catch (Exception e) {
                    Logger.error("cannot activate root: "
                            + e.getMessage());
                    rootState = RootState.UNAVAILABLE;
                }
                notifyListeners();
            }
        });
    }

    /** Apaga el daemon root y deja de pedir su al arrancar. */
    public static void deactivateRoot() {
        setRootEnabled(false);
        rootState = RootState.CHECKING;
        notifyListeners();
        ThreadHelper.getSharedExecutor().execute(new Runnable() {
            @Override
            public void run() {
                try {
                    System.shutdownCoreDaemon();
                } catch (Exception e) {
                    Logger.error("cannot shutdown core daemon: "
                            + e.getMessage());
                }
                rootState = isRootActive()
                        ? RootState.ACTIVE : RootState.DISABLED;
                notifyListeners();
            }
        });
    }

    /** Anota un su denegado en el arranque sin volver a pedirlo. */
    public static void onRootDeniedAtStartup() {
        setRootEnabled(false);
        rootState = RootState.DENIED;
        notifyListeners();
    }

    // ------------------------------------------------------------------
    // Shizuku: binder, permiso y UserService
    // ------------------------------------------------------------------

    /** Shizuku esta corriendo (binder vivo). */
    public static boolean isShizukuRunning() {
        try {
            return Shizuku.pingBinder();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** La app de Shizuku esta instalada (aunque no este corriendo). */
    public static boolean isShizukuInstalled() {
        Context context = appContext;
        if (context == null)
            context = System.getContext();
        if (context == null)
            return false;
        try {
            context.getPackageManager().getPackageInfo(SHIZUKU_PACKAGE, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    public static boolean isShizukuPermissionGranted() {
        try {
            return isShizukuRunning() && !Shizuku.isPreV11()
                    && Shizuku.checkSelfPermission()
                    == PackageManager.PERMISSION_GRANTED;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Uid con el que corre Shizuku (0 root, 2000 shell) o -1. */
    public static int getShizukuUid() {
        try {
            return isShizukuRunning() ? Shizuku.getUid() : -1;
        } catch (RuntimeException e) {
            return -1;
        }
    }

    /**
     * Activa Shizuku: si ya esta concedido, lo habilita y enlaza el
     * UserService; si no, pide el permiso con su listener. Si Shizuku
     * no corre o no esta instalado, deja el estado real y devuelve
     * false para que la UI ofrezca abrir su app o explique el error.
     */
    public static boolean activateShizuku() {
        if (!isShizukuRunning()) {
            shizukuState = isShizukuInstalled()
                    ? ShizukuState.NOT_RUNNING
                    : ShizukuState.NOT_INSTALLED;
            notifyListeners();
            return false;
        }
        try {
            if (Shizuku.isPreV11()) {
                shizukuState = ShizukuState.UNAVAILABLE_PRE_V11;
                notifyListeners();
                return false;
            }
            if (Shizuku.checkSelfPermission()
                    == PackageManager.PERMISSION_GRANTED) {
                setShizukuEnabled(true);
                shizukuState = ShizukuState.ACTIVE;
                bindShellService();
                notifyListeners();
                return true;
            }
            if (Shizuku.shouldShowRequestPermissionRationale()) {
                // Denego y marco no volver a preguntar: solo puede
                // concederlo desde la app de Shizuku.
                shizukuState = ShizukuState.DENIED;
                notifyListeners();
                return false;
            }
            shizukuState = ShizukuState.CHECKING;
            notifyListeners();
            Shizuku.requestPermission(SHIZUKU_PERMISSION_CODE);
            return true;
        } catch (RuntimeException e) {
            Logger.error("cannot activate Shizuku: " + e.getMessage());
            shizukuState = ShizukuState.NOT_RUNNING;
            notifyListeners();
            return false;
        }
    }

    /** Deja de usar Shizuku (el permiso concedido no se puede revocar). */
    public static void deactivateShizuku() {
        setShizukuEnabled(false);
        unbindShellService();
        refresh();
    }

    /**
     * Abre la app de Shizuku para que el usuario lo arranque.
     * Devuelve false si no esta instalada.
     */
    public static boolean openShizukuApp(Context context) {
        if (context == null)
            return false;
        Intent intent = context.getPackageManager()
                .getLaunchIntentForPackage(SHIZUKU_PACKAGE);
        if (intent == null)
            return false;
        if (!(context instanceof Activity))
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            context.startActivity(intent);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static synchronized Shizuku.UserServiceArgs shellArgs() {
        if (shellArgs == null) {
            Context context = appContext;
            if (context == null)
                context = System.getContext();
            String packageName = context == null
                    ? "org.csploit.android" : context.getPackageName();
            shellArgs = new Shizuku.UserServiceArgs(new ComponentName(
                    packageName, ShizukuShellService.class.getName()))
                    .daemon(false)
                    .processNameSuffix("shizuku")
                    .tag("csploit-shell-v1")
                    .version(1)
                    .debuggable(BuildConfig.DEBUG);
        }
        return shellArgs;
    }

    private static void bindShellService() {
        if (shellService != null || !isShizukuActive())
            return;
        try {
            shellBindLatch = new CountDownLatch(1);
            Shizuku.bindUserService(shellArgs(), SHELL_CONNECTION);
        } catch (RuntimeException e) {
            Logger.error("cannot bind Shizuku UserService: "
                    + e.getMessage());
        }
    }

    private static void unbindShellService() {
        shellService = null;
        try {
            if (isShizukuRunning())
                Shizuku.unbindUserService(shellArgs(), SHELL_CONNECTION,
                        true);
        } catch (RuntimeException e) {
            Logger.error("cannot unbind Shizuku UserService: "
                    + e.getMessage());
        }
    }

    /**
     * Ejecuta un comando de diagnostico de la lista blanca a traves
     * del UserService de Shizuku. Llamar fuera del hilo principal
     * (puede esperar a que el servicio enlace). Devuelve la salida
     * real o null si Shizuku no esta activo, el comando no esta en
     * la lista blanca o el servicio no responde.
     */
    public static String execShell(String[] cmd) {
        if (!ShizukuShellService.isAllowed(cmd) || !isShizukuActive())
            return null;
        if (shellService == null) {
            bindShellService();
            if (ThreadHelper.isOnMainThread())
                return null; // enlazando en segundo plano; no bloquear UI
            CountDownLatch latch = shellBindLatch;
            if (latch != null) {
                try {
                    latch.await(6, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
        }
        IShizukuShellService service = shellService;
        if (service == null)
            return null;
        try {
            return service.exec(cmd);
        } catch (Exception e) {
            Logger.error("Shizuku shell command failed: "
                    + e.getMessage());
            return null;
        }
    }

    /**
     * Shell de la Terminal vía Shizuku: solo cuando el usuario
     * elige el shell de Shizuku y teclea el comando. Llamar fuera
     * del hilo principal. Null si Shizuku no está activo o el
     * servicio no enlaza; nunca se sustituye por otro shell.
     */
    public static String execTerminalShell(String command) {
        if (command == null || !isShizukuActive())
            return null;
        if (shellService == null) {
            bindShellService();
            if (ThreadHelper.isOnMainThread())
                return null;
            CountDownLatch latch = shellBindLatch;
            if (latch != null) {
                try {
                    latch.await(6, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
        }
        IShizukuShellService service = shellService;
        if (service == null)
            return null;
        try {
            return service.execShell(command);
        } catch (Exception e) {
            Logger.error("Shizuku terminal shell failed: "
                    + e.getMessage());
            return null;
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
    public static boolean startWifiScanViaShell() {
        if (isRootActive() && startWifiScanViaRoot())
            return true;
        if (isShizukuActive()) {
            String output = execShell(new String[]{"cmd", "wifi", "start-scan"});
            if (output != null) {
                String lower = output.toLowerCase(java.util.Locale.US);
                if (!lower.contains("[exit") && !lower.contains("[error")
                        && !lower.contains("exception")
                        && !lower.contains("permission denied")
                        && !lower.contains("unknown command"))
                    return true;
            }
        }
        return false;
    }

    /** Solo con el daemon root ya activo: su ya concedido, sin pedirlo. */
    private static boolean startWifiScanViaRoot() {
        Process process = null;
        try {
            // Comando fijo, sin datos del usuario ni de la red.
            process = Runtime.getRuntime().exec(new String[]{
                    "su", "-c", "cmd wifi start-scan >/dev/null 2>&1"});
            long deadline = java.lang.java.lang.System.currentTimeMillis() + 10000L;
            while (java.lang.java.lang.System.currentTimeMillis() < deadline) {
                try {
                    return process.exitValue() == 0;
                } catch (IllegalThreadStateException e) {
                    Thread.sleep(100L);
                }
            }
            Logger.warning("root wifi scan timed out");
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception e) {
            Logger.warning("root wifi scan failed: " + e.getMessage());
            return false;
        } finally {
            if (process != null)
                process.destroy();
        }
    }
}
