package org.csploit.android.services

import org.csploit.android.BuildConfig

import android.app.Activity
import android.content.Context
import android.os.SystemClock
import android.view.MenuItem

import org.csploit.android.R
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.helpers.ThreadHelper
import org.csploit.android.net.DeviceState
import org.csploit.android.net.Endpoint
import org.csploit.android.net.Network
import org.csploit.android.net.Target
import org.csploit.android.tools.NMap
import org.csploit.android.tools.NetworkRadar.HostReceiver

import java.net.InetAddress

/**
 * network-radar process manager
 */
open class NetworkRadar(context: Context?) : NativeService(),
    MenuControllableService {

    private var autoScan = true

    // Sesion de escaneo lanzada por el usuario (panel de Dispositivos
    // y estado en Red comparten este estado). El radar es un monitor
    // continuo: no «termina» solo. Si ya estaba corriendo como
    // descubrimiento de fondo antes de la sesion, Detener cierra la
    // sesion sin matar ese descubrimiento; si lo arranco la sesion,
    // Detener lo para.
    private var userScanActive = false
    private var userScanConfirmed = false
    private var radarWasRunningBeforeUserScan = false
    private var userScanStartElapsed = 0L
    private var userScanGeneration = 0

    // true mientras start() reinicia el proceso: el fin del proceso
    // viejo no es una parada del descubrimiento ni cancela la sesion.
    @Volatile
    private var restarting = false

    init {
        this.context = context
    }

    override fun start(): Boolean {
        restarting = true
        try {
            stop()
            nativeProcess = System.getTools().networkRadar
                .start(Receiver())
            return true
        } catch (e: ChildManager.ChildNotStartedException) {
            Logger.error(e.message)
            cancelUserScan()
            sendIntent(NRDR_START_FAILED)
        } finally {
            restarting = false
        }
        return false
    }

    /**
     * Abre la sesion de escaneo del usuario sin tocar todavia el
     * proceso: anota si el radar ya corria de fondo y desde cuando
     * cuenta el cronometro. Devuelve la generacion de la sesion para
     * startUserScan(). El arranque real se confirma con NRDR_STARTED
     * (Receiver.onStart) o se anuncia el fallo con
     * NRDR_START_FAILED; hasta entonces la sesion esta «iniciando»,
     * no escaneando.
     */
    @Synchronized
    open fun beginUserScan(): Int {
        if (userScanActive)
            return userScanGeneration
        userScanActive = true
        userScanConfirmed = isRunning()
        radarWasRunningBeforeUserScan = isRunning()
        userScanStartElapsed = SystemClock.elapsedRealtime()
        return ++userScanGeneration
    }

    /**
     * Arranca el radar para la sesion indicada. Si Detener llego
     * antes (generacion caducada) no arranca nada; si llego durante
     * el arranque y el radar no corria de fondo, lo para al terminar
     * de arrancar. Llamar fuera del hilo principal.
     */
    open fun startUserScan(generation: Int): Boolean {
        val wasRunning: Boolean
        synchronized(this) {
            if (!userScanActive || generation != userScanGeneration)
                return false
            wasRunning = radarWasRunningBeforeUserScan
        }
        val started = start()
        val stillActive: Boolean
        synchronized(this) {
            stillActive = userScanActive &&
                    generation == userScanGeneration
        }
        if (started && !stillActive && !wasRunning)
            stop()
        return started
    }

    /**
     * Cierra la sesion del usuario. Devuelve true si el descubrimiento
     * de fondo sigue activo (ya corria antes de la sesion y no se ha
     * tocado); si el radar lo arranco la sesion, lo detiene. Llamar
     * fuera del hilo principal: stop() espera al proceso y no debe
     * hacerse con el cerrojo tomado (onEnd lo necesita).
     */
    open fun endUserScan(): Boolean {
        val keepBackground: Boolean
        synchronized(this) {
            keepBackground = userScanActive &&
                    radarWasRunningBeforeUserScan && isRunning()
            userScanActive = false
            userScanConfirmed = false
            radarWasRunningBeforeUserScan = false
            userScanGeneration++
        }
        if (!keepBackground)
            stop()
        return keepBackground
    }

    /** La sesion se cerro porque el radar paro o no pudo arrancar. */
    @Synchronized
    open fun cancelUserScan() {
        userScanActive = false
        userScanConfirmed = false
        radarWasRunningBeforeUserScan = false
        userScanGeneration++
    }

    @Synchronized
    open fun isUserScanActive(): Boolean {
        return userScanActive
    }

    /** true cuando el proceso radar confirmo que esta corriendo. */
    @Synchronized
    open fun isUserScanConfirmed(): Boolean {
        return userScanActive && userScanConfirmed && isRunning()
    }

    @Synchronized
    open fun wasRadarRunningBeforeUserScan(): Boolean {
        return radarWasRunningBeforeUserScan
    }

    @Synchronized
    open fun getUserScanStartElapsed(): Long {
        return userScanStartElapsed
    }

    override fun getStopSignal(): Int {
        return 2
    }

    override fun onMenuClick(activity: Activity, item: MenuItem) {
        if (isRunning()) {
            cancelUserScan()
            stop()
        } else {
            start()
        }
        activity.runOnUiThread { buildMenuItem(item) }
    }

    override fun buildMenuItem(item: MenuItem) {
        item.setTitle(
            if (isRunning()) R.string.stop_monitor
            else R.string.start_monitor
        )
        item.isEnabled = System.getTools().networkRadar.isEnabled() &&
                System.getNetwork() != null
    }

    open fun onAutoScanChanged() {
        autoScan = System.isCoreInitialized() &&
                System.getSettings()
                    .getBoolean("PREF_AUTO_PORTSCAN", true)
        Logger.info("autoScan has been set to " + autoScan)
    }

    open fun isAutoScanEnabled(): Boolean {
        return autoScan
    }

    open fun onNewTargetFound(target: Target) {
        if (!autoScan || target.getType() == Target.Type.NETWORK)
            return
        ThreadHelper.getSharedExecutor().execute {
            try {
                System.getTools().nmap.synScan(
                    target, ScanReceiver(target)
                )
            } catch (e: ChildManager.ChildNotStartedException) {
                System.errorLogging(e)
            }
        }
    }

    private inner class Receiver : HostReceiver() {

        override fun onHostFound(
            macAddress: ByteArray?, ipAddress: InetAddress?,
            name: String?
        ) {
            var t: Target?
            var notify = false
            val justFound: Boolean

            t = System.getTargetByAddress(ipAddress)
            justFound = t == null

            if (justFound) {
                t = Target(ipAddress, macAddress)
                // Alias guardado por el usuario (por MAC) manda sobre el
                // nombre que anuncia la red; sin alias guardado, ese nombre.
                DeviceState.applyPersistentAlias(t)
                if (!t.hasAlias())
                    t.setAlias(name)
                DeviceState.markSeen(t)
                System.addOrderedTarget(t)
                notify = true
            } else {
                val existing = t!!
                DeviceState.markSeen(existing)
                DeviceState.applyPersistentAlias(existing)
                if (!existing.isConnected()) {
                    existing.setConneced(true)
                    notify = true
                }

                // El nombre de red no pisa un alias guardado por el usuario.
                if (name != null && name != existing.getAlias() &&
                    DeviceState.persistentAlias(existing) == null
                ) {
                    existing.setAlias(name)
                    notify = true
                }

                //TODO: remove me ( and imports )
                val e = Endpoint(ipAddress, macAddress)
                if (e != existing.getEndpoint()) {
                    Logger.warning(
                        String.format(
                            "target '%s' changed it's mac address from '%s' to '%s'",
                            existing.toString(),
                            existing.getEndpoint()!!
                                .getHardwareAsString(),
                            e.getHardwareAsString()
                        )
                    )
                }
            }

            if (!notify)
                return

            if (justFound) {
                System.notifyTargetListChanged()
            } else {
                System.notifyTargetListChanged(t)
            }
        }

        override fun onHostLost(ipAddress: InetAddress?) {
            val t = System.getTargetByAddress(ipAddress)

            if (t != null && t.isConnected()) {
                t.setConneced(false)
                System.notifyTargetListChanged(t)
            }
        }

        override fun onStart(cmd: String?) {
            synchronized(this@NetworkRadar) {
                if (userScanActive)
                    userScanConfirmed = true
            }
            sendIntent(NRDR_STARTED)
            System.scanThemAll()
        }

        override fun onEnd(exitValue: Int) {
            if (restarting)
                return
            cancelUserScan()
            sendIntent(NRDR_STOPPED)
        }

        override fun onDeath(signal: Int) {
            if (restarting)
                return
            Logger.error(
                "network-radar has been killed by signal #" + signal
            )
            cancelUserScan()
            sendIntent(NRDR_STOPPED)
        }
    }

    private inner class ScanReceiver(
        private val target: Target
    ) : NMap.SynScanReceiver() {

        override fun onPortFound(port: Int, protocol: String?) {
            target.addOpenPort(
                port, Network.Protocol.fromString(protocol)
            )
        }

        override fun onEnd(exitCode: Int) {
            super.onEnd(exitCode)
            // Solo un fin limpio cuenta como «escaneado» (0 puertos
            // reales); un fallo deja el estado en «sin escanear».
            if (exitCode == 0)
                DeviceState.markPortScanCompleted(target)
        }
    }

    companion object {
        @JvmField
        val NRDR_STOPPED: String = BuildConfig.APPLICATION_ID +
                ".NetworkRadar.action.STOPPED"

        @JvmField
        val NRDR_STARTED: String = BuildConfig.APPLICATION_ID +
                ".NetworkRadar.action.STARTED"

        @JvmField
        val NRDR_START_FAILED: String = BuildConfig.APPLICATION_ID +
                ".NetworkRadar.action.START_FAILED"
    }
}
