package org.csploit.android.services

import org.csploit.android.BuildConfig

import android.app.Activity
import android.content.Context
import android.view.MenuItem

import org.csploit.android.R
import org.csploit.android.core.ChildManager
import org.csploit.android.core.Logger
import org.csploit.android.core.MsfCredentials
import org.csploit.android.core.System
import org.csploit.android.net.metasploit.RPCClient
import org.csploit.android.tools.MsfRpcd

import java.io.IOException

/**
 * The MSFRPC daemon manager
 */
open class MsfRpcdService(context: Context?) : NativeService(),
    MenuControllableService {

    @JvmField
    internal val host: String?

    @JvmField
    internal val user: String?

    @JvmField
    internal val port: Int

    @JvmField
    internal val ssl: Boolean

    init {
        val prefs = System.getSettings()

        host = prefs.getString("MSF_RPC_HOST", "127.0.0.1")
        val configuredUser = prefs.getString("MSF_RPC_USER", "msf")
        user = if (configuredUser != null &&
            configuredUser.matches(Regex("[A-Za-z0-9._-]{1,64}"))
        ) configuredUser else "msf"
        // Fase 2: la contraseña local ya no sale de preferencias ni tiene
        // valor por defecto (antes msf/msf): es aleatoria por instalación
        // en fichero 600 (MsfCredentials). Si quedaba el valor fijo antiguo
        // en preferencias, se borra. Una contraseña remota puesta por el
        // usuario se migra a fichero 600 en connect() y sale de prefs.
        if ("msf" == prefs.getString("MSF_RPC_PSWD", null))
            prefs.edit().remove("MSF_RPC_PSWD").apply()
        port = System.MSF_RPC_PORT
        // Fase 2: TLS siempre en local (msfrpcd genera su certificado
        // autofirmado y RPCClient solo lo acepta en loopback) y obligatorio
        // en remoto; sin TLS no se envía ninguna contraseña.
        ssl = true

        this.context = context
    }

    override fun onMenuClick(activity: Activity, item: MenuItem) {
        if (isLocal()) {
            if (isRunning()) {
                stop()
            } else {
                start()
            }
        } else {
            if (isConnected()) {
                disconnect()
            } else {
                connect()
            }
        }

        activity.runOnUiThread { buildMenuItem(item) }
    }

    override fun buildMenuItem(item: MenuItem) {
        item.setTitle(
            if (isLocal())
                if (isRunning()) R.string.stop_msfrpcd
                else R.string.start_msfrpcd
            else
                if (isConnected()) R.string.connect_msf
                else R.string.disconnect_msf
        )
        item.isEnabled = isAvailable()
    }

    enum class Status(
        private val text: Int,
        private val color: Int
    ) {
        STARTING(R.string.rpcd_starting, R.color.selectable_blue),
        CONNECTED(R.string.connected_msf, R.color.green),
        DISCONNECTED(R.string.msfrpc_disconnected, R.color.purple),
        STOPPED(R.string.rpcd_stopped, R.color.purple),
        KILLED(R.string.msfrpcd_killed, R.color.purple),
        START_FAILED(R.string.msfrcd_start_failed, R.color.red),
        CONNECTION_FAILED(R.string.msf_connection_failed, R.color.red);

        fun inProgress(): Boolean {
            return text == R.string.rpcd_starting
        }

        fun isError(): Boolean {
            return color == R.color.red
        }

        fun getText(): Int {
            return text
        }

        fun getColor(): Int {
            return color
        }
    }

    private fun isLocal(): Boolean {
        return "127.0.0.1" == host || "::1" == host ||
                "localhost".equals(host, ignoreCase = true)
    }

    /**
     * Fase 2: contraseña vigente sin guardarla en un campo ni en logs.
     * Local: aleatoria por instalación (fichero 600). Remota: la que el
     * usuario configuró, migrada de SharedPreferences a fichero 600; el
     * valor fijo antiguo se rechaza.
     */
    @Throws(IOException::class)
    private fun resolvePassword(): String {
        if (isLocal())
            return MsfCredentials.getOrCreateLocalPassword(context)

        val stored = MsfCredentials.getRemotePassword(context)
        if (stored != null)
            return stored

        val prefs = System.getSettings()
        val configured = prefs.getString("MSF_RPC_PSWD", null)
        if (configured == null || configured.isEmpty() ||
            "msf" == configured
        )
            throw IOException(
                "remote msfrpcd requires a user-set password (no default)"
            )
        MsfCredentials.storeRemotePassword(context, configured)
        prefs.edit().remove("MSF_RPC_PSWD").apply()
        return configured
    }

    open fun isAvailable(): Boolean {
        return !isLocal() || (
                System.getLocalMsfVersion() != null &&
                        System.getTools().msfrpcd.isEnabled() &&
                        !System.isServiceRunning(
                            "org.csploit.android.services.UpdateService"
                        ))
    }

    override fun getStopSignal(): Int {
        return 2
    }

    override fun start(): Boolean {
        if (isConnected())
            return true

        stop()

        if (!isLocal()) {
            return connect(false)
        }

        // Fase 2: en local nunca se intenta conectar a "una instancia
        // perdida" que ya escuche en el puerto: podría ser otro proceso
        // local esperando recibir nuestra contraseña en el login. Solo se
        // conecta tras el Ready de nuestro propio hijo (Receiver.onReady).
        // Si el puerto está ocupado, el hijo fallará y se reportará.
        try {
            // Asegura que el fichero 600 existe antes de pasar su ruta.
            MsfCredentials.getOrCreateLocalPassword(context)
            nativeProcess = System.getTools().msfrpcd.async(
                user,
                MsfCredentials.localPasswordFile(context)
                    .absolutePath,
                port, ssl, Receiver()
            )
            return true
        } catch (e: IOException) {
            Logger.error(
                "cannot prepare msfrpcd password file: " + e.message
            )
            sendIntent(STATUS_ACTION, STATUS, Status.START_FAILED)
        } catch (e: ChildManager.ChildNotStartedException) {
            Logger.error(e.message)
            sendIntent(STATUS_ACTION, STATUS, Status.START_FAILED)
        }
        return false
    }

    /**
     * connect to this msfrpcd instance
     * @param silent quietly fail if true
     * @return true if connection succeeded, false otherwise
     */
    private fun connect(silent: Boolean): Boolean {
        do {
            try {
                System.setMsfRpc(
                    RPCClient(
                        host!!, user, resolvePassword(), port, ssl
                    )
                )
                Logger.info("successfully connected to MSF RPC Daemon ")
                sendIntent(STATUS_ACTION, STATUS, Status.CONNECTED)
                return true
            } catch (e: Exception) {
                Logger.warning(e.javaClass.name + ": " + e.message)
            }

            if (isRunning()) {
                try {
                    Thread.sleep(1000)
                } catch (e: InterruptedException) {
                    stop()
                }
            }
        } while (isRunning() && !isConnected())

        if (!silent)
            sendIntent(
                STATUS_ACTION, STATUS, Status.CONNECTION_FAILED
            )

        return false
    }

    /**
     * connect to this msfrpcd instance
     * @return true if connection succeeded, false otherwise
     */
    open fun connect(): Boolean {
        return connect(false)
    }

    open fun disconnect() {
        System.setMsfRpc(null)
        if (!isLocal()) {
            sendIntent(STATUS_ACTION, STATUS, Status.DISCONNECTED)
        }
    }

    private fun isConnected(): Boolean {
        val rpc = System.getMsfRpc()
        return rpc != null && rpc.isConnected()
    }

    override fun stop(): Boolean {
        disconnect()
        return super.stop()
    }

    private inner class Receiver : MsfRpcd.MsfRpcdReceiver() {
        override fun onReady() {
            connect()
        }

        override fun onStart(cmd: String?) {
            sendIntent(STATUS_ACTION, STATUS, Status.STARTING)
        }

        override fun onDeath(signal: Int) {
            if (!isConnected())
                disconnect()
            sendIntent(STATUS_ACTION, STATUS, Status.KILLED)
        }

        override fun onEnd(exitValue: Int) {
            if (!isConnected())
                disconnect()
            sendIntent(STATUS_ACTION, STATUS, Status.STOPPED)
        }
    }

    companion object {
        @JvmField
        val STATUS_ACTION: String = BuildConfig.APPLICATION_ID +
                ".MsfRpcdService.action.STATUS"

        const val STATUS: String = "MsfRpcdService.data.STATUS"
    }
}
