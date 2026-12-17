package org.csploit.android.core

import android.content.Context
import java.io.File
import java.io.IOException

/**
 * Fase 2: contraseña del msfrpcd local única por instalación.
 *
 * <p>Sustituye el par fijo msf/msf que venía en preferencias. La
 * contraseña local son 32 bytes de SecureRandom en hex, guardados en
 * {@code filesDir/msf-rpc-password} (600). Nunca va en argv (visible en
 * /proc y en los logs de comandos), ni en logs, ni en
 * SharedPreferences: al proceso msfrpcd se le pasa solo la ruta del
 * fichero ({@code --password-file}, ver contrato en
 * {@code org.csploit.android.tools.MsfRpcd}) y a RPCClient se le entrega
 * en memoria para el login.</p>
 *
 * <p>Para un msfrpcd remoto configurado por el usuario, su contraseña
 * se migra de SharedPreferences a {@code filesDir/msf-rpc-remote-password}
 * (600) la primera vez que se usa y se borra de las preferencias.</p>
 */
object MsfCredentials {

    private const val LOCAL_PASSWORD_FILENAME = "msf-rpc-password"
    private const val REMOTE_PASSWORD_FILENAME = "msf-rpc-remote-password"
    private const val PASSWORD_BYTES = 32
    private const val PASSWORD_HEX_LENGTH = PASSWORD_BYTES * 2

    @JvmStatic
    fun localPasswordFile(context: Context?): File {
        return File(context!!.filesDir, LOCAL_PASSWORD_FILENAME)
    }

    /** Contraseña local vigente, generándola (600) si aún no existe. */
    @JvmStatic
    @Synchronized
    @Throws(IOException::class)
    fun getOrCreateLocalPassword(context: Context?): String {
        val file = localPasswordFile(context)
        if (file.isFile && !PrivateFiles.isSymbolicLink(file)) {
            try {
                val existing = PrivateFiles.readTrimmed(file, 256)
                if (PrivateFiles.isHex(existing, PASSWORD_HEX_LENGTH)) {
                    PrivateFiles.setOwnerOnly(file)
                    return existing
                }
            } catch (ignored: IOException) {
                // Ilegible/corrupta: se regenera; el próximo arranque de
                // msfrpcd leerá la nueva del mismo fichero.
            }
        }
        val password = PrivateFiles.randomHex(PASSWORD_BYTES)
        PrivateFiles.writePrivateFile(file, (password + "\n").toByteArray(Charsets.UTF_8))
        return password
    }

    /** Guarda la contraseña remota del usuario en fichero 600. */
    @JvmStatic
    @Synchronized
    @Throws(IOException::class)
    fun storeRemotePassword(context: Context?, password: String?) {
        PrivateFiles.writePrivateFile(
            File(context!!.filesDir, REMOTE_PASSWORD_FILENAME),
            (password + "\n").toByteArray(Charsets.UTF_8)
        )
    }

    /** Contraseña remota guardada, o null si no hay ninguna. */
    @JvmStatic
    @Synchronized
    fun getRemotePassword(context: Context?): String? {
        val file = File(context!!.filesDir, REMOTE_PASSWORD_FILENAME)
        if (!file.isFile)
            return null
        try {
            if (PrivateFiles.isSymbolicLink(file))
                return null
            val password = PrivateFiles.readTrimmed(file, 1024)
            return if (password.length > 0) password else null
        } catch (e: IOException) {
            return null
        }
    }
}
