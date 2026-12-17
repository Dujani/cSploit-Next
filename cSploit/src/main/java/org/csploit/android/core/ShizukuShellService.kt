package org.csploit.android.core

import android.content.Context
import android.os.RemoteException
import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * UserService de Shizuku (API oficial dev.rikka.shizuku, Apache-2.0).
 *
 * Corre en un proceso aparte con la identidad con la que el usuario
 * arranco Shizuku: shell (uid 2000) si fue por ADB/depuracion
 * inalambrica, root (uid 0) si fue con root. Eso da acceso real a
 * diagnosticos que la app sin privilegios no puede leer (tabla de
 * vecinos, rutas, dumpsys de wifi/conectividad), pero NO da
 * CAP_NET_RAW ni CAP_NET_ADMIN cuando el uid es shell: MITM, ARP
 * spoofing, sniffing e inyeccion de paquetes siguen exigiendo el
 * daemon root de cSploit (ver PrivilegeProvider).
 *
 * Seguridad: el diagnostico no es una shell generica: solo la lista
 * blanca cerrada de {@link #isAllowed(String[])}, comprobada aqui
 * dentro del proceso privilegiado y sin interprete de comandos.
 * {@link #execShell(String)} es aparte: la shell de la Terminal,
 * solo invocada cuando el usuario elige el shell de Shizuku en el
 * selector y teclea el comando; corre con la identidad que el
 * usuario concedio a esta app via Shizuku. La salida se acota para
 * que un comando enorme no inunde el binder.
 */
open class ShizukuShellService : IShizukuShellService.Stub {

    /** Constructor por defecto (Shizuku anterior a v13). */
    constructor() : super()

    /** Constructor con Context (Shizuku v13 lo prefiere; no se usa). */
    constructor(context: Context?) : super()

    @Throws(RemoteException::class)
    override fun exec(cmd: Array<String>?): String? {
        if (!isAllowed(cmd))
            return null
        var process: Process? = null
        try {
            process = ProcessBuilder(*cmd!!)
                .redirectErrorStream(true)
                .start()
            var output = readBounded(process.inputStream)
            val exit = process.waitFor()
            if (exit != 0)
                output = output + "\n[exit " + exit + "]"
            return output
        } catch (e: Exception) {
            return "[error: " + e.message + "]"
        } finally {
            if (process != null)
                process.destroy()
        }
    }

    @Throws(RemoteException::class)
    override fun execShell(command: String?): String {
        if (command == null || command.trim().isEmpty())
            return ""
        var process: Process? = null
        try {
            process = ProcessBuilder(
                "/system/bin/sh", "-c",
                command
            )
                .redirectErrorStream(true)
                .start()
            // Sin stdin interactivo: se cierra para que un
            // comando que espere entrada no cuelgue el binder.
            try {
                process.outputStream.close()
            } catch (ignored: Exception) {
            }
            val output = readBounded(
                process.inputStream,
                MAX_SHELL_OUTPUT_BYTES
            )
            val exit = process.waitFor()
            return output + "[proceso terminado, código " + exit + "]"
        } catch (e: Exception) {
            return "[error: " + e.message + "]"
        } finally {
            if (process != null)
                process.destroy()
        }
    }

    @Throws(RemoteException::class)
    override fun destroy() {
        // Transaccion 16777114 de Shizuku: detener el UserService.
        java.lang.System.exit(0)
    }

    companion object {

        /** Tope de salida devuelta por comando (bytes). */
        private const val MAX_OUTPUT_BYTES = 64 * 1024

        /** Tope de salida de la shell de Terminal (binder ~1 MB). */
        private const val MAX_SHELL_OUTPUT_BYTES = 512 * 1024

        @Throws(Exception::class)
        private fun readBounded(`in`: InputStream): String {
            return readBounded(`in`, MAX_OUTPUT_BYTES)
        }

        @Throws(Exception::class)
        private fun readBounded(`in`: InputStream, maxBytes: Int): String {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(4096)
            var read: Int
            var truncated = false
            while (`in`.read(buffer).also { read = it } != -1) {
                if (out.size() + read <= maxBytes) {
                    out.write(buffer, 0, read)
                } else {
                    val room = maxBytes - out.size()
                    if (room > 0)
                        out.write(buffer, 0, room)
                    truncated = true
                    // Se sigue drenando para que el proceso no se bloquee
                    // escribiendo en una tuberia llena.
                }
            }
            val text = out.toString("UTF-8")
            return if (truncated) text + "\n[truncated]" else text
        }

        /**
         * Lista blanca cerrada de comandos de diagnostico de red:
         *   id
         *   ip route|neigh|addr [show] [dev <interfaz>]
         *   dumpsys wifi|connectivity
         *   cmd wifi start-scan
         *   ping -c <1-5> -W <1-3> <host>
         * Cualquier otra cosa (incluido cualquier intento de encadenar
         * comandos) se rechaza.
         */
        @JvmStatic
        fun isAllowed(cmd: Array<String>?): Boolean {
            if (cmd == null || cmd.size == 0 || cmd.size > 7)
                return false
            for (arg in cmd)
                if (arg == null || arg.isEmpty())
                    return false

            if (cmd.size == 1)
                return cmd[0] == "id"

            if (cmd[0] == "ip") {
                if (cmd[1] != "route" && cmd[1] != "neigh"
                    && cmd[1] != "addr"
                )
                    return false
                var i = 2
                if (i < cmd.size && cmd[i] == "show")
                    i++
                if (i == cmd.size)
                    return true
                return i + 2 == cmd.size && cmd[i] == "dev"
                    && isSafeName(cmd[i + 1])
            }

            if (cmd[0] == "dumpsys")
                return cmd.size == 2 && (cmd[1] == "wifi"
                    || cmd[1] == "connectivity")

            // Disparar un escaneo WiFi como shell: no consume la cuota
            // de escaneos de la app (el limite de Android es por uid).
            // Comando fijo y cerrado, sin argumentos del usuario.
            if (cmd[0] == "cmd")
                return cmd.size == 3 && cmd[1] == "wifi"
                    && cmd[2] == "start-scan"

            if (cmd[0] == "ping") {
                return cmd.size == 6
                    && cmd[1] == "-c" && isCount(cmd[2], 5)
                    && cmd[3] == "-W" && isCount(cmd[4], 3)
                    && isSafeHost(cmd[5])
            }

            return false
        }

        private fun isCount(text: String, max: Int): Boolean {
            if (text.length != 1)
                return false
            val c = text[0]
            return c >= '1' && c <= ('0'.code + max).toChar()
        }

        /** Nombre de interfaz: sin espacios ni metacaracteres. */
        private fun isSafeName(text: String): Boolean {
            if (text.length > 32 || text.startsWith("-"))
                return false
            for (i in 0 until text.length) {
                val c = text[i]
                if (!Character.isLetterOrDigit(c) && c != '.' && c != '_'
                    && c != '-'
                )
                    return false
            }
            return true
        }

        /** Hostname o IP literal: sin espacios ni metacaracteres. */
        private fun isSafeHost(text: String): Boolean {
            if (text.length > 253 || text.startsWith("-")
                || text.startsWith(".")
            )
                return false
            for (i in 0 until text.length) {
                val c = text[i]
                if (!Character.isLetterOrDigit(c) && c != '.' && c != '_'
                    && c != '-' && c != ':'
                )
                    return false
            }
            return true
        }
    }
}
