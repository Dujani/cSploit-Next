package org.csploit.android.terminal

import android.content.Context
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.ArrayList
import java.util.Locale
import org.csploit.android.adb.AdbUsbClient
import org.csploit.android.adb.AdbWirelessManager

/**
 * Puente `adb` dentro de la Terminal.
 *
 * No hay un binario adb de Google dentro del rootfs ni en el APK:
 * el comando `adb` de la terminal lo atiende este puente reutilizando
 * la infraestructura ya existente de la rama (AdbWirelessManager con
 * libadb-android para depuracion inalambrica emparejada/autorizada y
 * AdbUsbClient propio para USB/OTG, misma clave de AdbKeyStore).
 * Funciona igual en el shell de Android y dentro de una
 * distribucion, porque la terminal intercepta el comando antes de
 * lanzarlo al proceso. Solo aparatos emparejados/autorizados por la
 * persona: sin autorizacion en el aparato, la conexion falla y se
 * dice tal cual.
 *
 * Subcomandos: devices, connect, disconnect, pair, usb, shell,
 * push, pull, version, help. Con -s <serie> se elige aparato
 * (host:puerto inalambrico o nombre USB).
 */
class AdbBridge(
    context: Context?,
    private val permissionRequester: UsbPermissionRequester?
) {

    fun interface Output {
        fun line(text: String?)
    }

    /** Pide el permiso USB al sistema (lo hace la actividad). */
    fun interface UsbPermissionRequester {
        fun request(device: UsbDevice?)
    }

    private val context: Context = context!!.applicationContext
    private val usbClient: AdbUsbClient = AdbUsbClient(context!!)
    private var usbSerial: String? = null

    /**
     * Ejecuta el comando adb (bloqueante: fuera del hilo principal).
     * localBase resuelve rutas de push/pull del lado del telefono.
     */
    fun execute(commandLine: String?, localBase: File?, out: Output?) {
        val args = tokenize(commandLine!!.trim())
        // args[0] es "adb".
        var serial: String? = null
        var index = 1
        if (index + 1 < args.size && "-s" == args[index]) {
            serial = args[index + 1]
            index += 2
        }
        if (index >= args.size) {
            help(out)
            return
        }
        val sub = args[index]
        val rest = args.subList(index + 1, args.size)
        try {
            if ("devices" == sub) {
                devices(out)
            } else if ("connect" == sub) {
                connect(rest, out)
            } else if ("disconnect" == sub) {
                disconnect(out)
            } else if ("pair" == sub) {
                pair(rest, out)
            } else if ("usb" == sub) {
                connectUsb(out)
            } else if ("shell" == sub) {
                shell(serial, rest, out)
            } else if ("push" == sub) {
                push(serial, rest, localBase, out)
            } else if ("pull" == sub) {
                pull(serial, rest, localBase, out)
            } else if ("version" == sub) {
                out!!.line(
                    "adb de cSploit (puente sobre la " +
                        "infraestructura ADB de la app: inalámbrico " +
                        "libadb-android + USB propio). No es el " +
                        "binario adb de Google."
                )
            } else if ("help" == sub || "--help" == sub
                || "-h" == sub
            ) {
                help(out)
            } else {
                out!!.line(
                    "adb: subcomando no soportado por el puente: " + sub
                )
                help(out)
            }
        } catch (e: Exception) {
            out!!.line("adb: error: " + e.message)
        }
    }

    private fun help(out: Output?) {
        out!!.line("Uso: adb [-s serie] <subcomando>")
        out.line("  devices                  aparatos inalámbricos y USB")
        out.line(
            "  pair host:puerto código  emparejar depuración " +
                "inalámbrica"
        )
        out.line(
            "  connect host:puerto      conectar (ya emparejado o " +
                "5555)"
        )
        out.line("  usb                      conectar el aparato USB/OTG")
        out.line("  disconnect               desconectar todo")
        out.line("  shell <comando>          shell en el aparato autorizado")
        out.line("  push <local> <remoto>    subir archivo")
        out.line("  pull <remoto> <local>    bajar archivo")
        out.line(
            "Solo aparatos emparejados/autorizados por ti; el " +
                "emparejamiento también está en Herramientas > " +
                "Depuración inalámbrica / Conexión USB."
        )
    }

    private fun wireless(): AdbWirelessManager {
        return AdbWirelessManager.getInstance(context)
    }

    private fun devices(out: Output?) {
        out!!.line("List of devices attached")
        val manager = wireless()
        if (manager.isDeviceConnected() && manager.connectedHost() != null)
            out.line(
                manager.connectedHost() + ":" +
                    manager.connectedPort() + "\tdevice (inalámbrico)"
            )
        val usbManager = context
            .getSystemService(Context.USB_SERVICE) as UsbManager?
        for (device in AdbUsbClient.findAdbDevices(context)) {
            val state: String
            if (usbClient.isConnected()
                && serialOf(device) == usbSerial
            )
                state = "device (USB conectado)"
            else if (usbManager != null
                && !usbManager.hasPermission(device)
            )
                state = "sin permiso USB (adb usb lo pide)"
            else
                state = "USB sin conectar (adb usb)"
            out.line(serialOf(device) + "\t" + state)
        }
    }

    private fun serialOf(device: UsbDevice?): String {
        var name: String? = if (Build.VERSION.SDK_INT >= 21)
            device!!.productName else null
        if (name == null || name.length == 0)
            name = device!!.deviceName
        return name!!.replace(' ', '_') + "-" +
            String.format(
                Locale.US, "%04x:%04x",
                device!!.vendorId, device!!.productId
            )
    }

    @Throws(Exception::class)
    private fun connect(rest: List<String>, out: Output?) {
        if (rest.isEmpty()) {
            out!!.line("adb connect host:puerto")
            return
        }
        val hostPort = splitHostPort(rest[0], 5555)
        wireless().connectDevice(
            hostPort[0],
            Integer.parseInt(hostPort[1])
        )
        out!!.line(
            "connected to " + rest[0] +
                " (aparato emparejado/autorizado)"
        )
    }

    @Throws(Exception::class)
    private fun pair(rest: List<String>, out: Output?) {
        if (rest.size < 2) {
            out!!.line("adb pair host:puerto código-de-6-dígitos")
            return
        }
        val hostPort = splitHostPort(rest[0], 0)
        wireless().pairDevice(
            hostPort[0],
            Integer.parseInt(hostPort[1]), rest[1]
        )
        out!!.line(
            "Successfully paired to " + rest[0] +
                ". Ahora: adb connect host:puerto-de-conexión"
        )
    }

    @Throws(Exception::class)
    private fun connectUsb(out: Output?) {
        val devices = AdbUsbClient.findAdbDevices(context)
        if (devices.isEmpty()) {
            out!!.line(
                "adb: ningún aparato USB con interfaz ADB. " +
                    "Conecta por OTG y activa depuración USB en el " +
                    "aparato."
            )
            return
        }
        val device = devices[0]
        val usbManager = context
            .getSystemService(Context.USB_SERVICE) as UsbManager?
        if (usbManager == null || !usbManager.hasPermission(device)) {
            out!!.line(
                "adb: falta el permiso USB; se pide ahora. " +
                    "Acéptalo y repite: adb usb"
            )
            if (permissionRequester != null)
                permissionRequester.request(device)
            return
        }
        usbClient.connect(device)
        usbSerial = serialOf(device)
        out!!.line("connected to " + usbSerial + " (USB)")
        if (usbClient.banner() != null)
            out.line(usbClient.banner())
    }

    private fun disconnect(out: Output?) {
        wireless().disconnectDevice()
        usbClient.disconnect()
        usbSerial = null
        out!!.line("disconnected")
    }

    /** Transporte elegido: serie pedida o el que este conectado. */
    @Throws(Exception::class)
    private fun useUsb(serial: String?): Boolean {
        if (serial != null) {
            if (serial == usbSerial && usbClient.isConnected())
                return true
            val manager = wireless()
            if (manager.isDeviceConnected()
                && serial == manager.connectedHost() + ":" +
                manager.connectedPort()
            )
                return false
            throw IllegalStateException(
                "aparato no conectado: " +
                    serial + " (mira adb devices)"
            )
        }
        if (wireless().isDeviceConnected())
            return false
        if (usbClient.isConnected())
            return true
        throw IllegalStateException(
            "ningún aparato conectado. " +
                "Empareja/conecta con adb pair + adb connect, o " +
                "adb usb, o desde Herramientas > Depuración " +
                "inalámbrica / Conexión USB."
        )
    }

    @Throws(Exception::class)
    private fun shell(serial: String?, rest: List<String>, out: Output?) {
        if (rest.isEmpty()) {
            out!!.line("adb shell <comando>")
            return
        }
        val command = StringBuilder()
        for (part in rest) {
            if (command.length > 0)
                command.append(' ')
            command.append(part)
        }
        val result: String? = if (useUsb(serial))
            usbClient.shell(command.toString())
        else
            wireless().shell(command.toString())
        if (result != null && result.length > 0)
            out!!.line(
                if (result.endsWith("\n"))
                    result.substring(0, result.length - 1) else result
            )
    }

    @Throws(Exception::class)
    private fun push(
        serial: String?, rest: List<String>, localBase: File?,
        out: Output?
    ) {
        if (rest.size < 2) {
            out!!.line("adb push <local> <remoto>")
            return
        }
        val local = resolveLocal(localBase, rest[0])
        if (!local.isFile)
            throw IllegalStateException(
                "no existe el archivo local " + local.path
            )
        val data = readAll(local)
        if (useUsb(serial))
            usbClient.pushBytes(rest[1], data)
        else
            wireless().pushBytes(rest[1], data)
        out!!.line(
            rest[0] + ": " + data.size + " bytes -> " + rest[1]
        )
    }

    @Throws(Exception::class)
    private fun pull(
        serial: String?, rest: List<String>, localBase: File?,
        out: Output?
    ) {
        if (rest.size < 2) {
            out!!.line("adb pull <remoto> <local>")
            return
        }
        val command = "cat '" + rest[0].replace("'", "'\\''") + "'"
        val data: ByteArray = if (useUsb(serial))
            usbClient.shellBytes(command, 64L * 1024 * 1024)
        else
            wireless().shellBytes(command, 64L * 1024 * 1024)
        val local = resolveLocal(localBase, rest[1])
        val parent = local.parentFile
        if (parent != null && !parent.exists())
            parent.mkdirs()
        val stream = FileOutputStream(local)
        try {
            stream.write(data)
        } finally {
            stream.close()
        }
        out!!.line(
            rest[0] + ": " + data.size + " bytes -> " + local.path
        )
    }

    private fun resolveLocal(localBase: File?, path: String?): File {
        val file = File(path)
        if (file.isAbsolute)
            return file
        return if (localBase == null) file else File(localBase, path)
    }

    @Throws(Exception::class)
    private fun readAll(file: File): ByteArray {
        val `in` = FileInputStream(file)
        try {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(32768)
            var read: Int
            while (`in`.read(buffer).also { read = it } != -1)
                out.write(buffer, 0, read)
            return out.toByteArray()
        } finally {
            `in`.close()
        }
    }

    private fun splitHostPort(text: String?, defaultPort: Int): Array<String> {
        val colon = text!!.lastIndexOf(':')
        if (colon < 0)
            return arrayOf(text, defaultPort.toString())
        return arrayOf(
            text.substring(0, colon),
            text.substring(colon + 1)
        )
    }

    companion object {

        /** True si la linea es un comando adb para el puente. */
        @JvmStatic
        fun isAdbCommand(commandLine: String?): Boolean {
            if (commandLine == null)
                return false
            val trimmed = commandLine.trim()
            return trimmed == "adb" || trimmed.startsWith("adb ")
                || trimmed.startsWith("adb\t")
        }

        /** Trocea respetando comillas simples y dobles. */
        // En Java era package-private; en Kotlin queda público.
        @JvmStatic
        fun tokenize(line: String?): List<String> {
            val tokens = ArrayList<String>()
            val current = StringBuilder()
            var quote: Char = 0.toChar()
            var hasCurrent = false
            for (i in 0 until line!!.length) {
                val c = line[i]
                if (quote.code != 0) {
                    if (c == quote)
                        quote = 0.toChar()
                    else
                        current.append(c)
                } else if (c == '\'' || c == '"') {
                    quote = c
                    hasCurrent = true
                } else if (Character.isWhitespace(c)) {
                    if (hasCurrent || current.length > 0) {
                        tokens.add(current.toString())
                        current.setLength(0)
                        hasCurrent = false
                    }
                } else {
                    current.append(c)
                }
            }
            if (hasCurrent || current.length > 0)
                tokens.add(current.toString())
            return tokens
        }
    }
}
