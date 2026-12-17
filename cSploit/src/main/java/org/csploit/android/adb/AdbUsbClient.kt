package org.csploit.android.adb

import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.ArrayList

/**
 * Cliente ADB mínimo propio sobre USB host/OTG (UsbManager):
 * interfaz ADB (clase 255, subclase 66, protocolo 1), handshake
 * CNXN/AUTH con la misma clave RSA de AdbKeyStore y servicio
 * shell: por flujos OPEN/WRTE/OKAY/CLSE. libadb-android no cubre
 * USB, por eso este transporte es propio (ver
 * docs/ADB-INALAMBRICO-USB.md). Métodos bloqueantes: fuera del
 * hilo principal.
 */
class AdbUsbClient(context: Context) {

    /** Error visible con causa distinguible en la pantalla. */
    class UsbAdbException(message: String?) : IOException(message)

    private val mContext: Context = context.getApplicationContext()
    private var mConnection: UsbDeviceConnection? = null
    private var mInterface: UsbInterface? = null
    private var mIn: UsbEndpoint? = null
    private var mOut: UsbEndpoint? = null
    private var mBanner: String? = null
    private var mNextLocalId: Int = 1
    private val mPending: ByteArrayOutputStream = ByteArrayOutputStream()
    private var mPendingPos: Int = 0

    fun isConnected(): Boolean {
        return mConnection != null
    }

    fun banner(): String? {
        return mBanner
    }

    /**
     * Abre el aparato (permiso USB ya concedido), reclama la
     * interfaz ADB y completa CNXN/AUTH. Si la clave no está
     * autorizada se envía la pública y se espera a que la persona
     * acepte el diálogo en el aparato (hasta 60 s).
     */
    @Throws(Exception::class)
    fun connect(device: UsbDevice) {
        disconnect()
        val manager = mContext
            .getSystemService(Context.USB_SERVICE) as UsbManager?
            ?: throw UsbAdbException("USB service unavailable")
        if (!manager.hasPermission(device))
            throw UsbAdbException("USB permission not granted")
        val usbInterface = findAdbInterface(device)
            ?: throw UsbAdbException("No ADB interface on device")
        for (i in 0 until usbInterface.getEndpointCount()) {
            val endpoint = usbInterface.getEndpoint(i)
            if (endpoint.getType() != UsbConstants.USB_ENDPOINT_XFER_BULK)
                continue
            if (endpoint.getDirection() == UsbConstants.USB_DIR_IN)
                mIn = endpoint
            else
                mOut = endpoint
        }
        if (mIn == null || mOut == null)
            throw UsbAdbException("ADB bulk endpoints missing")
        mInterface = usbInterface
        mConnection = manager.openDevice(device)
        if (mConnection == null)
            throw UsbAdbException("Cannot open USB device")
        if (!mConnection!!.claimInterface(usbInterface, true)) {
            disconnect()
            throw UsbAdbException("Cannot claim ADB interface")
        }
        try {
            handshake()
        } catch (e: Exception) {
            disconnect()
            throw e
        }
    }

    @Throws(Exception::class)
    private fun handshake() {
        val keyStore = AdbKeyStore.get(mContext)
        send(
            CMD_CNXN, A_VERSION, MAX_PAYLOAD,
            "host::\u0000".toByteArray(StandardCharsets.UTF_8)
        )
        var sentSignature = false
        var sentPublicKey = false
        val deadline = java.lang.System.currentTimeMillis() + AUTH_TIMEOUT_MS
        while (java.lang.System.currentTimeMillis() < deadline) {
            val message = receive(IO_TIMEOUT_MS) ?: continue
            if (message.command == CMD_CNXN) {
                mBanner = String(
                    message.data,
                    StandardCharsets.UTF_8
                ).trim()
                return
            }
            if (message.command == CMD_AUTH &&
                message.arg0 == AUTH_TOKEN
            ) {
                if (!sentSignature) {
                    send(
                        CMD_AUTH, AUTH_SIGNATURE, 0,
                        keyStore.signAuthToken(message.data)
                    )
                    sentSignature = true
                } else if (!sentPublicKey) {
                    // Clave no autorizada: se ofrece la pública y
                    // adbd muestra el diálogo de aceptación.
                    send(
                        CMD_AUTH, AUTH_RSAPUBLICKEY, 0,
                        keyStore.adbPublicKeyPayload()
                    )
                    sentPublicKey = true
                } else {
                    throw UsbAdbException(
                        "ADB key not authorized on device"
                    )
                }
                continue
            }
            if (message.command == CMD_CLSE)
                throw UsbAdbException(
                    "Device closed the ADB connection"
                )
        }
        throw UsbAdbException(
            if (sentPublicKey)
                "Timed out waiting for authorization on device"
            else "Timed out waiting for device"
        )
    }

    /** Comando shell real por USB; devuelve la salida completa. */
    @Throws(Exception::class)
    fun shell(command: String?): String {
        return String(
            shellBytes(command, (512 * 1024).toLong()),
            StandardCharsets.UTF_8
        )
    }

    /** Shell binario por USB (captura, pull). */
    @Throws(Exception::class)
    fun shellBytes(command: String?, maxBytes: Long): ByteArray {
        if (mConnection == null)
            throw UsbAdbException("USB not connected")
        val localId = mNextLocalId++
        send(
            CMD_OPEN, localId, 0,
            ("shell:" + command + "\u0000")
                .toByteArray(StandardCharsets.UTF_8)
        )
        val out = ByteArrayOutputStream()
        var remoteId = 0
        val deadline = java.lang.System.currentTimeMillis() + 180000
        while (java.lang.System.currentTimeMillis() < deadline) {
            val message = receive(IO_TIMEOUT_MS) ?: continue
            if (message.arg1 != 0 && message.arg1 != localId)
                continue
            if (message.command == CMD_OKAY) {
                remoteId = message.arg0
            } else if (message.command == CMD_WRTE) {
                remoteId = message.arg0
                out.write(message.data)
                send(CMD_OKAY, localId, remoteId, ByteArray(0))
                if (out.size() > maxBytes)
                    throw UsbAdbException(
                        "Salida mayor que el limite permitido"
                    )
            } else if (message.command == CMD_CLSE) {
                if (remoteId != 0)
                    send(CMD_CLSE, localId, remoteId, ByteArray(0))
                return out.toByteArray()
            }
        }
        throw UsbAdbException("Shell command timed out")
    }

    /** Push real por USB: WRTE con acuse OKAY por bloque. */
    @Throws(Exception::class)
    fun pushBytes(remotePath: String, data: ByteArray) {
        if (mConnection == null)
            throw UsbAdbException("USB not connected")
        val localId = mNextLocalId++
        send(
            CMD_OPEN, localId, 0,
            ("shell:cat > '" + remotePath.replace("'", "'\\''") +
                    "'\u0000").toByteArray(StandardCharsets.UTF_8)
        )
        val remoteId = waitOkay(localId)
        var offset = 0
        while (offset < data.size) {
            val chunk = Math.min(16384, data.size - offset)
            val part = ByteArray(chunk)
            java.lang.System.arraycopy(data, offset, part, 0, chunk)
            send(CMD_WRTE, localId, remoteId, part)
            waitOkay(localId)
            offset += chunk
        }
        send(CMD_CLSE, localId, remoteId, ByteArray(0))
    }

    @Throws(Exception::class)
    private fun waitOkay(localId: Int): Int {
        val deadline = java.lang.System.currentTimeMillis() + 60000
        while (java.lang.System.currentTimeMillis() < deadline) {
            val message = receive(IO_TIMEOUT_MS) ?: continue
            if (message.arg1 != 0 && message.arg1 != localId)
                continue
            if (message.command == CMD_OKAY)
                return message.arg0
            if (message.command == CMD_CLSE)
                throw UsbAdbException(
                    "Device closed the ADB stream"
                )
        }
        throw UsbAdbException("ADB stream timed out")
    }

    fun disconnect() {
        if (mConnection != null) {
            try {
                if (mInterface != null)
                    mConnection!!.releaseInterface(mInterface)
            } catch (e: Exception) {
                // Cierre best-effort.
            }
            try {
                mConnection!!.close()
            } catch (e: Exception) {
                // Cierre best-effort.
            }
        }
        mConnection = null
        mInterface = null
        mIn = null
        mOut = null
        mBanner = null
        mPending.reset()
        mPendingPos = 0
    }

    // ------------------------------------------------------------------
    // Tramas ADB (cabecera de 24 bytes little-endian + datos)
    // ------------------------------------------------------------------

    private class Message {
        var command: Int = 0
        var arg0: Int = 0
        var arg1: Int = 0
        var data: ByteArray = ByteArray(0)
    }

    @Throws(IOException::class)
    private fun send(command: Int, arg0: Int, arg1: Int, data: ByteArray) {
        val frame = ByteArray(24 + data.size)
        putLe32(frame, 0, command)
        putLe32(frame, 4, arg0)
        putLe32(frame, 8, arg1)
        putLe32(frame, 12, data.size)
        var crc = 0
        for (b in data)
            crc += b.toInt() and 0xff
        putLe32(frame, 16, crc)
        putLe32(frame, 20, command xor -1)
        java.lang.System.arraycopy(data, 0, frame, 24, data.size)
        var offset = 0
        while (offset < frame.size) {
            val sent = mConnection!!.bulkTransfer(
                mOut, frame, offset,
                frame.size - offset, IO_TIMEOUT_MS
            )
            if (sent < 0)
                throw UsbAdbException("USB write failed")
            offset += sent
        }
    }

    /** Siguiente trama, o null si vence el timeout sin datos. */
    @Throws(IOException::class)
    private fun receive(timeoutMs: Int): Message? {
        val header = readExact(24, timeoutMs) ?: return null
        val message = Message()
        message.command = getLe32(header, 0)
        message.arg0 = getLe32(header, 4)
        message.arg1 = getLe32(header, 8)
        val length = getLe32(header, 12)
        val magic = getLe32(header, 20)
        if (magic != (message.command xor -1) ||
            length < 0 || length > MAX_PAYLOAD
        )
            throw UsbAdbException("Invalid ADB frame from device")
        val data = if (length == 0) ByteArray(0)
        else readExact(length, timeoutMs)
            ?: throw UsbAdbException("Truncated ADB frame from device")
        message.data = data
        return message
    }

    @Throws(IOException::class)
    private fun readExact(length: Int, timeoutMs: Int): ByteArray? {
        val result = ByteArray(length)
        var offset = 0
        val deadline = java.lang.System.currentTimeMillis() + timeoutMs
        while (offset < length) {
            val pending = mPending.toByteArray()
            val available = pending.size - mPendingPos
            if (available > 0) {
                val take = Math.min(available, length - offset)
                java.lang.System.arraycopy(
                    pending, mPendingPos, result, offset,
                    take
                )
                mPendingPos += take
                offset += take
                if (mPendingPos >= pending.size) {
                    mPending.reset()
                    mPendingPos = 0
                }
                continue
            }
            if (java.lang.System.currentTimeMillis() >= deadline)
                return if (offset == 0) null else result
            val buffer = ByteArray(Math.max(16384, length - offset))
            val read = mConnection!!.bulkTransfer(
                mIn, buffer,
                buffer.size, IO_TIMEOUT_MS
            )
            if (read < 0) {
                if (java.lang.System.currentTimeMillis() >= deadline)
                    return if (offset == 0) null else result
                continue
            }
            if (read == 0)
                continue
            mPending.write(buffer, 0, read)
        }
        return result
    }

    companion object {
        private const val CMD_CNXN = 0x4e584e43
        private const val CMD_AUTH = 0x48545541
        private const val CMD_OPEN = 0x4e45504f
        private const val CMD_OKAY = 0x59414b4f
        private const val CMD_CLSE = 0x45534c43
        private const val CMD_WRTE = 0x45545257

        private const val AUTH_TOKEN = 1
        private const val AUTH_SIGNATURE = 2
        private const val AUTH_RSAPUBLICKEY = 3

        private const val A_VERSION = 0x01000000
        private const val MAX_PAYLOAD = 256 * 1024
        private const val IO_TIMEOUT_MS = 5000
        private const val AUTH_TIMEOUT_MS = 60000

        /** Interfaz ADB de un aparato, o null si no la expone. */
        @JvmStatic
        fun findAdbInterface(device: UsbDevice): UsbInterface? {
            for (i in 0 until device.getInterfaceCount()) {
                val usbInterface = device.getInterface(i)
                if (usbInterface.getInterfaceClass() == 255 &&
                    usbInterface.getInterfaceSubclass() == 66 &&
                    usbInterface.getInterfaceProtocol() == 1
                )
                    return usbInterface
            }
            return null
        }

        /** Aparatos USB conectados que exponen interfaz ADB. */
        @JvmStatic
        fun findAdbDevices(context: Context): MutableList<UsbDevice> {
            val result = ArrayList<UsbDevice>()
            val manager = context
                .getSystemService(Context.USB_SERVICE) as UsbManager?
                ?: return result
            for (device in manager.getDeviceList().values) {
                if (findAdbInterface(device) != null)
                    result.add(device)
            }
            return result
        }

        private fun putLe32(target: ByteArray, offset: Int, value: Int) {
            target[offset] = value.toByte()
            target[offset + 1] = (value ushr 8).toByte()
            target[offset + 2] = (value ushr 16).toByte()
            target[offset + 3] = (value ushr 24).toByte()
        }

        private fun getLe32(source: ByteArray, offset: Int): Int {
            return (source[offset].toInt() and 0xff) or
                    ((source[offset + 1].toInt() and 0xff) shl 8) or
                    ((source[offset + 2].toInt() and 0xff) shl 16) or
                    ((source[offset + 3].toInt() and 0xff) shl 24)
        }
    }
}
