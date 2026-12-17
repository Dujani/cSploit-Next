package org.csploit.android.adb

import android.content.Context
import android.os.Build
import io.github.muntashirakon.adb.AbsAdbConnectionManager
import io.github.muntashirakon.adb.AdbStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.PrivateKey
import java.security.cert.Certificate

/**
 * Depuración inalámbrica (Android 11+) sobre libadb-android
 * (MuntashirAkon, Apache-2.0): emparejamiento con código de 6
 * dígitos (TLS 1.3 + SPAKE2, spake2-java LGPL-3.0 como dependencia
 * transitiva de la librería) y conexión TLS posterior; también
 * conexión directa a un puerto ya emparejado o al 5555 clásico.
 * Conscrypt aporta el proveedor TLS 1.3 en Android antiguos.
 * Ver docs/ADB-INALAMBRICO-USB.md.
 *
 * La clave es la de AdbKeyStore (privada, por instalación). Todos
 * los métodos bloquean: llamarlos fuera del hilo principal.
 */
class AdbWirelessManager private constructor(context: Context) : AbsAdbConnectionManager() {

    private val mContext: Context = context.getApplicationContext()
    private var mHost: String? = null
    private var mPort: Int = 0

    init {
        setApi(Build.VERSION.SDK_INT)
    }

    // Sin throws declarado: compatible declare lo que declare la
    // libreria; un fallo de clave se propaga como error visible.
    override fun getPrivateKey(): PrivateKey {
        try {
            return AdbKeyStore.get(mContext).getPrivateKey()
        } catch (e: Exception) {
            throw IllegalStateException(
                "ADB key unavailable: " + e.message, e
            )
        }
    }

    override fun getCertificate(): Certificate {
        try {
            return AdbKeyStore.get(mContext).getCertificate()
        } catch (e: Exception) {
            throw IllegalStateException(
                "ADB certificate unavailable: " + e.message, e
            )
        }
    }

    override fun getDeviceName(): String {
        return AdbKeyStore.DEVICE_NAME
    }

    /** Empareja con el puerto y código de 6 dígitos del diálogo. */
    @Throws(Exception::class)
    fun pairDevice(host: String, pairingPort: Int, code: String) {
        if (!pair(host, pairingPort, code))
            throw IllegalStateException("ADB pairing failed")
    }

    /** Conecta al puerto de conexión (TLS) o al 5555 clásico. */
    @Throws(Exception::class)
    fun connectDevice(host: String, port: Int) {
        if (!connect(host, port))
            throw IllegalStateException("ADB connection failed")
        mHost = host
        mPort = port
    }

    fun disconnectDevice() {
        try {
            disconnect()
        } catch (e: Exception) {
            // Desconectar nunca debe tumbar la pantalla.
        }
        mHost = null
        mPort = 0
    }

    fun isDeviceConnected(): Boolean {
        try {
            return isConnected()
        } catch (e: Exception) {
            return false
        }
    }

    fun connectedHost(): String? {
        return mHost
    }

    fun connectedPort(): Int {
        return mPort
    }

    /**
     * Ejecuta un comando shell real y devuelve su salida completa
     * (stdout+stderr mezclados por adbd en el servicio shell:).
     */
    @Throws(Exception::class)
    fun shell(command: String): String {
        val stream = openStream("shell:" + command)
        try {
            val `in` = stream.openInputStream()
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            var read: Int
            while (`in`.read(buffer).also { read = it } != -1) {
                out.write(buffer, 0, read)
                if (out.size() > 512 * 1024)
                    break
            }
            return String(out.toByteArray(), StandardCharsets.UTF_8)
        } finally {
            try {
                stream.close()
            } catch (e: Exception) {
                // El cierre tras EOF es best-effort.
            }
        }
    }

    /** Abre un servicio ADB (tcp:) para reenvio de puertos. */
    @Throws(Exception::class)
    fun openStreamPublic(service: String): AdbStream {
        return openStream(service)
    }

    /** Shell binario (captura, pull): bytes reales sin convertir. */
    @Throws(Exception::class)
    fun shellBytes(command: String, maxBytes: Long): ByteArray {
        val stream = openStream("shell:" + command)
        try {
            val `in` = stream.openInputStream()
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(32768)
            var read: Int
            while (`in`.read(buffer).also { read = it } != -1) {
                out.write(buffer, 0, read)
                if (out.size() > maxBytes)
                    throw IllegalStateException(
                        "Salida mayor que el limite permitido"
                    )
            }
            return out.toByteArray()
        } finally {
            try {
                stream.close()
            } catch (e: Exception) {
            }
        }
    }

    /** Push real: escribe bytes en una ruta del aparato autorizado. */
    @Throws(Exception::class)
    fun pushBytes(remotePath: String, data: ByteArray) {
        val stream = openStream(
            "shell:cat > '" + remotePath.replace("'", "'\\''") + "'"
        )
        try {
            val out = stream.openOutputStream()
            out.write(data)
            out.flush()
            out.close()
        } finally {
            try {
                stream.close()
            } catch (e: Exception) {
            }
        }
    }

    companion object {
        private var sInstance: AdbWirelessManager? = null

        @JvmStatic
        @Synchronized
        fun getInstance(context: Context): AdbWirelessManager {
            if (sInstance == null)
                sInstance = AdbWirelessManager(
                    context.getApplicationContext()
                )
            return sInstance!!
        }
    }
}
