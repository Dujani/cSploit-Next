package org.csploit.android.adb;

import android.content.Context;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.cert.Certificate;

import io.github.muntashirakon.adb.AbsAdbConnectionManager;
import io.github.muntashirakon.adb.AdbStream;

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
public final class AdbWirelessManager extends AbsAdbConnectionManager {

    private static AdbWirelessManager sInstance;

    private final Context mContext;
    private String mHost;
    private int mPort;

    private AdbWirelessManager(Context context) {
        mContext = context.getApplicationContext();
        setApi(Build.VERSION.SDK_INT);
    }

    public static synchronized AdbWirelessManager getInstance(
            Context context) {
        if (sInstance == null)
            sInstance = new AdbWirelessManager(
                    context.getApplicationContext());
        return sInstance;
    }

    // Sin throws declarado: compatible declare lo que declare la
    // libreria; un fallo de clave se propaga como error visible.
    @Override
    protected PrivateKey getPrivateKey() {
        try {
            return AdbKeyStore.get(mContext).getPrivateKey();
        } catch (Exception e) {
            throw new IllegalStateException(
                    "ADB key unavailable: " + e.getMessage(), e);
        }
    }

    @Override
    protected Certificate getCertificate() {
        try {
            return AdbKeyStore.get(mContext).getCertificate();
        } catch (Exception e) {
            throw new IllegalStateException(
                    "ADB certificate unavailable: " + e.getMessage(), e);
        }
    }

    @Override
    protected String getDeviceName() {
        return AdbKeyStore.DEVICE_NAME;
    }

    /** Empareja con el puerto y código de 6 dígitos del diálogo. */
    public void pairDevice(String host, int pairingPort, String code)
            throws Exception {
        if (!pair(host, pairingPort, code))
            throw new IllegalStateException("ADB pairing failed");
    }

    /** Conecta al puerto de conexión (TLS) o al 5555 clásico. */
    public void connectDevice(String host, int port) throws Exception {
        if (!connect(host, port))
            throw new IllegalStateException("ADB connection failed");
        mHost = host;
        mPort = port;
    }

    public void disconnectDevice() {
        try {
            disconnect();
        } catch (Exception e) {
            // Desconectar nunca debe tumbar la pantalla.
        }
        mHost = null;
        mPort = 0;
    }

    public boolean isDeviceConnected() {
        try {
            return isConnected();
        } catch (Exception e) {
            return false;
        }
    }

    public String connectedHost() {
        return mHost;
    }

    public int connectedPort() {
        return mPort;
    }

    /**
     * Ejecuta un comando shell real y devuelve su salida completa
     * (stdout+stderr mezclados por adbd en el servicio shell:).
     */
    public String shell(String command) throws Exception {
        AdbStream stream = openStream("shell:" + command);
        try {
            InputStream in = stream.openInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                if (out.size() > 512 * 1024)
                    break;
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            try {
                stream.close();
            } catch (Exception e) {
                // El cierre tras EOF es best-effort.
            }
        }
    }

    /** Abre un servicio ADB (tcp:) para reenvio de puertos. */
    public AdbStream openStreamPublic(String service) throws Exception {
        return openStream(service);
    }

    /** Shell binario (captura, pull): bytes reales sin convertir. */
    public byte[] shellBytes(String command, long maxBytes)
            throws Exception {
        AdbStream stream = openStream("shell:" + command);
        try {
            InputStream in = stream.openInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[32768];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                if (out.size() > maxBytes)
                    throw new IllegalStateException(
                            "Salida mayor que el limite permitido");
            }
            return out.toByteArray();
        } finally {
            try { stream.close(); } catch (Exception e) { }
        }
    }

    /** Push real: escribe bytes en una ruta del aparato autorizado. */
    public void pushBytes(String remotePath, byte[] data)
            throws Exception {
        AdbStream stream = openStream(
                "shell:cat > '" + remotePath.replace("'", "'\\''") + "'");
        try {
            OutputStream out = stream.openOutputStream();
            out.write(data);
            out.flush();
            out.close();
        } finally {
            try { stream.close(); } catch (Exception e) { }
        }
    }
}
