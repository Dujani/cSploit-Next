package org.csploit.android.adb;

import android.content.Context;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Cliente ADB mínimo propio sobre USB host/OTG (UsbManager):
 * interfaz ADB (clase 255, subclase 66, protocolo 1), handshake
 * CNXN/AUTH con la misma clave RSA de AdbKeyStore y servicio
 * shell: por flujos OPEN/WRTE/OKAY/CLSE. libadb-android no cubre
 * USB, por eso este transporte es propio (ver
 * docs/ADB-INALAMBRICO-USB.md). Métodos bloqueantes: fuera del
 * hilo principal.
 */
public final class AdbUsbClient {

    private static final int CMD_CNXN = 0x4e584e43;
    private static final int CMD_AUTH = 0x48545541;
    private static final int CMD_OPEN = 0x4e45504f;
    private static final int CMD_OKAY = 0x59414b4f;
    private static final int CMD_CLSE = 0x45534c43;
    private static final int CMD_WRTE = 0x45545257;

    private static final int AUTH_TOKEN = 1;
    private static final int AUTH_SIGNATURE = 2;
    private static final int AUTH_RSAPUBLICKEY = 3;

    private static final int A_VERSION = 0x01000000;
    private static final int MAX_PAYLOAD = 256 * 1024;
    private static final int IO_TIMEOUT_MS = 5000;
    private static final int AUTH_TIMEOUT_MS = 60000;

    /** Error visible con causa distinguible en la pantalla. */
    public static final class UsbAdbException extends IOException {
        public UsbAdbException(String message) {
            super(message);
        }
    }

    private final Context mContext;
    private UsbDeviceConnection mConnection;
    private UsbInterface mInterface;
    private UsbEndpoint mIn;
    private UsbEndpoint mOut;
    private String mBanner;
    private int mNextLocalId = 1;
    private final ByteArrayOutputStream mPending =
            new ByteArrayOutputStream();
    private int mPendingPos = 0;

    public AdbUsbClient(Context context) {
        mContext = context.getApplicationContext();
    }

    /** Interfaz ADB de un aparato, o null si no la expone. */
    public static UsbInterface findAdbInterface(UsbDevice device) {
        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface usbInterface = device.getInterface(i);
            if (usbInterface.getInterfaceClass() == 255
                    && usbInterface.getInterfaceSubclass() == 66
                    && usbInterface.getInterfaceProtocol() == 1)
                return usbInterface;
        }
        return null;
    }

    /** Aparatos USB conectados que exponen interfaz ADB. */
    public static List<UsbDevice> findAdbDevices(Context context) {
        List<UsbDevice> result = new ArrayList<UsbDevice>();
        UsbManager manager = (UsbManager) context
                .getSystemService(Context.USB_SERVICE);
        if (manager == null)
            return result;
        for (UsbDevice device : manager.getDeviceList().values()) {
            if (findAdbInterface(device) != null)
                result.add(device);
        }
        return result;
    }

    public boolean isConnected() {
        return mConnection != null;
    }

    public String banner() {
        return mBanner;
    }

    /**
     * Abre el aparato (permiso USB ya concedido), reclama la
     * interfaz ADB y completa CNXN/AUTH. Si la clave no está
     * autorizada se envía la pública y se espera a que la persona
     * acepte el diálogo en el aparato (hasta 60 s).
     */
    public void connect(UsbDevice device) throws Exception {
        disconnect();
        UsbManager manager = (UsbManager) mContext
                .getSystemService(Context.USB_SERVICE);
        if (manager == null)
            throw new UsbAdbException("USB service unavailable");
        if (!manager.hasPermission(device))
            throw new UsbAdbException("USB permission not granted");
        UsbInterface usbInterface = findAdbInterface(device);
        if (usbInterface == null)
            throw new UsbAdbException("No ADB interface on device");
        for (int i = 0; i < usbInterface.getEndpointCount(); i++) {
            UsbEndpoint endpoint = usbInterface.getEndpoint(i);
            if (endpoint.getType() != UsbConstants.USB_ENDPOINT_XFER_BULK)
                continue;
            if (endpoint.getDirection() == UsbConstants.USB_DIR_IN)
                mIn = endpoint;
            else
                mOut = endpoint;
        }
        if (mIn == null || mOut == null)
            throw new UsbAdbException("ADB bulk endpoints missing");
        mInterface = usbInterface;
        mConnection = manager.openDevice(device);
        if (mConnection == null)
            throw new UsbAdbException("Cannot open USB device");
        if (!mConnection.claimInterface(usbInterface, true)) {
            disconnect();
            throw new UsbAdbException("Cannot claim ADB interface");
        }
        try {
            handshake();
        } catch (Exception e) {
            disconnect();
            throw e;
        }
    }

    private void handshake() throws Exception {
        AdbKeyStore keyStore = AdbKeyStore.get(mContext);
        send(CMD_CNXN, A_VERSION, MAX_PAYLOAD,
                "host::\0".getBytes(StandardCharsets.UTF_8));
        boolean sentSignature = false;
        boolean sentPublicKey = false;
        long deadline = java.lang.System.currentTimeMillis() + AUTH_TIMEOUT_MS;
        while (java.lang.System.currentTimeMillis() < deadline) {
            Message message = receive(IO_TIMEOUT_MS);
            if (message == null)
                continue;
            if (message.command == CMD_CNXN) {
                mBanner = new String(message.data,
                        StandardCharsets.UTF_8).trim();
                return;
            }
            if (message.command == CMD_AUTH
                    && message.arg0 == AUTH_TOKEN) {
                if (!sentSignature) {
                    send(CMD_AUTH, AUTH_SIGNATURE, 0,
                            keyStore.signAuthToken(message.data));
                    sentSignature = true;
                } else if (!sentPublicKey) {
                    // Clave no autorizada: se ofrece la pública y
                    // adbd muestra el diálogo de aceptación.
                    send(CMD_AUTH, AUTH_RSAPUBLICKEY, 0,
                            keyStore.adbPublicKeyPayload());
                    sentPublicKey = true;
                } else {
                    throw new UsbAdbException(
                            "ADB key not authorized on device");
                }
                continue;
            }
            if (message.command == CMD_CLSE)
                throw new UsbAdbException(
                        "Device closed the ADB connection");
        }
        throw new UsbAdbException(sentPublicKey
                ? "Timed out waiting for authorization on device"
                : "Timed out waiting for device");
    }

    /** Comando shell real por USB; devuelve la salida completa. */
    public String shell(String command) throws Exception {
        return new String(shellBytes(command, 512 * 1024),
                StandardCharsets.UTF_8);
    }

    /** Shell binario por USB (captura, pull). */
    public byte[] shellBytes(String command, long maxBytes)
            throws Exception {
        if (mConnection == null)
            throw new UsbAdbException("USB not connected");
        int localId = mNextLocalId++;
        send(CMD_OPEN, localId, 0,
                ("shell:" + command + "\0")
                        .getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int remoteId = 0;
        long deadline = java.lang.System.currentTimeMillis() + 180000;
        while (java.lang.System.currentTimeMillis() < deadline) {
            Message message = receive(IO_TIMEOUT_MS);
            if (message == null)
                continue;
            if (message.arg1 != 0 && message.arg1 != localId)
                continue;
            if (message.command == CMD_OKAY) {
                remoteId = message.arg0;
            } else if (message.command == CMD_WRTE) {
                remoteId = message.arg0;
                out.write(message.data);
                send(CMD_OKAY, localId, remoteId, new byte[0]);
                if (out.size() > maxBytes)
                    throw new UsbAdbException(
                            "Salida mayor que el limite permitido");
            } else if (message.command == CMD_CLSE) {
                if (remoteId != 0)
                    send(CMD_CLSE, localId, remoteId, new byte[0]);
                return out.toByteArray();
            }
        }
        throw new UsbAdbException("Shell command timed out");
    }

    /** Push real por USB: WRTE con acuse OKAY por bloque. */
    public void pushBytes(String remotePath, byte[] data)
            throws Exception {
        if (mConnection == null)
            throw new UsbAdbException("USB not connected");
        int localId = mNextLocalId++;
        send(CMD_OPEN, localId, 0,
                ("shell:cat > '" + remotePath.replace("'", "'\\''")
                        + "'\0").getBytes(StandardCharsets.UTF_8));
        int remoteId = waitOkay(localId);
        int offset = 0;
        while (offset < data.length) {
            int chunk = Math.min(16384, data.length - offset);
            byte[] part = new byte[chunk];
            System.arraycopy(data, offset, part, 0, chunk);
            send(CMD_WRTE, localId, remoteId, part);
            waitOkay(localId);
            offset += chunk;
        }
        send(CMD_CLSE, localId, remoteId, new byte[0]);
    }

    private int waitOkay(int localId) throws Exception {
        long deadline = java.lang.System.currentTimeMillis() + 60000;
        while (java.lang.System.currentTimeMillis() < deadline) {
            Message message = receive(IO_TIMEOUT_MS);
            if (message == null)
                continue;
            if (message.arg1 != 0 && message.arg1 != localId)
                continue;
            if (message.command == CMD_OKAY)
                return message.arg0;
            if (message.command == CMD_CLSE)
                throw new UsbAdbException(
                        "Device closed the ADB stream");
        }
        throw new UsbAdbException("ADB stream timed out");
    }

    public void disconnect() {
        if (mConnection != null) {
            try {
                if (mInterface != null)
                    mConnection.releaseInterface(mInterface);
            } catch (Exception e) {
                // Cierre best-effort.
            }
            try {
                mConnection.close();
            } catch (Exception e) {
                // Cierre best-effort.
            }
        }
        mConnection = null;
        mInterface = null;
        mIn = null;
        mOut = null;
        mBanner = null;
        mPending.reset();
        mPendingPos = 0;
    }

    // ------------------------------------------------------------------
    // Tramas ADB (cabecera de 24 bytes little-endian + datos)
    // ------------------------------------------------------------------

    private static final class Message {
        int command;
        int arg0;
        int arg1;
        byte[] data;
    }

    private void send(int command, int arg0, int arg1, byte[] data)
            throws IOException {
        byte[] frame = new byte[24 + data.length];
        putLe32(frame, 0, command);
        putLe32(frame, 4, arg0);
        putLe32(frame, 8, arg1);
        putLe32(frame, 12, data.length);
        int crc = 0;
        for (byte b : data)
            crc += b & 0xff;
        putLe32(frame, 16, crc);
        putLe32(frame, 20, command ^ 0xffffffff);
        System.arraycopy(data, 0, frame, 24, data.length);
        int offset = 0;
        while (offset < frame.length) {
            int sent = mConnection.bulkTransfer(mOut, frame, offset,
                    frame.length - offset, IO_TIMEOUT_MS);
            if (sent < 0)
                throw new UsbAdbException("USB write failed");
            offset += sent;
        }
    }

    /** Siguiente trama, o null si vence el timeout sin datos. */
    private Message receive(int timeoutMs) throws IOException {
        byte[] header = readExact(24, timeoutMs);
        if (header == null)
            return null;
        Message message = new Message();
        message.command = getLe32(header, 0);
        message.arg0 = getLe32(header, 4);
        message.arg1 = getLe32(header, 8);
        int length = getLe32(header, 12);
        int magic = getLe32(header, 20);
        if (magic != (message.command ^ 0xffffffff)
                || length < 0 || length > MAX_PAYLOAD)
            throw new UsbAdbException("Invalid ADB frame from device");
        message.data = length == 0 ? new byte[0]
                : readExact(length, timeoutMs);
        if (message.data == null)
            throw new UsbAdbException("Truncated ADB frame from device");
        return message;
    }

    private byte[] readExact(int length, int timeoutMs)
            throws IOException {
        byte[] result = new byte[length];
        int offset = 0;
        long deadline = java.lang.System.currentTimeMillis() + timeoutMs;
        while (offset < length) {
            byte[] pending = mPending.toByteArray();
            int available = pending.length - mPendingPos;
            if (available > 0) {
                int take = Math.min(available, length - offset);
                System.arraycopy(pending, mPendingPos, result, offset,
                        take);
                mPendingPos += take;
                offset += take;
                if (mPendingPos >= pending.length) {
                    mPending.reset();
                    mPendingPos = 0;
                }
                continue;
            }
            if (java.lang.System.currentTimeMillis() >= deadline)
                return offset == 0 ? null : result;
            byte[] buffer = new byte[Math.max(16384, length - offset)];
            int read = mConnection.bulkTransfer(mIn, buffer,
                    buffer.length, IO_TIMEOUT_MS);
            if (read < 0) {
                if (java.lang.System.currentTimeMillis() >= deadline)
                    return offset == 0 ? null : result;
                continue;
            }
            if (read == 0)
                continue;
            mPending.write(buffer, 0, read);
        }
        return result;
    }

    private static void putLe32(byte[] target, int offset, int value) {
        target[offset] = (byte) value;
        target[offset + 1] = (byte) (value >>> 8);
        target[offset + 2] = (byte) (value >>> 16);
        target[offset + 3] = (byte) (value >>> 24);
    }

    private static int getLe32(byte[] source, int offset) {
        return (source[offset] & 0xff)
                | ((source[offset + 1] & 0xff) << 8)
                | ((source[offset + 2] & 0xff) << 16)
                | ((source[offset + 3] & 0xff) << 24);
    }
}
