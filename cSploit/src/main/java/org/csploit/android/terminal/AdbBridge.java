package org.csploit.android.terminal;

import android.content.Context;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.os.Build;

import org.csploit.android.adb.AdbUsbClient;
import org.csploit.android.adb.AdbWirelessManager;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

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
public final class AdbBridge {

    public interface Output {
        void line(String text);
    }

    /** Pide el permiso USB al sistema (lo hace la actividad). */
    public interface UsbPermissionRequester {
        void request(UsbDevice device);
    }

    private final Context context;
    private final AdbUsbClient usbClient;
    private final UsbPermissionRequester permissionRequester;
    private String usbSerial;

    public AdbBridge(Context context,
                     UsbPermissionRequester permissionRequester) {
        this.context = context.getApplicationContext();
        this.usbClient = new AdbUsbClient(context);
        this.permissionRequester = permissionRequester;
    }

    /** True si la linea es un comando adb para el puente. */
    public static boolean isAdbCommand(String commandLine) {
        if (commandLine == null)
            return false;
        String trimmed = commandLine.trim();
        return trimmed.equals("adb") || trimmed.startsWith("adb ")
                || trimmed.startsWith("adb\t");
    }

    /**
     * Ejecuta el comando adb (bloqueante: fuera del hilo principal).
     * localBase resuelve rutas de push/pull del lado del telefono.
     */
    public void execute(String commandLine, File localBase, Output out) {
        List<String> args = tokenize(commandLine.trim());
        // args[0] es "adb".
        String serial = null;
        int index = 1;
        if (index + 1 < args.size() && "-s".equals(args.get(index))) {
            serial = args.get(index + 1);
            index += 2;
        }
        if (index >= args.size()) {
            help(out);
            return;
        }
        String sub = args.get(index);
        List<String> rest = args.subList(index + 1, args.size());
        try {
            if ("devices".equals(sub)) {
                devices(out);
            } else if ("connect".equals(sub)) {
                connect(rest, out);
            } else if ("disconnect".equals(sub)) {
                disconnect(out);
            } else if ("pair".equals(sub)) {
                pair(rest, out);
            } else if ("usb".equals(sub)) {
                connectUsb(out);
            } else if ("shell".equals(sub)) {
                shell(serial, rest, out);
            } else if ("push".equals(sub)) {
                push(serial, rest, localBase, out);
            } else if ("pull".equals(sub)) {
                pull(serial, rest, localBase, out);
            } else if ("version".equals(sub)) {
                out.line("adb de cSploit (puente sobre la "
                        + "infraestructura ADB de la app: inalámbrico "
                        + "libadb-android + USB propio). No es el "
                        + "binario adb de Google.");
            } else if ("help".equals(sub) || "--help".equals(sub)
                    || "-h".equals(sub)) {
                help(out);
            } else {
                out.line("adb: subcomando no soportado por el puente: "
                        + sub);
                help(out);
            }
        } catch (Exception e) {
            out.line("adb: error: " + e.getMessage());
        }
    }

    private void help(Output out) {
        out.line("Uso: adb [-s serie] <subcomando>");
        out.line("  devices                  aparatos inalámbricos y USB");
        out.line("  pair host:puerto código  emparejar depuración "
                + "inalámbrica");
        out.line("  connect host:puerto      conectar (ya emparejado o "
                + "5555)");
        out.line("  usb                      conectar el aparato USB/OTG");
        out.line("  disconnect               desconectar todo");
        out.line("  shell <comando>          shell en el aparato autorizado");
        out.line("  push <local> <remoto>    subir archivo");
        out.line("  pull <remoto> <local>    bajar archivo");
        out.line("Solo aparatos emparejados/autorizados por ti; el "
                + "emparejamiento también está en Herramientas > "
                + "Depuración inalámbrica / Conexión USB.");
    }

    private AdbWirelessManager wireless() {
        return AdbWirelessManager.getInstance(context);
    }

    private void devices(Output out) {
        out.line("List of devices attached");
        AdbWirelessManager manager = wireless();
        if (manager.isDeviceConnected() && manager.connectedHost() != null)
            out.line(manager.connectedHost() + ":"
                    + manager.connectedPort() + "\tdevice (inalámbrico)");
        UsbManager usbManager = (UsbManager) context
                .getSystemService(Context.USB_SERVICE);
        for (UsbDevice device : AdbUsbClient.findAdbDevices(context)) {
            String state;
            if (usbClient.isConnected()
                    && serialOf(device).equals(usbSerial))
                state = "device (USB conectado)";
            else if (usbManager != null
                    && !usbManager.hasPermission(device))
                state = "sin permiso USB (adb usb lo pide)";
            else
                state = "USB sin conectar (adb usb)";
            out.line(serialOf(device) + "\t" + state);
        }
    }

    private String serialOf(UsbDevice device) {
        String name = Build.VERSION.SDK_INT >= 21
                ? device.getProductName() : null;
        if (name == null || name.length() == 0)
            name = device.getDeviceName();
        return name.replace(' ', '_') + "-"
                + String.format(Locale.US, "%04x:%04x",
                        device.getVendorId(), device.getProductId());
    }

    private void connect(List<String> rest, Output out)
            throws Exception {
        if (rest.isEmpty()) {
            out.line("adb connect host:puerto");
            return;
        }
        String[] hostPort = splitHostPort(rest.get(0), 5555);
        wireless().connectDevice(hostPort[0],
                Integer.parseInt(hostPort[1]));
        out.line("connected to " + rest.get(0)
                + " (aparato emparejado/autorizado)");
    }

    private void pair(List<String> rest, Output out) throws Exception {
        if (rest.size() < 2) {
            out.line("adb pair host:puerto código-de-6-dígitos");
            return;
        }
        String[] hostPort = splitHostPort(rest.get(0), 0);
        wireless().pairDevice(hostPort[0],
                Integer.parseInt(hostPort[1]), rest.get(1));
        out.line("Successfully paired to " + rest.get(0)
                + ". Ahora: adb connect host:puerto-de-conexión");
    }

    private void connectUsb(Output out) throws Exception {
        List<UsbDevice> devices = AdbUsbClient.findAdbDevices(context);
        if (devices.isEmpty()) {
            out.line("adb: ningún aparato USB con interfaz ADB. "
                    + "Conecta por OTG y activa depuración USB en el "
                    + "aparato.");
            return;
        }
        UsbDevice device = devices.get(0);
        UsbManager usbManager = (UsbManager) context
                .getSystemService(Context.USB_SERVICE);
        if (usbManager == null || !usbManager.hasPermission(device)) {
            out.line("adb: falta el permiso USB; se pide ahora. "
                    + "Acéptalo y repite: adb usb");
            if (permissionRequester != null)
                permissionRequester.request(device);
            return;
        }
        usbClient.connect(device);
        usbSerial = serialOf(device);
        out.line("connected to " + usbSerial + " (USB)");
        if (usbClient.banner() != null)
            out.line(usbClient.banner());
    }

    private void disconnect(Output out) {
        wireless().disconnectDevice();
        usbClient.disconnect();
        usbSerial = null;
        out.line("disconnected");
    }

    /** Transporte elegido: serie pedida o el que este conectado. */
    private boolean useUsb(String serial) throws Exception {
        if (serial != null) {
            if (serial.equals(usbSerial) && usbClient.isConnected())
                return true;
            AdbWirelessManager manager = wireless();
            if (manager.isDeviceConnected()
                    && serial.equals(manager.connectedHost() + ":"
                            + manager.connectedPort()))
                return false;
            throw new IllegalStateException("aparato no conectado: "
                    + serial + " (mira adb devices)");
        }
        if (wireless().isDeviceConnected())
            return false;
        if (usbClient.isConnected())
            return true;
        throw new IllegalStateException("ningún aparato conectado. "
                + "Empareja/conecta con adb pair + adb connect, o "
                + "adb usb, o desde Herramientas > Depuración "
                + "inalámbrica / Conexión USB.");
    }

    private void shell(String serial, List<String> rest, Output out)
            throws Exception {
        if (rest.isEmpty()) {
            out.line("adb shell <comando>");
            return;
        }
        StringBuilder command = new StringBuilder();
        for (String part : rest) {
            if (command.length() > 0)
                command.append(' ');
            command.append(part);
        }
        String result = useUsb(serial)
                ? usbClient.shell(command.toString())
                : wireless().shell(command.toString());
        if (result != null && result.length() > 0)
            out.line(result.endsWith("\n")
                    ? result.substring(0, result.length() - 1) : result);
    }

    private void push(String serial, List<String> rest, File localBase,
                      Output out) throws Exception {
        if (rest.size() < 2) {
            out.line("adb push <local> <remoto>");
            return;
        }
        File local = resolveLocal(localBase, rest.get(0));
        if (!local.isFile())
            throw new IllegalStateException(
                    "no existe el archivo local " + local.getPath());
        byte[] data = readAll(local);
        if (useUsb(serial))
            usbClient.pushBytes(rest.get(1), data);
        else
            wireless().pushBytes(rest.get(1), data);
        out.line(rest.get(0) + ": " + data.length + " bytes -> "
                + rest.get(1));
    }

    private void pull(String serial, List<String> rest, File localBase,
                      Output out) throws Exception {
        if (rest.size() < 2) {
            out.line("adb pull <remoto> <local>");
            return;
        }
        String command = "cat '" + rest.get(0).replace("'", "'\\''")
                + "'";
        byte[] data = useUsb(serial)
                ? usbClient.shellBytes(command, 64 * 1024 * 1024)
                : wireless().shellBytes(command, 64 * 1024 * 1024);
        File local = resolveLocal(localBase, rest.get(1));
        File parent = local.getParentFile();
        if (parent != null && !parent.exists())
            parent.mkdirs();
        FileOutputStream stream = new FileOutputStream(local);
        try {
            stream.write(data);
        } finally {
            stream.close();
        }
        out.line(rest.get(0) + ": " + data.length + " bytes -> "
                + local.getPath());
    }

    private File resolveLocal(File localBase, String path) {
        File file = new File(path);
        if (file.isAbsolute())
            return file;
        return localBase == null ? file : new File(localBase, path);
    }

    private byte[] readAll(File file) throws Exception {
        FileInputStream in = new FileInputStream(file);
        try {
            java.io.ByteArrayOutputStream out =
                    new java.io.ByteArrayOutputStream();
            byte[] buffer = new byte[32768];
            int read;
            while ((read = in.read(buffer)) != -1)
                out.write(buffer, 0, read);
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private String[] splitHostPort(String text, int defaultPort) {
        int colon = text.lastIndexOf(':');
        if (colon < 0)
            return new String[]{text, String.valueOf(defaultPort)};
        return new String[]{text.substring(0, colon),
                text.substring(colon + 1)};
    }

    /** Trocea respetando comillas simples y dobles. */
    static List<String> tokenize(String line) {
        List<String> tokens = new ArrayList<String>();
        StringBuilder current = new StringBuilder();
        char quote = 0;
        boolean hasCurrent = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                if (c == quote)
                    quote = 0;
                else
                    current.append(c);
            } else if (c == '\'' || c == '"') {
                quote = c;
                hasCurrent = true;
            } else if (Character.isWhitespace(c)) {
                if (hasCurrent || current.length() > 0) {
                    tokens.add(current.toString());
                    current.setLength(0);
                    hasCurrent = false;
                }
            } else {
                current.append(c);
            }
        }
        if (hasCurrent || current.length() > 0)
            tokens.add(current.toString());
        return tokens;
    }
}
