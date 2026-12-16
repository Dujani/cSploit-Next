package org.csploit.android.usb;

import android.content.Context;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * USB universal: identifica cualquier aparato conectado por USB
 * (Android o no), declara solo lo compatible con las clases que
 * expone y cruza identidad/modelo/version con la base local de
 * avisos/CVE. Sin inventar CVE: si la base no trae avisos para el
 * modelo, el informe lo dice y separa vulnerable / no vulnerable
 * segun lo comprobado / no comprobable, con evidencia.
 */
public final class UsbInspector {

    public static final class Capability {
        public final String key;
        public final String label;
        public final boolean available;
        public final String evidence;

        Capability(String key, String label, boolean available,
                   String evidence) {
            this.key = key;
            this.label = label;
            this.available = available;
            this.evidence = evidence;
        }
    }

    private UsbInspector() {
    }

    public static List<UsbDevice> devices(Context context) {
        List<UsbDevice> result = new ArrayList<UsbDevice>();
        UsbManager manager = (UsbManager) context
                .getSystemService(Context.USB_SERVICE);
        if (manager != null)
            result.addAll(manager.getDeviceList().values());
        return result;
    }

    public static String className(int usbClass) {
        switch (usbClass) {
            case UsbConstants.USB_CLASS_AUDIO:
                return "Audio";
            case UsbConstants.USB_CLASS_COMM:
                return "Comunicaciones CDC";
            case UsbConstants.USB_CLASS_CDC_DATA:
                return "CDC datos (red/serie)";
            case UsbConstants.USB_CLASS_HID:
                return "HID";
            case UsbConstants.USB_CLASS_MASS_STORAGE:
                return "Almacenamiento masivo";
            case UsbConstants.USB_CLASS_STILL_IMAGE:
                return "PTP imagen";
            case UsbConstants.USB_CLASS_PRINTER:
                return "Impresora";
            case UsbConstants.USB_CLASS_HUB:
                return "Hub";
            case UsbConstants.USB_CLASS_VENDOR_SPEC:
                return "Especifico del fabricante";
            case 6:
                return "PTP/MTP imagen";
            default:
                return "Clase " + usbClass;
        }
    }

    public static boolean hasAdbInterface(UsbDevice device) {
        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface iface = device.getInterface(i);
            if (iface.getInterfaceClass() == 255
                    && iface.getInterfaceSubclass() == 66
                    && iface.getInterfaceProtocol() == 1)
                return true;
        }
        return false;
    }

    public static boolean hasFastbootInterface(UsbDevice device) {
        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface iface = device.getInterface(i);
            if (iface.getInterfaceClass() == 255
                    && iface.getInterfaceSubclass() == 66
                    && iface.getInterfaceProtocol() == 3)
                return true;
        }
        return false;
    }

    public static List<Capability> capabilities(UsbDevice device) {
        boolean massStorage = false;
        boolean ptp = false;
        boolean cdcNetwork = false;
        boolean serial = false;
        boolean mtp = false;
        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface iface = device.getInterface(i);
            int cls = iface.getInterfaceClass();
            int sub = iface.getInterfaceSubclass();
            int proto = iface.getInterfaceProtocol();
            if (cls == UsbConstants.USB_CLASS_MASS_STORAGE)
                massStorage = true;
            if (cls == UsbConstants.USB_CLASS_STILL_IMAGE || cls == 6)
                ptp = true;
            if (cls == UsbConstants.USB_CLASS_COMM
                    && (sub == 6 || sub == 7))
                cdcNetwork = true;
            if (cls == UsbConstants.USB_CLASS_CDC_DATA)
                serial = true;
            // MTP suele anunciarse como PTP (clase 6) o vendor 255/66/0.
            if (cls == 255 && sub == 66 && proto == 0)
                mtp = true;
            if (cls == 255 && sub == 0 && proto == 0)
                serial = true;
        }
        List<Capability> result = new ArrayList<Capability>();
        result.add(new Capability("adb", "ADB (Android autorizado)",
                hasAdbInterface(device),
                hasAdbInterface(device)
                        ? "Interfaz 255/66/1 presente; requiere tu autorizacion en el aparato"
                        : "Sin interfaz ADB"));
        result.add(new Capability("fastboot",
                "Fastboot/actualizacion (solo informacion)",
                hasFastbootInterface(device),
                hasFastbootInterface(device)
                        ? "Interfaz 255/66/3 presente; no se modifica el aparato"
                        : "Sin interfaz fastboot"));
        result.add(new Capability("mtp", "MTP archivos", mtp || ptp,
                mtp ? "Interfaz MTP 255/66/0"
                        : ptp ? "Clase imagen; puede exponer MTP/PTP"
                        : "Sin interfaz MTP/PTP"));
        result.add(new Capability("ptp", "PTP fotos", ptp,
                ptp ? "Clase imagen presente" : "Sin clase imagen"));
        result.add(new Capability("storage",
                "Almacenamiento masivo", massStorage,
                massStorage ? "Clase almacenamiento presente; Android lo monta si el formato es compatible"
                        : "Sin almacenamiento masivo"));
        result.add(new Capability("network", "Red CDC/RNDIS", cdcNetwork,
                cdcNetwork ? "Interfaz CDC de red; al activarse aparece como interfaz de red y se puede escanear"
                        : "Sin interfaz CDC de red"));
        result.add(new Capability("serial", "Serie terminal", serial,
                serial ? "Interfaz CDC datos/vendor serie presente"
                        : "Sin interfaz serie"));
        return result;
    }

    public static String describe(UsbDevice device) {
        StringBuilder builder = new StringBuilder();
        builder.append("Fabricante: ").append(safe(
                Build.VERSION.SDK_INT >= 21
                        ? device.getManufacturerName() : null))
                .append('\n');
        builder.append("Producto: ").append(safe(
                Build.VERSION.SDK_INT >= 21
                        ? device.getProductName() : null)).append('\n');
        builder.append(String.format(Locale.ROOT,
                "VID:PID %04x:%04x\n", device.getVendorId(),
                device.getProductId()));
        builder.append("Nombre USB: ").append(device.getDeviceName())
                .append('\n');
        builder.append("Clase dispositivo: ")
                .append(className(device.getDeviceClass()))
                .append(" (").append(device.getDeviceClass()).append('/')
                .append(device.getDeviceSubclass()).append('/')
                .append(device.getDeviceProtocol()).append(")\n");
        if (Build.VERSION.SDK_INT >= 23) {
            builder.append("Version USB: ").append(device.getVersion())
                    .append('\n');
        }
        builder.append("Interfaces:\n");
        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface iface = device.getInterface(i);
            builder.append("- ").append(i).append(": ")
                    .append(className(iface.getInterfaceClass()))
                    .append(" (").append(iface.getInterfaceClass())
                    .append('/').append(iface.getInterfaceSubclass())
                    .append('/').append(iface.getInterfaceProtocol())
                    .append(") endpoints ")
                    .append(iface.getEndpointCount()).append('\n');
            for (int e = 0; e < iface.getEndpointCount(); e++) {
                UsbEndpoint endpoint = iface.getEndpoint(e);
                builder.append("    ep ").append(e).append(": ")
                        .append(endpoint.getDirection()
                                == UsbConstants.USB_DIR_IN ? "IN" : "OUT")
                        .append(" tipo ").append(endpoint.getType())
                        .append(" max ").append(endpoint.getMaxPacketSize())
                        .append('\n');
            }
        }
        builder.append("Compatibilidad real:\n");
        for (Capability capability : capabilities(device)) {
            builder.append(capability.available ? "[SI] " : "[NO] ")
                    .append(capability.label).append(" - ")
                    .append(capability.evidence).append('\n');
        }
        return builder.toString().trim();
    }

    private static String safe(String value) {
        return value == null || value.isEmpty() ? "no expuesto" : value;
    }

    /** Base local de avisos: importada por el usuario o la de assets. */
    public static JSONObject loadAdvisoryDb(Context context)
            throws Exception {
        File imported = new File(context.getFilesDir(),
                "usb-vuln-db.json");
        InputStream in = imported.isFile()
                ? new FileInputStream(imported)
                : context.getAssets().open("usb_vuln_db.json");
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1)
                out.write(buffer, 0, read);
            return new JSONObject(new String(out.toByteArray(),
                    StandardCharsets.UTF_8));
        } finally {
            in.close();
        }
    }

    /**
     * Informe de vulnerabilidades sin explotar: cruza la base local
     * y anade comprobaciones de exposicion segun la conexion.
     */
    public static String vulnerabilityReport(Context context,
                                             UsbDevice device,
                                             boolean adbAuthorized)
            throws Exception {
        JSONObject db = loadAdvisoryDb(context);
        StringBuilder builder = new StringBuilder();
        builder.append("Base local de avisos: ")
                .append(db.optString("source", "sin fuente"))
                .append(" - fecha ").append(db.optString("date", "?"))
                .append(" - avisos ").append(
                        db.optJSONArray("advisories") == null ? 0
                                : db.optJSONArray("advisories").length())
                .append("\nActualizacion: importa un JSON de avisos "
                        + "validado en esta pantalla; sin firma no se "
                        + "descarga nada automaticamente.\n\n");

        String product = safe(Build.VERSION.SDK_INT >= 21
                ? device.getProductName() : null).toLowerCase(Locale.ROOT);
        String manufacturer = safe(Build.VERSION.SDK_INT >= 21
                ? device.getManufacturerName() : null)
                .toLowerCase(Locale.ROOT);
        int matches = 0;
        JSONArray advisories = db.optJSONArray("advisories");
        if (advisories != null) {
            for (int i = 0; i < advisories.length(); i++) {
                JSONObject advisory = advisories.optJSONObject(i);
                if (advisory == null)
                    continue;
                boolean vidMatches = !advisory.has("vid")
                        || advisory.optInt("vid", -1)
                        == device.getVendorId();
                boolean pidMatches = !advisory.has("pid")
                        || advisory.optInt("pid", -1)
                        == device.getProductId();
                String needle = advisory.optString("productContains", "")
                        .toLowerCase(Locale.ROOT);
                boolean productMatches = needle.isEmpty()
                        || product.contains(needle)
                        || manufacturer.contains(needle);
                if (vidMatches && pidMatches && productMatches) {
                    matches++;
                    builder.append("[VULNERABLE segun aviso] ")
                            .append(advisory.optString("cve", "sin CVE"))
                            .append(" gravedad ")
                            .append(advisory.optString("severity", "?"))
                            .append(": ")
                            .append(advisory.optString("summary", ""))
                            .append(" Fuente: ")
                            .append(advisory.optString("source", ""))
                            .append('\n');
                }
            }
        }
        if (matches == 0) {
            builder.append("[NO COMPROBABLE por CVE] La base local no "
                    + "trae avisos para este VID/PID/modelo; no se "
                    + "inventan CVE.\n");
        }

        builder.append("\nComprobaciones de exposicion:\n");
        if (hasAdbInterface(device)) {
            builder.append(adbAuthorized
                    ? "[AVISO medio] ADB autorizado: quien tenga esta "
                    + "clave puede usar shell en el aparato.\n"
                    : "[OK] ADB presente pero no autorizado todavia.\n");
        } else {
            builder.append("[OK] Sin interfaz ADB.\n");
        }
        if (hasFastbootInterface(device)) {
            builder.append("[AVISO alto] Fastboot expuesto: el estado "
                    + "de bloqueo solo se confirma en el propio "
                    + "aparato; no se modifica nada.\n");
        }
        for (Capability capability : capabilities(device)) {
            if (!capability.available)
                continue;
            if ("storage".equals(capability.key)
                    || "mtp".equals(capability.key)) {
                builder.append("[AVISO bajo] ").append(capability.label)
                        .append(" expuesto: archivos accesibles si el "
                                + "aparato lo permite.\n");
            }
            if ("network".equals(capability.key)) {
                builder.append("[INFO] Red CDC/RNDIS: se puede escanear "
                        + "la red que cree el aparato.\n");
            }
            if ("serial".equals(capability.key)) {
                builder.append("[INFO] Serie expuesto: terminal solo si "
                        + "el firmware responde.\n");
            }
        }
        builder.append("\nConclusion: ")
                .append(matches > 0
                        ? "vulnerable segun los avisos citados."
                        : "no vulnerable segun lo comprobado; CVE no "
                        + "comprobable sin avisos para este modelo.");
        return builder.toString();
    }
}
