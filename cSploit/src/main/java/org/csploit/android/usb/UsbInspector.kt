package org.csploit.android.usb

import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.ArrayList
import java.util.Locale

/**
 * USB universal: identifica cualquier aparato conectado por USB
 * (Android o no), declara solo lo compatible con las clases que
 * expone y cruza identidad/modelo/version con la base local de
 * avisos/CVE. Sin inventar CVE: si la base no trae avisos para el
 * modelo, el informe lo dice y separa vulnerable / no vulnerable
 * segun lo comprobado / no comprobable, con evidencia.
 */
class UsbInspector private constructor() {

    class Capability internal constructor(
        @JvmField val key: String,
        @JvmField val label: String,
        @JvmField val available: Boolean,
        @JvmField val evidence: String
    )

    companion object {
        @JvmStatic
        fun devices(context: Context): MutableList<UsbDevice> {
            val result = ArrayList<UsbDevice>()
            val manager = context
                .getSystemService(Context.USB_SERVICE) as UsbManager?
            if (manager != null)
                result.addAll(manager.getDeviceList().values)
            return result
        }

        @JvmStatic
        fun className(usbClass: Int): String {
            return when (usbClass) {
                UsbConstants.USB_CLASS_AUDIO -> "Audio"
                UsbConstants.USB_CLASS_COMM -> "Comunicaciones CDC"
                UsbConstants.USB_CLASS_CDC_DATA -> "CDC datos (red/serie)"
                UsbConstants.USB_CLASS_HID -> "HID"
                UsbConstants.USB_CLASS_MASS_STORAGE -> "Almacenamiento masivo"
                UsbConstants.USB_CLASS_STILL_IMAGE -> "PTP/MTP imagen"
                UsbConstants.USB_CLASS_PRINTER -> "Impresora"
                UsbConstants.USB_CLASS_HUB -> "Hub"
                UsbConstants.USB_CLASS_VENDOR_SPEC -> "Especifico del fabricante"
                else -> "Clase " + usbClass
            }
        }

        @JvmStatic
        fun hasAdbInterface(device: UsbDevice): Boolean {
            for (i in 0 until device.getInterfaceCount()) {
                val iface = device.getInterface(i)
                if (iface.getInterfaceClass() == 255 &&
                    iface.getInterfaceSubclass() == 66 &&
                    iface.getInterfaceProtocol() == 1
                )
                    return true
            }
            return false
        }

        @JvmStatic
        fun hasFastbootInterface(device: UsbDevice): Boolean {
            for (i in 0 until device.getInterfaceCount()) {
                val iface = device.getInterface(i)
                if (iface.getInterfaceClass() == 255 &&
                    iface.getInterfaceSubclass() == 66 &&
                    iface.getInterfaceProtocol() == 3
                )
                    return true
            }
            return false
        }

        @JvmStatic
        fun capabilities(device: UsbDevice): MutableList<Capability> {
            var massStorage = false
            var ptp = false
            var cdcNetwork = false
            var serial = false
            var mtp = false
            for (i in 0 until device.getInterfaceCount()) {
                val iface = device.getInterface(i)
                val cls = iface.getInterfaceClass()
                val sub = iface.getInterfaceSubclass()
                val proto = iface.getInterfaceProtocol()
                if (cls == UsbConstants.USB_CLASS_MASS_STORAGE)
                    massStorage = true
                if (cls == UsbConstants.USB_CLASS_STILL_IMAGE || cls == 6)
                    ptp = true
                if (cls == UsbConstants.USB_CLASS_COMM &&
                    (sub == 6 || sub == 7)
                )
                    cdcNetwork = true
                if (cls == UsbConstants.USB_CLASS_CDC_DATA)
                    serial = true
                // MTP suele anunciarse como PTP (clase 6) o vendor 255/66/0.
                if (cls == 255 && sub == 66 && proto == 0)
                    mtp = true
                if (cls == 255 && sub == 0 && proto == 0)
                    serial = true
            }
            val result = ArrayList<Capability>()
            result.add(
                Capability(
                    "adb", "ADB (Android autorizado)",
                    hasAdbInterface(device),
                    if (hasAdbInterface(device))
                        "Interfaz 255/66/1 presente; requiere tu autorizacion en el aparato"
                    else "Sin interfaz ADB"
                )
            )
            result.add(
                Capability(
                    "fastboot",
                    "Fastboot/actualizacion (solo informacion)",
                    hasFastbootInterface(device),
                    if (hasFastbootInterface(device))
                        "Interfaz 255/66/3 presente; no se modifica el aparato"
                    else "Sin interfaz fastboot"
                )
            )
            result.add(
                Capability(
                    "mtp", "MTP archivos", mtp || ptp,
                    if (mtp) "Interfaz MTP 255/66/0"
                    else if (ptp) "Clase imagen; puede exponer MTP/PTP"
                    else "Sin interfaz MTP/PTP"
                )
            )
            result.add(
                Capability(
                    "ptp", "PTP fotos", ptp,
                    if (ptp) "Clase imagen presente" else "Sin clase imagen"
                )
            )
            result.add(
                Capability(
                    "storage",
                    "Almacenamiento masivo", massStorage,
                    if (massStorage) "Clase almacenamiento presente; Android lo monta si el formato es compatible"
                    else "Sin almacenamiento masivo"
                )
            )
            result.add(
                Capability(
                    "network", "Red CDC/RNDIS", cdcNetwork,
                    if (cdcNetwork) "Interfaz CDC de red; al activarse aparece como interfaz de red y se puede escanear"
                    else "Sin interfaz CDC de red"
                )
            )
            result.add(
                Capability(
                    "serial", "Serie terminal", serial,
                    if (serial) "Interfaz CDC datos/vendor serie presente"
                    else "Sin interfaz serie"
                )
            )
            return result
        }

        @JvmStatic
        fun describe(device: UsbDevice): String {
            val builder = StringBuilder()
            builder.append("Fabricante: ").append(
                safe(
                    if (Build.VERSION.SDK_INT >= 21)
                        device.getManufacturerName() else null
                )
            )
                .append('\n')
            builder.append("Producto: ").append(
                safe(
                    if (Build.VERSION.SDK_INT >= 21)
                        device.getProductName() else null
                )
            ).append('\n')
            builder.append(
                String.format(
                    Locale.ROOT,
                    "VID:PID %04x:%04x\n", device.getVendorId(),
                    device.getProductId()
                )
            )
            builder.append("Nombre USB: ").append(device.getDeviceName())
                .append('\n')
            builder.append("Clase dispositivo: ")
                .append(className(device.getDeviceClass()))
                .append(" (").append(device.getDeviceClass()).append('/')
                .append(device.getDeviceSubclass()).append('/')
                .append(device.getDeviceProtocol()).append(")\n")
            if (Build.VERSION.SDK_INT >= 23) {
                builder.append("Version USB: ").append(device.getVersion())
                    .append('\n')
            }
            builder.append("Interfaces:\n")
            for (i in 0 until device.getInterfaceCount()) {
                val iface = device.getInterface(i)
                builder.append("- ").append(i).append(": ")
                    .append(className(iface.getInterfaceClass()))
                    .append(" (").append(iface.getInterfaceClass())
                    .append('/').append(iface.getInterfaceSubclass())
                    .append('/').append(iface.getInterfaceProtocol())
                    .append(") endpoints ")
                    .append(iface.getEndpointCount()).append('\n')
                for (e in 0 until iface.getEndpointCount()) {
                    val endpoint = iface.getEndpoint(e)
                    builder.append("    ep ").append(e).append(": ")
                        .append(
                            if (endpoint.getDirection() ==
                                UsbConstants.USB_DIR_IN
                            ) "IN" else "OUT"
                        )
                        .append(" tipo ").append(endpoint.getType())
                        .append(" max ").append(endpoint.getMaxPacketSize())
                        .append('\n')
                }
            }
            builder.append("Compatibilidad real:\n")
            for (capability in capabilities(device)) {
                builder.append(if (capability.available) "[SI] " else "[NO] ")
                    .append(capability.label).append(" - ")
                    .append(capability.evidence).append('\n')
            }
            return builder.toString().trim()
        }

        private fun safe(value: String?): String {
            return if (value == null || value.isEmpty()) "no expuesto" else value
        }

        /** Base local de avisos: importada por el usuario o la de assets. */
        @JvmStatic
        @Throws(Exception::class)
        fun loadAdvisoryDb(context: Context): JSONObject {
            val imported = File(
                context.getFilesDir(),
                "usb-vuln-db.json"
            )
            val `in`: InputStream = if (imported.isFile())
                FileInputStream(imported)
            else context.getAssets().open("usb_vuln_db.json")
            try {
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var read: Int
                while (`in`.read(buffer).also { read = it } != -1)
                    out.write(buffer, 0, read)
                return JSONObject(
                    String(
                        out.toByteArray(),
                        StandardCharsets.UTF_8
                    )
                )
            } finally {
                `in`.close()
            }
        }

        /**
         * Informe de vulnerabilidades sin explotar: cruza la base local
         * y anade comprobaciones de exposicion segun la conexion.
         */
        @JvmStatic
        @Throws(Exception::class)
        fun vulnerabilityReport(
            context: Context,
            device: UsbDevice,
            adbAuthorized: Boolean
        ): String {
            val db = loadAdvisoryDb(context)
            val builder = StringBuilder()
            builder.append("Base local de avisos: ")
                .append(db.optString("source", "sin fuente"))
                .append(" - fecha ").append(db.optString("date", "?"))
                .append(" - avisos ").append(
                    if (db.optJSONArray("advisories") == null) 0
                    else db.optJSONArray("advisories").length()
                )
                .append(
                    "\nActualizacion: importa un JSON de avisos " +
                            "validado en esta pantalla; sin firma no se " +
                            "descarga nada automaticamente.\n\n"
                )

            val product = safe(
                if (Build.VERSION.SDK_INT >= 21)
                    device.getProductName() else null
            ).lowercase(Locale.ROOT)
            val manufacturer = safe(
                if (Build.VERSION.SDK_INT >= 21)
                    device.getManufacturerName() else null
            )
                .lowercase(Locale.ROOT)
            var matches = 0
            val advisories = db.optJSONArray("advisories")
            if (advisories != null) {
                for (i in 0 until advisories.length()) {
                    val advisory = advisories.optJSONObject(i) ?: continue
                    val vidMatches = !advisory.has("vid") ||
                            advisory.optInt("vid", -1) ==
                            device.getVendorId()
                    val pidMatches = !advisory.has("pid") ||
                            advisory.optInt("pid", -1) ==
                            device.getProductId()
                    val needle = advisory.optString("productContains", "")
                        .lowercase(Locale.ROOT)
                    val productMatches = needle.isEmpty() ||
                            product.contains(needle) ||
                            manufacturer.contains(needle)
                    if (vidMatches && pidMatches && productMatches) {
                        matches++
                        builder.append("[VULNERABLE segun aviso] ")
                            .append(advisory.optString("cve", "sin CVE"))
                            .append(" gravedad ")
                            .append(advisory.optString("severity", "?"))
                            .append(": ")
                            .append(advisory.optString("summary", ""))
                            .append(" Fuente: ")
                            .append(advisory.optString("source", ""))
                            .append('\n')
                    }
                }
            }
            if (matches == 0) {
                builder.append(
                    "[NO COMPROBABLE por CVE] La base local no " +
                            "trae avisos para este VID/PID/modelo; no se " +
                            "inventan CVE.\n"
                )
            }

            builder.append("\nComprobaciones de exposicion:\n")
            if (hasAdbInterface(device)) {
                builder.append(
                    if (adbAuthorized)
                        "[AVISO medio] ADB autorizado: quien tenga esta " +
                                "clave puede usar shell en el aparato.\n"
                    else "[OK] ADB presente pero no autorizado todavia.\n"
                )
            } else {
                builder.append("[OK] Sin interfaz ADB.\n")
            }
            if (hasFastbootInterface(device)) {
                builder.append(
                    "[AVISO alto] Fastboot expuesto: el estado " +
                            "de bloqueo solo se confirma en el propio " +
                            "aparato; no se modifica nada.\n"
                )
            }
            for (capability in capabilities(device)) {
                if (!capability.available)
                    continue
                if ("storage" == capability.key ||
                    "mtp" == capability.key
                ) {
                    builder.append("[AVISO bajo] ").append(capability.label)
                        .append(
                            " expuesto: archivos accesibles si el " +
                                    "aparato lo permite.\n"
                        )
                }
                if ("network" == capability.key) {
                    builder.append(
                        "[INFO] Red CDC/RNDIS: se puede escanear " +
                                "la red que cree el aparato.\n"
                    )
                }
                if ("serial" == capability.key) {
                    builder.append(
                        "[INFO] Serie expuesto: terminal solo si " +
                                "el firmware responde.\n"
                    )
                }
            }
            builder.append("\nConclusion: ")
                .append(
                    if (matches > 0)
                        "vulnerable segun los avisos citados."
                    else "no vulnerable segun lo comprobado; CVE no " +
                            "comprobable sin avisos para este modelo."
                )
            return builder.toString()
        }
    }
}
