package org.csploit.android.ai

import android.content.Context
import android.hardware.usb.UsbManager
import android.net.wifi.WifiManager
import org.csploit.android.adb.AdbWirelessManager
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.PrivilegeProvider
import org.csploit.android.core.System
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.ArrayList

/**
 * Registro de funciones reales que la IA puede llamar. Consultas
 * sin efecto, acciones con permiso segun AiPolicy y acciones
 * intrusivas siempre con confirmacion expresa en el momento.
 */
class AiTools private constructor() {

    companion object {
        @JvmField
        val TOOL_NAMES: Array<String> = arrayOf(
            "query_devices", "query_networks", "privilege_status",
            "usb_info", "adb_status", "vulnerabilities",
            "network_scan_start", "port_scan", "fingerprint",
            "discover_services", "export_report",
            "open_module", "adb_shell"
        )

        @JvmStatic
        fun isKnownTool(tool: String?): Boolean {
            if (tool == null)
                return false
            for (name in TOOL_NAMES) {
                if (name == tool)
                    return true
            }
            return false
        }

        /** Definiciones en formato OpenAI (tools). */
        @JvmStatic
        @Throws(Exception::class)
        fun openAiDefinitions(): JSONArray {
            val tools = JSONArray()
            tools.put(
                definition(
                    "query_devices",
                    "Lista dispositivos detectados en la red local con IP, nombre, estado y puertos conocidos.",
                    JSONObject()
                )
            )
            tools.put(
                definition(
                    "query_networks",
                    "Lista redes WiFi cercanas detectadas con SSID, banda y senal.",
                    JSONObject()
                )
            )
            tools.put(
                definition(
                    "privilege_status",
                    "Estado real de Root, Shizuku y nivel en uso.",
                    JSONObject()
                )
            )
            tools.put(
                definition(
                    "usb_info",
                    "Dispositivos USB conectados: fabricante, producto, VID/PID y clase.",
                    JSONObject()
                )
            )
            tools.put(
                definition(
                    "adb_status",
                    "Estado de la conexion ADB inalambrica autorizada.",
                    JSONObject()
                )
            )
            tools.put(
                definition(
                    "vulnerabilities",
                    "Vulnerabilidades/hallazgos ya conocidos del objetivo actual. No busca exploits nuevos.",
                    JSONObject()
                )
            )
            tools.put(
                definition(
                    "network_scan_start",
                    "Inicia el escaneo de la red local con el radar existente.",
                    JSONObject()
                )
            )
            val portProps = JSONObject()
            portProps.put("host", stringProp("IP o nombre del objetivo"))
            portProps.put("ports", stringProp("Puertos TCP separados por comas, maximo 100"))
            tools.put(
                definition(
                    "port_scan",
                    "Escaneo TCP connect de puertos concretos de un objetivo.",
                    portProps, "host"
                )
            )
            val hostProps = JSONObject()
            hostProps.put("host", stringProp("IP o nombre del objetivo"))
            tools.put(
                definition(
                    "fingerprint",
                    "Identifica servicios y banners comunes del objetivo y datos ya detectados.",
                    hostProps, "host"
                )
            )
            tools.put(
                definition(
                    "discover_services",
                    "Descubre servicios SMB/HTTP/FTP/DNS y otros comunes del objetivo.",
                    hostProps, "host"
                )
            )
            tools.put(
                definition(
                    "export_report",
                    "Exporta un informe real de dispositivos y objetivo actual a un archivo interno.",
                    JSONObject()
                )
            )
            val moduleProps = JSONObject()
            moduleProps.put("module", stringProp("Modulo a abrir: mitm, port_scanner, inspector, exploit_finder, sessions"))
            tools.put(
                definition(
                    "open_module",
                    "Abre un modulo de la app. Accion intrusiva: siempre requiere confirmacion expresa.",
                    moduleProps, "module"
                )
            )
            val shellProps = JSONObject()
            shellProps.put("command", stringProp("Comando shell en el aparato ADB autorizado"))
            tools.put(
                definition(
                    "adb_shell",
                    "Ejecuta shell en el aparato ADB ya autorizado. Siempre requiere confirmacion expresa.",
                    shellProps, "command"
                )
            )
            return tools
        }

        @Throws(Exception::class)
        private fun stringProp(description: String): JSONObject {
            val prop = JSONObject()
            prop.put("type", "string")
            prop.put("description", description)
            return prop
        }

        @Throws(Exception::class)
        private fun definition(
            name: String, description: String,
            properties: JSONObject,
            vararg required: String
        ): JSONObject {
            val parameters = JSONObject()
            parameters.put("type", "object")
            parameters.put("properties", properties)
            val req = JSONArray()
            for (item in required)
                req.put(item)
            parameters.put("required", req)
            val function = JSONObject()
            function.put("name", name)
            function.put("description", description)
            function.put("parameters", parameters)
            val tool = JSONObject()
            tool.put("type", "function")
            tool.put("function", function)
            return tool
        }

        /** Ejecuta una herramienta ya autorizada por AiPolicy/UI. */
        @JvmStatic
        @Throws(Exception::class)
        fun execute(
            context: Context, tool: String?,
            args: JSONObject?, providerLabel: String?
        ): String {
            val effectiveArgs = args ?: JSONObject()
            val result: String
            if ("query_devices" == tool) {
                result = queryDevices()
            } else if ("query_networks" == tool) {
                result = queryNetworks(context)
            } else if ("privilege_status" == tool) {
                result = "Root activo: " + PrivilegeProvider.isRootActive() +
                        " (" + PrivilegeProvider.getRootState() + ")\n" +
                        "Shizuku activo: " + PrivilegeProvider.isShizukuActive() +
                        " (" + PrivilegeProvider.getShizukuState() + ")\n" +
                        "Nivel en uso: " + PrivilegeProvider.getLevel()
            } else if ("usb_info" == tool) {
                result = usbInfo(context)
            } else if ("adb_status" == tool) {
                val manager = AdbWirelessManager.getInstance(context)
                result = if (manager.isDeviceConnected())
                    "ADB inalambrico conectado a " + manager.connectedHost() +
                            ":" + manager.connectedPort()
                else "ADB inalambrico no conectado."
            } else if ("vulnerabilities" == tool) {
                result = vulnerabilities()
            } else if ("network_scan_start" == tool) {
                result = networkScanStart()
            } else if ("port_scan" == tool) {
                result = portScan(
                    effectiveArgs.optString("host", ""),
                    effectiveArgs.optString("ports", "21,22,23,53,80,443,445,8080")
                )
            } else if ("fingerprint" == tool) {
                result = fingerprint(effectiveArgs.optString("host", ""))
            } else if ("discover_services" == tool) {
                result = portScan(
                    effectiveArgs.optString("host", ""),
                    "21,53,80,139,443,445,8080"
                )
            } else if ("export_report" == tool) {
                result = exportReport(context)
            } else if ("open_module" == tool) {
                result = "Modulo solicitado: " + effectiveArgs.optString("module", "") +
                        ". Abrelo desde Herramientas para configurarlo; " +
                        "la IA no lo arranca sin tu configuracion."
            } else if ("adb_shell" == tool) {
                val command = effectiveArgs.optString("command", "").trim()
                if (command.isEmpty())
                    throw IllegalArgumentException("Comando vacio")
                val manager = AdbWirelessManager.getInstance(context)
                if (!manager.isDeviceConnected())
                    throw IllegalStateException(
                        "No hay aparato ADB autorizado conectado."
                    )
                result = manager.shell(command)
            } else {
                throw IllegalArgumentException("Herramienta desconocida: " + tool)
            }
            ActivityLog.record(ActivityLog.Type.MODULE, null, 0)
            return result
        }

        private fun queryDevices(): String {
            val builder = StringBuilder()
            try {
                val network = System.getNetwork()
                if (network != null) {
                    builder.append("Red: ")
                        .append(network.getNetworkRepresentation())
                        .append('\n')
                }
                val targets = System.getTargets()
                if (targets == null || targets.isEmpty())
                    return builder.append("Sin dispositivos detectados todavia.")
                        .toString()
                for (target in targets) {
                    builder.append("- ").append(target.toString())
                        .append(" | ").append(target.getDisplayAddress())
                        .append(" | ").append(
                            if (target.isConnected())
                                "en linea" else "sin conexion"
                        )
                    if (target.getDeviceType() != null)
                        builder.append(" | tipo ").append(target.getDeviceType())
                    if (target.getDeviceOS() != null)
                        builder.append(" | sistema ").append(target.getDeviceOS())
                    if (target.hasOpenPorts())
                        builder.append(" | puertos ").append(target.getOpenPorts())
                    builder.append('\n')
                }
            } catch (e: Exception) {
                return "No se pudieron leer los dispositivos: " + e.message
            }
            return builder.toString().trim()
        }

        private fun queryNetworks(context: Context): String {
            try {
                val wifi = context.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE) as WifiManager?
                if (wifi == null)
                    return "WiFi no disponible en este dispositivo."
                val results = wifi.getScanResults()
                if (results == null || results.isEmpty())
                    return "Sin redes WiFi detectadas (puede faltar permiso de ubicacion o un escaneo reciente)."
                val builder = StringBuilder()
                for (result in results) {
                    builder.append("- ").append(result.SSID)
                        .append(" | ").append(result.frequency).append(" MHz")
                        .append(" | ").append(result.level).append(" dBm")
                        .append(" | ").append(result.capabilities)
                        .append('\n')
                }
                return builder.toString().trim()
            } catch (e: SecurityException) {
                return "Sin permiso para leer redes WiFi: concede ubicacion/dispositivos cercanos."
            }
        }

        private fun usbInfo(context: Context): String {
            val manager = context
                .getSystemService(Context.USB_SERVICE) as UsbManager?
            if (manager == null || manager.getDeviceList().isEmpty())
                return "Sin dispositivos USB conectados."
            val builder = StringBuilder()
            for (device in manager.getDeviceList().values) {
                builder.append("- ").append(device.getDeviceName())
                    .append(" | VID ").append(device.getVendorId())
                    .append(" PID ").append(device.getProductId())
                    .append(" | clase ").append(device.getDeviceClass())
                if (device.getManufacturerName() != null)
                    builder.append(" | ").append(device.getManufacturerName())
                if (device.getProductName() != null)
                    builder.append(" ").append(device.getProductName())
                builder.append('\n')
            }
            return builder.toString().trim()
        }

        private fun vulnerabilities(): String {
            try {
                val target = System.getCurrentTarget()
                    ?: return "Sin objetivo actual seleccionado."
                if (!target.hasExploits())
                    return "Sin hallazgos conocidos para " + target +
                            ". Ejecuta Vulnerabilidades en Herramientas para buscar."
                return "Hallazgos conocidos para " + target + ": " +
                        target.getExploits()
            } catch (e: Exception) {
                return "No se pudieron leer los hallazgos: " + e.message
            }
        }

        private fun networkScanStart(): String {
            try {
                val radar =
                    org.csploit.android.services.Services.getNetworkRadar()
                val generation = radar.beginUserScan()
                val started = radar.startUserScan(generation)
                return if (started)
                    "Escaneo de red iniciado con el radar. Los dispositivos apareceran en Dispositivos."
                else "El radar no pudo arrancar. Revisa el core/daemon y permisos."
            } catch (e: Exception) {
                return "No se pudo iniciar el escaneo: " + e.message
            }
        }

        @Throws(Exception::class)
        private fun portScan(host: String?, portsCsv: String): String {
            if (host == null || host.trim().isEmpty())
                throw IllegalArgumentException("Falta el objetivo")
            val ports = ArrayList<Int>()
            for (part in portsCsv.split(",")) {
                try {
                    val port = Integer.parseInt(part.trim())
                    if (port > 0 && port < 65536 && ports.size < 100)
                        ports.add(port)
                } catch (ignored: Exception) {
                }
            }
            if (ports.isEmpty())
                throw IllegalArgumentException("Sin puertos validos")
            val builder = StringBuilder()
            builder.append("Escaneo TCP de ").append(host.trim()).append(":\n")
            for (port in ports) {
                val banner = probe(host.trim(), port)
                builder.append(port).append(
                    if (banner == null) " cerrado/filtrado"
                    else " abierto" + if (banner.isEmpty()) "" else " - " + banner
                )
                    .append('\n')
            }
            return builder.toString().trim()
        }

        @Throws(Exception::class)
        private fun fingerprint(host: String?): String {
            val builder = StringBuilder()
            try {
                val target = System.getCurrentTarget()
                if (target != null) {
                    builder.append("Objetivo actual: ").append(target)
                        .append(" | ").append(target.getDisplayAddress())
                    if (target.getDeviceType() != null)
                        builder.append(" | tipo ").append(target.getDeviceType())
                    if (target.getDeviceOS() != null)
                        builder.append(" | sistema ").append(target.getDeviceOS())
                    builder.append('\n')
                }
            } catch (ignored: Exception) {
            }
            builder.append(portScan(host, "21,22,23,25,53,80,110,139,443,445,3389,8080"))
            return builder.toString()
        }

        private fun probe(host: String, port: Int): String? {
            val socket = Socket()
            try {
                socket.connect(InetSocketAddress(host, port), 900)
                socket.setSoTimeout(700)
                try {
                    val reader = BufferedReader(
                        InputStreamReader(
                            socket.getInputStream(),
                            StandardCharsets.UTF_8
                        )
                    )
                    val line = reader.readLine()
                    return line?.trim() ?: ""
                } catch (e: Exception) {
                    return ""
                }
            } catch (e: Exception) {
                return null
            } finally {
                try {
                    socket.close()
                } catch (ignored: Exception) {
                }
            }
        }

        @Throws(Exception::class)
        private fun exportReport(context: Context): String {
            val dir = File(context.getFilesDir(), "reports")
            if (!dir.exists())
                dir.mkdirs()
            val file = File(
                dir, "informe-ia-" +
                        java.lang.System.currentTimeMillis() + ".txt"
            )
            val writer = OutputStreamWriter(
                FileOutputStream(file), StandardCharsets.UTF_8
            )
            try {
                writer.write("Informe cSploit\n\n")
                writer.write(queryDevices())
                writer.write("\n\n")
                writer.write(vulnerabilities())
                writer.write("\n")
            } finally {
                writer.close()
            }
            ActivityLog.record(ActivityLog.Type.EXPORT, null, 0)
            return "Informe exportado a " + file.getAbsolutePath()
        }
    }
}
