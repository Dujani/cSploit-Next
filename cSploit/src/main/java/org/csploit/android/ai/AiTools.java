package org.csploit.android.ai;

import android.content.Context;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiManager;

import org.csploit.android.core.ActivityLog;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.net.Target;
import org.csploit.android.adb.AdbWirelessManager;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Registro de funciones reales que la IA puede llamar. Consultas
 * sin efecto, acciones con permiso segun AiPolicy y acciones
 * intrusivas siempre con confirmacion expresa en el momento.
 */
public final class AiTools {
    public static final String[] TOOL_NAMES = {
            "query_devices", "query_networks", "privilege_status",
            "usb_info", "adb_status", "vulnerabilities",
            "network_scan_start", "port_scan", "fingerprint",
            "discover_services", "export_report",
            "open_module", "adb_shell"
    };

    private AiTools() {}

    public static boolean isKnownTool(String tool) {
        if (tool == null)
            return false;
        for (String name : TOOL_NAMES) {
            if (name.equals(tool))
                return true;
        }
        return false;
    }

    /** Definiciones en formato OpenAI (tools). */
    public static JSONArray openAiDefinitions() throws Exception {
        JSONArray tools = new JSONArray();
        tools.put(definition("query_devices",
                "Lista dispositivos detectados en la red local con IP, nombre, estado y puertos conocidos.",
                new JSONObject()));
        tools.put(definition("query_networks",
                "Lista redes WiFi cercanas detectadas con SSID, banda y senal.",
                new JSONObject()));
        tools.put(definition("privilege_status",
                "Estado real de Root, Shizuku y nivel en uso.",
                new JSONObject()));
        tools.put(definition("usb_info",
                "Dispositivos USB conectados: fabricante, producto, VID/PID y clase.",
                new JSONObject()));
        tools.put(definition("adb_status",
                "Estado de la conexion ADB inalambrica autorizada.",
                new JSONObject()));
        tools.put(definition("vulnerabilities",
                "Vulnerabilidades/hallazgos ya conocidos del objetivo actual. No busca exploits nuevos.",
                new JSONObject()));
        tools.put(definition("network_scan_start",
                "Inicia el escaneo de la red local con el radar existente.",
                new JSONObject()));
        JSONObject portProps = new JSONObject();
        portProps.put("host", stringProp("IP o nombre del objetivo"));
        portProps.put("ports", stringProp("Puertos TCP separados por comas, maximo 100"));
        tools.put(definition("port_scan",
                "Escaneo TCP connect de puertos concretos de un objetivo.",
                portProps, "host"));
        JSONObject hostProps = new JSONObject();
        hostProps.put("host", stringProp("IP o nombre del objetivo"));
        tools.put(definition("fingerprint",
                "Identifica servicios y banners comunes del objetivo y datos ya detectados.",
                hostProps, "host"));
        tools.put(definition("discover_services",
                "Descubre servicios SMB/HTTP/FTP/DNS y otros comunes del objetivo.",
                hostProps, "host"));
        tools.put(definition("export_report",
                "Exporta un informe real de dispositivos y objetivo actual a un archivo interno.",
                new JSONObject()));
        JSONObject moduleProps = new JSONObject();
        moduleProps.put("module", stringProp("Modulo a abrir: mitm, port_scanner, inspector, exploit_finder, sessions"));
        tools.put(definition("open_module",
                "Abre un modulo de la app. Accion intrusiva: siempre requiere confirmacion expresa.",
                moduleProps, "module"));
        JSONObject shellProps = new JSONObject();
        shellProps.put("command", stringProp("Comando shell en el aparato ADB autorizado"));
        tools.put(definition("adb_shell",
                "Ejecuta shell en el aparato ADB ya autorizado. Siempre requiere confirmacion expresa.",
                shellProps, "command"));
        return tools;
    }

    private static JSONObject stringProp(String description) throws Exception {
        JSONObject prop = new JSONObject();
        prop.put("type", "string");
        prop.put("description", description);
        return prop;
    }

    private static JSONObject definition(String name, String description,
                                         JSONObject properties,
                                         String... required) throws Exception {
        JSONObject parameters = new JSONObject();
        parameters.put("type", "object");
        parameters.put("properties", properties);
        JSONArray req = new JSONArray();
        for (String item : required)
            req.put(item);
        parameters.put("required", req);
        JSONObject function = new JSONObject();
        function.put("name", name);
        function.put("description", description);
        function.put("parameters", parameters);
        JSONObject tool = new JSONObject();
        tool.put("type", "function");
        tool.put("function", function);
        return tool;
    }

    /** Ejecuta una herramienta ya autorizada por AiPolicy/UI. */
    public static String execute(Context context, String tool,
                                 JSONObject args, String providerLabel)
            throws Exception {
        if (args == null)
            args = new JSONObject();
        String result;
        if ("query_devices".equals(tool)) {
            result = queryDevices();
        } else if ("query_networks".equals(tool)) {
            result = queryNetworks(context);
        } else if ("privilege_status".equals(tool)) {
            result = "Root activo: " + PrivilegeProvider.isRootActive()
                    + " (" + PrivilegeProvider.getRootState() + ")\n"
                    + "Shizuku activo: " + PrivilegeProvider.isShizukuActive()
                    + " (" + PrivilegeProvider.getShizukuState() + ")\n"
                    + "Nivel en uso: " + PrivilegeProvider.getLevel();
        } else if ("usb_info".equals(tool)) {
            result = usbInfo(context);
        } else if ("adb_status".equals(tool)) {
            AdbWirelessManager manager = AdbWirelessManager.getInstance(context);
            result = manager.isDeviceConnected()
                    ? "ADB inalambrico conectado a " + manager.connectedHost()
                    + ":" + manager.connectedPort()
                    : "ADB inalambrico no conectado.";
        } else if ("vulnerabilities".equals(tool)) {
            result = vulnerabilities();
        } else if ("network_scan_start".equals(tool)) {
            result = networkScanStart();
        } else if ("port_scan".equals(tool)) {
            result = portScan(args.optString("host", ""),
                    args.optString("ports", "21,22,23,53,80,443,445,8080"));
        } else if ("fingerprint".equals(tool)) {
            result = fingerprint(args.optString("host", ""));
        } else if ("discover_services".equals(tool)) {
            result = portScan(args.optString("host", ""),
                    "21,53,80,139,443,445,8080");
        } else if ("export_report".equals(tool)) {
            result = exportReport(context);
        } else if ("open_module".equals(tool)) {
            result = "Modulo solicitado: " + args.optString("module", "")
                    + ". Abrelo desde Herramientas para configurarlo; "
                    + "la IA no lo arranca sin tu configuracion.";
        } else if ("adb_shell".equals(tool)) {
            String command = args.optString("command", "").trim();
            if (command.isEmpty())
                throw new IllegalArgumentException("Comando vacio");
            AdbWirelessManager manager = AdbWirelessManager.getInstance(context);
            if (!manager.isDeviceConnected())
                throw new IllegalStateException(
                        "No hay aparato ADB autorizado conectado.");
            result = manager.shell(command);
        } else {
            throw new IllegalArgumentException("Herramienta desconocida: " + tool);
        }
        ActivityLog.record(ActivityLog.Type.MODULE, null, 0);
        return result;
    }

    private static String queryDevices() {
        StringBuilder builder = new StringBuilder();
        try {
            if (System.getNetwork() != null) {
                builder.append("Red: ")
                        .append(System.getNetwork().getNetworkRepresentation())
                        .append('\n');
            }
            List<Target> targets = System.getTargets();
            if (targets == null || targets.isEmpty())
                return builder.append("Sin dispositivos detectados todavia.")
                        .toString();
            for (Target target : targets) {
                builder.append("- ").append(target.toString())
                        .append(" | ").append(target.getDisplayAddress())
                        .append(" | ").append(target.isConnected()
                                ? "en linea" : "sin conexion");
                if (target.getDeviceType() != null)
                    builder.append(" | tipo ").append(target.getDeviceType());
                if (target.getDeviceOS() != null)
                    builder.append(" | sistema ").append(target.getDeviceOS());
                if (target.hasOpenPorts())
                    builder.append(" | puertos ").append(target.getOpenPorts());
                builder.append('\n');
            }
        } catch (Exception e) {
            return "No se pudieron leer los dispositivos: " + e.getMessage();
        }
        return builder.toString().trim();
    }

    private static String queryNetworks(Context context) {
        try {
            WifiManager wifi = (WifiManager) context.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wifi == null)
                return "WiFi no disponible en este dispositivo.";
            List<ScanResult> results = wifi.getScanResults();
            if (results == null || results.isEmpty())
                return "Sin redes WiFi detectadas (puede faltar permiso de ubicacion o un escaneo reciente).";
            StringBuilder builder = new StringBuilder();
            for (ScanResult result : results) {
                builder.append("- ").append(result.SSID)
                        .append(" | ").append(result.frequency).append(" MHz")
                        .append(" | ").append(result.level).append(" dBm")
                        .append(" | ").append(result.capabilities)
                        .append('\n');
            }
            return builder.toString().trim();
        } catch (SecurityException e) {
            return "Sin permiso para leer redes WiFi: concede ubicacion/dispositivos cercanos.";
        }
    }

    private static String usbInfo(Context context) {
        UsbManager manager = (UsbManager) context
                .getSystemService(Context.USB_SERVICE);
        if (manager == null || manager.getDeviceList().isEmpty())
            return "Sin dispositivos USB conectados.";
        StringBuilder builder = new StringBuilder();
        for (UsbDevice device : manager.getDeviceList().values()) {
            builder.append("- ").append(device.getDeviceName())
                    .append(" | VID ").append(device.getVendorId())
                    .append(" PID ").append(device.getProductId())
                    .append(" | clase ").append(device.getDeviceClass());
            if (device.getManufacturerName() != null)
                builder.append(" | ").append(device.getManufacturerName());
            if (device.getProductName() != null)
                builder.append(" ").append(device.getProductName());
            builder.append('\n');
        }
        return builder.toString().trim();
    }

    private static String vulnerabilities() {
        try {
            Target target = System.getCurrentTarget();
            if (target == null)
                return "Sin objetivo actual seleccionado.";
            if (!target.hasExploits())
                return "Sin hallazgos conocidos para " + target
                        + ". Ejecuta Vulnerabilidades en Herramientas para buscar.";
            return "Hallazgos conocidos para " + target + ": "
                    + target.getExploits();
        } catch (Exception e) {
            return "No se pudieron leer los hallazgos: " + e.getMessage();
        }
    }

    private static String networkScanStart() {
        try {
            org.csploit.android.services.NetworkRadar radar =
                    org.csploit.android.services.Services.getNetworkRadar();
            int generation = radar.beginUserScan();
            boolean started = radar.startUserScan(generation);
            return started
                    ? "Escaneo de red iniciado con el radar. Los dispositivos apareceran en Dispositivos."
                    : "El radar no pudo arrancar. Revisa el core/daemon y permisos.";
        } catch (Exception e) {
            return "No se pudo iniciar el escaneo: " + e.getMessage();
        }
    }

    private static String portScan(String host, String portsCsv) throws Exception {
        if (host == null || host.trim().isEmpty())
            throw new IllegalArgumentException("Falta el objetivo");
        List<Integer> ports = new ArrayList<Integer>();
        for (String part : portsCsv.split(",")) {
            try {
                int port = Integer.parseInt(part.trim());
                if (port > 0 && port < 65536 && ports.size() < 100)
                    ports.add(port);
            } catch (Exception ignored) {
            }
        }
        if (ports.isEmpty())
            throw new IllegalArgumentException("Sin puertos validos");
        StringBuilder builder = new StringBuilder();
        builder.append("Escaneo TCP de ").append(host.trim()).append(":\n");
        for (int port : ports) {
            String banner = probe(host.trim(), port);
            builder.append(port).append(banner == null ? " cerrado/filtrado"
                    : " abierto" + (banner.isEmpty() ? "" : " - " + banner))
                    .append('\n');
        }
        return builder.toString().trim();
    }

    private static String fingerprint(String host) throws Exception {
        StringBuilder builder = new StringBuilder();
        try {
            Target target = System.getCurrentTarget();
            if (target != null) {
                builder.append("Objetivo actual: ").append(target)
                        .append(" | ").append(target.getDisplayAddress());
                if (target.getDeviceType() != null)
                    builder.append(" | tipo ").append(target.getDeviceType());
                if (target.getDeviceOS() != null)
                    builder.append(" | sistema ").append(target.getDeviceOS());
                builder.append('\n');
            }
        } catch (Exception ignored) {
        }
        builder.append(portScan(host, "21,22,23,25,53,80,110,139,443,445,3389,8080"));
        return builder.toString();
    }

    private static String probe(String host, int port) {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), 900);
            socket.setSoTimeout(700);
            try {
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(),
                                StandardCharsets.UTF_8));
                String line = reader.readLine();
                return line == null ? "" : line.trim();
            } catch (Exception e) {
                return "";
            }
        } catch (Exception e) {
            return null;
        } finally {
            try { socket.close(); } catch (Exception ignored) {}
        }
    }

    private static String exportReport(Context context) throws Exception {
        File dir = new File(context.getFilesDir(), "reports");
        if (!dir.exists())
            dir.mkdirs();
        File file = new File(dir, "informe-ia-"
                + java.lang.java.lang.System.currentTimeMillis() + ".txt");
        OutputStreamWriter writer = new OutputStreamWriter(
                new FileOutputStream(file), StandardCharsets.UTF_8);
        try {
            writer.write("Informe cSploit\n\n");
            writer.write(queryDevices());
            writer.write("\n\n");
            writer.write(vulnerabilities());
            writer.write("\n");
        } finally {
            writer.close();
        }
        ActivityLog.record(ActivityLog.Type.EXPORT, null, 0);
        return "Informe exportado a " + file.getAbsolutePath();
    }
}
