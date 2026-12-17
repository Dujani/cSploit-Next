package org.csploit.android.core;

import android.content.Context;
import android.os.RemoteException;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/**
 * UserService de Shizuku (API oficial dev.rikka.shizuku, Apache-2.0).
 *
 * Corre en un proceso aparte con la identidad con la que el usuario
 * arranco Shizuku: shell (uid 2000) si fue por ADB/depuracion
 * inalambrica, root (uid 0) si fue con root. Eso da acceso real a
 * diagnosticos que la app sin privilegios no puede leer (tabla de
 * vecinos, rutas, dumpsys de wifi/conectividad), pero NO da
 * CAP_NET_RAW ni CAP_NET_ADMIN cuando el uid es shell: MITM, ARP
 * spoofing, sniffing e inyeccion de paquetes siguen exigiendo el
 * daemon root de cSploit (ver PrivilegeProvider).
 *
 * Seguridad: el diagnostico no es una shell generica: solo la lista
 * blanca cerrada de {@link #isAllowed(String[])}, comprobada aqui
 * dentro del proceso privilegiado y sin interprete de comandos.
 * {@link #execShell(String)} es aparte: la shell de la Terminal,
 * solo invocada cuando el usuario elige el shell de Shizuku en el
 * selector y teclea el comando; corre con la identidad que el
 * usuario concedio a esta app via Shizuku. La salida se acota para
 * que un comando enorme no inunde el binder.
 */
public class ShizukuShellService extends IShizukuShellService.Stub {

    /** Tope de salida devuelta por comando (bytes). */
    private static final int MAX_OUTPUT_BYTES = 64 * 1024;
    /** Tope de salida de la shell de Terminal (binder ~1 MB). */
    private static final int MAX_SHELL_OUTPUT_BYTES = 512 * 1024;

    /** Constructor por defecto (Shizuku anterior a v13). */
    public ShizukuShellService() {
    }

    /** Constructor con Context (Shizuku v13 lo prefiere; no se usa). */
    public ShizukuShellService(Context context) {
    }

    @Override
    public String exec(String[] cmd) throws RemoteException {
        if (!isAllowed(cmd))
            return null;
        Process process = null;
        try {
            process = new ProcessBuilder(cmd)
                    .redirectErrorStream(true)
                    .start();
            String output = readBounded(process.getInputStream());
            int exit = process.waitFor();
            if (exit != 0)
                output = output + "\n[exit " + exit + "]";
            return output;
        } catch (Exception e) {
            return "[error: " + e.getMessage() + "]";
        } finally {
            if (process != null)
                process.destroy();
        }
    }

    @Override
    public String execShell(String command) throws RemoteException {
        if (command == null || command.trim().isEmpty())
            return "";
        Process process = null;
        try {
            process = new ProcessBuilder("/system/bin/sh", "-c",
                    command)
                    .redirectErrorStream(true)
                    .start();
            // Sin stdin interactivo: se cierra para que un
            // comando que espere entrada no cuelgue el binder.
            try {
                process.getOutputStream().close();
            } catch (Exception ignored) {
            }
            String output = readBounded(process.getInputStream(),
                    MAX_SHELL_OUTPUT_BYTES);
            int exit = process.waitFor();
            return output + "[proceso terminado, código "
                    + exit + "]";
        } catch (Exception e) {
            return "[error: " + e.getMessage() + "]";
        } finally {
            if (process != null)
                process.destroy();
        }
    }

    @Override
    public void destroy() throws RemoteException {
        // Transaccion 16777114 de Shizuku: detener el UserService.
        java.lang.System.exit(0);
    }

    private static String readBounded(InputStream in) throws Exception {
        return readBounded(in, MAX_OUTPUT_BYTES);
    }

    private static String readBounded(InputStream in, int maxBytes)
            throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        boolean truncated = false;
        while ((read = in.read(buffer)) != -1) {
            if (out.size() + read <= maxBytes) {
                out.write(buffer, 0, read);
            } else {
                int room = maxBytes - out.size();
                if (room > 0)
                    out.write(buffer, 0, room);
                truncated = true;
                // Se sigue drenando para que el proceso no se bloquee
                // escribiendo en una tuberia llena.
            }
        }
        String text = out.toString("UTF-8");
        return truncated ? text + "\n[truncated]" : text;
    }

    /**
     * Lista blanca cerrada de comandos de diagnostico de red:
     *   id
     *   ip route|neigh|addr [show] [dev <interfaz>]
     *   dumpsys wifi|connectivity
     *   cmd wifi start-scan
     *   ping -c <1-5> -W <1-3> <host>
     * Cualquier otra cosa (incluido cualquier intento de encadenar
     * comandos) se rechaza.
     */
    public static boolean isAllowed(String[] cmd) {
        if (cmd == null || cmd.length == 0 || cmd.length > 7)
            return false;
        for (String arg : cmd)
            if (arg == null || arg.isEmpty())
                return false;

        if (cmd.length == 1)
            return cmd[0].equals("id");

        if (cmd[0].equals("ip")) {
            if (!cmd[1].equals("route") && !cmd[1].equals("neigh")
                    && !cmd[1].equals("addr"))
                return false;
            int i = 2;
            if (i < cmd.length && cmd[i].equals("show"))
                i++;
            if (i == cmd.length)
                return true;
            return i + 2 == cmd.length && cmd[i].equals("dev")
                    && isSafeName(cmd[i + 1]);
        }

        if (cmd[0].equals("dumpsys"))
            return cmd.length == 2 && (cmd[1].equals("wifi")
                    || cmd[1].equals("connectivity"));

        // Disparar un escaneo WiFi como shell: no consume la cuota
        // de escaneos de la app (el limite de Android es por uid).
        // Comando fijo y cerrado, sin argumentos del usuario.
        if (cmd[0].equals("cmd"))
            return cmd.length == 3 && cmd[1].equals("wifi")
                    && cmd[2].equals("start-scan");

        if (cmd[0].equals("ping")) {
            return cmd.length == 6
                    && cmd[1].equals("-c") && isCount(cmd[2], 5)
                    && cmd[3].equals("-W") && isCount(cmd[4], 3)
                    && isSafeHost(cmd[5]);
        }

        return false;
    }

    private static boolean isCount(String text, int max) {
        if (text.length() != 1)
            return false;
        char c = text.charAt(0);
        return c >= '1' && c <= (char) ('0' + max);
    }

    /** Nombre de interfaz: sin espacios ni metacaracteres. */
    private static boolean isSafeName(String text) {
        if (text.length() > 32 || text.startsWith("-"))
            return false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '.' && c != '_'
                    && c != '-')
                return false;
        }
        return true;
    }

    /** Hostname o IP literal: sin espacios ni metacaracteres. */
    private static boolean isSafeHost(String text) {
        if (text.length() > 253 || text.startsWith("-")
                || text.startsWith("."))
            return false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '.' && c != '_'
                    && c != '-' && c != ':')
                return false;
        }
        return true;
    }
}
