// Servicio de usuario de Shizuku: corre con identidad shell (uid 2000,
// arranque por ADB/depuracion inalambrica) o root (uid 0, arranque root),
// segun como el usuario haya arrancado Shizuku. El diagnostico solo
// acepta la lista blanca de ShizukuShellService; execShell es la
// shell de la Terminal y solo se llama cuando el usuario elige
// expresamente el shell de Shizuku y teclea el comando.
package org.csploit.android.core;

interface IShizukuShellService {
    // Ejecuta un comando de la lista blanca y devuelve su salida
    // combinada (stdout+stderr), acotada. Null si no esta permitido.
    String exec(in String[] cmd) = 1;

    // Shell de la Terminal (usuario eligió Shizuku): ejecuta la
    // línea en /system/bin/sh dentro del proceso de Shizuku y
    // devuelve stdout+stderr acotado con el código de salida.
    String execShell(String command) = 2;

    // Transaccion especial de Shizuku para detener el UserService.
    void destroy() = 16777114;
}
