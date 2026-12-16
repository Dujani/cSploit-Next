// Servicio de usuario de Shizuku: corre con identidad shell (uid 2000,
// arranque por ADB/depuracion inalambrica) o root (uid 0, arranque root),
// segun como el usuario haya arrancado Shizuku. Solo acepta la lista
// blanca de comandos de diagnostico de ShizukuShellService; no es una
// shell generica.
package org.csploit.android.core;

interface IShizukuShellService {
    // Ejecuta un comando de la lista blanca y devuelve su salida
    // combinada (stdout+stderr), acotada. Null si no esta permitido.
    String exec(in String[] cmd) = 1;

    // Transaccion especial de Shizuku para detener el UserService.
    void destroy() = 16777114;
}
