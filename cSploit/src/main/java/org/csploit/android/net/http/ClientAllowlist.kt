package org.csploit.android.net.http

import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.Target
import java.net.InetAddress
import java.util.Arrays

/**
 * Fase 2: allowlist de clientes para los servidores locales del MITM
 * (proxy HTTP, redirector HTTPS y servidor HTTP).
 *
 * <p>Esos servidores escuchan en la IP LAN del teléfono para que el
 * tráfico del objetivo redirigido por ARP spoofing llegue a ellos; sin
 * filtro, cualquier equipo de la red podía usar el proxy como proxy
 * abierto o descargar el recurso servido. Ahora solo se aceptan
 * conexiones de:</p>
 *
 * <ul>
 *   <li>el objetivo actual y cualquier objetivo conocido de la lista
 *       (ENDPOINT/REMOTE con dirección resuelta),</li>
 *   <li>la IP propia del teléfono en la LAN,</li>
 *   <li>loopback.</li>
 * </ul>
 *
 * <p>El resto se cierra en el accept(), antes de leer un solo byte. Si
 * aún no hay objetivos conocidos (p. ej. el servidor se arranca antes
 * del escaneo), solo pasan la IP propia y loopback: el flujo MITM
 * normal selecciona objetivo antes de arrancar estos servidores.</p>
 */
class ClientAllowlist private constructor() {

    companion object {
        @JvmStatic
        fun isAllowed(client: InetAddress?): Boolean {
            if (client == null)
                return false
            if (client.isLoopbackAddress)
                return true

            try {
                if (System.getNetwork() != null) {
                    val own: InetAddress? = System.getNetwork()!!.getLocalAddress()
                    if (own != null && Arrays.equals(own.address, client.address))
                        return true
                }
            } catch (ignored: Exception) {
                // Sin red inicializada: solo loopback/objetivos de abajo.
            }

            val current: Target? = System.getCurrentTarget()
            if (current != null && matches(current, client))
                return true

            val targets: List<Target>? = System.getTargets()
            if (targets != null) {
                for (target in targets) {
                    if (target != null && matches(target, client))
                        return true
                }
            }
            return false
        }

        private fun matches(target: Target, client: InetAddress): Boolean {
            return try {
                val address: InetAddress? = target.getAddress()
                address != null &&
                        Arrays.equals(address.address, client.address)
            } catch (ignored: Exception) {
                false
            }
        }

        /** Como [isAllowed] pero registrando el rechazo (sin datos). */
        @JvmStatic
        fun check(service: String?, client: InetAddress?): Boolean {
            val allowed = isAllowed(client)
            if (!allowed) {
                Logger.warning(
                    service + ": rejected connection from " +
                            (client?.hostAddress ?: "unknown") +
                            " (not target/own/loopback)"
                )
            }
            return allowed
        }
    }
}
