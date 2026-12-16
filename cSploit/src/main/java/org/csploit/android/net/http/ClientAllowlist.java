package org.csploit.android.net.http;

import org.csploit.android.core.Logger;
import org.csploit.android.core.System;
import org.csploit.android.net.Target;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;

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
public final class ClientAllowlist {

  private ClientAllowlist() {
  }

  public static boolean isAllowed(InetAddress client) {
    if (client == null)
      return false;
    if (client.isLoopbackAddress())
      return true;

    try {
      if (System.getNetwork() != null) {
        InetAddress own = System.getNetwork().getLocalAddress();
        if (own != null && Arrays.equals(own.getAddress(), client.getAddress()))
          return true;
      }
    } catch (Exception ignored) {
      // Sin red inicializada: solo loopback/objetivos de abajo.
    }

    Target current = System.getCurrentTarget();
    if (current != null && matches(current, client))
      return true;

    List<Target> targets = System.getTargets();
    if (targets != null) {
      for (Target target : targets) {
        if (target != null && matches(target, client))
          return true;
      }
    }
    return false;
  }

  private static boolean matches(Target target, InetAddress client) {
    try {
      InetAddress address = target.getAddress();
      return address != null
              && Arrays.equals(address.getAddress(), client.getAddress());
    } catch (Exception ignored) {
      return false;
    }
  }

  /** Como {@link #isAllowed} pero registrando el rechazo (sin datos). */
  public static boolean check(String service, InetAddress client) {
    boolean allowed = isAllowed(client);
    if (!allowed) {
      Logger.warning(service + ": rejected connection from "
              + (client != null ? client.getHostAddress() : "unknown")
              + " (not target/own/loopback)");
    }
    return allowed;
  }
}
