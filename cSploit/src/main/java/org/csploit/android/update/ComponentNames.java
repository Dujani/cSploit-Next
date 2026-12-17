package org.csploit.android.update;

import android.content.Context;

import org.csploit.android.R;

/**
 * Nombre visible y localizado de un componente del registro.
 *
 * <p>El {@code id} y las claves del manifiesto no cambian nunca:
 * aquí solo se traduce el texto que ve el usuario (tarjetas de
 * Actualizaciones, diálogos y resúmenes compatible/no compatible).
 * Los nombres propios (Nmap, Ruby, librerías) se muestran tal cual
 * desde {@link ComponentRegistry.Info#displayName}; los nombres
 * genéricos (aplicación, núcleo, adaptadores, datos) salen de
 * recursos de cadenas, en español en {@code values-es} e inglés en
 * {@code values} y el resto de locales sin traducción real.</p>
 */
public final class ComponentNames {

  private ComponentNames() {
  }

  public static String displayName(Context context,
                                   ComponentRegistry.Info info) {
    if (info == null)
      return "";
    if (context == null)
      return info.displayName;
    String id = info.id;
    if ("apk".equals(id))
      return context.getString(R.string.ui_component_apk);
    if ("core".equals(id))
      return context.getString(R.string.ui_component_core);
    if ("daemon".equals(id))
      return context.getString(R.string.ui_component_daemon);
    if ("gems".equals(id) || "msf-gems".equals(id)
            || "msf-gems-pure".equals(id))
      return context.getString(R.string.ui_component_gems)
              + ("msf-gems-pure".equals(id) ? " (pure)"
                      : "msf-gems".equals(id) ? " (native)" : "");
    if ("network-radar".equals(id))
      return context.getString(R.string.ui_component_network_radar);
    if ("data-nmap".equals(id))
      return context.getString(R.string.ui_component_data_nmap);
    if ("data-wifi-keygens".equals(id))
      return context.getString(R.string.ui_component_wifi_keygens);
    if (info.kind == ComponentRegistry.Kind.HANDLER
            && id.startsWith("handler-"))
      return context.getString(R.string.ui_component_handler,
              toolName(context, id.substring("handler-".length())));
    if (info.kind == ComponentRegistry.Kind.DATA_SOURCE
            && id.startsWith("data-"))
      return context.getString(R.string.ui_component_data,
              dataSourceName(id.substring("data-".length())));
    return info.displayName;
  }

  /** Nombre propio de la herramienta de un adaptador. */
  private static String toolName(Context context, String tool) {
    if ("network-radar".equals(tool))
      return context.getString(R.string.ui_component_network_radar);
    // Nombre del comando, tal cual: nmap, hydra, ettercap, etc.
    return tool;
  }

  /** Nombre propio de una fuente de datos descargable. */
  private static String dataSourceName(String source) {
    if ("exploitdb".equals(source))
      return "Exploit-DB";
    if ("cve".equals(source))
      return "CVE";
    if ("rapid7".equals(source))
      return "Rapid7";
    if ("routerpwn".equals(source))
      return "RouterPwn";
    if ("ettercap".equals(source))
      return "Ettercap";
    return source;
  }
}
