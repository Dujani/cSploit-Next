package org.csploit.android.update

import android.content.Context
import org.csploit.android.R

/** Nombre visible localizado; API Java conservada. */
object ComponentNames {
    @JvmStatic
    fun displayName(context: Context?, info: ComponentRegistry.Info?): String {
        if (info == null) return ""
        if (context == null) return info.displayName
        return when (info.id) {
            "apk" -> context.getString(R.string.ui_component_apk)
            "core" -> context.getString(R.string.ui_component_core)
            "daemon" -> context.getString(R.string.ui_component_daemon)
            "msf-gems", "msf-gems-pure" ->
                context.getString(R.string.ui_component_gems) +
                    if (info.id == "msf-gems-pure") " (pure)" else " (native)"
            "data-nmap" -> context.getString(R.string.ui_component_data_nmap)
            else -> when {
                info.kind == ComponentRegistry.Kind.HANDLER &&
                    info.id.startsWith("handler-") -> context.getString(
                    R.string.ui_component_handler,
                    toolName(context, info.id.removePrefix("handler-"))
                )
                info.kind == ComponentRegistry.Kind.DATA_SOURCE &&
                    info.id.startsWith("data-") -> context.getString(
                    R.string.ui_component_data,
                    dataSourceName(info.id.removePrefix("data-"))
                )
                else -> info.displayName
            }
        }
    }

    private fun toolName(context: Context, tool: String): String =
        if (tool == "network-radar")
            context.getString(R.string.ui_component_network_radar) else tool

    private fun dataSourceName(source: String): String =
        if (source == "ettercap") "Ettercap" else source
}
