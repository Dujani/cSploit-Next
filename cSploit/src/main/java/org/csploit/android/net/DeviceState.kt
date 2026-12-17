package org.csploit.android.net

import android.content.SharedPreferences
import android.os.SystemClock
import org.csploit.android.core.ActivityLog
import org.csploit.android.core.System
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Estado honesto de dispositivos compartido por Dispositivos, Red y
 * Herramientas: conteo de dispositivos reales, alias persistente por
 * MAC (o por host en remotos), escaneo de puertos completado y última
 * vez visto. Nada aquí inventa datos: todo sale del objetivo, de la
 * red actual o de preferencias escritas por acciones reales del
 * usuario/escáner.
 */
class DeviceState private constructor() {

    companion object {
        private const val ALIAS_PREFIX = "UI_ALIAS_"
        private const val PORTSCAN_DONE_PREFIX = "UI_PORTSCAN_DONE_"

        /** Última vez visto (elapsedRealtime) por clave de objetivo. */
        private val LAST_SEEN: Map<String, Long> =
            ConcurrentHashMap<String, Long>()

        /**
         * Clave estable de un objetivo: MAC en endpoints con hardware,
         * host en remotos, IP como último recurso. null si no hay nada
         * estable (p. ej. la red).
         */
        @JvmStatic
        fun keyOf(target: Target?): String? {
            if (target == null)
                return null
            if (target.getType() == Target.Type.ENDPOINT &&
                target.getEndpoint() != null
            ) {
                val mac = target.getEndpoint()!!.getHardwareAsString()
                if (mac.isNotEmpty())
                    return mac.uppercase(Locale.US)
                val address: InetAddress? = target.getAddress()
                return address?.hostAddress
            }
            if (target.getType() == Target.Type.REMOTE) {
                val host = target.getHostname()
                if (host != null && host.isNotEmpty())
                    return host.lowercase(Locale.US)
                val address: InetAddress? = target.getAddress()
                return address?.hostAddress
            }
            return null
        }

        /** true si es la puerta de enlace actual. */
        @JvmStatic
        fun isGateway(target: Target?): Boolean {
            return target != null && target.isRouter()
        }

        /** true si es este teléfono (dirección local actual). */
        @JvmStatic
        fun isThisDevice(target: Target?): Boolean {
            if (target == null || target.getType() != Target.Type.ENDPOINT ||
                target.getAddress() == null
            )
                return false
            return try {
                val network: Network? = System.getNetwork()
                network != null && network.getLocalAddress() != null &&
                        target.getAddress() == network.getLocalAddress()
            } catch (e: Exception) {
                false
            }
        }

        /**
         * Dispositivo real de la red local a efectos de conteo: endpoint
         * conectado que no es la red, ni la puerta de enlace, ni este
         * teléfono, ni un objetivo perdido/desconectado. Los remotos no
         * cuentan como dispositivos de la red local.
         */
        @JvmStatic
        fun isRealDevice(target: Target?): Boolean {
            return target != null &&
                    target.getType() == Target.Type.ENDPOINT &&
                    target.isConnected() &&
                    !isGateway(target) &&
                    !isThisDevice(target)
        }

        /** Conteo de dispositivos reales (ver isRealDevice). */
        @JvmStatic
        fun countRealDevices(targets: List<Target>?): Int {
            var count = 0
            if (targets != null)
                for (target in targets)
                    if (isRealDevice(target))
                        count++
            return count
        }

        // ------------------------------------------------------------------
        // Alias persistente (fuera de sesión, por MAC/host)
        // ------------------------------------------------------------------

        private fun settings(): SharedPreferences? {
            return try {
                System.getSettings()
            } catch (e: Exception) {
                null
            }
        }

        /** Alias guardado por el usuario para este objetivo, o null. */
        @JvmStatic
        fun persistentAlias(target: Target?): String? {
            val key = keyOf(target)
            val prefs = settings()
            if (key == null || prefs == null)
                return null
            val alias = prefs.getString(ALIAS_PREFIX + key, null)
            return if (alias == null || alias.trim().isEmpty()) null else alias.trim()
        }

        /**
         * Aplica el alias persistente si el objetivo no trae ya uno de
         * sesión. El alias de sesión (guardado en el fichero de sesión)
         * manda: no se pisa.
         */
        @JvmStatic
        fun applyPersistentAlias(target: Target?) {
            if (target == null || target.hasAlias())
                return
            val alias = persistentAlias(target)
            if (alias != null)
                target.setAlias(alias)
        }

        /**
         * Guarda (o borra, si queda vacío) el alias del usuario para que
         * sobreviva a sesiones y reinicios. La red no tiene clave estable
         * y su alias sigue siendo solo de sesión.
         */
        @JvmStatic
        fun savePersistentAlias(target: Target?, alias: String?) {
            val key = keyOf(target)
            val prefs = settings()
            if (key == null || prefs == null)
                return
            val editor = prefs.edit()
            if (alias == null || alias.trim().isEmpty())
                editor.remove(ALIAS_PREFIX + key)
            else
                editor.putString(ALIAS_PREFIX + key, alias.trim())
            editor.apply()
        }

        // ------------------------------------------------------------------
        // Escaneo de puertos completado («0 puertos» frente a «sin escanear»)
        // ------------------------------------------------------------------

        /** Marca que un escaneo de puertos de este objetivo terminó bien. */
        @JvmStatic
        fun markPortScanCompleted(target: Target?) {
            if (target == null)
                return
            target.setPortScanCompleted(true)
            val key = keyOf(target)
            val prefs = settings()
            if (key != null && prefs != null)
                prefs.edit()
                    .putLong(
                        PORTSCAN_DONE_PREFIX + key,
                        java.lang.System.currentTimeMillis()
                    )
                    .apply()
            ActivityLog.record(
                ActivityLog.Type.SCAN, key,
                target.getOpenPorts().size
            )
            System.notifyTargetListChanged(target)
        }

        /** Cuando termino el ultimo escaneo de puertos guardado, o 0. */
        @JvmStatic
        fun lastPortScanTimestamp(target: Target?): Long {
            val key = keyOf(target)
            val prefs = settings()
            if (key == null || prefs == null)
                return 0L
            return prefs.getLong(PORTSCAN_DONE_PREFIX + key, 0L)
        }

        /**
         * true solo si consta un escaneo de puertos completado (en esta
         * sesión o guardado) o si ya hay puertos abiertos detectados, lo
         * que implica que hubo escaneo. En caso contrario el estado
         * honesto es «sin escanear», no «0 puertos».
         */
        @JvmStatic
        fun hasCompletedPortScan(target: Target?): Boolean {
            if (target == null)
                return false
            if (target.isPortScanCompleted() || target.hasOpenPorts())
                return true
            val key = keyOf(target)
            val prefs = settings()
            return key != null && prefs != null &&
                    prefs.getLong(PORTSCAN_DONE_PREFIX + key, 0L) > 0L
        }

        // ------------------------------------------------------------------
        // Última vez visto (refresco de «En línea»)
        // ------------------------------------------------------------------

        /** Registra que el radar acaba de ver este objetivo. */
        @JvmStatic
        fun markSeen(target: Target?) {
            val key = keyOf(target)
            if (key != null)
                (LAST_SEEN as MutableMap<String, Long>)[key] =
                    SystemClock.elapsedRealtime()
        }

        /** elapsedRealtime de la última vez visto, o 0 si no consta. */
        @JvmStatic
        fun lastSeenElapsed(target: Target?): Long {
            val key = keyOf(target) ?: return 0L
            val seen: Long? = LAST_SEEN[key]
            return seen ?: 0L
        }
    }
}
