package org.csploit.android.gui

import org.csploit.android.services.LanSweepScanner
import org.csploit.android.services.Services

/**
 * Constantes y estado real de escaneo de la barra inferior.
 * La barra en sí es Compose (ui/compose/CSploitBottomNav y
 * CfgBottomNav); aquí solo queda lo compartido.
 */
class BottomNav private constructor() {

    companion object {
        const val DEVICES: Int = 0
        const val NETWORK: Int = 1
        const val TOOLS: Int = 2
        const val SETTINGS: Int = 3

        /** true solo con escaneo real confirmado en curso. */
        @JvmStatic
        fun isScanningReal(): Boolean {
            return try {
                Services.getNetworkRadar()
                    .isUserScanConfirmed() ||
                        LanSweepScanner.isRunning()
            } catch (t: Throwable) {
                LanSweepScanner.isRunning()
            }
        }
    }
}
