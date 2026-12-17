package org.csploit.android.core

/**
 * Antes reportaba crashes a un servidor ACRA con credenciales fijas.
 * ACRA ya no se inicializa (sin sender HTTP), asi que esto es un no-op
 * seguro: solo deja constancia local en el log, sin red ni credenciales.
 * Se conserva la API para los llamantes existentes.
 */
open class CrashReporter {

    companion object {

        @JvmStatic
        fun notifyChildCrashed(childID: Int, signal: Int) {
            try {
                Logger.error("child #" + childID + " crashed (signal " + signal + ")")
                AppLog.error(
                    "Proceso hijo #" + childID
                        + " caído (señal " + signal + ")"
                )
            } catch (ignored: Exception) {
                // nunca debe tumbar al llamante
            }
        }

        @JvmStatic
        fun notifyNativeLibraryCrash() {
            try {
                Logger.error("JNI library crashed")
                AppLog.error("Librería JNI caída")
            } catch (ignored: Exception) {
                // nunca debe tumbar al llamante
            }
        }
    }
}
