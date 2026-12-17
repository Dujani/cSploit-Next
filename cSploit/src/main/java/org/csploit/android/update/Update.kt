package org.csploit.android.update

import android.content.Context
import android.content.Intent
import org.csploit.android.core.PrivateFiles
import java.io.File
import java.io.Serializable

/**
 * just a simple struct to handle archives metadata
 */
abstract class Update : Serializable {
    @JvmField var url: String? = null
    @JvmField var name: String? = null
    @JvmField var path: String? = null
    @JvmField var version: String? = null
    @JvmField var outputDir: String? = null
    @JvmField var executableOutputDir: String? = null

    // Fase 2: SHA-256 esperado según el manifiesto firmado
    // (lo rellena UpdateService tras verificar la firma Ed25519).
    // MD5/SHA-1 retirados: no autentican nada.
    @JvmField var sha256: String? = null
    @JvmField var manifestUrl: String? = null

    // SHA-256/tamaño según el manifiesto de release firmado
    // ya verificado por UpdateChecker (null/0 si la fuente
    // no los trae, p. ej. el camino heredado de GitHub).
    // UpdateService los exige además del manifiesto por
    // asset (<url>.manifest), también firmado.
    @JvmField var expectedSha256: String? = null
    @JvmField var expectedSize: Long = 0
    @JvmField var compression: compressionAlgorithm? = null
    @JvmField var archiver: archiveAlgorithm? = null
    @JvmField var skipRoot: Boolean = false
    @JvmField var fixShebang: Boolean = false
    @JvmField var errorOccurred: Boolean = false
    @JvmField var wipeOnFail: Boolean = false
    @JvmField var prompt: String? = null

    // Notas de cambios reales (manifiesto firmado o release
    // de GitHub); null si la fuente no las trae.
    @JvmField var changelog: String? = null

    init {
        reset()
    }

    open fun reset() {
        synchronized(this) {
            url = null
            name = null
            sha256 = null
            manifestUrl = null
            version = null
            path = null
            outputDir = null
            executableOutputDir = null
            changelog = null
            expectedSha256 = null
            expectedSize = 0
            version = null
            compression = null
            archiver = null
            wipeOnFail = false
            fixShebang = false
            errorOccurred = false
            skipRoot = false
        }
    }

    open fun haveIntent(): Boolean {
        return false
    }

    open fun buildIntent(): Intent? {
        return null
    }

    enum class compressionAlgorithm {
        none,
        gzip,
        bzip,
        xz
    }

    enum class archiveAlgorithm {
        none,
        tar,
        zip
    }

    companion object {
        /**
         * Fase 2: ruta de descarga privada y aleatoria
         * (filesDir/updates/<aleatorio>-<nombre>). Nunca en almacenamiento
         * compartido ni con nombre predecible: nada pre-plantado por otra
         * app puede ser reutilizado como actualización.
         */
        @JvmStatic
        protected fun privateDownloadPath(
            context: Context,
            name: String?
        ): String {
            val dir = File(context.filesDir, "updates")
            val safeName = name!!.replace(
                Regex("[^A-Za-z0-9._-]"), "_"
            )
            return File(
                dir,
                PrivateFiles.randomHex(8) + "-" + safeName
            ).absolutePath
        }

        /** URL del manifiesto firmado hermano del asset (<url>.manifest). */
        @JvmStatic
        protected fun manifestUrlFor(url: String?): String? {
            return if (url != null) url + ".manifest" else null
        }

        /**
         * Nombre real del asset según su URL (p. ej.
         * `hydra-9.9.tar.xz`). Es el `name=` que firma el
         * manifiesto por asset; usar un nombre inventado
         * (`hydra.tar.xz`) hacía que toda instalación de
         * componente fallara como "File is corrupted" por no coincidir
         * con el manifiesto firmado.
         */
        @JvmStatic
        fun assetNameFor(url: String?, fallback: String?): String? {
            if (url == null)
                return fallback
            var clean = url
            val query = clean.indexOf('?')
            if (query >= 0)
                clean = clean.substring(0, query)
            val slash = clean.lastIndexOf('/')
            val base = if (slash >= 0) clean.substring(slash + 1) else clean
            return if (base.isNotEmpty()) base else fallback
        }
    }
}
