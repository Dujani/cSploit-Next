package org.csploit.android.update

import java.io.BufferedReader
import java.io.File
import java.io.FileReader
import java.io.IOException
import java.util.HashMap
import java.util.regex.Pattern

/**
 * Versión instalada real de cada componente del registro, leída
 * de donde el dato existe en disco. Antes casi todas las tarjetas
 * decían «Desconocido» porque solo se miraba el puntero
 * `components/<id>/current`, que no existe hasta que se
 * actualiza ese componente por separado.
 *
 * Fuentes, de más a menos específica:
 * 1. APK: versión de la app; core: su `VERSION`.
 * 2. Puntero `components/<id>/current` (componente
 * actualizado y activado) y marcador del overlay aplicado en
 * filesDir.
 * 3. `VERSION` en la ruta real del core
 * (`tools/<id>/VERSION`: herramientas, ruby y msf); para
 * ruby/msf, la ruta heredada configurada solo como reserva,
 * para que un `VERSION` viejo no tape el overlay nuevo
 * y se reofrezca la misma actualización en bucle.
 * 4. Manifiesto local del core si existe
 * (`VERSIONS`, `components-versions.txt` o
 * `tools/VERSIONS`, líneas `id=versión` o
 * `id versión`): es donde el core puede declarar las
 * versiones de daemon, handlers, librerías y datos que trae.
 *
 * Si ninguna fuente tiene el dato, el componente no aparece en
 * el mapa y la UI dice «Desconocido» de verdad.
 *
 * Solo java.io: testeable en JVM.
 */
object InstalledVersions {

    @JvmStatic
    fun readAll(
        filesDir: File?,
        rubyDir: File?,
        msfDir: File?,
        apkVersion: String?
    ): Map<String, String> {
        val versions = HashMap<String, String>()
        if (filesDir == null)
            return versions
        put(versions, "apk", apkVersion)
        var coreVersion = readFirstLine(File(filesDir, "VERSION"))
        if (coreVersion == null
            && File(filesDir, "cSploitd").isFile
        ) {
            // Core instalado por componentes: no hay paquete "core"
            // que escriba filesDir/VERSION; la versión es la del
            // daemon aplicado (marcador) o activado (puntero).
            coreVersion = readFirstLine(
                File(
                    filesDir,
                    ComponentOverlay.markerName("daemon")
                )
            )
            if (coreVersion == null)
                coreVersion = readFirstLine(
                    File(filesDir, "components/daemon/current")
                )
        }
        put(versions, "core", coreVersion)

        val installer = ComponentInstaller(
            File(filesDir, "components")
        )
        // Ruby/MSF del core viven en tools/<id> (overlay "."); la
        // ruta heredada (filesDir/ruby|msf o la configurada) solo
        // rellena si no hay puntero/marcador/VERSION del core.
        put(
            versions, "ruby", runtimeVersion(
                filesDir, installer,
                "ruby", rubyDir
            )
        )
        put(
            versions, "msf", runtimeVersion(
                filesDir, installer,
                "msf", msfDir
            )
        )
        for (info in ComponentRegistry.all()) {
            if (versions.containsKey(info.id))
                continue
            var version = installer.installedVersion(info.id)
            if (version == null && info.overlayTarget != null) {
                val target = if ("." == info.overlayTarget) filesDir
                else File(filesDir, info.overlayTarget)
                version = readFirstLine(
                    File(
                        target,
                        ComponentOverlay.markerName(info.id)
                    )
                )
                if (version == null
                    && info.kind == ComponentRegistry.Kind.TOOL
                )
                // La herramienta vive en tools/<id> aunque su overlay
                // sea "."; filesDir/VERSION es la del core, no la suya.
                    version = readFirstLine(
                        File(
                            filesDir,
                            "tools/" + info.id + "/VERSION"
                        )
                    )
            }
            put(versions, info.id, version)
        }

        // Manifiesto local del core: solo rellena huecos.
        val localManifests = arrayOf(
            "VERSIONS",
            "components-versions.txt", "tools/VERSIONS"
        )
        for (name in localManifests) {
            val declared =
                parseLocalManifest(File(filesDir, name))
            for (entry in declared.entries)
                if (!versions.containsKey(entry.key))
                    put(versions, entry.key, entry.value)
        }
        return versions
    }

    private fun runtimeVersion(
        filesDir: File,
        installer: ComponentInstaller,
        id: String,
        legacyDir: File?
    ): String? {
        var version = installer.installedVersion(id)
        if (version == null)
            version = readFirstLine(
                File(
                    filesDir,
                    ComponentOverlay.markerName(id)
                )
            )
        if (version == null)
            version = readFirstLine(
                File(
                    filesDir,
                    "tools/" + id + "/VERSION"
                )
            )
        if (version == null && legacyDir != null)
            version = readFirstLine(File(legacyDir, "VERSION"))
        return version
    }

    /** Parsea líneas `id=versión` / `id versión`. */
    @JvmStatic
    fun parseLocalManifest(file: File?): Map<String, String> {
        val result = HashMap<String, String>()
        if (file == null || !file.isFile)
            return result
        try {
            val reader = BufferedReader(FileReader(file))
            try {
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    line = line!!.trim()
                    if (line!!.isEmpty() || line!!.startsWith("#"))
                        continue
                    val id: String
                    val version: String
                    val equals = line!!.indexOf('=')
                    if (equals > 0) {
                        id = line!!.substring(0, equals).trim()
                        version = line!!.substring(equals + 1).trim()
                    } else {
                        val parts = Pattern.compile("\\s+")
                            .split(line!!, 2)
                        if (parts.size != 2)
                            continue
                        id = parts[0].trim()
                        version = parts[1].trim()
                    }
                    if (ComponentRegistry.isKnown(id)
                        && VersionCompare.isValid(version)
                    )
                        result[id] = version
                }
            } finally {
                reader.close()
            }
        } catch (e: IOException) {
            // Manifiesto local ilegible: se ignora, no se inventa nada.
        }
        return result
    }

    private fun put(
        versions: MutableMap<String, String>,
        id: String,
        version: String?
    ) {
        if (version != null && version.trim().isNotEmpty())
            versions[id] = version.trim()
    }

    private fun readFirstLine(file: File): String? {
        return ComponentOverlay.readFirstLine(file)
    }
}
