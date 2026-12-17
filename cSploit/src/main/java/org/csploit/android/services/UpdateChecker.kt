/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.services

import org.csploit.android.BuildConfig

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences

import com.github.zafarkhaja.semver.Version

import org.csploit.android.R
import org.csploit.android.core.InternalBroadcasts
import org.csploit.android.core.Logger
import org.csploit.android.core.System
import org.csploit.android.net.GitHubParser
import org.csploit.android.update.ApkUpdate
import org.csploit.android.update.CoreUpdate
import org.csploit.android.update.MsfUpdate
import org.csploit.android.update.RubyUpdate
import org.csploit.android.update.CompatibilityChecker
import org.csploit.android.update.ComponentNames
import org.csploit.android.update.ComponentRegistry
import org.csploit.android.update.ComponentUpdate
import org.csploit.android.update.ReleaseManifest
import org.csploit.android.update.Update
import org.csploit.android.update.InstalledVersions
import org.csploit.android.update.UpdateHistory
import org.csploit.android.update.UpdateManifest

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.ArrayList
import java.util.HashMap
import java.util.HashSet

open class UpdateChecker : Thread {

    private var mContext: Context
    private val mForce: Boolean

    /**
     * Motivo concreto de que el manifiesto firmado no cargara
     * (HTTP, redirección, red, firma...). Antes todo caía en el
     * genérico «Sin manifiesto...» y en pantalla no se sabía si
     * era la URL, la red o la firma; ahora el estado lo dice.
     */
    private var mManifestFailure: String? = null

    constructor(context: Context) : this(context, false)

    /** @param force true para ignorar el intervalo entre comprobaciones */
    constructor(context: Context, force: Boolean) : super("UpdateChecker") {
        mContext = context
        mForce = force
    }

    private fun send(msg: String, update: Update?) {
        val intent = Intent(msg)

        if (update != null)
            intent.putExtra(UpdateService.UPDATE, update)

        InternalBroadcasts.send(mContext, intent)
    }

    private fun send(msg: String) {
        send(msg, null)
    }

    /**
     * Resultado terminal de una comprobación real: se persiste
     * (último resultado + historial) antes de anunciar, para que la
     * pantalla de Actualizaciones muestre lo último comprobado al
     * abrir sin fingir un estado nuevo.
     */
    private fun sendResult(
        msg: String, update: Update?,
        compatibleSummary: String?,
        incompatibleSummary: String?, status: String?,
        changelogs: HashMap<String, String>?
    ) {
        sendResult(
            msg, update, compatibleSummary,
            incompatibleSummary, status, changelogs, null
        )
    }

    private fun sendResult(
        msg: String, update: Update?,
        compatibleSummary: String?,
        incompatibleSummary: String?, status: String?,
        changelogs: HashMap<String, String>?,
        updates: ArrayList<Update>?
    ) {
        sendResult(
            msg, update, compatibleSummary,
            incompatibleSummary, status, changelogs, updates, null
        )
    }

    private fun sendResult(
        msg: String, update: Update?,
        compatibleSummary: String?,
        incompatibleSummary: String?, status: String?,
        changelogs: HashMap<String, String>?,
        updates: ArrayList<Update>?,
        offered: HashMap<String, String>?
    ) {
        UpdateHistory.saveLastResult(
            System.getSettings(),
            compatibleSummary, incompatibleSummary, status,
            changelogs, offered
        )
        val detail = status ?: compatibleSummary
        ?: incompatibleSummary ?: "sin actualizaciones"
        UpdateHistory.record(
            System.getSettings(), "comprobacion",
            detail.replace('\n', ';')
        )
        val intent = Intent(msg)
        if (update != null)
            intent.putExtra(UpdateService.UPDATE, update)
        if (compatibleSummary != null)
            intent.putExtra(EXTRA_COMPATIBLE_SUMMARY, compatibleSummary)
        if (incompatibleSummary != null)
            intent.putExtra(
                EXTRA_INCOMPATIBLE_SUMMARY,
                incompatibleSummary
            )
        if (status != null)
            intent.putExtra(EXTRA_STATUS, status)
        if (changelogs != null && changelogs.isNotEmpty())
            intent.putExtra(EXTRA_CHANGELOGS, changelogs)
        if (updates != null && updates.isNotEmpty())
            intent.putExtra(EXTRA_UPDATES, updates)
        InternalBroadcasts.send(mContext, intent)
    }

    /**
     * is version [a] newer than [b] ?
     */
    private fun isNewerThan(a: String, b: String): Boolean {
        return Version.valueOf(a).compareTo(Version.valueOf(b)) > 0
    }

    /** Notas de la release de GitHub, o null si no se pueden leer. */
    private fun releaseChangelog(
        repo: GitHubParser, version: String?
    ): String? {
        return try {
            val body = repo.getReleaseBody(version)
            if (body != null && body.trim().isNotEmpty())
                body.trim() else null
        } catch (e: Exception) {
            null
        }
    }

    private fun getApkUpdate(): Update? {
        val localVersion = System.getAppVersionName()
        val remoteVersion: String?
        val remoteURL: String?
        val update: Update

        // cannot retrieve installed apk version
        if (localVersion == null)
            return null

        try {
            remoteVersion =
                GitHubParser.getcSploitRepo().getLastReleaseVersion()

            if (remoteVersion == null)
                return null

            remoteURL =
                GitHubParser.getcSploitRepo().getLastReleaseAssetUrl()

            Logger.debug(
                String.format("localVersion   = %s", localVersion)
            )
            Logger.debug(
                String.format("remoteVersion  = %s", remoteVersion)
            )

            update = ApkUpdate(mContext, remoteURL, remoteVersion)
            update.changelog = releaseChangelog(
                GitHubParser.getcSploitRepo(), remoteVersion
            )

            if (isNewerThan(remoteVersion, localVersion))
                return update
        } catch (e: Exception) {
            System.errorLogging(e)
        }
        return null
    }

    private fun getCoreUpdate(): Update? {
        val localVersion = System.getCoreVersion()
        var platform = System.getPlatform()
        val remoteVersion: String?
        var remoteURL: String?
        val update: Update

        try {

            remoteVersion =
                GitHubParser.getCoreRepo().getLastReleaseVersion()

            if (remoteVersion == null)
                return null

            remoteURL = GitHubParser.getCoreRepo()
                .getLastReleaseAssetUrl(platform + ".")

            if (remoteURL == null) {
                Logger.warning(
                    String.format(
                        "unsupported platform ( %s )", platform
                    )
                )
                platform = System.getCompatiblePlatform()
                Logger.debug(
                    String.format("trying with '%s'", platform)
                )

                remoteURL = GitHubParser.getCoreRepo()
                    .getLastReleaseAssetUrl(platform + ".")
            }

            Logger.debug(
                String.format("localVersion   = %s", localVersion)
            )
            Logger.debug(
                String.format("remoteVersion  = %s", remoteVersion)
            )

            if (remoteURL == null) {
                Logger.warning(
                    String.format(
                        "unsupported platform ( %s )", platform
                    )
                )
                return null
            }

            update = CoreUpdate(mContext, remoteURL, remoteVersion)
            update.changelog = releaseChangelog(
                GitHubParser.getCoreRepo(), remoteVersion
            )

            if (localVersion == null)
                return update

            if (isNewerThan(remoteVersion, localVersion))
                return update
        } catch (e: Exception) {
            System.errorLogging(e)
        }

        return null
    }

    private fun getRubyUpdate(): Update? {
        val localVersion = System.getLocalRubyVersion()
        var platform = System.getPlatform()
        val remoteVersion: String?
        var remoteURL: String?
        val update: Update

        try {
            remoteVersion =
                GitHubParser.getRubyRepo().getLastReleaseVersion()

            if (remoteVersion == null)
                return null

            remoteURL = GitHubParser.getRubyRepo()
                .getLastReleaseAssetUrl(platform + ".")

            if (remoteURL == null) {
                Logger.warning(
                    String.format(
                        "unsupported platform ( %s )", platform
                    )
                )

                platform = System.getCompatiblePlatform()
                Logger.debug(
                    String.format("trying with '%s'", platform)
                )

                remoteURL = GitHubParser.getRubyRepo()
                    .getLastReleaseAssetUrl(platform + ".")
            }

            Logger.debug(
                String.format("localVersion   = %s", localVersion)
            )
            Logger.debug(
                String.format("remoteVersion  = %s", remoteVersion)
            )

            if (remoteURL == null) {
                Logger.warning(
                    String.format(
                        "unsupported platform ( %s )", platform
                    )
                )
                return null
            }

            update = RubyUpdate(mContext, remoteURL, remoteVersion)
            update.changelog = releaseChangelog(
                GitHubParser.getRubyRepo(), remoteVersion
            )

            if (localVersion == null)
                return update

            if (isNewerThan(remoteVersion, localVersion))
                return update
        } catch (e: Exception) {
            System.errorLogging(e)
        }
        return null
    }

    private fun getMsfUpdate(): Update? {
        val localVersion = System.getLocalMsfVersion()
        val msfRepo = GitHubParser.getMsfRepo()
        val update: Update

        try {

            val remoteUrl = msfRepo.getLastReleaseAssetUrl()
            val remoteVerison = msfRepo.getLastReleaseVersion()

            if (remoteUrl == null || remoteVerison == null)
                return null

            update = MsfUpdate(mContext, remoteUrl, remoteVerison)
            update.changelog =
                releaseChangelog(msfRepo, remoteVerison)

            // Fase 2: nada de reutilizar un msf.tar.xz ya presente en
            // almacenamiento compartido (podía estar pre-plantado por otra
            // app). Toda actualización se descarga a privado y se verifica
            // contra su manifiesto firmado Ed25519.

            return if (update.version == localVersion) null else update
        } catch (e: Exception) {
            System.errorLogging(e)
        }
        return null
    }

    /** Descarga acotada siguiendo solo redirecciones HTTPS de GitHub. */
    @Throws(Exception::class)
    private fun fetchManifest(urlString: String): ByteArray? {
        if (!GitHubParser.isAllowedDownloadUrl(urlString)) {
            mManifestFailure = "URL de manifiesto no permitida: " +
                    urlString
            Logger.warning("UpdateChecker: " + mManifestFailure)
            return null
        }
        var url = URL(urlString)
        for (redirect in 0..5) {
            val connection = url.openConnection() as HttpURLConnection
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 15000
            connection.readTimeout = 15000
            connection.setRequestProperty("User-Agent", "cSploit-Next")
            connection.setRequestProperty("Accept", "text/plain")
            try {
                val code = connection.responseCode
                if (code in 300 until 400) {
                    val location =
                        connection.getHeaderField("Location")
                    if (location == null) {
                        mManifestFailure =
                            "redirección del manifiesto sin " +
                                    "destino (HTTP " + code + ")"
                        Logger.warning(
                            "UpdateChecker: " + mManifestFailure
                        )
                        return null
                    }
                    val next = URL(url, location)
                    // GitHub redirige a release-assets.githubusercontent.com,
                    // permitido por isAllowedDownloadUrl (*.githubusercontent.com).
                    if (!GitHubParser.isAllowedDownloadUrl(next)) {
                        mManifestFailure =
                            "redirección del manifiesto a un " +
                                    "host no permitido: " + next.host
                        Logger.warning(
                            "UpdateChecker: " + mManifestFailure
                        )
                        return null
                    }
                    url = next
                    continue
                }
                if (code != HttpURLConnection.HTTP_OK) {
                    mManifestFailure = "HTTP " + code +
                            " al descargar el manifiesto de " +
                            url.host + url.path
                    Logger.warning("UpdateChecker: " + mManifestFailure)
                    return null
                }
                val input = connection.inputStream
                try {
                    val out = ByteArrayOutputStream()
                    val buffer = ByteArray(4096)
                    var read: Int
                    while (input.read(buffer).also { read = it } != -1) {
                        out.write(buffer, 0, read)
                        if (out.size() > 65536) {
                            mManifestFailure =
                                "manifiesto demasiado grande"
                            return null
                        }
                    }
                    return out.toByteArray()
                } finally {
                    input.close()
                }
            } finally {
                connection.disconnect()
            }
        }
        mManifestFailure = "demasiadas redirecciones del manifiesto"
        return null
    }

    private fun buildUpdate(
        decision: CompatibilityChecker.Decision
    ): Update? {
        val component = decision.component
        var update: Update? = null
        if ("apk" == component.id)
            update = ApkUpdate(
                mContext, component.url, component.version
            )
        else if ("core" == component.id)
            update = CoreUpdate(
                mContext, component.url, component.version
            )
        // Ruby/MSF del manifiesto firmado también van como
        // componente con overlay sobre filesDir: su paquete trae
        // tools/ruby y tools/msf, mientras que Ruby/MsfUpdate
        // extraían en filesDir/ruby|msf y quedaba
        // filesDir/ruby/tools/ruby (no consumible de verdad). El
        // camino heredado de GitHub sigue usando Ruby/MsfUpdate.
        // Igual el resto de piezas consumibles (daemon, cliente,
        // handlers, herramientas, librerías, gemas y datos con
        // overlay); las no consumibles ya vienen marcadas no
        // compatibles y nunca llegan aquí.
        else if (ComponentRegistry.isKnown(component.id))
            update = ComponentUpdate(
                mContext, component.id,
                component.url, component.version
            )
        if (update != null) {
            update.changelog = component.changelog
            // Hash/tamaño del manifiesto de release firmado: la
            // descarga debe coincidir con ellos además de con el
            // manifiesto por asset.
            update.expectedSha256 = component.sha256
            update.expectedSize = component.size
        }
        return update
    }

    private fun summarize(
        decisions: List<CompatibilityChecker.Decision>,
        withReason: Boolean
    ): String? {
        val sb = StringBuilder()
        for (decision in decisions) {
            if (sb.isNotEmpty())
                sb.append('\n')
            // Nombre visible localizado + (id) entre paréntesis: el id
            // sigue siendo la clave que parsea UpdatesSettingsActivity.
            val info = ComponentRegistry.get(decision.componentId)
            val name = if (info != null)
                ComponentNames.displayName(mContext, info)
            else decision.componentId
            sb.append('[').append(
                mContext.getString(
                    if (withReason)
                        R.string.update_mark_incompatible
                    else
                        R.string.update_mark_compatible
                )
            ).append("] ")
                .append(name).append(" (")
                .append(decision.componentId)
                .append("): ")
                .append(
                    decision.currentVersion
                        ?: mContext.getString(
                            R.string.ui_not_installed
                        )
                )
                .append(" -> ").append(decision.offeredVersion)
            if (withReason && decision.reason != null)
                sb.append(" (").append(decision.reason).append(')')
        }
        return if (sb.isEmpty()) null else sb.toString()
    }

    /**
     * Comprobación principal: manifiesto de release firmado.
     * Devuelve true si el manifiesto se pudo verificar y ya se
     * envió el resultado; false si no hay manifiesto/clave/red y
     * toca el camino heredado (que UpdateService sigue verificando
     * por firma antes de instalar nada).
     */
    private fun checkSignedReleaseManifest(
        prefs: SharedPreferences,
        enabled: Set<String>
    ): Boolean {
        if (!UpdateManifest.isPublicKeyConfigured()) {
            mManifestFailure = "clave de firma sin configurar"
            Logger.warning(
                "UpdateChecker: clave de firma sin configurar; " +
                        "no se pueden verificar actualizaciones compatibles"
            )
            return false
        }
        val storedUrl = prefs.getString(
            "PREF_RELEASE_MANIFEST_URL",
            DEFAULT_RELEASE_MANIFEST_URL
        )
        val manifestUrl = resolveManifestUrl(storedUrl)
        if (manifestUrl != storedUrl)
            // Corregir también el valor persistido para que Ajustes
            // muestre la URL real que se está usando.
            prefs.edit().putString(
                "PREF_RELEASE_MANIFEST_URL",
                manifestUrl
            ).apply()
        val manifest: ReleaseManifest?
        try {
            val bytes = fetchManifest(manifestUrl)
                ?: return false
            manifest = ReleaseManifest.parseAndVerify(bytes)
        } catch (e: Exception) {
            // Sin red/DNS/TLS: el motivo real, no un genérico.
            mManifestFailure =
                "no se pudo descargar el manifiesto (" +
                        e.javaClass.simpleName +
                        (if (e.message != null)
                            ": " + e.message else "") + ")"
            System.errorLogging(e)
            return false
        }
        if (manifest == null) {
            mManifestFailure =
                "manifiesto descargado pero no válido " +
                        "o firma incorrecta; se rechaza"
            Logger.warning("UpdateChecker: " + mManifestFailure)
            return false
        }
        mManifestFailure = null

        // Versiones instaladas reales: VERSION de core/ruby/msf,
        // puntero current, overlay aplicado, VERSION de cada
        // herramienta y manifiesto local del core si existe.
        val current = InstalledVersions.readAll(
            mContext.filesDir,
            java.io.File(System.getRubyPath()),
            java.io.File(System.getMsfPath()),
            System.getAppVersionName()
        )

        val abi = if (android.os.Build.SUPPORTED_ABIS.isNotEmpty())
            android.os.Build.SUPPORTED_ABIS[0] else null
        val device = CompatibilityChecker.DeviceProfile(
            abi,
            android.os.Build.VERSION.SDK_INT,
            System.getAppVersionName()
        )

        val decisions = CompatibilityChecker.evaluate(
            current, manifest, enabled, device
        )
        val compatible = CompatibilityChecker.compatible(decisions)
        val incompatible =
            CompatibilityChecker.incompatible(decisions)
        val compatibleSummary = summarize(compatible, false)
        val incompatibleSummary = summarize(incompatible, true)

        val changelogs = HashMap<String, String>()
        // Versión disponible de todo lo que trae el manifiesto,
        // también lo ya instalado/al día: la tarjeta la muestra
        // junto a la instalada real o «No descargado».
        val offered = HashMap<String, String>()
        for (decision in decisions) {
            offered[decision.componentId] =
                decision.component.version
            if (decision.component.changelog != null)
                changelogs[decision.componentId] =
                    decision.component.changelog!!
        }
        if (compatible.isNotEmpty()) {
            // Todos los compatibles en una cola (APK al final, para
            // que el instalador del sistema no corte el resto): al
            // aceptar el diálogo se instalan seguidos sin re-preguntar
            // por cada uno. El Update suelto es el primero de la cola.
            val updates = ArrayList<Update>()
            var apkUpdate: Update? = null
            for (decision in compatible) {
                val candidate = buildUpdate(decision) ?: continue
                if ("apk" == decision.componentId)
                    apkUpdate = candidate
                else
                    updates.add(candidate)
            }
            if (apkUpdate != null)
                updates.add(apkUpdate)
            if (updates.isNotEmpty()) {
                sendResult(
                    UPDATE_AVAILABLE, updates[0],
                    compatibleSummary, incompatibleSummary, null,
                    changelogs, updates, offered
                )
                return true
            }
        }
        if (incompatible.isNotEmpty()) {
            sendResult(
                UPDATE_INCOMPATIBLE, null, null,
                incompatibleSummary, null, changelogs, null, offered
            )
            return true
        }
        sendResult(
            UPDATE_NOT_AVAILABLE, null, null, null, null,
            changelogs, null, offered
        )
        return true
    }

    override fun run() {
        try {
            runCheck()
        } catch (t: Throwable) {
            try {
                System.errorLogging(
                    if (t is Exception) t else Exception(t)
                )
            } catch (ignored: Throwable) {
            }
            try {
                send(UPDATE_NOT_AVAILABLE)
            } catch (ignored: Throwable) {
            }
        }
    }

    private fun runCheck() {

        send(UPDATE_CHECKING)

        Logger.debug("Service started.")

        val prefs = System.getSettings()

        // Periódica razonable: al abrir y como mucho cada 6 h,
        // salvo forzado (tras actualizar) o core sin instalar.
        val now = java.lang.System.currentTimeMillis()
        val lastCheck = prefs.getLong(PREF_LAST_CHECK, 0)
        if (!mForce && System.isCoreInstalled() &&
            now - lastCheck < CHECK_INTERVAL_MS
        ) {
            Logger.debug(
                "UpdateChecker: comprobación reciente, se omite"
            )
            send(UPDATE_NOT_AVAILABLE)
            return
        }
        prefs.edit().putLong(PREF_LAST_CHECK, now).apply()

        val checkApp = prefs.getBoolean("PREF_UPDATES_APP", true)

        val checkCore = prefs.getBoolean("PREF_UPDATES_CORE", true)

        val canCheckMsf = System.isCoreInitialized() &&
                prefs.getBoolean("MSF_ENABLED", true)

        // Manifiesto firmado: ruby/msf/gemas se evalúan en conjunto
        // por sus requires, sin exigir core inicializado ni ruby ya
        // instalado (si no, en una instalación nueva ruby/msf
        // quedaban desactivados y las gemas salían no compatibles
        // por requerirlos). Solo mandan los ajustes del usuario.
        // El camino heredado conserva sus requisitos de siempre.
        val checkRuby = prefs.getBoolean("PREF_UPDATES_RUBY", true)

        val checkMsf = prefs.getBoolean("MSF_ENABLED", true) &&
                prefs.getBoolean("PREF_UPDATES_MSF", true)

        val legacyCheckRuby = canCheckMsf && checkRuby

        val legacyCheckMsf = canCheckMsf && checkMsf &&
                System.getLocalRubyVersion() != null

        val enabled: MutableSet<String> = HashSet(
            ComponentRegistry.ids()
        )
        if (!checkApp)
            enabled.remove("apk")
        if (!checkCore)
            enabled.remove("core")
        if (!checkRuby)
            enabled.remove("ruby")
        if (!checkMsf)
            enabled.remove("msf")
        // PREF_UPDATES_GEMS excluye las gemas de la comprobación
        // (msf-gems{,-pure}). Ojo: si
        // msf las requiere y están desactivadas, el conjunto
        // ruby/msf/gemas se marca no compatible con ese motivo.
        if (!prefs.getBoolean("PREF_UPDATES_GEMS", true)) {
            enabled.remove("msf-gems")
            enabled.remove("msf-gems-pure")
        }

        if (checkSignedReleaseManifest(prefs, enabled)) {
            Logger.debug("Service stopped.")
            return
        }

        // Sin manifiesto firmado verificable (sin clave real, sin
        // release publicada o sin red): estado claro y camino
        // heredado. Nada se instala sin firma: UpdateService lo
        // rechaza antes de extraer/instalar.
        val status = if (UpdateManifest.isPublicKeyConfigured())
            "Sin manifiesto de actualizaciones firmado disponible" +
                    (if (mManifestFailure != null)
                        ": " + mManifestFailure else "")
        else
            "Clave de firma de actualizaciones sin configurar"

        var update: Update? = null

        if (checkApp)
            update = getApkUpdate()

        if (update == null && checkCore)
            update = getCoreUpdate()

        if (update == null && legacyCheckRuby)
            update = getRubyUpdate()

        if (update == null && legacyCheckMsf)
            update = getMsfUpdate()

        val changelogs = HashMap<String, String>()
        if (update != null && update.changelog != null) {
            val id = UpdateFlow.componentIdOf(update)
            if (id != null)
                changelogs[id] = update.changelog!!
        }
        if (update != null) {
            sendResult(
                UPDATE_AVAILABLE, update, null, null, status,
                changelogs
            )
        } else {
            sendResult(
                UPDATE_NOT_AVAILABLE, null, null, null, status,
                changelogs
            )
        }

        Logger.debug("Service stopped.")
    }

    companion object {
        @JvmField
        val UPDATE_CHECKING: String = BuildConfig.APPLICATION_ID +
                ".UpdateChecker.action.CHECKING"

        @JvmField
        val UPDATE_AVAILABLE: String = BuildConfig.APPLICATION_ID +
                ".UpdateChecker.action.UPDATE_AVAILABLE"

        @JvmField
        val UPDATE_NOT_AVAILABLE: String = BuildConfig.APPLICATION_ID +
                ".UpdateChecker.action.UPDATE_NOT_AVAILABLE"

        /** Hay versión más nueva pero incompatible: solo aviso, no instalar. */
        @JvmField
        val UPDATE_INCOMPATIBLE: String = BuildConfig.APPLICATION_ID +
                ".UpdateChecker.action.UPDATE_INCOMPATIBLE"

        /** Resumen legible de actualizaciones compatibles (actual -> nueva). */
        const val EXTRA_COMPATIBLE_SUMMARY: String =
            "compatible_summary"

        /** Resumen legible de versiones nuevas incompatibles y motivo. */
        const val EXTRA_INCOMPATIBLE_SUMMARY: String =
            "incompatible_summary"

        /** Estado cuando no hay manifiesto/clave: texto claro para la UI. */
        const val EXTRA_STATUS: String = "update_status"

        /** Notas de cambios firmadas por componente (HashMap id->texto). */
        const val EXTRA_CHANGELOGS: String = "changelogs"

        /**
         * Todos los compatibles instalables (ArrayList<Update>),
         * en orden de instalación (APK al final): al aceptar se
         * instalan todos seguidos, no solo el primero re-preguntando.
         */
        const val EXTRA_UPDATES: String = "compatible_updates"

        /** Manifiesto de release firmado publicado junto a los assets. */
        const val DEFAULT_RELEASE_MANIFEST_URL: String =
            "https://github.com/Dujani/android.native/releases/download/core-v2.0.1/release-manifest.txt"

        /**
         * Valor por defecto erróneo que preferences.xml persistía en
         * instalaciones anteriores (repo cSploit-Next, sin ese asset:
         * 404). Tapaba la URL correcta del código y la app decía «Aún
         * no hay manifiesto firmado disponible» aunque el manifiesto
         * firmado sí existe. Se migra al correcto; una URL distinta
         * puesta por el usuario se respeta.
         */
        internal const val LEGACY_WRONG_MANIFEST_URL: String =
            "https://github.com/Dujani/cSploit-Next/releases/latest/download/release-manifest.txt"

        /**
         * Default anterior (core-v2.0.0): su manifiesto no traía apk,
         * core ni datos de nmap/ettercap. Quien lo tenga persistido
         * como default se migra al de core-v2.0.1; una URL distinta
         * puesta por el usuario se respeta.
         */
        internal const val LEGACY_CORE_200_MANIFEST_URL: String =
            "https://github.com/Dujani/android.native/releases/download/core-v2.0.0/release-manifest.txt"

        /** URL efectiva del manifiesto: migra el default erróneo. */
        @JvmStatic
        fun resolveManifestUrl(stored: String?): String {
            if (stored == null || stored.trim().isEmpty() ||
                LEGACY_WRONG_MANIFEST_URL == stored.trim() ||
                LEGACY_CORE_200_MANIFEST_URL == stored.trim()
            )
                return DEFAULT_RELEASE_MANIFEST_URL
            return stored.trim()
        }

        /** Intervalo mínimo entre comprobaciones automáticas (6 h). */
        internal const val CHECK_INTERVAL_MS: Long =
            6L * 60L * 60L * 1000L

        private const val PREF_LAST_CHECK = "PREF_UPDATES_LAST_CHECK"
    }
}
