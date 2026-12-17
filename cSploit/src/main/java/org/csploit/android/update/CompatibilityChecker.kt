package org.csploit.android.update

import java.util.ArrayList
import java.util.LinkedHashMap

/**
 * Decide qué actualizaciones del manifiesto firmado son
 * compatibles con lo instalado. Java puro, testeable.
 *
 * Reglas:
 * - Solo se ofrece un componente si su versión es más nueva
 * que la instalada (o no hay instalada) y está activado.
 * - Es compatible si todas sus restricciones se cumplen con
 * la versión efectiva de cada otro componente: la nueva si ese
 * otro también se actualiza de forma compatible, si no la
 * instalada. Se resuelve por punto fijo, así una cadena
 * msf→ruby se evalúa en conjunto.
 * - Si hay versión más nueva pero incompatible, se informa
 * sin ofrecer instalación. Igual con `latest_version`
 * marcado no compatible (p. ej. Ruby 4.x frente al MSF
 * empaquetado).
 */
object CompatibilityChecker {

    enum class Status {
        COMPATIBLE_UPDATE,
        INCOMPATIBLE_NEWER,
        UP_TO_DATE,
        DISABLED
    }

    class Decision internal constructor(
        @JvmField val componentId: String,
        @JvmField val currentVersion: String?,
        @JvmField val offeredVersion: String,
        @JvmField val status: Status,
        /** Motivo legible cuando es incompatible; null si no aplica. */
        @JvmField val reason: String?,
        @JvmField val component: ReleaseManifest.Component
    )

    /** Perfil del dispositivo para compatibilidad abi/api/app. */
    class DeviceProfile(
        @JvmField val abi: String?,
        @JvmField val apiLevel: Int,
        @JvmField val apkVersion: String?
    )

    /** Motivo de incompatibilidad con el dispositivo, o null. */
    @JvmStatic
    fun deviceIncompatibility(
        component: ReleaseManifest.Component,
        device: DeviceProfile?
    ): String? {
        if (device == null)
            return null
        if (component.abi != null && device.abi != null
            && component.abi != device.abi
        )
            return component.id + " " + component.version + " es para " +
                component.abi + " y el dispositivo es " + device.abi
        if (device.apiLevel < component.minApi)
            return component.id + " " + component.version +
                " exige Android API >= " + component.minApi +
                " (dispositivo: " + device.apiLevel + ")"
        if (device.apiLevel > component.maxApi)
            return component.id + " " + component.version +
                " exige Android API <= " + component.maxApi +
                " (dispositivo: " + device.apiLevel + ")"
        if (component.handlerAbi != null
            && ComponentRegistry.SUPPORTED_HANDLER_ABI
            != component.handlerAbi
        )
            return component.id + " " + component.version +
                " usa interfaz de handler " + component.handlerAbi +
                " y esta app soporta " +
                ComponentRegistry.SUPPORTED_HANDLER_ABI +
                ": requiere APK nueva"
        return null
    }

    /**
     * @param currentVersions versiones instaladas por componente
     *                        (valor null o ausente = no instalado)
     * @param manifest        manifiesto ya verificado
     * @param enabled         componentes activados en ajustes
     */
    @JvmStatic
    fun evaluate(
        currentVersions: Map<String, String>?,
        manifest: ReleaseManifest?,
        enabled: Set<String>?
    ): List<Decision> {
        return evaluate(currentVersions, manifest, enabled, null)
    }

    @JvmStatic
    fun evaluate(
        currentVersions: Map<String, String>?,
        manifest: ReleaseManifest?,
        enabled: Set<String>?,
        device: DeviceProfile?
    ): List<Decision> {
        val decisions = ArrayList<Decision>()
        if (manifest == null)
            return decisions

        // Candidatos: más nuevos que lo instalado y activados.
        val candidates =
            LinkedHashMap<String, ReleaseManifest.Component>()
        for (component in manifest.all()) {
            if (enabled != null && !enabled.contains(component.id))
                continue
            val current = currentVersions?.get(component.id)
            if (current == null
                || VersionCompare.isNewer(component.version, current)
            )
                candidates[component.id] = component
        }

        // Punto fijo: retirar candidatos cuyas restricciones no se
        // cumplen con las versiones efectivas restantes.
        val incompatibleReasons =
            LinkedHashMap<String, String>()
        var changed = true
        while (changed) {
            changed = false
            val toRemove = ArrayList<String>()
            for (candidate in candidates.values) {
                var reason = deviceIncompatibility(candidate, device)
                if (reason == null && !isConsumable(candidate.id))
                // Activarlo no cambiaría la ejecución (ver
                // ComponentRegistry.Info.consumable): se informa como
                // no compatible con el motivo, no se instala fingiendo.
                    reason = candidate.id + " " + candidate.version +
                        " aún no lo consume la app" +
                        " (requiere APK/core nuevo)"
                if (reason == null)
                    reason = firstUnmetRequirement(
                        candidate,
                        currentVersions, candidates
                    )
                if (reason != null) {
                    toRemove.add(candidate.id)
                    incompatibleReasons[candidate.id] = reason
                }
            }
            for (id in toRemove) {
                candidates.remove(id)
                changed = true
            }
        }

        for (component in manifest.all()) {
            val current = currentVersions?.get(component.id)
            if (enabled != null && !enabled.contains(component.id)) {
                decisions.add(
                    Decision(
                        component.id, current,
                        component.version, Status.DISABLED, null, component
                    )
                )
                continue
            }
            if (candidates.containsKey(component.id)) {
                decisions.add(
                    Decision(
                        component.id, current,
                        component.version, Status.COMPATIBLE_UPDATE, null,
                        component
                    )
                )
            } else if (incompatibleReasons.containsKey(component.id)) {
                decisions.add(
                    Decision(
                        component.id, current,
                        component.version, Status.INCOMPATIBLE_NEWER,
                        incompatibleReasons[component.id], component
                    )
                )
            } else if (component.latestVersion != null
                && !component.latestCompatible
                && (current == null || VersionCompare.isNewer(
                    component.latestVersion, current
                ))
                && VersionCompare.isNewer(
                    component.latestVersion,
                    component.version
                )
            ) {
                // Hay algo más nuevo que lo ofrecido, pero aún no
                // compatible: avisar sin instalar.
                val reason = component.latestReason
                    ?: "aún no compatible con el resto de componentes"
                decisions.add(
                    Decision(
                        component.id, current,
                        component.latestVersion,
                        Status.INCOMPATIBLE_NEWER,
                        reason, component
                    )
                )
            } else {
                decisions.add(
                    Decision(
                        component.id, current,
                        component.version, Status.UP_TO_DATE, null,
                        component
                    )
                )
            }
        }
        return decisions
    }

    private fun isConsumable(id: String): Boolean {
        val info = ComponentRegistry.get(id)
        return info != null && info.consumable
    }

    private fun firstUnmetRequirement(
        candidate: ReleaseManifest.Component,
        currentVersions: Map<String, String>?,
        candidates: Map<String, ReleaseManifest.Component>
    ): String? {
        for (requirement in candidate.requires.entries) {
            val otherId = requirement.key
            val constraint = requirement.value
            val effective: String?
            val otherCandidate =
                candidates[otherId]
            effective = if (otherCandidate != null)
                otherCandidate.version
            else
                currentVersions?.get(otherId)
            if (effective == null
                || !VersionCompare.satisfies(effective, constraint)
            ) {
                var reason = candidate.id + " " + candidate.version +
                    " requiere " + otherId + " " + constraint +
                    " (efectivo: " +
                    (effective ?: "no instalado") +
                    ")"
                if ("apk" == otherId)
                    reason += ": requiere APK nueva"
                return reason
            }
        }
        return null
    }

    @JvmStatic
    fun compatible(decisions: List<Decision>): List<Decision> {
        val result = ArrayList<Decision>()
        for (decision in decisions)
            if (decision.status == Status.COMPATIBLE_UPDATE)
                result.add(decision)
        return result
    }

    @JvmStatic
    fun incompatible(decisions: List<Decision>): List<Decision> {
        val result = ArrayList<Decision>()
        for (decision in decisions)
            if (decision.status == Status.INCOMPATIBLE_NEWER)
                result.add(decision)
        return result
    }
}
