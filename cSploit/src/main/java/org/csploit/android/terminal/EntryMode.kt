package org.csploit.android.terminal

/**
 * Deteccion automatica del modo de entrada en una distribucion al
 * abrir Terminal: el mejor disponible, sin que el usuario elija.
 *
 * Root activo entra con chroot y privilegios reales (chroot ya
 * viene en el sistema, no se descarga). Solo Shizuku o modo normal
 * entran con proot, que va dentro del APK; Shizuku aporta
 * privilegios de shell y el modo normal ninguno. La distribucion
 * se descarga igual en los tres modos. Las herramientas de red
 * cruda solo son compatibles con root.
 */
object EntryMode {

    enum class Privilege { ROOT, SHIZUKU, NORMAL }

    enum class Method { CHROOT, PROOT, UNAVAILABLE }

    /**
     * Metodo de entrada segun el privilegio detectado y si el APK
     * trae proot. Con root siempre chroot, aunque proot este
     * presente: es el unico modo con privilegios reales.
     */
    @JvmStatic
    fun method(privilege: Privilege?, prootAvailable: Boolean): Method {
        if (privilege == Privilege.ROOT)
            return Method.CHROOT
        return if (prootAvailable) Method.PROOT else Method.UNAVAILABLE
    }

    /** Etiqueta corta del metodo para la interfaz. */
    @JvmStatic
    fun label(method: Method?): String? {
        if (method == Method.CHROOT)
            return "chroot (root)"
        if (method == Method.PROOT)
            return "proot"
        return null
    }

    /**
     * Aviso al abrir Terminal con el modo detectado. Si proot no
     * vino en el APK se dice sin fingir que se puede entrar.
     */
    @JvmStatic
    fun notice(privilege: Privilege?, prootAvailable: Boolean): String {
        if (privilege == Privilege.ROOT)
            return "Root detectado: se entrará con chroot, " +
                "privilegios reales."
        if (!prootAvailable)
            return "El APK no incluye proot todavía y no hay root " +
                "activo para chroot: la terminal ejecuta en " +
                "el shell de Android y no se finge otra cosa."
        if (privilege == Privilege.SHIZUKU)
            return "Sin root, con Shizuku: se entrará con proot " +
                "y privilegios de shell."
        return "Modo normal: se entrará con proot, sin " +
            "privilegios."
    }

    /** Red cruda (CAP_NET_RAW/CAP_NET_ADMIN) solo con root. */
    @JvmStatic
    fun rawNetworkCompatible(privilege: Privilege?): Boolean {
        return privilege == Privilege.ROOT
    }
}
