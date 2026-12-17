package org.csploit.android.ai

import java.util.HashSet

/** Permisos de herramientas de IA: nunca intrusivo sin confirmar. */
class AiPolicy private constructor() {

    enum class Decision { ALLOW, ASK, DENY }

    companion object {
        const val MODE_READ_ONLY: Int = 0
        const val MODE_ASK: Int = 1
        const val MODE_AUTO_MARKED: Int = 2

        private val READ_ONLY: MutableSet<String> = HashSet()
        private val INTRUSIVE: MutableSet<String> = HashSet()

        init {
            READ_ONLY.add("query_devices")
            READ_ONLY.add("query_networks")
            READ_ONLY.add("privilege_status")
            READ_ONLY.add("usb_info")
            READ_ONLY.add("adb_status")
            READ_ONLY.add("vulnerabilities")
            INTRUSIVE.add("open_module")
            INTRUSIVE.add("adb_shell")
            INTRUSIVE.add("mitm")
            INTRUSIVE.add("exploit")
            INTRUSIVE.add("root_action")
        }

        @JvmStatic
        fun isReadOnly(tool: String?): Boolean {
            return READ_ONLY.contains(tool)
        }

        @JvmStatic
        fun isIntrusive(tool: String?): Boolean {
            return INTRUSIVE.contains(tool)
        }

        @JvmStatic
        fun decide(
            tool: String?, mode: Int, safeMode: Boolean,
            markedAuto: Boolean
        ): Decision {
            if (tool == null || tool.isEmpty())
                return Decision.DENY
            if (isReadOnly(tool))
                return Decision.ALLOW
            if (mode == MODE_READ_ONLY)
                return Decision.DENY
            if (isIntrusive(tool) || safeMode)
                return Decision.ASK
            if (mode == MODE_AUTO_MARKED && markedAuto)
                return Decision.ALLOW
            return Decision.ASK
        }
    }
}
