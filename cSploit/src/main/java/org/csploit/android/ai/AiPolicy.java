package org.csploit.android.ai;

import java.util.HashSet;
import java.util.Set;

/** Permisos de herramientas de IA: nunca intrusivo sin confirmar. */
public final class AiPolicy {
    public static final int MODE_READ_ONLY = 0;
    public static final int MODE_ASK = 1;
    public static final int MODE_AUTO_MARKED = 2;

    public enum Decision { ALLOW, ASK, DENY }

    private static final Set<String> READ_ONLY = new HashSet<String>();
    private static final Set<String> INTRUSIVE = new HashSet<String>();
    static {
        READ_ONLY.add("query_devices");
        READ_ONLY.add("query_networks");
        READ_ONLY.add("privilege_status");
        READ_ONLY.add("usb_info");
        READ_ONLY.add("adb_status");
        READ_ONLY.add("vulnerabilities");
        INTRUSIVE.add("open_module");
        INTRUSIVE.add("adb_shell");
        INTRUSIVE.add("mitm");
        INTRUSIVE.add("exploit");
        INTRUSIVE.add("root_action");
    }

    private AiPolicy() {}

    public static boolean isReadOnly(String tool) {
        return READ_ONLY.contains(tool);
    }

    public static boolean isIntrusive(String tool) {
        return INTRUSIVE.contains(tool);
    }

    public static Decision decide(String tool, int mode, boolean safeMode,
                                  boolean markedAuto) {
        if (tool == null || tool.isEmpty())
            return Decision.DENY;
        if (isReadOnly(tool))
            return Decision.ALLOW;
        if (mode == MODE_READ_ONLY)
            return Decision.DENY;
        if (isIntrusive(tool) || safeMode)
            return Decision.ASK;
        if (mode == MODE_AUTO_MARKED && markedAuto)
            return Decision.ALLOW;
        return Decision.ASK;
    }
}
