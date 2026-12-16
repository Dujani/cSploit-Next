package org.csploit.android.ai;

/** Proveedores de IA: API en la nube, servidor local en LAN y telefono. */
public enum AiProvider {
    GEMINI("Gemini", "https://generativelanguage.googleapis.com/v1beta/openai",
            "gemini-2.5-flash", true, false),
    GROQ("Groq", "https://api.groq.com/openai/v1",
            "llama-3.3-70b-versatile", true, false),
    OPENROUTER("OpenRouter", "https://openrouter.ai/api/v1",
            "openai/gpt-oss-20b:free", true, false),
    OPENAI("OpenAI", "https://api.openai.com/v1", "gpt-4o-mini", true, false),
    ANTHROPIC("Anthropic", "https://api.anthropic.com/v1",
            "claude-sonnet-4-5", true, false),
    CUSTOM("Personalizado compatible con OpenAI", "", "", true, false),
    OLLAMA("Ollama (red local)", "http://192.168.1.10:11434/v1", "", false, true),
    LM_STUDIO("LM Studio (red local)", "http://192.168.1.10:1234/v1", "", false, true),
    LOCAL_PHONE("Local en el telefono (GGUF)", "", "", false, true);

    public final String label;
    public final String defaultBaseUrl;
    public final String defaultModel;
    public final boolean cloud;
    public final boolean local;

    AiProvider(String label, String defaultBaseUrl, String defaultModel,
               boolean cloud, boolean local) {
        this.label = label;
        this.defaultBaseUrl = defaultBaseUrl;
        this.defaultModel = defaultModel;
        this.cloud = cloud;
        this.local = local;
    }

    public boolean isAnthropic() {
        return this == ANTHROPIC;
    }

    public static AiProvider fromName(String name) {
        if (name != null) {
            for (AiProvider provider : values()) {
                if (provider.name().equals(name))
                    return provider;
            }
        }
        return GEMINI;
    }

    /** Normaliza una URL base sin barra final; vacia si no es valida. */
    public static String normalizeBaseUrl(String url) {
        if (url == null)
            return "";
        String clean = url.trim();
        while (clean.endsWith("/"))
            clean = clean.substring(0, clean.length() - 1);
        if (!clean.startsWith("https://") && !clean.startsWith("http://"))
            return "";
        return clean;
    }
}
