package org.csploit.android.ai;

/** Paginas de modelos y plataformas indicadas por Dujani. */
public final class AiModelCatalog {
    public static final class Entry {
        public final String name;
        public final String url;
        public final String note;

        Entry(String name, String url, String note) {
            this.name = name;
            this.url = url;
            this.note = note;
        }
    }

    public static final Entry[] ENTRIES = {
            new Entry("Hugging Face", "https://huggingface.co/models",
                    "Modelos GGUF: busca instruct/chat y cuantizacion Q4/Q5."),
            new Entry("Ollama", "https://ollama.com/library",
                    "Modelos para servidor local Ollama en tu red."),
            new Entry("ModelScope", "https://modelscope.cn/models",
                    "Modelos abiertos, revisa formato GGUF y licencia."),
            new Entry("GitHub - Local LLM",
                    "https://github.com/topics/local-llm",
                    "Proyectos y modelos locales de la comunidad."),
            new Entry("Kaggle Models", "https://www.kaggle.com/models",
                    "Modelos publicados; revisa formato y licencia."),
            new Entry("Civitai", "https://civitai.com/",
                    "Sobre todo imagen, no LLM de texto: no sirve para chat GGUF."),
            new Entry("llama.cpp", "https://github.com/ggml-org/llama.cpp",
                    "Motor local GGUF usado en el telefono."),
            new Entry("LM Studio", "https://lmstudio.ai/",
                    "Servidor local compatible con OpenAI en tu computadora."),
            new Entry("Jan AI", "https://jan.ai/",
                    "IA local en computadora, modelos GGUF."),
            new Entry("Open WebUI",
                    "https://github.com/open-webui/open-webui",
                    "Interfaz web para Ollama y APIs compatibles."),
            new Entry("Unsloth", "https://unsloth.ai/",
                    "Entrenamiento y modelos optimizados; revisa GGUF.")
    };

    private AiModelCatalog() {}

    /** RAM estimada: modelo + contexto/KV y margen del motor. */
    public static long estimatedRamBytes(long modelBytes) {
        if (modelBytes <= 0)
            return 0;
        return (long) (modelBytes * 1.25d) + 512L * 1024L * 1024L;
    }
}
