package org.csploit.android.ai;

/**
 * Paginas de modelos y plataformas indicadas por Dujani, y catalogo
 * de descargas GGUF compatibles con el motor local y con el
 * protocolo de herramientas internas (bloques csploit-action).
 * Solo modelos instruct/chat pequenos en Q4/Q5: los modelos base
 * o de imagen no siguen instrucciones ni piden herramientas.
 * URL directa, tamano exacto y SHA-256 son los publicados por
 * Hugging Face (API de metadatos LFS) al crear el catalogo; la
 * descarga verifica tamano y SHA-256 antes de integrar el modelo.
 */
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

    /** Modelo GGUF descargable dentro de la app. */
    public static final class DownloadableModel {
        public final String name;
        public final String fileName;
        public final String url;
        public final long sizeBytes;
        public final String sha256;
        public final String quantization;
        public final String note;

        DownloadableModel(String name, String fileName, String url,
                          long sizeBytes, String sha256,
                          String quantization, String note) {
            this.name = name;
            this.fileName = fileName;
            this.url = url;
            this.sizeBytes = sizeBytes;
            this.sha256 = sha256;
            this.quantization = quantization;
            this.note = note;
        }

        /** Etiqueta con cuantizacion y tamano para listas/dialogos. */
        public String label() {
            return name + " - " + quantization + " - "
                    + formatSize(sizeBytes);
        }
    }

    /**
     * Compatibles con llama.cpp local y con herramientas: instruct/
     * chat pequenos. Cuanto mayor el modelo, mas fiable pide
     * herramientas; el de 0.5B es el mas ligero y el menos fiable.
     * Recomendado para herramientas: Qwen2.5 1.5B Q4_K_M o superior.
     */
    public static final DownloadableModel[] DOWNLOADS = {
            new DownloadableModel(
                    "Qwen2.5 0.5B Instruct",
                    "qwen2.5-0.5b-instruct-q4_k_m.gguf",
                    "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF"
                            + "/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
                            + "?download=true",
                    491400032L,
                    "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db",
                    "Q4_K_M",
                    "El mas ligero; chat basico, herramientas poco fiables."),
            new DownloadableModel(
                    "Llama 3.2 1B Instruct",
                    "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                    "https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF"
                            + "/resolve/main/Llama-3.2-1B-Instruct-Q4_K_M.gguf"
                            + "?download=true",
                    807694464L,
                    "6f85a640a97cf2bf5b8e764087b1e83da0fdb51d7c9fab7d0fece9385611df83",
                    "Q4_K_M",
                    "Ligero y rapido; herramientas basicas."),
            new DownloadableModel(
                    "SmolLM2 1.7B Instruct",
                    "smollm2-1.7b-instruct-q4_k_m.gguf",
                    "https://huggingface.co/HuggingFaceTB/SmolLM2-1.7B-Instruct-GGUF"
                            + "/resolve/main/smollm2-1.7b-instruct-q4_k_m.gguf"
                            + "?download=true",
                    1055609536L,
                    "decd2598bc2c8ed08c19adc3c8fdd461ee19ed5708679d1c54ef54a5a30d4f33",
                    "Q4_K_M",
                    "Equilibrio tamano/calidad; sigue instrucciones."),
            new DownloadableModel(
                    "Qwen2.5 1.5B Instruct (recomendado)",
                    "qwen2.5-1.5b-instruct-q4_k_m.gguf",
                    "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF"
                            + "/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
                            + "?download=true",
                    1117320736L,
                    "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e",
                    "Q4_K_M",
                    "Recomendado: buen seguimiento de instrucciones y herramientas."),
            new DownloadableModel(
                    "Qwen2.5 1.5B Instruct Q5",
                    "qwen2.5-1.5b-instruct-q5_k_m.gguf",
                    "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF"
                            + "/resolve/main/qwen2.5-1.5b-instruct-q5_k_m.gguf"
                            + "?download=true",
                    1285494304L,
                    "b46661073c18e5b56a41fa320975f866a00def1ff08feef4718e013258896f8c",
                    "Q5_K_M",
                    "Mismo modelo con mas calidad que Q4; ocupa mas."),
            new DownloadableModel(
                    "Llama 3.2 3B Instruct",
                    "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
                    "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF"
                            + "/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf"
                            + "?download=true",
                    2019377696L,
                    "6c1a2b41161032677be168d354123594c0e6e67d2b9227c84f296ad037c728ff",
                    "Q4_K_M",
                    "El mas capaz con herramientas; necesita mas RAM.")
    };

    /** Tamano legible (MB/GB decimales como en las paginas). */
    public static String formatSize(long bytes) {
        if (bytes < 1000L * 1000L)
            return (bytes / 1000L) + " KB";
        if (bytes < 1000L * 1000L * 1000L)
            return String.format(java.util.Locale.ROOT, "%.0f MB",
                    bytes / (1000d * 1000d));
        return String.format(java.util.Locale.ROOT, "%.2f GB",
                bytes / (1000d * 1000d * 1000d));
    }

    /** Solo Q4/Q5 instruct/chat con URL directa HTTPS a un .gguf. */
    public static boolean isCompatibleDownload(DownloadableModel model) {
        if (model == null || model.url == null || model.fileName == null)
            return false;
        String quant = model.quantization == null
                ? "" : model.quantization.toUpperCase(java.util.Locale.ROOT);
        return model.url.startsWith("https://")
                && model.url.contains(".gguf")
                && model.fileName.toLowerCase(java.util.Locale.ROOT)
                        .endsWith(".gguf")
                && model.sizeBytes > 0
                && (quant.startsWith("Q4") || quant.startsWith("Q5"))
                && model.sha256 != null
                && model.sha256.matches("[0-9a-f]{64}");
    }

    private AiModelCatalog() {}

    /** RAM estimada: modelo + contexto/KV y margen del motor. */
    public static long estimatedRamBytes(long modelBytes) {
        if (modelBytes <= 0)
            return 0;
        return (long) (modelBytes * 1.25d) + 512L * 1024L * 1024L;
    }
}
