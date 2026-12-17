package org.csploit.android.ai

import java.util.Locale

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
class AiModelCatalog private constructor() {

    class Entry internal constructor(
        @JvmField val name: String,
        @JvmField val url: String,
        @JvmField val note: String
    )

    /** Modelo GGUF descargable dentro de la app. */
    class DownloadableModel internal constructor(
        @JvmField val name: String,
        @JvmField val fileName: String?,
        @JvmField val url: String?,
        @JvmField val sizeBytes: Long,
        @JvmField val sha256: String?,
        @JvmField val quantization: String?,
        @JvmField val note: String
    ) {
        /** Etiqueta con cuantizacion y tamano para listas/dialogos. */
        fun label(): String {
            return name + " - " + quantization + " - " +
                    formatSize(sizeBytes)
        }
    }

    companion object {
        @JvmField
        val ENTRIES: Array<Entry> = arrayOf(
            Entry(
                "Hugging Face", "https://huggingface.co/models",
                "Modelos GGUF: busca instruct/chat y cuantizacion Q4/Q5."
            ),
            Entry(
                "Ollama", "https://ollama.com/library",
                "Modelos para servidor local Ollama en tu red."
            ),
            Entry(
                "ModelScope", "https://modelscope.cn/models",
                "Modelos abiertos, revisa formato GGUF y licencia."
            ),
            Entry(
                "GitHub - Local LLM",
                "https://github.com/topics/local-llm",
                "Proyectos y modelos locales de la comunidad."
            ),
            Entry(
                "Kaggle Models", "https://www.kaggle.com/models",
                "Modelos publicados; revisa formato y licencia."
            ),
            Entry(
                "Civitai", "https://civitai.com/",
                "Sobre todo imagen, no LLM de texto: no sirve para chat GGUF."
            ),
            Entry(
                "llama.cpp", "https://github.com/ggml-org/llama.cpp",
                "Motor local GGUF usado en el telefono."
            ),
            Entry(
                "LM Studio", "https://lmstudio.ai/",
                "Servidor local compatible con OpenAI en tu computadora."
            ),
            Entry(
                "Jan AI", "https://jan.ai/",
                "IA local en computadora, modelos GGUF."
            ),
            Entry(
                "Open WebUI",
                "https://github.com/open-webui/open-webui",
                "Interfaz web para Ollama y APIs compatibles."
            ),
            Entry(
                "Unsloth", "https://unsloth.ai/",
                "Entrenamiento y modelos optimizados; revisa GGUF."
            )
        )

        /**
         * Compatibles con llama.cpp local y con herramientas: instruct/
         * chat pequenos. Cuanto mayor el modelo, mas fiable pide
         * herramientas; el de 0.5B es el mas ligero y el menos fiable.
         * Recomendado para herramientas: Qwen2.5 1.5B Q4_K_M o superior.
         */
        @JvmField
        val DOWNLOADS: Array<DownloadableModel> = arrayOf(
            DownloadableModel(
                "Qwen2.5 0.5B Instruct",
                "qwen2.5-0.5b-instruct-q4_k_m.gguf",
                "https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF" +
                        "/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf" +
                        "?download=true",
                491400032L,
                "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db",
                "Q4_K_M",
                "El mas ligero; chat basico, herramientas poco fiables."
            ),
            DownloadableModel(
                "Llama 3.2 1B Instruct",
                "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                "https://huggingface.co/bartowski/Llama-3.2-1B-Instruct-GGUF" +
                        "/resolve/main/Llama-3.2-1B-Instruct-Q4_K_M.gguf" +
                        "?download=true",
                807694464L,
                "6f85a640a97cf2bf5b8e764087b1e83da0fdb51d7c9fab7d0fece9385611df83",
                "Q4_K_M",
                "Ligero y rapido; herramientas basicas."
            ),
            DownloadableModel(
                "SmolLM2 1.7B Instruct",
                "smollm2-1.7b-instruct-q4_k_m.gguf",
                "https://huggingface.co/HuggingFaceTB/SmolLM2-1.7B-Instruct-GGUF" +
                        "/resolve/main/smollm2-1.7b-instruct-q4_k_m.gguf" +
                        "?download=true",
                1055609536L,
                "decd2598bc2c8ed08c19adc3c8fdd461ee19ed5708679d1c54ef54a5a30d4f33",
                "Q4_K_M",
                "Equilibrio tamano/calidad; sigue instrucciones."
            ),
            DownloadableModel(
                "Qwen2.5 1.5B Instruct (recomendado)",
                "qwen2.5-1.5b-instruct-q4_k_m.gguf",
                "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF" +
                        "/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf" +
                        "?download=true",
                1117320736L,
                "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e",
                "Q4_K_M",
                "Recomendado: buen seguimiento de instrucciones y herramientas."
            ),
            DownloadableModel(
                "Qwen2.5 1.5B Instruct Q5",
                "qwen2.5-1.5b-instruct-q5_k_m.gguf",
                "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF" +
                        "/resolve/main/qwen2.5-1.5b-instruct-q5_k_m.gguf" +
                        "?download=true",
                1285494304L,
                "b46661073c18e5b56a41fa320975f866a00def1ff08feef4718e013258896f8c",
                "Q5_K_M",
                "Mismo modelo con mas calidad que Q4; ocupa mas."
            ),
            DownloadableModel(
                "Llama 3.2 3B Instruct",
                "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
                "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF" +
                        "/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf" +
                        "?download=true",
                2019377696L,
                "6c1a2b41161032677be168d354123594c0e6e67d2b9227c84f296ad037c728ff",
                "Q4_K_M",
                "El mas capaz con herramientas; necesita mas RAM."
            )
        )

        /** Tamano legible (MB/GB decimales como en las paginas). */
        @JvmStatic
        fun formatSize(bytes: Long): String {
            if (bytes < 1000L * 1000L)
                return (bytes / 1000L).toString() + " KB"
            if (bytes < 1000L * 1000L * 1000L)
                return String.format(
                    Locale.ROOT, "%.0f MB",
                    bytes / (1000.0 * 1000.0)
                )
            return String.format(
                Locale.ROOT, "%.2f GB",
                bytes / (1000.0 * 1000.0 * 1000.0)
            )
        }

        /** Solo Q4/Q5 instruct/chat con URL directa HTTPS a un .gguf. */
        @JvmStatic
        fun isCompatibleDownload(model: DownloadableModel?): Boolean {
            if (model == null || model.url == null || model.fileName == null)
                return false
            val quant = model.quantization?.uppercase(Locale.ROOT) ?: ""
            return model.url.startsWith("https://") &&
                    model.url.contains(".gguf") &&
                    model.fileName.lowercase(Locale.ROOT)
                        .endsWith(".gguf") &&
                    model.sizeBytes > 0 &&
                    (quant.startsWith("Q4") || quant.startsWith("Q5")) &&
                    model.sha256 != null &&
                    model.sha256.matches("[0-9a-f]{64}".toRegex())
        }

        /** RAM estimada: modelo + contexto/KV y margen del motor. */
        @JvmStatic
        fun estimatedRamBytes(modelBytes: Long): Long {
            if (modelBytes <= 0)
                return 0
            return (modelBytes * 1.25).toLong() + 512L * 1024L * 1024L
        }
    }
}
