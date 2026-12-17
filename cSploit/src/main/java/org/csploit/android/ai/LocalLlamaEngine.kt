package org.csploit.android.ai

import android.os.Build
import net.ladenthin.llama.LlamaModel
import net.ladenthin.llama.parameters.InferenceParameters
import net.ladenthin.llama.parameters.ModelParameters
import java.io.File

/**
 * Motor GGUF local en el telefono con llama.cpp Android
 * (net.ladenthin:llama-android, MIT). Solo Android 9+ por el AAR;
 * en versiones anteriores se declara no disponible, sin fingir.
 */
class LocalLlamaEngine {
    private var model: LlamaModel? = null
    private var loadedPath: String = ""

    @Synchronized
    @Throws(Exception::class)
    fun chat(
        modelPath: String?, system: String?,
        history: MutableList<AiClient.Message>
    ): String {
        return chat(modelPath, system, history, 0.7f, 4096)
    }

    @Synchronized
    @Throws(Exception::class)
    fun chat(
        modelPath: String?, system: String?,
        history: MutableList<AiClient.Message>,
        temperature: Float, contextTokens: Int
    ): String {
        if (!isSupported())
            throw IllegalStateException(
                "El motor GGUF local requiere Android 9 o superior."
            )
        val file = File(modelPath ?: "")
        if (!file.isFile())
            throw IllegalStateException(
                "Modelo GGUF no encontrado. Importalo o descargalo primero."
            )
        if (model == null || file.getAbsolutePath() != loadedPath) {
            close()
            val parameters = ModelParameters()
                .setModel(file.getAbsolutePath())
                .setGpuLayers(0)
            model = LlamaModel(parameters)
            loadedPath = file.getAbsolutePath()
        }
        val prompt = StringBuilder()
        prompt.append(system).append("\n\n")
        for (message in history) {
            if ("user" == message.role)
                prompt.append("Usuario: ").append(message.content).append('\n')
            else if ("assistant" == message.role)
                prompt.append("Asistente: ").append(message.content).append('\n')
            else if ("tool" == message.role)
                prompt.append("Resultado herramienta ")
                    .append(message.toolName ?: "")
                    .append(": ").append(message.content).append('\n')
        }
        prompt.append("Asistente:")
        var promptText = prompt.toString()
        val maxChars = Math.max(4096, contextTokens * 4)
        if (promptText.length > maxChars)
            promptText = promptText.substring(
                promptText.length - maxChars
            )
        val inference = InferenceParameters(promptText)
            .withTemperature(Math.max(0f, Math.min(1f, temperature)))
            .withStopStrings("Usuario:")
        val response = model!!.complete(inference)
        return response?.trim() ?: ""
    }

    @Synchronized
    fun close() {
        if (model != null) {
            try {
                model!!.close()
            } catch (ignored: Exception) {
            }
            model = null
            loadedPath = ""
        }
    }

    companion object {
        @JvmStatic
        fun isSupported(): Boolean {
            return Build.VERSION.SDK_INT >= 28
        }
    }
}
