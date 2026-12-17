package org.csploit.android.ai;

import android.os.Build;

import net.ladenthin.llama.parameters.InferenceParameters;
import net.ladenthin.llama.LlamaModel;
import net.ladenthin.llama.parameters.ModelParameters;

import java.io.File;
import java.util.List;

/**
 * Motor GGUF local en el telefono con llama.cpp Android
 * (net.ladenthin:llama-android, MIT). Solo Android 9+ por el AAR;
 * en versiones anteriores se declara no disponible, sin fingir.
 */
public final class LocalLlamaEngine {
    private LlamaModel model;
    private String loadedPath = "";

    public static boolean isSupported() {
        return Build.VERSION.SDK_INT >= 28;
    }

    public synchronized String chat(String modelPath, String system,
                                    List<AiClient.Message> history)
            throws Exception {
        return chat(modelPath, system, history, 0.7f, 4096);
    }

    public synchronized String chat(String modelPath, String system,
                                    List<AiClient.Message> history,
                                    float temperature, int contextTokens)
            throws Exception {
        if (!isSupported())
            throw new IllegalStateException(
                    "El motor GGUF local requiere Android 9 o superior.");
        File file = new File(modelPath == null ? "" : modelPath);
        if (!file.isFile())
            throw new IllegalStateException(
                    "Modelo GGUF no encontrado. Importalo o descargalo primero.");
        if (model == null || !file.getAbsolutePath().equals(loadedPath)) {
            close();
            ModelParameters parameters = new ModelParameters()
                    .setModel(file.getAbsolutePath())
                    .setGpuLayers(0);
            model = new LlamaModel(parameters);
            loadedPath = file.getAbsolutePath();
        }
        StringBuilder prompt = new StringBuilder();
        prompt.append(system).append("\n\n");
        for (AiClient.Message message : history) {
            if ("user".equals(message.role))
                prompt.append("Usuario: ").append(message.content).append('\n');
            else if ("assistant".equals(message.role))
                prompt.append("Asistente: ").append(message.content).append('\n');
            else if ("tool".equals(message.role))
                prompt.append("Resultado herramienta ")
                        .append(message.toolName == null ? "" : message.toolName)
                        .append(": ").append(message.content).append('\n');
        }
        prompt.append("Asistente:");
        String promptText = prompt.toString();
        int maxChars = Math.max(4096, contextTokens * 4);
        if (promptText.length() > maxChars)
            promptText = promptText.substring(
                    promptText.length() - maxChars);
        InferenceParameters inference = new InferenceParameters(promptText)
                .withTemperature(Math.max(0f, Math.min(1f, temperature)))
                .withStopStrings("Usuario:");
        String response = model.complete(inference);
        return response == null ? "" : response.trim();
    }

    public synchronized void close() {
        if (model != null) {
            try { model.close(); } catch (Exception ignored) {}
            model = null;
            loadedPath = "";
        }
    }
}
