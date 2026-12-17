package org.csploit.android.ai;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Cliente IA: OpenAI-compatible para Gemini/Groq/OpenRouter/OpenAI/
 * personalizado/Ollama/LM Studio y adaptador nativo Anthropic.
 * HTTP en claro solo por socket crudo para servidores LAN locales;
 * la nube siempre https. Sin claves en logs.
 */
public final class AiClient {
    public static final class ToolCall {
        public final String id;
        public final String name;
        public final JSONObject arguments;

        public ToolCall(String id, String name, JSONObject arguments) {
            this.id = id;
            this.name = name;
            this.arguments = arguments;
        }
    }

    public static final class Response {
        public final String text;
        public final List<ToolCall> toolCalls;

        public Response(String text, List<ToolCall> toolCalls) {
            this.text = text == null ? "" : text;
            this.toolCalls = toolCalls;
        }
    }

    public static final class Message {
        public final String role;
        public final String content;
        public final String toolCallId;
        public final String toolName;

        public Message(String role, String content) {
            this(role, content, null, null);
        }

        public Message(String role, String content, String toolCallId,
                       String toolName) {
            this.role = role;
            this.content = content == null ? "" : content;
            this.toolCallId = toolCallId;
            this.toolName = toolName;
        }
    }

    private volatile boolean cancelled;

    public void cancel() {
        cancelled = true;
    }

    public List<String> listModels(AiProvider provider, String baseUrl,
                                   String apiKey) throws Exception {
        String base = AiProvider.normalizeBaseUrl(baseUrl);
        if (base.isEmpty())
            throw new IllegalArgumentException("URL base no valida");
        String body = request("GET", base + "/models", provider, apiKey, null);
        JSONObject json = new JSONObject(body);
        JSONArray data = json.optJSONArray("data");
        List<String> models = new ArrayList<String>();
        if (data != null) {
            for (int i = 0; i < data.length(); i++) {
                String id = data.optJSONObject(i) == null ? ""
                        : data.optJSONObject(i).optString("id", "");
                if (!id.isEmpty())
                    models.add(id);
            }
        }
        return models;
    }

    public String testConnection(AiProvider provider, String baseUrl,
                                 String model, String apiKey) throws Exception {
        List<Message> messages = new ArrayList<Message>();
        messages.add(new Message("user", "Responde solo: OK"));
        Response response = chat(provider, baseUrl, model, apiKey,
                "Eres un asistente de prueba.", messages, false);
        return response.text.trim().isEmpty()
                ? "Conexion correcta, respuesta vacia del modelo."
                : "Conexion correcta: " + response.text.trim();
    }

    public Response chat(AiProvider provider, String baseUrl, String model,
                         String apiKey, String system,
                         List<Message> history, boolean withTools)
            throws Exception {
        return chat(provider, baseUrl, model, apiKey, system, history,
                withTools, 0.7f, 4096);
    }

    public Response chat(AiProvider provider, String baseUrl, String model,
                         String apiKey, String system,
                         List<Message> history, boolean withTools,
                         float temperature, int contextTokens)
            throws Exception {
        cancelled = false;
        String base = AiProvider.normalizeBaseUrl(baseUrl);
        if (base.isEmpty())
            throw new IllegalArgumentException("URL base no valida");
        if (model == null || model.trim().isEmpty())
            throw new IllegalArgumentException("Falta el modelo");
        if (provider.cloud && !base.startsWith("https://"))
            throw new IllegalArgumentException(
                    "Los proveedores en la nube exigen https");
        if (provider.isAnthropic())
            return anthropicChat(base, model.trim(), apiKey, system,
                    history, withTools, temperature, contextTokens);
        return openAiChat(provider, base, model.trim(), apiKey, system,
                history, withTools, temperature, contextTokens);
    }

    private Response openAiChat(AiProvider provider, String base,
                                String model, String apiKey, String system,
                                List<Message> history, boolean withTools,
                                float temperature, int contextTokens)
            throws Exception {
        JSONArray messages = new JSONArray();
        JSONObject systemMessage = new JSONObject();
        systemMessage.put("role", "system");
        systemMessage.put("content", system);
        messages.put(systemMessage);
        for (Message message : history) {
            JSONObject item = new JSONObject();
            item.put("role", message.role);
            item.put("content", message.content);
            if ("tool".equals(message.role) && message.toolCallId != null)
                item.put("tool_call_id", message.toolCallId);
            messages.put(item);
        }
        JSONObject payload = new JSONObject();
        payload.put("model", model);
        payload.put("messages", messages);
        payload.put("temperature",
                Math.max(0f, Math.min(1f, temperature)));
        payload.put("max_tokens",
                Math.max(256, Math.min(2048, contextTokens / 2)));
        if (withTools) {
            payload.put("tools", AiTools.openAiDefinitions());
            payload.put("tool_choice", "auto");
            if (provider == AiProvider.OPENROUTER) {
                JSONObject routing = new JSONObject();
                routing.put("require_parameters", true);
                payload.put("provider", routing);
            }
        }
        String body = request("POST", base + "/chat/completions", provider,
                apiKey, payload.toString());
        JSONObject json = new JSONObject(body);
        JSONArray choices = json.optJSONArray("choices");
        if (choices == null || choices.length() == 0)
            throw new IllegalStateException("Respuesta sin choices: "
                    + abbreviate(body));
        JSONObject message = choices.getJSONObject(0).optJSONObject("message");
        if (message == null)
            throw new IllegalStateException("Respuesta sin mensaje");
        List<ToolCall> calls = new ArrayList<ToolCall>();
        JSONArray toolCalls = message.optJSONArray("tool_calls");
        if (toolCalls != null) {
            for (int i = 0; i < toolCalls.length(); i++) {
                JSONObject call = toolCalls.optJSONObject(i);
                if (call == null)
                    continue;
                JSONObject function = call.optJSONObject("function");
                if (function == null)
                    continue;
                String name = function.optString("name", "");
                JSONObject arguments = new JSONObject();
                String rawArguments = function.optString("arguments", "{}");
                try {
                    arguments = new JSONObject(rawArguments);
                } catch (Exception ignored) {
                }
                String id = call.optString("id", "");
                if (id.isEmpty())
                    id = name + "_" + i;
                if (AiTools.isKnownTool(name))
                    calls.add(new ToolCall(id, name, arguments));
            }
        }
        String text = message.optString("content", "");
        if (calls.isEmpty())
            calls.addAll(structuredCalls(text));
        return new Response(AiActionParser.stripActions(text), calls);
    }

    private Response anthropicChat(String base, String model, String apiKey,
                                   String system, List<Message> history,
                                   boolean withTools, float temperature,
                                   int contextTokens) throws Exception {
        JSONArray messages = new JSONArray();
        for (Message message : history) {
            if ("tool".equals(message.role)) {
                JSONObject block = new JSONObject();
                block.put("type", "tool_result");
                block.put("tool_use_id", message.toolCallId);
                block.put("content", message.content);
                JSONArray content = new JSONArray();
                content.put(block);
                JSONObject item = new JSONObject();
                item.put("role", "user");
                item.put("content", content);
                messages.put(item);
            } else if (!"system".equals(message.role)) {
                JSONObject item = new JSONObject();
                item.put("role", message.role);
                item.put("content", message.content);
                messages.put(item);
            }
        }
        JSONObject payload = new JSONObject();
        payload.put("model", model);
        payload.put("temperature",
                Math.max(0f, Math.min(1f, temperature)));
        payload.put("max_tokens",
                Math.max(256, Math.min(2048, contextTokens / 2)));
        payload.put("system", system);
        payload.put("messages", messages);
        if (withTools) {
            JSONArray tools = new JSONArray();
            JSONArray definitions = AiTools.openAiDefinitions();
            for (int i = 0; i < definitions.length(); i++) {
                JSONObject function = definitions.getJSONObject(i)
                        .getJSONObject("function");
                JSONObject tool = new JSONObject();
                tool.put("name", function.getString("name"));
                tool.put("description", function.getString("description"));
                tool.put("input_schema", function.getJSONObject("parameters"));
                tools.put(tool);
            }
            payload.put("tools", tools);
        }
        String body = request("POST", base + "/messages",
                AiProvider.ANTHROPIC, apiKey, payload.toString());
        JSONObject json = new JSONObject(body);
        JSONArray content = json.optJSONArray("content");
        StringBuilder text = new StringBuilder();
        List<ToolCall> calls = new ArrayList<ToolCall>();
        if (content != null) {
            for (int i = 0; i < content.length(); i++) {
                JSONObject block = content.optJSONObject(i);
                if (block == null)
                    continue;
                if ("text".equals(block.optString("type"))) {
                    text.append(block.optString("text", ""));
                } else if ("tool_use".equals(block.optString("type"))) {
                    String name = block.optString("name", "");
                    JSONObject input = block.optJSONObject("input");
                    if (AiTools.isKnownTool(name)) {
                        calls.add(new ToolCall(block.optString("id", name),
                                name, input == null ? new JSONObject() : input));
                    }
                }
            }
        }
        if (calls.isEmpty())
            calls.addAll(structuredCalls(text.toString()));
        return new Response(AiActionParser.stripActions(text.toString()), calls);
    }

    private List<ToolCall> structuredCalls(String text) {
        List<ToolCall> calls = new ArrayList<ToolCall>();
        int index = 0;
        for (AiActionParser.Action action : AiActionParser.parse(text)) {
            calls.add(new ToolCall("structured_" + index++, action.tool,
                    action.arguments));
        }
        return calls;
    }

    private String request(String method, String url, AiProvider provider,
                           String apiKey, String payload) throws Exception {
        if (cancelled)
            throw new IllegalStateException("Cancelado");
        if (url.startsWith("http://"))
            return rawHttp(method, url, provider, apiKey, payload);
        HttpURLConnection connection = (HttpURLConnection)
                new URL(url).openConnection();
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(120000);
        connection.setRequestMethod(method);
        connection.setRequestProperty("Content-Type", "application/json");
        applyAuth(connection, provider, apiKey);
        if (payload != null) {
            connection.setDoOutput(true);
            OutputStream out = connection.getOutputStream();
            out.write(payload.getBytes(StandardCharsets.UTF_8));
            out.close();
        }
        int code = connection.getResponseCode();
        InputStream stream = code >= 200 && code < 300
                ? connection.getInputStream() : connection.getErrorStream();
        String body = readAll(stream);
        if (code < 200 || code >= 300)
            throw new IllegalStateException("HTTP " + code + ": "
                    + abbreviate(body));
        return body;
    }

    private void applyAuth(HttpURLConnection connection, AiProvider provider,
                           String apiKey) {
        if (apiKey == null || apiKey.trim().isEmpty())
            return;
        if (provider.isAnthropic()) {
            connection.setRequestProperty("x-api-key", apiKey.trim());
            connection.setRequestProperty("anthropic-version", "2023-06-01");
        } else {
            connection.setRequestProperty("Authorization",
                    "Bearer " + apiKey.trim());
        }
        if (provider == AiProvider.OPENROUTER)
            connection.setRequestProperty("X-Title", "cSploit");
    }

    /** HTTP/1.1 por socket para Ollama/LM Studio en LAN sin cleartext global. */
    private String rawHttp(String method, String url, AiProvider provider,
                           String apiKey, String payload) throws Exception {
        URI uri = URI.create(url);
        int port = uri.getPort() > 0 ? uri.getPort() : 80;
        String path = uri.getRawPath() == null || uri.getRawPath().isEmpty()
                ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null)
            path += "?" + uri.getRawQuery();
        Socket socket = new Socket();
        try {
            socket.connect(new java.net.InetSocketAddress(uri.getHost(), port),
                    10000);
            socket.setSoTimeout(120000);
            StringBuilder head = new StringBuilder();
            head.append(method).append(' ').append(path)
                    .append(" HTTP/1.1\r\nHost: ").append(uri.getHost())
                    .append(':').append(port)
                    .append("\r\nContent-Type: application/json\r\n")
                    .append("Connection: close\r\n");
            if (apiKey != null && !apiKey.trim().isEmpty())
                head.append("Authorization: Bearer ")
                        .append(apiKey.trim()).append("\r\n");
            byte[] bodyBytes = payload == null ? new byte[0]
                    : payload.getBytes(StandardCharsets.UTF_8);
            head.append("Content-Length: ").append(bodyBytes.length)
                    .append("\r\n\r\n");
            OutputStream out = socket.getOutputStream();
            out.write(head.toString().getBytes(StandardCharsets.UTF_8));
            out.write(bodyBytes);
            out.flush();
            String raw = readAll(socket.getInputStream());
            int split = raw.indexOf("\r\n\r\n");
            if (split < 0)
                throw new IllegalStateException("Respuesta HTTP no valida");
            String headers = raw.substring(0, split);
            String body = raw.substring(split + 4);
            if (headers.toLowerCase().contains("transfer-encoding: chunked"))
                body = decodeChunked(body);
            int code = 0;
            String[] first = headers.split(" ");
            if (first.length > 1) {
                try { code = Integer.parseInt(first[1]); } catch (Exception ignored) {}
            }
            if (code < 200 || code >= 300)
                throw new IllegalStateException("HTTP " + code + ": "
                        + abbreviate(body));
            return body;
        } finally {
            try { socket.close(); } catch (Exception ignored) {}
        }
    }

    private String decodeChunked(String body) {
        StringBuilder result = new StringBuilder();
        int index = 0;
        while (index < body.length()) {
            int lineEnd = body.indexOf("\r\n", index);
            if (lineEnd < 0)
                break;
            int size;
            try {
                size = Integer.parseInt(body.substring(index, lineEnd).trim(), 16);
            } catch (Exception e) {
                break;
            }
            if (size <= 0)
                break;
            int start = lineEnd + 2;
            result.append(body, start, Math.min(body.length(), start + size));
            index = start + size + 2;
        }
        return result.toString();
    }

    private String readAll(InputStream stream) throws Exception {
        if (stream == null)
            return "";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = stream.read(buffer)) != -1) {
            if (cancelled)
                throw new IllegalStateException("Cancelado");
            out.write(buffer, 0, read);
            if (out.size() > 4 * 1024 * 1024)
                break;
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private String abbreviate(String text) {
        if (text == null)
            return "";
        String clean = text.replaceAll(
                "(?i)(api[_-]?key|authorization|bearer)\\s*[:=]?\\s*[^\\s,}\"]+",
                "$1 [oculto]");
        return clean.length() > 500 ? clean.substring(0, 500) + "..." : clean;
    }
}
