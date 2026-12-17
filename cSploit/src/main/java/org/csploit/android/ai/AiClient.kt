package org.csploit.android.ai

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import java.nio.charset.StandardCharsets
import java.util.ArrayList
import java.util.Locale

/**
 * Cliente IA: OpenAI-compatible para Gemini/Groq/OpenRouter/OpenAI/
 * personalizado/Ollama/LM Studio y adaptador nativo Anthropic.
 * HTTP en claro solo por socket crudo para servidores LAN locales;
 * la nube siempre https. Sin claves en logs.
 */
class AiClient {

    class ToolCall(
        @JvmField val id: String,
        @JvmField val name: String,
        @JvmField val arguments: JSONObject
    )

    class Response(text: String?, toolCalls: MutableList<ToolCall>?) {
        @JvmField
        val text: String = text ?: ""

        @JvmField
        val toolCalls: MutableList<ToolCall>? = toolCalls
    }

    class Message(
        role: String?, content: String?, toolCallId: String?,
        toolName: String?
    ) {
        @JvmField
        val role: String? = role

        @JvmField
        val content: String = content ?: ""

        @JvmField
        val toolCallId: String? = toolCallId

        @JvmField
        val toolName: String? = toolName

        constructor(role: String?, content: String?) : this(role, content, null, null)
    }

    @Volatile
    private var cancelled: Boolean = false

    fun cancel() {
        cancelled = true
    }

    @Throws(Exception::class)
    fun listModels(
        provider: AiProvider, baseUrl: String?,
        apiKey: String?
    ): MutableList<String> {
        val base = AiProvider.normalizeBaseUrl(baseUrl)
        if (base.isEmpty())
            throw IllegalArgumentException("URL base no valida")
        val body = request("GET", base + "/models", provider, apiKey, null)
        val json = JSONObject(body)
        val data = json.optJSONArray("data")
        val models = ArrayList<String>()
        if (data != null) {
            for (i in 0 until data.length()) {
                val id = if (data.optJSONObject(i) == null) ""
                else data.optJSONObject(i).optString("id", "")
                if (id.isNotEmpty())
                    models.add(id)
            }
        }
        return models
    }

    @Throws(Exception::class)
    fun testConnection(
        provider: AiProvider, baseUrl: String?,
        model: String?, apiKey: String?
    ): String {
        val messages = ArrayList<Message>()
        messages.add(Message("user", "Responde solo: OK"))
        val response = chat(
            provider, baseUrl, model, apiKey,
            "Eres un asistente de prueba.", messages, false
        )
        return if (response.text.trim().isEmpty())
            "Conexion correcta, respuesta vacia del modelo."
        else "Conexion correcta: " + response.text.trim()
    }

    @Throws(Exception::class)
    fun chat(
        provider: AiProvider, baseUrl: String?, model: String?,
        apiKey: String?, system: String?,
        history: MutableList<Message>, withTools: Boolean
    ): Response {
        return chat(
            provider, baseUrl, model, apiKey, system, history,
            withTools, 0.7f, 4096
        )
    }

    @Throws(Exception::class)
    fun chat(
        provider: AiProvider, baseUrl: String?, model: String?,
        apiKey: String?, system: String?,
        history: MutableList<Message>, withTools: Boolean,
        temperature: Float, contextTokens: Int
    ): Response {
        cancelled = false
        val base = AiProvider.normalizeBaseUrl(baseUrl)
        if (base.isEmpty())
            throw IllegalArgumentException("URL base no valida")
        if (model == null || model.trim().isEmpty())
            throw IllegalArgumentException("Falta el modelo")
        if (provider.cloud && !base.startsWith("https://"))
            throw IllegalArgumentException(
                "Los proveedores en la nube exigen https"
            )
        if (provider.isAnthropic())
            return anthropicChat(
                base, model.trim(), apiKey, system,
                history, withTools, temperature, contextTokens
            )
        return openAiChat(
            provider, base, model.trim(), apiKey, system,
            history, withTools, temperature, contextTokens
        )
    }

    @Throws(Exception::class)
    private fun openAiChat(
        provider: AiProvider, base: String,
        model: String, apiKey: String?, system: String?,
        history: MutableList<Message>, withTools: Boolean,
        temperature: Float, contextTokens: Int
    ): Response {
        val messages = JSONArray()
        val systemMessage = JSONObject()
        systemMessage.put("role", "system")
        systemMessage.put("content", system)
        messages.put(systemMessage)
        for (message in history) {
            val item = JSONObject()
            item.put("role", message.role)
            item.put("content", message.content)
            if ("tool" == message.role && message.toolCallId != null)
                item.put("tool_call_id", message.toolCallId)
            messages.put(item)
        }
        val payload = JSONObject()
        payload.put("model", model)
        payload.put("messages", messages)
        payload.put(
            "temperature",
            Math.max(0f, Math.min(1f, temperature)).toDouble()
        )
        payload.put(
            "max_tokens",
            Math.max(256, Math.min(2048, contextTokens / 2))
        )
        if (withTools) {
            payload.put("tools", AiTools.openAiDefinitions())
            payload.put("tool_choice", "auto")
            if (provider == AiProvider.OPENROUTER) {
                val routing = JSONObject()
                routing.put("require_parameters", true)
                payload.put("provider", routing)
            }
        }
        val body = request(
            "POST", base + "/chat/completions", provider,
            apiKey, payload.toString()
        )
        val json = JSONObject(body)
        val choices = json.optJSONArray("choices")
        if (choices == null || choices.length() == 0)
            throw IllegalStateException(
                "Respuesta sin choices: " +
                        abbreviate(body)
            )
        val message = choices.getJSONObject(0).optJSONObject("message")
            ?: throw IllegalStateException("Respuesta sin mensaje")
        val calls = ArrayList<ToolCall>()
        val toolCalls = message.optJSONArray("tool_calls")
        if (toolCalls != null) {
            for (i in 0 until toolCalls.length()) {
                val call = toolCalls.optJSONObject(i) ?: continue
                val function = call.optJSONObject("function") ?: continue
                val name = function.optString("name", "")
                var arguments = JSONObject()
                val rawArguments = function.optString("arguments", "{}")
                try {
                    arguments = JSONObject(rawArguments)
                } catch (ignored: Exception) {
                }
                var id = call.optString("id", "")
                if (id.isEmpty())
                    id = name + "_" + i
                if (AiTools.isKnownTool(name))
                    calls.add(ToolCall(id, name, arguments))
            }
        }
        val text = message.optString("content", "")
        if (calls.isEmpty())
            calls.addAll(structuredCalls(text))
        return Response(AiActionParser.stripActions(text), calls)
    }

    @Throws(Exception::class)
    private fun anthropicChat(
        base: String, model: String, apiKey: String?,
        system: String?, history: MutableList<Message>,
        withTools: Boolean, temperature: Float,
        contextTokens: Int
    ): Response {
        val messages = JSONArray()
        for (message in history) {
            if ("tool" == message.role) {
                val block = JSONObject()
                block.put("type", "tool_result")
                block.put("tool_use_id", message.toolCallId)
                block.put("content", message.content)
                val content = JSONArray()
                content.put(block)
                val item = JSONObject()
                item.put("role", "user")
                item.put("content", content)
                messages.put(item)
            } else if ("system" != message.role) {
                val item = JSONObject()
                item.put("role", message.role)
                item.put("content", message.content)
                messages.put(item)
            }
        }
        val payload = JSONObject()
        payload.put("model", model)
        payload.put(
            "temperature",
            Math.max(0f, Math.min(1f, temperature)).toDouble()
        )
        payload.put(
            "max_tokens",
            Math.max(256, Math.min(2048, contextTokens / 2))
        )
        payload.put("system", system)
        payload.put("messages", messages)
        if (withTools) {
            val tools = JSONArray()
            val definitions = AiTools.openAiDefinitions()
            for (i in 0 until definitions.length()) {
                val function = definitions.getJSONObject(i)
                    .getJSONObject("function")
                val tool = JSONObject()
                tool.put("name", function.getString("name"))
                tool.put("description", function.getString("description"))
                tool.put("input_schema", function.getJSONObject("parameters"))
                tools.put(tool)
            }
            payload.put("tools", tools)
        }
        val body = request(
            "POST", base + "/messages",
            AiProvider.ANTHROPIC, apiKey, payload.toString()
        )
        val json = JSONObject(body)
        val content = json.optJSONArray("content")
        val text = StringBuilder()
        val calls = ArrayList<ToolCall>()
        if (content != null) {
            for (i in 0 until content.length()) {
                val block = content.optJSONObject(i) ?: continue
                if ("text" == block.optString("type")) {
                    text.append(block.optString("text", ""))
                } else if ("tool_use" == block.optString("type")) {
                    val name = block.optString("name", "")
                    val input = block.optJSONObject("input")
                    if (AiTools.isKnownTool(name)) {
                        calls.add(
                            ToolCall(
                                block.optString("id", name),
                                name, input ?: JSONObject()
                            )
                        )
                    }
                }
            }
        }
        if (calls.isEmpty())
            calls.addAll(structuredCalls(text.toString()))
        return Response(AiActionParser.stripActions(text.toString()), calls)
    }

    private fun structuredCalls(text: String?): MutableList<ToolCall> {
        val calls = ArrayList<ToolCall>()
        var index = 0
        for (action in AiActionParser.parse(text)) {
            calls.add(
                ToolCall(
                    "structured_" + index++, action.tool,
                    action.arguments
                )
            )
        }
        return calls
    }

    @Throws(Exception::class)
    private fun request(
        method: String, url: String, provider: AiProvider,
        apiKey: String?, payload: String?
    ): String {
        if (cancelled)
            throw IllegalStateException("Cancelado")
        if (url.startsWith("http://"))
            return rawHttp(method, url, provider, apiKey, payload)
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.setConnectTimeout(15000)
        connection.setReadTimeout(120000)
        connection.setRequestMethod(method)
        connection.setRequestProperty("Content-Type", "application/json")
        applyAuth(connection, provider, apiKey)
        if (payload != null) {
            connection.setDoOutput(true)
            val out = connection.getOutputStream()
            out.write(payload.toByteArray(StandardCharsets.UTF_8))
            out.close()
        }
        val code = connection.getResponseCode()
        val stream: InputStream? = if (code in 200 until 300)
            connection.getInputStream() else connection.getErrorStream()
        val body = readAll(stream)
        if (code < 200 || code >= 300)
            throw IllegalStateException(
                "HTTP " + code + ": " +
                        abbreviate(body)
            )
        return body
    }

    private fun applyAuth(
        connection: HttpURLConnection, provider: AiProvider,
        apiKey: String?
    ) {
        if (apiKey == null || apiKey.trim().isEmpty())
            return
        if (provider.isAnthropic()) {
            connection.setRequestProperty("x-api-key", apiKey.trim())
            connection.setRequestProperty("anthropic-version", "2023-06-01")
        } else {
            connection.setRequestProperty(
                "Authorization",
                "Bearer " + apiKey.trim()
            )
        }
        if (provider == AiProvider.OPENROUTER)
            connection.setRequestProperty("X-Title", "cSploit")
    }

    /** HTTP/1.1 por socket para Ollama/LM Studio en LAN sin cleartext global. */
    @Throws(Exception::class)
    private fun rawHttp(
        method: String, url: String, provider: AiProvider,
        apiKey: String?, payload: String?
    ): String {
        val uri = URI.create(url)
        val port = if (uri.getPort() > 0) uri.getPort() else 80
        var path = if (uri.getRawPath() == null || uri.getRawPath().isEmpty())
            "/" else uri.getRawPath()
        if (uri.getRawQuery() != null)
            path += "?" + uri.getRawQuery()
        val socket = Socket()
        try {
            socket.connect(
                InetSocketAddress(uri.getHost(), port),
                10000
            )
            socket.setSoTimeout(120000)
            val head = StringBuilder()
            head.append(method).append(' ').append(path)
                .append(" HTTP/1.1\r\nHost: ").append(uri.getHost())
                .append(':').append(port)
                .append("\r\nContent-Type: application/json\r\n")
                .append("Connection: close\r\n")
            if (apiKey != null && apiKey.trim().isNotEmpty())
                head.append("Authorization: Bearer ")
                    .append(apiKey.trim()).append("\r\n")
            val bodyBytes = payload?.toByteArray(StandardCharsets.UTF_8)
                ?: ByteArray(0)
            head.append("Content-Length: ").append(bodyBytes.size)
                .append("\r\n\r\n")
            val out = socket.getOutputStream()
            out.write(head.toString().toByteArray(StandardCharsets.UTF_8))
            out.write(bodyBytes)
            out.flush()
            val raw = readAll(socket.getInputStream())
            val split = raw.indexOf("\r\n\r\n")
            if (split < 0)
                throw IllegalStateException("Respuesta HTTP no valida")
            val headers = raw.substring(0, split)
            var body = raw.substring(split + 4)
            if (headers.lowercase(Locale.getDefault()).contains("transfer-encoding: chunked"))
                body = decodeChunked(body)
            var code = 0
            val first = headers.split(" ")
            if (first.size > 1) {
                try {
                    code = Integer.parseInt(first[1])
                } catch (ignored: Exception) {
                }
            }
            if (code < 200 || code >= 300)
                throw IllegalStateException(
                    "HTTP " + code + ": " +
                            abbreviate(body)
                )
            return body
        } finally {
            try {
                socket.close()
            } catch (ignored: Exception) {
            }
        }
    }

    private fun decodeChunked(body: String): String {
        val result = StringBuilder()
        var index = 0
        while (index < body.length) {
            val lineEnd = body.indexOf("\r\n", index)
            if (lineEnd < 0)
                break
            val size: Int
            try {
                size = Integer.parseInt(body.substring(index, lineEnd).trim(), 16)
            } catch (e: Exception) {
                break
            }
            if (size <= 0)
                break
            val start = lineEnd + 2
            result.append(body, start, Math.min(body.length, start + size))
            index = start + size + 2
        }
        return result.toString()
    }

    @Throws(Exception::class)
    private fun readAll(stream: InputStream?): String {
        if (stream == null)
            return ""
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var read: Int
        while (stream.read(buffer).also { read = it } != -1) {
            if (cancelled)
                throw IllegalStateException("Cancelado")
            out.write(buffer, 0, read)
            if (out.size() > 4 * 1024 * 1024)
                break
        }
        return String(out.toByteArray(), StandardCharsets.UTF_8)
    }

    private fun abbreviate(text: String?): String {
        if (text == null)
            return ""
        val clean = text.replace(
            "(?i)(api[_-]?key|authorization|bearer)\\s*[:=]?\\s*[^\\s,}\"]+".toRegex(),
            "$1 [oculto]"
        )
        return if (clean.length > 500) clean.substring(0, 500) + "..." else clean
    }
}
