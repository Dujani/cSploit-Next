package org.csploit.android.ai

import org.json.JSONObject
import java.util.ArrayList
import java.util.regex.Pattern

/**
 * Protocolo de acciones estructurado para modelos sin tool-calling:
 * bloques ```csploit-action {"tool":"...","arguments":{...}}```.
 * Solo se aceptan herramientas del registro; el resto se ignora.
 */
class AiActionParser private constructor() {

    class Action internal constructor(
        @JvmField val tool: String,
        @JvmField val arguments: JSONObject
    )

    companion object {
        private val BLOCK: Pattern = Pattern.compile(
            "```csploit-action\\s*(\\{.*?\\})\\s*```", Pattern.DOTALL
        )

        @JvmStatic
        fun parse(text: String?): MutableList<Action> {
            val actions = ArrayList<Action>()
            if (text == null)
                return actions
            val matcher = BLOCK.matcher(text)
            while (matcher.find()) {
                try {
                    val json = JSONObject(matcher.group(1))
                    val tool = json.optString("tool", "").trim()
                    if (!AiTools.isKnownTool(tool))
                        continue
                    val arguments = json.optJSONObject("arguments")
                    actions.add(
                        Action(
                            tool,
                            arguments ?: JSONObject()
                        )
                    )
                } catch (ignored: Exception) {
                    // Respaldo: extraer solo el nombre de herramienta
                    // conocida; argumentos vacios, nunca inventados.
                    val toolMatcher = Pattern.compile(
                        "\"tool\"\\s*:\\s*\"([^\"]+)\""
                    )
                        .matcher(matcher.group(1))
                    if (toolMatcher.find() &&
                        AiTools.isKnownTool(toolMatcher.group(1).trim())
                    ) {
                        try {
                            actions.add(
                                Action(
                                    toolMatcher.group(1).trim(),
                                    JSONObject()
                                )
                            )
                        } catch (ignoredAgain: Exception) {
                            // Sin JSON usable no se ejecuta nada.
                        }
                    }
                }
            }
            return actions
        }

        @JvmStatic
        fun stripActions(text: String?): String {
            return if (text == null) "" else BLOCK.matcher(text).replaceAll("").trim()
        }
    }
}
