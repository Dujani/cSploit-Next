package org.csploit.android.ai;

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Protocolo de acciones estructurado para modelos sin tool-calling:
 * bloques ```csploit-action {"tool":"...","arguments":{...}}```.
 * Solo se aceptan herramientas del registro; el resto se ignora.
 */
public final class AiActionParser {
    private static final Pattern BLOCK = Pattern.compile(
            "```csploit-action\\s*(\\{.*?\\})\\s*```", Pattern.DOTALL);

    public static final class Action {
        public final String tool;
        public final JSONObject arguments;

        Action(String tool, JSONObject arguments) {
            this.tool = tool;
            this.arguments = arguments;
        }
    }

    private AiActionParser() {}

    public static List<Action> parse(String text) {
        List<Action> actions = new ArrayList<Action>();
        if (text == null)
            return actions;
        Matcher matcher = BLOCK.matcher(text);
        while (matcher.find()) {
            try {
                JSONObject json = new JSONObject(matcher.group(1));
                String tool = json.optString("tool", "").trim();
                if (!AiTools.isKnownTool(tool))
                    continue;
                JSONObject arguments = json.optJSONObject("arguments");
                actions.add(new Action(tool,
                        arguments == null ? new JSONObject() : arguments));
            } catch (Exception ignored) {
                // Respaldo: extraer solo el nombre de herramienta
                // conocida; argumentos vacios, nunca inventados.
                Matcher toolMatcher = Pattern.compile(
                        "\"tool\"\\s*:\\s*\"([^\"]+)\"")
                        .matcher(matcher.group(1));
                if (toolMatcher.find()
                        && AiTools.isKnownTool(toolMatcher.group(1).trim())) {
                    try {
                        actions.add(new Action(
                                toolMatcher.group(1).trim(),
                                new JSONObject()));
                    } catch (Exception ignoredAgain) {
                        // Sin JSON usable no se ejecuta nada.
                    }
                }
            }
        }
        return actions;
    }

    public static String stripActions(String text) {
        return text == null ? "" : BLOCK.matcher(text).replaceAll("").trim();
    }
}
