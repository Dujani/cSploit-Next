package org.csploit.android.update;

import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Historial persistente de actualizaciones y último resultado de
 * comprobación, en las preferencias de la app. Antes el historial
 * vivía solo en memoria de la pantalla: al salir se perdía y el
 * banner volvía a decir «sin manifiesto» sin haber comprobado.
 *
 * <p>Formato del historial: una línea por evento,
 * {@code <millis>|<tipo>|<detalle>} (el detalle sin saltos de
 * línea), máximo {@value #MAX_ENTRIES} eventos, el más reciente
 * al final. Los resúmenes compatible/no compatible, el estado y
 * las notas de cambios del último manifiesto verificado se
 * guardan aparte para que la pantalla muestre el último resultado
 * real al abrir, con su hora de comprobación.</p>
 */
public final class UpdateHistory {

  public static final String PREF_HISTORY = "PREF_UPDATES_HISTORY";
  public static final String PREF_LAST_COMPATIBLE =
          "PREF_UPDATES_LAST_COMPATIBLE";
  public static final String PREF_LAST_INCOMPATIBLE =
          "PREF_UPDATES_LAST_INCOMPATIBLE";
  public static final String PREF_LAST_STATUS =
          "PREF_UPDATES_LAST_STATUS";
  public static final String PREF_LAST_CHANGELOGS =
          "PREF_UPDATES_LAST_CHANGELOGS";
  public static final String PREF_LAST_RESULT_AT =
          "PREF_UPDATES_LAST_RESULT_AT";
  /** Versión disponible por id según el último manifiesto. */
  public static final String PREF_LAST_OFFERED =
          "PREF_UPDATES_LAST_OFFERED";

  static final int MAX_ENTRIES = 50;

  private UpdateHistory() {
  }

  /** Registra un evento (check, descarga, activado, error...). */
  public static void record(SharedPreferences prefs, String type,
                            String detail) {
    if (prefs == null || type == null)
      return;
    String entry = encodeEntry(java.lang.System.currentTimeMillis(), type,
            detail);
    String updated = appendEntry(prefs.getString(PREF_HISTORY, null),
            entry);
    prefs.edit().putString(PREF_HISTORY, updated).apply();
  }

  /** Eventos del más reciente al más antiguo, ya decodificados. */
  public static List<String[]> entries(SharedPreferences prefs) {
    List<String[]> result = new ArrayList<String[]>();
    if (prefs == null)
      return result;
    String stored = prefs.getString(PREF_HISTORY, null);
    if (stored == null)
      return result;
    String[] lines = stored.split("\n");
    for (int i = lines.length - 1; i >= 0; i--) {
      String[] entry = decodeEntry(lines[i]);
      if (entry != null)
        result.add(entry);
    }
    return result;
  }

  /**
   * Guarda el resultado de una comprobación terminada para que la
   * pantalla lo muestre al abrir sin fingir un estado nuevo.
   */
  public static void saveLastResult(SharedPreferences prefs,
                                    String compatibleSummary,
                                    String incompatibleSummary,
                                    String status,
                                    Map<String, String> changelogs) {
    saveLastResult(prefs, compatibleSummary, incompatibleSummary,
            status, changelogs, null);
  }

  /**
   * Igual, con las versiones disponibles del manifiesto firmado
   * (todas, también las ya instaladas): sin esto la tarjeta solo
   * conocía la versión ofrecida si salía compatible/no
   * compatible, y al estar al día no podía mostrar «Disponible».
   * Sin manifiesto verificado (offered null/vacío) se borra lo
   * anterior para no mostrar versiones ya no confirmadas.
   */
  public static void saveLastResult(SharedPreferences prefs,
                                    String compatibleSummary,
                                    String incompatibleSummary,
                                    String status,
                                    Map<String, String> changelogs,
                                    Map<String, String> offered) {
    if (prefs == null)
      return;
    SharedPreferences.Editor editor = prefs.edit();
    putOrRemove(editor, PREF_LAST_COMPATIBLE, compatibleSummary);
    putOrRemove(editor, PREF_LAST_INCOMPATIBLE, incompatibleSummary);
    putOrRemove(editor, PREF_LAST_STATUS, status);
    if (changelogs != null && !changelogs.isEmpty())
      editor.putString(PREF_LAST_CHANGELOGS,
              encodeChangelogs(changelogs));
    if (offered != null && !offered.isEmpty())
      editor.putString(PREF_LAST_OFFERED, encodeChangelogs(offered));
    else
      editor.remove(PREF_LAST_OFFERED);
    editor.putLong(PREF_LAST_RESULT_AT, java.lang.System.currentTimeMillis());
    editor.apply();
  }

  /** Versiones disponibles del último manifiesto, por id. */
  public static Map<String, String> offeredVersions(
          SharedPreferences prefs) {
    if (prefs == null)
      return new HashMap<String, String>();
    return decodeChangelogs(prefs.getString(PREF_LAST_OFFERED,
            null));
  }

  /** Notas de cambios guardadas del último manifiesto, por id. */
  public static Map<String, String> changelogs(
          SharedPreferences prefs) {
    if (prefs == null)
      return new HashMap<String, String>();
    return decodeChangelogs(prefs.getString(PREF_LAST_CHANGELOGS,
            null));
  }

  private static void putOrRemove(SharedPreferences.Editor editor,
                                  String key, String value) {
    if (value == null)
      editor.remove(key);
    else
      editor.putString(key, value);
  }

  // ---- Codificación (pura, testeable) ----

  static String encodeEntry(long when, String type, String detail) {
    String clean = detail == null ? ""
            : detail.replace('\n', ' ').replace('|', '/').trim();
    if (clean.length() > 300)
      clean = clean.substring(0, 300);
    return when + "|" + type + "|" + clean;
  }

  /** @return {millis, tipo, detalle} o null si la línea es inválida */
  static String[] decodeEntry(String line) {
    if (line == null)
      return null;
    String[] parts = line.split("\\|", 3);
    if (parts.length < 2)
      return null;
    try {
      Long.parseLong(parts[0]);
    } catch (NumberFormatException e) {
      return null;
    }
    return new String[]{parts[0], parts[1],
            parts.length > 2 ? parts[2] : ""};
  }

  static String appendEntry(String stored, String entry) {
    List<String> lines = new ArrayList<String>();
    if (stored != null && stored.length() > 0)
      for (String line : stored.split("\n"))
        if (line.trim().length() > 0)
          lines.add(line);
    lines.add(entry);
    while (lines.size() > MAX_ENTRIES)
      lines.remove(0);
    StringBuilder sb = new StringBuilder();
    for (String line : lines) {
      if (sb.length() > 0)
        sb.append('\n');
      sb.append(line);
    }
    return sb.toString();
  }

  static String encodeChangelogs(Map<String, String> changelogs) {
    StringBuilder sb = new StringBuilder();
    for (Map.Entry<String, String> entry : changelogs.entrySet()) {
      if (entry.getKey() == null || entry.getValue() == null)
        continue;
      if (sb.length() > 0)
        sb.append('\n');
      sb.append(entry.getKey()).append('\t')
              .append(entry.getValue().replace("\\", "\\\\")
                      .replace("\n", "\\n").replace("\t", " "));
    }
    return sb.toString();
  }

  static Map<String, String> decodeChangelogs(String stored) {
    Map<String, String> result = new HashMap<String, String>();
    if (stored == null)
      return result;
    for (String line : stored.split("\n")) {
      int tab = line.indexOf('\t');
      if (tab <= 0)
        continue;
      String id = line.substring(0, tab);
      String text = line.substring(tab + 1)
              .replace("\\n", "\n").replace("\\\\", "\\");
      if (ComponentRegistry.isKnown(id) && text.trim().length() > 0)
        result.put(id, text);
    }
    return result;
  }
}
