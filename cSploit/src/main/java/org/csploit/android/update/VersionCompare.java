package org.csploit.android.update;

/**
 * Comparación de versiones y restricciones de compatibilidad.
 * Java puro (sin Android) para poder probarlo en tests unitarios.
 *
 * <p>Versiones aceptadas: segmentos numéricos separados por '.',
 * prefijo 'v' opcional, sufijo de pre-release tras '-' (p. ej.
 * 1.2.3-beta) y metadatos tras '+' ignorados. Una versión con
 * pre-release es menor que la misma sin él.</p>
 *
 * <p>Restricciones: lista separada por comas de comparadores
 * {@code >=, <=, >, <, ==, !=} seguidos de versión, o comodín de
 * serie {@code 3.3.x} / {@code 3.x}. Ejemplos:
 * {@code ">=3.3,<4.0"}, {@code "3.3.x"}, {@code ">=6.4"}.
 * Restricción vacía o nula = sin restricción.</p>
 */
public final class VersionCompare {

  private VersionCompare() {
  }

  /** true si la versión tiene formato válido. */
  public static boolean isValid(String version) {
    return parse(version) != null;
  }

  /**
   * Compara dos versiones: negativo si a &lt; b, 0 si iguales,
   * positivo si a &gt; b. Versiones inválidas se tratan como
   * menores que cualquier válida e iguales entre sí.
   */
  public static int compare(String a, String b) {
    Parsed pa = parse(a);
    Parsed pb = parse(b);
    if (pa == null && pb == null)
      return 0;
    if (pa == null)
      return -1;
    if (pb == null)
      return 1;
    int length = Math.max(pa.segments.length, pb.segments.length);
    for (int i = 0; i < length; i++) {
      long sa = i < pa.segments.length ? pa.segments[i] : 0;
      long sb = i < pb.segments.length ? pb.segments[i] : 0;
      if (sa != sb)
        return sa < sb ? -1 : 1;
    }
    if (pa.prerelease == null && pb.prerelease == null)
      return 0;
    if (pa.prerelease == null)
      return 1;
    if (pb.prerelease == null)
      return -1;
    return pa.prerelease.compareTo(pb.prerelease);
  }

  public static boolean isNewer(String candidate, String current) {
    return isValid(candidate) && compare(candidate, current) > 0;
  }

  /**
   * true si {@code version} cumple la restricción. Una versión
   * inválida o una restricción mal formada nunca cumplen (fallo
   * cerrado: no se ofrece la actualización).
   */
  public static boolean satisfies(String version, String constraint) {
    if (constraint == null || constraint.trim().length() == 0)
      return isValid(version);
    if (!isValid(version))
      return false;
    String[] parts = constraint.split(",");
    for (String rawPart : parts) {
      String part = rawPart.trim();
      if (part.length() == 0)
        return false;
      if (!satisfiesOne(version, part))
        return false;
    }
    return true;
  }

  private static boolean satisfiesOne(String version, String part) {
    // Comodín de serie: 3.x, 3.3.x, 3.*
    if (part.endsWith(".x") || part.endsWith(".*")) {
      String prefix = part.substring(0, part.length() - 2);
      Parsed wanted = parse(prefix);
      Parsed actual = parse(version);
      if (wanted == null || actual == null)
        return false;
      for (int i = 0; i < wanted.segments.length; i++) {
        long segment = i < actual.segments.length
                ? actual.segments[i] : 0;
        if (segment != wanted.segments[i])
          return false;
      }
      return true;
    }
    String operator;
    String target;
    if (part.startsWith(">=") || part.startsWith("<=")
            || part.startsWith("==") || part.startsWith("!=")) {
      operator = part.substring(0, 2);
      target = part.substring(2).trim();
    } else if (part.startsWith(">") || part.startsWith("<")
            || part.startsWith("=")) {
      operator = part.substring(0, 1);
      target = part.substring(1).trim();
    } else {
      operator = "==";
      target = part;
    }
    if (!isValid(target))
      return false;
    int cmp = compare(version, target);
    if (">=".equals(operator))
      return cmp >= 0;
    if ("<=".equals(operator))
      return cmp <= 0;
    if (">".equals(operator))
      return cmp > 0;
    if ("<".equals(operator))
      return cmp < 0;
    if ("!=".equals(operator))
      return cmp != 0;
    return cmp == 0;
  }

  private static final class Parsed {
    final long[] segments;
    final String prerelease;

    Parsed(long[] segments, String prerelease) {
      this.segments = segments;
      this.prerelease = prerelease;
    }
  }

  private static Parsed parse(String version) {
    if (version == null)
      return null;
    String v = version.trim();
    if (v.length() == 0 || v.length() > 64)
      return null;
    if (v.startsWith("v") || v.startsWith("V"))
      v = v.substring(1);
    int plus = v.indexOf('+');
    if (plus >= 0)
      v = v.substring(0, plus);
    String prerelease = null;
    int dash = v.indexOf('-');
    if (dash >= 0) {
      prerelease = v.substring(dash + 1);
      v = v.substring(0, dash);
      if (prerelease.length() == 0
              || !prerelease.matches("[A-Za-z0-9._-]+"))
        return null;
    }
    if (v.length() == 0)
      return null;
    String[] parts = v.split("\\.");
    if (parts.length == 0 || parts.length > 8)
      return null;
    long[] segments = new long[parts.length];
    for (int i = 0; i < parts.length; i++) {
      if (!parts[i].matches("[0-9]{1,10}"))
        return null;
      try {
        segments[i] = Long.parseLong(parts[i]);
      } catch (NumberFormatException e) {
        return null;
      }
    }
    return new Parsed(segments, prerelease);
  }
}
