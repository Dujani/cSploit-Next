package org.csploit.android.update;

import java.io.UnsupportedEncodingException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Manifiesto de release firmado con Ed25519: qué componentes hay
 * (apk, core, ruby, msf), su versión, URL, SHA-256, tamaño y
 * restricciones de compatibilidad entre ellos.
 *
 * <p>Formato texto UTF-8, una clave por línea:</p>
 * <pre>
 * csploit-release-manifest-v1
 * apk.version=2.0.0
 * apk.url=https://github.com/Dujani/cSploit-Next/releases/download/v2.0.0/cSploit-2.0.0.apk
 * apk.sha256=&lt;64 hex&gt;
 * apk.size=&lt;bytes&gt;
 * core.version=2.0.0
 * core.url=https://.../core.tar.xz
 * core.sha256=&lt;64 hex&gt;
 * core.size=&lt;bytes&gt;
 * core.requires.apk=&gt;=2.0.0
 * ruby.version=3.4.1
 * ruby.url=https://.../ruby.tar.xz
 * ruby.sha256=&lt;64 hex&gt;
 * ruby.size=&lt;bytes&gt;
 * ruby.compatible_msf=&gt;=6.4,&lt;8.0
 * ruby.latest_version=4.0.1
 * ruby.latest_compatible=false
 * ruby.latest_reason=Ruby 4.x aún no es compatible con el Metasploit empaquetado
 * msf.version=6.4.0
 * msf.url=https://.../msf.tar.xz
 * msf.sha256=&lt;64 hex&gt;
 * msf.size=&lt;bytes&gt;
 * msf.requires.ruby=&gt;=3.3,&lt;4.0
 * signature=&lt;128 hex: firma Ed25519 de todo lo anterior&gt;
 * </pre>
 *
 * <p>{@code <componente>.requires.<otro>} y
 * {@code <componente>.compatible_<otro>} expresan la misma idea:
 * la versión efectiva de {@code <otro>} debe cumplir la
 * restricción para que este componente sea compatible.</p>
 *
 * <p>{@code latest_version} permite anunciar una versión más
 * nueva que la ofrecida pero aún incompatible, para avisar en
 * pantalla sin instalarla.</p>
 *
 * <p>La firma usa la misma clave pública fijada que
 * {@link UpdateManifest}. Sin clave real configurada, ningún
 * manifiesto verifica y la app lo indica sin romperse.</p>
 */
public final class ReleaseManifest {

  public static final String HEADER = "csploit-release-manifest-v1";
  private static final int MAX_MANIFEST_BYTES = 65536;

  /** Componentes conocidos: todo el registro actualizable. */
  public static final String[] COMPONENTS =
          ComponentRegistry.ids().toArray(new String[0]);

  public static final class Component {
    public final String id;
    public final String version;
    public final String url;
    public final String sha256;
    public final long size;
    /** Restricciones sobre otros componentes: id -> restricción. */
    public final Map<String, String> requires;
    /** Versión más nueva conocida aunque no sea la ofrecida. */
    public final String latestVersion;
    public final boolean latestCompatible;
    public final String latestReason;
    /** ABI exigida (arm64-v8a...) o null si vale cualquiera. */
    public final String abi;
    public final int minApi;
    public final int maxApi;
    /** ABI de interfaz de handler exigida, si aplica. */
    public final String handlerAbi;
    /** Notas de cambios firmadas (<id>.changelog) o null. */
    public final String changelog;

    Component(String id, String version, String url, String sha256,
              long size, Map<String, String> requires,
              String latestVersion, boolean latestCompatible,
              String latestReason, String abi, int minApi, int maxApi,
              String handlerAbi, String changelog) {
      this.id = id;
      this.version = version;
      this.url = url;
      this.sha256 = sha256;
      this.size = size;
      this.requires = requires;
      this.latestVersion = latestVersion;
      this.latestCompatible = latestCompatible;
      this.latestReason = latestReason;
      this.abi = abi;
      this.minApi = minApi;
      this.maxApi = maxApi;
      this.handlerAbi = handlerAbi;
      this.changelog = changelog;
    }
  }

  private final Map<String, Component> components;

  private ReleaseManifest(Map<String, Component> components) {
    this.components = components;
  }

  public Component get(String id) {
    return components.get(id);
  }

  public List<Component> all() {
    return new ArrayList<Component>(components.values());
  }

  public static boolean isKnownComponent(String id) {
    return ComponentRegistry.isKnown(id);
  }

  /**
   * Parsea y verifica la firma. Devuelve null ante cualquier
   * problema: el llamante no debe ofrecer actualizaciones en
   * ese caso, solo informar del estado.
   */
  public static ReleaseManifest parseAndVerify(byte[] manifestBytes) {
    if (manifestBytes == null || manifestBytes.length == 0
            || manifestBytes.length > MAX_MANIFEST_BYTES)
      return null;
    byte[] publicKey = UpdateManifest.parseHex(
            UpdateManifest.UPDATE_PUBLIC_KEY_HEX, 32);
    if (publicKey == null)
      return null;
    return parseAndVerify(manifestBytes, publicKey);
  }

  /** Variante con clave explícita, para tests. */
  static ReleaseManifest parseAndVerify(byte[] manifestBytes,
                                        byte[] publicKey) {
    if (manifestBytes == null || publicKey == null
            || manifestBytes.length > MAX_MANIFEST_BYTES)
      return null;
    String text;
    try {
      text = new String(manifestBytes, "UTF-8");
    } catch (UnsupportedEncodingException e) {
      return null;
    }
    int signatureStart = text.lastIndexOf("\nsignature=");
    if (signatureStart < 0)
      return null;
    String signedPart = text.substring(0, signatureStart + 1);
    String signatureLine = text.substring(signatureStart + 1).trim();
    if (!signatureLine.startsWith("signature="))
      return null;
    byte[] signature = UpdateManifest.parseHex(
            signatureLine.substring("signature=".length()).trim(), 64);
    if (signature == null)
      return null;
    byte[] signedBytes;
    try {
      signedBytes = signedPart.getBytes("UTF-8");
    } catch (UnsupportedEncodingException e) {
      return null;
    }
    if (!Ed25519.verify(publicKey, signedBytes, signature))
      return null;
    return parseSigned(signedPart);
  }

  /** Parsea el contenido ya verificado. Null si es inválido. */
  static ReleaseManifest parseSigned(String signedPart) {
    String[] lines = signedPart.split("\n");
    if (lines.length < 2 || !HEADER.equals(lines[0].trim()))
      return null;
    Map<String, String> fields = new LinkedHashMap<String, String>();
    for (int i = 1; i < lines.length; i++) {
      String line = lines[i].trim();
      if (line.length() == 0 || line.startsWith("#"))
        continue;
      int equals = line.indexOf('=');
      if (equals <= 0)
        return null;
      String key = line.substring(0, equals).trim();
      String value = line.substring(equals + 1).trim();
      if (!key.matches("[a-z0-9_.-]{1,96}") || value.length() > 512)
        return null;
      if (fields.put(key, value) != null)
        return null;
    }

    Map<String, Component> result =
            new LinkedHashMap<String, Component>();
    for (String id : COMPONENTS) {
      String version = fields.get(id + ".version");
      if (version == null)
        continue;
      String url = fields.get(id + ".url");
      String sha256 = fields.get(id + ".sha256");
      String sizeText = fields.get(id + ".size");
      if (!VersionCompare.isValid(version) || url == null
              || sha256 == null || sizeText == null)
        return null;
      if (!url.startsWith("https://") || url.length() > 512
              || url.indexOf(' ') >= 0)
        return null;
      if (UpdateManifest.parseHex(sha256, 32) == null)
        return null;
      long size;
      try {
        size = Long.parseLong(sizeText);
      } catch (NumberFormatException e) {
        return null;
      }
      if (size <= 0)
        return null;

      Map<String, String> requires =
              new LinkedHashMap<String, String>();
      for (Map.Entry<String, String> entry : fields.entrySet()) {
        String key = entry.getKey();
        String other = null;
        if (key.startsWith(id + ".requires."))
          other = key.substring((id + ".requires.").length());
        else if (key.startsWith(id + ".compatible_"))
          other = key.substring((id + ".compatible_").length());
        if (other == null)
          continue;
        if (!isKnownComponent(other) || other.equals(id))
          return null;
        if (requires.put(other, entry.getValue()) != null)
          return null;
      }

      String latestVersion = fields.get(id + ".latest_version");
      if (latestVersion != null
              && !VersionCompare.isValid(latestVersion))
        return null;
      String latestCompatibleText =
              fields.get(id + ".latest_compatible");
      boolean latestCompatible = latestCompatibleText == null
              || "true".equalsIgnoreCase(latestCompatibleText);
      String latestReason = fields.get(id + ".latest_reason");

      String abi = fields.get(id + ".abi");
      if (abi != null && !abi.matches("[A-Za-z0-9_-]{1,32}"))
        return null;
      int minApi = parseApi(fields.get(id + ".min_api"), 0);
      int maxApi = parseApi(fields.get(id + ".max_api"),
              Integer.MAX_VALUE);
      if (minApi < 0 || maxApi < minApi)
        return null;
      String handlerAbi = fields.get(id + ".handler_abi");
      String changelog = fields.get(id + ".changelog");
      result.put(id, new Component(id, version, url,
              sha256.toLowerCase(java.util.Locale.US), size, requires,
              latestVersion, latestCompatible, latestReason,
              abi, minApi, maxApi, handlerAbi, changelog));
    }
    if (result.isEmpty())
      return null;
    return new ReleaseManifest(result);
  }

  private static int parseApi(String text, int fallback) {
    if (text == null)
      return fallback;
    try {
      int value = Integer.parseInt(text);
      return value >= 0 ? value : -1;
    } catch (NumberFormatException e) {
      return -1;
    }
  }
}
