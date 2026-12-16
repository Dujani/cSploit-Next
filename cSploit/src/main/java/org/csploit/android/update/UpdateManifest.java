package org.csploit.android.update;

import java.io.UnsupportedEncodingException;
import java.util.HashMap;
import java.util.Map;

/**
 * Fase 2: manifiesto de actualización firmado con Ed25519.
 *
 * <p>Formato (texto UTF-8, una clave por línea, ver
 * docs/GENERAR-CLAVE-ACTUALIZACIONES.md):</p>
 *
 * <pre>
 * csploit-update-manifest-v1
 * name=core.tar.xz
 * version=1.2.3
 * sha256=&lt;64 hex minúscula del archivo descargado&gt;
 * size=&lt;bytes&gt;
 * signature=&lt;128 hex minúscula: firma Ed25519 de todo lo anterior&gt;
 * </pre>
 *
 * <p>La firma cubre exactamente los bytes anteriores a la línea
 * {@code signature=} (incluido el salto de línea previo). La app solo
 * instala/extrae una actualización si: el manifiesto verifica con la
 * clave pública fijada en el código, el nombre y la versión coinciden
 * con la actualización pedida, y el SHA-256 del archivo descargado a
 * almacenamiento privado coincide con el del manifiesto. MD5/SHA-1 ya
 * no autentican nada.</p>
 */
public final class UpdateManifest {

  /**
   * TODO-DUJANI: sustituir por la clave pública Ed25519 real (32 bytes
   * en hex minúscula) generada según
   * docs/GENERAR-CLAVE-ACTUALIZACIONES.md. Mientras siga el placeholder,
   * ninguna actualización verificará y UpdateService las rechazará
   * todas: es el comportamiento seguro por defecto, no un fallo.
   */
  public static final String UPDATE_PUBLIC_KEY_HEX =
          "TODO-DUJANI-00000000000000000000000000000000000000000000000000";

  private static final String HEADER = "csploit-update-manifest-v1";
  private static final int MAX_MANIFEST_BYTES = 8192;

  public final String name;
  public final String version;
  public final String sha256;
  public final long size;

  private UpdateManifest(String name, String version, String sha256, long size) {
    this.name = name;
    this.version = version;
    this.sha256 = sha256;
    this.size = size;
  }

  /** true si la clave pública real ya fue fijada en el código. */
  public static boolean isPublicKeyConfigured() {
    return parseHex(UPDATE_PUBLIC_KEY_HEX, 32) != null;
  }

  /**
   * Parsea y verifica un manifiesto. Devuelve null ante cualquier
   * problema (formato, firma, clave sin configurar): el llamante debe
   * rechazar la actualización en ese caso.
   */
  public static UpdateManifest parseAndVerify(byte[] manifestBytes) {
    if (manifestBytes == null || manifestBytes.length == 0
            || manifestBytes.length > MAX_MANIFEST_BYTES)
      return null;

    byte[] publicKey = parseHex(UPDATE_PUBLIC_KEY_HEX, 32);
    if (publicKey == null)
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
    byte[] signature = parseHex(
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

    String[] lines = signedPart.split("\n");
    if (lines.length < 2 || !HEADER.equals(lines[0].trim()))
      return null;

    Map<String, String> fields = new HashMap<String, String>();
    for (int i = 1; i < lines.length; i++) {
      String line = lines[i].trim();
      if (line.length() == 0)
        continue;
      int equals = line.indexOf('=');
      if (equals <= 0)
        return null;
      String key = line.substring(0, equals).trim();
      String value = line.substring(equals + 1).trim();
      if (fields.put(key, value) != null)
        return null;
    }

    String name = fields.get("name");
    String version = fields.get("version");
    String sha256 = fields.get("sha256");
    String sizeText = fields.get("size");
    if (name == null || version == null || sha256 == null || sizeText == null)
      return null;
    if (!name.matches("[A-Za-z0-9._-]{1,128}") || name.contains(".."))
      return null;
    if (!version.matches("[A-Za-z0-9._+\\-]{1,64}"))
      return null;
    if (parseHex(sha256, 32) == null)
      return null;

    long size;
    try {
      size = Long.parseLong(sizeText);
    } catch (NumberFormatException e) {
      return null;
    }
    if (size <= 0)
      return null;

    return new UpdateManifest(name, version, sha256.toLowerCase(
            java.util.Locale.US), size);
  }

  /** Hex minúscula/mayúscula de exactamente {@code expectedBytes}, o null. */
  static byte[] parseHex(String hex, int expectedBytes) {
    if (hex == null || hex.length() != expectedBytes * 2)
      return null;
    byte[] result = new byte[expectedBytes];
    for (int i = 0; i < expectedBytes; i++) {
      int high = Character.digit(hex.charAt(i * 2), 16);
      int low = Character.digit(hex.charAt(i * 2 + 1), 16);
      if (high < 0 || low < 0)
        return null;
      result[i] = (byte) ((high << 4) | low);
    }
    return result;
  }
}
