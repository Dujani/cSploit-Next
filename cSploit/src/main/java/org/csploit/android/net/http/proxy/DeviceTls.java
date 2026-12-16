package org.csploit.android.net.http.proxy;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.csploit.android.core.Logger;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Calendar;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIMatcher;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.security.auth.x500.X500Principal;

/**
 * Fase 2: certificado TLS por dispositivo para el redirector HTTPS.
 *
 * <p>Sustituye el {@code csploit.p12} compartido que venía en assets con
 * contraseña fija (misma clave privada en todas las instalaciones,
 * extraíble del APK). No hay BouncyCastle completo en las dependencias,
 * así que se usa AndroidKeyStore (API 23+):</p>
 *
 * <ul>
 *   <li>Clave RSA-2048 generada en el dispositivo, no exportable, con
 *       certificado autofirmado propio (alias
 *       {@code csploit-https-redirector-v1}).</li>
 *   <li>Por SNI: si el cliente pide un hostname válido, se genera (una
 *       vez, con tope) un certificado cuyo CN es ese hostname, para
 *       que el certificado presentado coincida con el sitio pedido.
 *       Sigue siendo autofirmado —inherente a este redirector MITM—,
 *       pero ya no es una clave compartida conocida.</li>
 *   <li>El SNI capturado se expone por hilo para que el redirector lo
 *       contraste con la cabecera Host.</li>
 * </ul>
 *
 * <p>Residual: en API &lt; 23 no hay AndroidKeyStore con
 * KeyGenParameterSpec; en vez de volver al p12 compartido, el
 * redirector falla con un error claro. La modernización de build
 * (minSdk moderno) cierra este residual.</p>
 */
public final class DeviceTls {

  private static final String DEFAULT_ALIAS = "csploit-https-redirector-v1";
  private static final String HOST_ALIAS_PREFIX = "csploit-tls-";
  private static final int MAX_HOST_CERTIFICATES = 64;

  private static final ThreadLocal<String> LAST_SNI = new ThreadLocal<String>();
  private static final Map<String, Boolean> KNOWN_HOSTS =
          Collections.synchronizedMap(new HashMap<String, Boolean>());

  private DeviceTls() {
  }

  /** SNI del handshake en curso en este hilo, o null. */
  public static String lastSni() {
    return LAST_SNI.get();
  }

  public static void clearLastSni() {
    LAST_SNI.remove();
  }

  /** true si es un hostname DNS válido (etiquetas, sin IP ni comodines). */
  public static boolean isValidHostname(String hostname) {
    if (hostname == null || hostname.length() == 0 || hostname.length() > 253)
      return false;
    if (hostname.startsWith(".") || hostname.endsWith(".")
            || hostname.contains(".."))
      return false;
    String[] labels = hostname.split("\\.");
    if (labels.length < 2)
      return false;
    for (String label : labels) {
      if (label.length() == 0 || label.length() > 63
              || label.startsWith("-") || label.endsWith("-"))
        return false;
      for (int i = 0; i < label.length(); i++) {
        char c = label.charAt(i);
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '-'))
          return false;
      }
    }
    // Una IPv4 literal no es un hostname para SNI/certificado por host.
    boolean allNumeric = true;
    for (String label : labels) {
      for (int i = 0; i < label.length(); i++) {
        if (!Character.isDigit(label.charAt(i)))
          allNumeric = false;
      }
    }
    return !allNumeric;
  }

  private static KeyStore loadKeyStore() throws IOException {
    try {
      KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
      keyStore.load(null);
      return keyStore;
    } catch (Exception e) {
      throw new IOException("AndroidKeyStore unavailable", e);
    }
  }

  private static synchronized void ensureEntry(String alias, String hostname)
          throws IOException {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M)
      throw new IOException(
              "per-device TLS certificate requires Android 6.0+ (API 23); "
                      + "refusing to fall back to a shared certificate");

    KeyStore keyStore = loadKeyStore();
    try {
      if (keyStore.containsAlias(alias))
        return;
    } catch (Exception e) {
      throw new IOException("cannot read AndroidKeyStore", e);
    }

    Calendar start = Calendar.getInstance();
    Calendar end = Calendar.getInstance();
    end.add(Calendar.YEAR, 10);

    KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_SIGN)
            .setKeySize(2048)
            .setCertificateSubject(new X500Principal("CN=" + hostname))
            .setCertificateSerialNumber(
                    new BigInteger(64, new SecureRandom()).abs().add(BigInteger.ONE))
            .setCertificateNotBefore(start.getTime())
            .setCertificateNotAfter(end.getTime())
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1);
    // Nota: KeyGenParameterSpec no permite fijar SAN; el certificado
    // lleva CN=<hostname>. Residual aceptado: los navegadores modernos
    // exigen SAN, pero este redirector ya presenta un autofirmado.
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance(
              KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
      generator.initialize(builder.build());
      generator.generateKeyPair();
      Logger.debug("generated per-device TLS certificate for " + hostname);
    } catch (Exception e) {
      throw new IOException("cannot generate per-device TLS certificate", e);
    }
  }

  private static String aliasForHostname(String hostname) {
    if (!isValidHostname(hostname))
      return DEFAULT_ALIAS;
    String host = hostname.toLowerCase(java.util.Locale.US);
    synchronized (KNOWN_HOSTS) {
      if (!KNOWN_HOSTS.containsKey(host)
              && KNOWN_HOSTS.size() >= MAX_HOST_CERTIFICATES)
        return DEFAULT_ALIAS;
      KNOWN_HOSTS.put(host, Boolean.TRUE);
    }
    return HOST_ALIAS_PREFIX + host;
  }

  private static class DeviceKeyManager extends X509ExtendedKeyManager {
    @Override
    public String chooseServerAlias(String keyType, Principal[] issuers,
                                    java.net.Socket socket) {
      String sni = LAST_SNI.get();
      String alias = aliasForHostname(sni);
      try {
        ensureEntry(alias, alias.equals(DEFAULT_ALIAS) ? "localhost" : sni);
      } catch (IOException e) {
        Logger.error(e.getMessage());
        return null;
      }
      return alias;
    }

    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers,
                                          javax.net.ssl.SSLEngine engine) {
      return chooseServerAlias(keyType, issuers, null);
    }

    @Override
    public X509Certificate[] getCertificateChain(String alias) {
      try {
        java.security.cert.Certificate[] chain =
                loadKeyStore().getCertificateChain(alias);
        if (chain == null)
          return null;
        X509Certificate[] result = new X509Certificate[chain.length];
        System.arraycopy(chain, 0, result, 0, chain.length);
        return result;
      } catch (Exception e) {
        Logger.error("cannot read TLS certificate chain: " + e.getMessage());
        return null;
      }
    }

    @Override
    public PrivateKey getPrivateKey(String alias) {
      try {
        KeyStore.Entry entry = loadKeyStore().getEntry(alias, null);
        if (entry instanceof KeyStore.PrivateKeyEntry)
          return ((KeyStore.PrivateKeyEntry) entry).getPrivateKey();
      } catch (Exception e) {
        Logger.error("cannot read TLS private key: " + e.getMessage());
      }
      return null;
    }

    @Override
    public String[] getClientAliases(String keyType, Principal[] issuers) {
      return null;
    }

    @Override
    public String chooseClientAlias(String[] keyType, Principal[] issuers,
                                    java.net.Socket socket) {
      return null;
    }

    @Override
    public String[] getServerAliases(String keyType, Principal[] issuers) {
      return new String[]{DEFAULT_ALIAS};
    }
  }

  /**
   * Crea el SSLServerSocket del redirector con el certificado por
   * dispositivo y captura de SNI (API 24+; en API 23 se sirve el
   * certificado base sin SNI).
   */
  public static SSLServerSocket createServerSocket(Context context, int port,
                                                   int backlog, InetAddress address)
          throws IOException {
    ensureEntry(DEFAULT_ALIAS, "localhost");
    try {
      SSLContext sslContext = SSLContext.getInstance("TLS");
      sslContext.init(new javax.net.ssl.KeyManager[]{new DeviceKeyManager()},
              null, new SecureRandom());
      SSLServerSocketFactory factory = sslContext.getServerSocketFactory();
      SSLServerSocket socket =
              (SSLServerSocket) factory.createServerSocket(port, backlog, address);

      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
        SSLParameters parameters = socket.getSSLParameters();
        SNIMatcher matcher = new SNIMatcher(
                javax.net.ssl.StandardConstants.SNI_HOST_NAME) {
          @Override
          public boolean matches(SNIServerName serverName) {
            if (serverName instanceof SNIHostName) {
              String hostname = ((SNIHostName) serverName).getAsciiName();
              if (isValidHostname(hostname))
                LAST_SNI.set(hostname.toLowerCase(java.util.Locale.US));
            }
            // Aceptar siempre el SNI: el redirector debe responder a
            // cualquier sitio que el objetivo pida; el hostname se
            // valida y se contrasta con Host después del handshake.
            return true;
          }
        };
        parameters.setSNIMatchers(Collections.singletonList(matcher));
        socket.setSSLParameters(parameters);
      }
      return socket;
    } catch (IOException e) {
      throw e;
    } catch (Exception e) {
      throw new IOException("cannot create TLS server socket", e);
    }
  }

  /** Hostnames pedidos en esta sesión (para diagnóstico, sin claves). */
  public static Collection<String> knownHostnames() {
    synchronized (KNOWN_HOSTS) {
      return new java.util.ArrayList<String>(KNOWN_HOSTS.keySet());
    }
  }
}
