package org.csploit.android.net.http.proxy

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.csploit.android.core.Logger
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.ArrayList
import java.util.Calendar
import java.util.Collections
import java.util.HashMap
import java.util.regex.Pattern
import javax.net.ssl.SNIHostName
import javax.net.ssl.SNIMatcher
import javax.net.ssl.SNIServerName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.X509KeyManager
import javax.security.auth.x500.X500Principal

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
class DeviceTls private constructor() {

    private class DeviceKeyManager : X509KeyManager {
        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<Principal>?,
            socket: java.net.Socket?
        ): String? {
            val sni: String? = LAST_SNI.get()
            val alias = aliasForHostname(sni)
            try {
                ensureEntry(alias, if (alias == DEFAULT_ALIAS) "localhost" else sni)
            } catch (e: IOException) {
                Logger.error(e.message)
                return null
            }
            return alias
        }

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? {
            try {
                val chain: Array<java.security.cert.Certificate>? =
                    loadKeyStore().getCertificateChain(alias)
                        ?: return null
                val result = arrayOfNulls<X509Certificate>(chain!!.size)
                System.arraycopy(chain, 0, result, 0, chain!!.size)
                @Suppress("UNCHECKED_CAST")
                return result as Array<X509Certificate>
            } catch (e: Exception) {
                Logger.error("cannot read TLS certificate chain: " + e.message)
                return null
            }
        }

        override fun getPrivateKey(alias: String?): PrivateKey? {
            try {
                val entry: KeyStore.Entry? = loadKeyStore().getEntry(alias, null)
                if (entry is KeyStore.PrivateKeyEntry)
                    return entry.privateKey
            } catch (e: Exception) {
                Logger.error("cannot read TLS private key: " + e.message)
            }
            return null
        }

        override fun getClientAliases(
            keyType: String?,
            issuers: Array<Principal>?
        ): Array<String>? {
            return null
        }

        override fun chooseClientAlias(
            keyType: Array<String>?,
            issuers: Array<Principal>?,
            socket: java.net.Socket?
        ): String? {
            return null
        }

        override fun getServerAliases(
            keyType: String?,
            issuers: Array<Principal>?
        ): Array<String> {
            return arrayOf(DEFAULT_ALIAS)
        }
    }

    companion object {
        private const val DEFAULT_ALIAS = "csploit-https-redirector-v1"
        private const val HOST_ALIAS_PREFIX = "csploit-tls-"
        private const val MAX_HOST_CERTIFICATES = 64

        private val LAST_SNI: ThreadLocal<String> = ThreadLocal<String>()
        private val KNOWN_HOSTS: MutableMap<String, Boolean> =
            Collections.synchronizedMap(HashMap<String, Boolean>())

        /** SNI del handshake en curso en este hilo, o null. */
        @JvmStatic
        fun lastSni(): String? {
            return LAST_SNI.get()
        }

        @JvmStatic
        fun clearLastSni() {
            LAST_SNI.remove()
        }

        /** true si es un hostname DNS válido (etiquetas, sin IP ni comodines). */
        @JvmStatic
        fun isValidHostname(hostname: String?): Boolean {
            if (hostname == null || hostname.isEmpty() || hostname.length > 253)
                return false
            if (hostname.startsWith(".") || hostname.endsWith(".") ||
                hostname.contains("..")
            )
                return false
            val labels = Pattern.compile("\\.").split(hostname)
            if (labels.size < 2)
                return false
            for (label in labels) {
                if (label.isEmpty() || label.length > 63 ||
                    label.startsWith("-") || label.endsWith("-")
                )
                    return false
                for (i in label.indices) {
                    val c = label[i]
                    if (!((c in 'a'..'z') || (c in 'A'..'Z') ||
                                (c in '0'..'9') || c == '-')
                    )
                        return false
                }
            }
            // Una IPv4 literal no es un hostname para SNI/certificado por host.
            var allNumeric = true
            for (label in labels) {
                for (i in label.indices) {
                    if (!Character.isDigit(label[i]))
                        allNumeric = false
                }
            }
            return !allNumeric
        }

        @Throws(IOException::class)
        private fun loadKeyStore(): KeyStore {
            try {
                val keyStore = KeyStore.getInstance("AndroidKeyStore")
                keyStore.load(null)
                return keyStore
            } catch (e: Exception) {
                throw IOException("AndroidKeyStore unavailable", e)
            }
        }

        @Throws(IOException::class)
        @Synchronized
        private fun ensureEntry(alias: String, hostname: String?) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M)
                throw IOException(
                    "per-device TLS certificate requires Android 6.0+ (API 23); " +
                            "refusing to fall back to a shared certificate"
                )

            val keyStore = loadKeyStore()
            try {
                if (keyStore.containsAlias(alias))
                    return
            } catch (e: Exception) {
                throw IOException("cannot read AndroidKeyStore", e)
            }

            val start = Calendar.getInstance()
            val end = Calendar.getInstance()
            end.add(Calendar.YEAR, 10)

            val builder = KeyGenParameterSpec.Builder(
                alias, KeyProperties.PURPOSE_SIGN
            )
                .setKeySize(2048)
                .setCertificateSubject(X500Principal("CN=" + hostname))
                .setCertificateSerialNumber(
                    BigInteger(64, SecureRandom()).abs().add(BigInteger.ONE)
                )
                .setCertificateNotBefore(start.time)
                .setCertificateNotAfter(end.time)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            // Nota: KeyGenParameterSpec no permite fijar SAN; el certificado
            // lleva CN=<hostname>. Residual aceptado: los navegadores modernos
            // exigen SAN, pero este redirector ya presenta un autofirmado.
            try {
                val generator = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore"
                )
                generator.initialize(builder.build())
                generator.generateKeyPair()
                Logger.debug("generated per-device TLS certificate for " + hostname)
            } catch (e: Exception) {
                throw IOException("cannot generate per-device TLS certificate", e)
            }
        }

        private fun aliasForHostname(hostname: String?): String {
            if (!isValidHostname(hostname))
                return DEFAULT_ALIAS
            val host = hostname!!.lowercase(java.util.Locale.US)
            synchronized(KNOWN_HOSTS) {
                if (!KNOWN_HOSTS.containsKey(host) &&
                    KNOWN_HOSTS.size >= MAX_HOST_CERTIFICATES
                )
                    return DEFAULT_ALIAS
                KNOWN_HOSTS[host] = true
            }
            return HOST_ALIAS_PREFIX + host
        }

        /**
         * Crea el SSLServerSocket del redirector con el certificado por
         * dispositivo y captura de SNI (API 24+; en API 23 se sirve el
         * certificado base sin SNI).
         */
        @JvmStatic
        @Throws(IOException::class)
        fun createServerSocket(
            context: Context?,
            port: Int,
            backlog: Int,
            address: InetAddress?
        ): SSLServerSocket {
            ensureEntry(DEFAULT_ALIAS, "localhost")
            try {
                val sslContext = SSLContext.getInstance("TLS")
                sslContext.init(
                    arrayOf<javax.net.ssl.KeyManager>(DeviceKeyManager()),
                    null, SecureRandom()
                )
                val factory: SSLServerSocketFactory = sslContext.serverSocketFactory
                val socket =
                    factory.createServerSocket(port, backlog, address) as SSLServerSocket

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    val parameters: SSLParameters = socket.sslParameters
                    val matcher: SNIMatcher = object : SNIMatcher(
                        javax.net.ssl.StandardConstants.SNI_HOST_NAME
                    ) {
                        override fun matches(serverName: SNIServerName?): Boolean {
                            if (serverName is SNIHostName) {
                                val hostname: String = serverName.asciiName
                                if (isValidHostname(hostname))
                                    LAST_SNI.set(hostname.lowercase(java.util.Locale.US))
                            }
                            // Aceptar siempre el SNI: el redirector debe responder a
                            // cualquier sitio que el objetivo pida; el hostname se
                            // valida y se contrasta con Host después del handshake.
                            return true
                        }
                    }
                    parameters.sniMatchers = Collections.singletonList(matcher)
                    socket.sslParameters = parameters
                }
                return socket
            } catch (e: IOException) {
                throw e
            } catch (e: Exception) {
                throw IOException("cannot create TLS server socket", e)
            }
        }

        /** Hostnames pedidos en esta sesión (para diagnóstico, sin claves). */
        @JvmStatic
        fun knownHostnames(): Collection<String> {
            synchronized(KNOWN_HOSTS) {
                return ArrayList<String>(KNOWN_HOSTS.keys)
            }
        }
    }
}
