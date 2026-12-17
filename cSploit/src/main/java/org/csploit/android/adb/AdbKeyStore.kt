package org.csploit.android.adb

import android.content.Context
import android.util.Base64
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Clave ADB de esta instalación: RSA-2048 generada en el dispositivo
 * la primera vez y guardada solo en el almacenamiento privado de la
 * app (filesDir/adb). Nunca va en el repositorio ni sale de la app.
 * La misma clave sirve para depuración inalámbrica (TLS, vía
 * libadb-android) y para la conexión USB (autenticación RSA propia).
 *
 * El certificado autofirmado X.509 que exige el emparejamiento TLS
 * se construye en DER aquí mismo (SHA256withRSA), sin depender de
 * sun-security-android.
 */
class AdbKeyStore private constructor(
    private val mPrivateKey: PrivateKey,
    private val mPublicKey: PublicKey,
    private val mCertificate: Certificate
) {

    private var mContext: Context? = null

    fun getPrivateKey(): PrivateKey {
        return mPrivateKey
    }

    fun getCertificate(): Certificate {
        return mCertificate
    }

    /** Olvida el emparejamiento: borra la clave ADB local. */
    @Synchronized
    fun reset() {
        if (mContext != null) {
            val dir = File(mContext!!.getFilesDir(), "adb")
            File(dir, "adbkey.pkcs8").delete()
            File(dir, "adbkey.cert.der").delete()
            File(dir, "adbkey.pub.der").delete()
        }
        sInstance = null
    }

    /** Firma el token AUTH de adbd (RSA PKCS#1 v1.5 con SHA-1). */
    @Throws(Exception::class)
    fun signAuthToken(token: ByteArray): ByteArray {
        val signature = Signature.getInstance("SHA1withRSA")
        signature.initSign(mPrivateKey)
        signature.update(token)
        return signature.sign()
    }

    /**
     * Clave pública en el formato que adbd espera en AUTH
     * RSAPUBLICKEY: estructura mincrypt en base64 + " nombre\0".
     */
    fun adbPublicKeyPayload(): ByteArray {
        val rsa = mPublicKey as RSAPublicKey
        val modulus = rsa.getModulus()
        val exponent = rsa.getPublicExponent().toInt()
        val words = 64 // 2048 bits / 32
        val two32 = BigInteger.ONE.shiftLeft(32)
        val n0inv = modulus.modInverse(two32).negate().mod(two32)
        val rr = BigInteger.ONE.shiftLeft(2 * 32 * words)
            .mod(modulus)

        val out = ByteArrayOutputStream()
        writeLe32(out, words)
        writeLe32(out, n0inv.toInt())
        writeLePadded(out, modulus, 256)
        writeLePadded(out, rr, 256)
        writeLe32(out, exponent)
        val encoded = Base64.encodeToString(
            out.toByteArray(),
            Base64.NO_WRAP
        )
        return (encoded + " " + DEVICE_NAME + "\u0000")
            .toByteArray(StandardCharsets.UTF_8)
    }

    companion object {
        /** Nombre que el aparato muestra al pedir autorización. */
        const val DEVICE_NAME: String = "cSploit-Next"

        private var sInstance: AdbKeyStore? = null

        @JvmStatic
        @Synchronized
        @Throws(Exception::class)
        fun get(context: Context): AdbKeyStore {
            if (sInstance == null) {
                sInstance = loadOrCreate(context.getApplicationContext())
                sInstance!!.mContext = context.getApplicationContext()
            }
            return sInstance!!
        }

        @Throws(Exception::class)
        private fun loadOrCreate(context: Context): AdbKeyStore {
            val dir = File(context.getFilesDir(), "adb")
            if (!dir.exists() && !dir.mkdirs())
                throw IOException("Cannot create private ADB directory")
            val keyFile = File(dir, "adbkey.pkcs8")
            val certFile = File(dir, "adbkey.cert.der")
            val pubFile = File(dir, "adbkey.pub.der")

            if (keyFile.isFile() && certFile.isFile() && pubFile.isFile()) {
                try {
                    val factory = KeyFactory.getInstance("RSA")
                    val privateKey = factory.generatePrivate(
                        PKCS8EncodedKeySpec(readAll(keyFile))
                    )
                    val publicKey = factory.generatePublic(
                        X509EncodedKeySpec(
                            readAll(pubFile)
                        )
                    )
                    val certificate = CertificateFactory
                        .getInstance("X.509")
                        .generateCertificate(
                            ByteArrayInputStream(
                                readAll(certFile)
                            )
                        )
                    return AdbKeyStore(privateKey, publicKey, certificate)
                } catch (e: Exception) {
                    // Clave corrupta: se regenera (el aparato pedirá
                    // emparejar/autorizar de nuevo, como debe ser).
                }
            }

            val generator = KeyPairGenerator.getInstance("RSA")
            generator.initialize(2048)
            val pair = generator.generateKeyPair()
            val certDer = buildSelfSignedCertificate(pair)
            writeAll(keyFile, pair.getPrivate().getEncoded())
            writeAll(pubFile, pair.getPublic().getEncoded())
            writeAll(certFile, certDer)
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certDer))
            return AdbKeyStore(
                pair.getPrivate(), pair.getPublic(),
                certificate
            )
        }

        @Throws(IOException::class)
        private fun readAll(file: File): ByteArray {
            val `in` = FileInputStream(file)
            try {
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                var read: Int
                while (`in`.read(buffer).also { read = it } != -1)
                    out.write(buffer, 0, read)
                return out.toByteArray()
            } finally {
                `in`.close()
            }
        }

        @Throws(IOException::class)
        private fun writeAll(file: File, data: ByteArray) {
            val out = FileOutputStream(file)
            try {
                out.write(data)
                out.flush()
            } finally {
                out.close()
            }
            // Solo el dueño (la app) puede leer la clave privada.
            file.setReadable(false, false)
            file.setReadable(true, true)
            file.setWritable(false, false)
            file.setWritable(true, true)
        }

        private fun writeLe32(out: ByteArrayOutputStream, value: Int) {
            out.write(value and 0xff)
            out.write((value ushr 8) and 0xff)
            out.write((value ushr 16) and 0xff)
            out.write((value ushr 24) and 0xff)
        }

        private fun writeLePadded(
            out: ByteArrayOutputStream,
            value: BigInteger, length: Int
        ) {
            val bigEndian = value.toByteArray()
            for (i in 0 until length) {
                val index = bigEndian.size - 1 - i
                out.write(if (index >= 0) bigEndian[index].toInt() and 0xff else 0)
            }
        }

        // ------------------------------------------------------------------
        // Certificado autofirmado X.509 en DER (sin librerías extra)
        // ------------------------------------------------------------------

        @Throws(Exception::class)
        private fun buildSelfSignedCertificate(pair: KeyPair): ByteArray {
            val algorithm = derSequence(
                concat(
                    derOid(intArrayOf(1, 2, 840, 113549, 1, 1, 11)),
                    byteArrayOf(0x05, 0x00)
                )
            ) // sha256WithRSAEncryption + NULL
            val name = derSequence(
                derSet(
                    derSequence(
                        concat(
                            derOid(intArrayOf(2, 5, 4, 3)),
                            derUtf8(DEVICE_NAME)
                        )
                    )
                )
            )
            val now = java.lang.System.currentTimeMillis()
            val validity = derSequence(
                concat(
                    derUtcTime(Date(now - 86400000L)),
                    derUtcTime(Date(now + 10L * 365L * 86400000L))
                )
            )
            val version = derExplicit(0, derInteger(BigInteger.valueOf(2)))
            val serial = derInteger(
                BigInteger.valueOf(
                    Math.abs(now) + 1L
                )
            )
            val tbs = derSequence(
                concat(
                    version, serial, algorithm,
                    name, validity, name, pair.getPublic().getEncoded()
                )
            )

            val signer = Signature.getInstance("SHA256withRSA")
            signer.initSign(pair.getPrivate())
            signer.update(tbs)
            val signature = signer.sign()
            val bitString = der(0x03, concat(byteArrayOf(0), signature))
            return derSequence(concat(tbs, algorithm, bitString))
        }

        @Throws(IOException::class)
        private fun concat(vararg parts: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            for (part in parts)
                out.write(part)
            return out.toByteArray()
        }

        @Throws(IOException::class)
        private fun der(tag: Int, content: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(tag)
            writeDerLength(out, content.size)
            out.write(content)
            return out.toByteArray()
        }

        private fun writeDerLength(
            out: ByteArrayOutputStream,
            length: Int
        ) {
            if (length < 128) {
                out.write(length)
                return
            }
            var bytes = 0
            var tmp = length
            while (tmp > 0) {
                bytes++
                tmp = tmp ushr 8
            }
            out.write(0x80 or bytes)
            for (i in bytes - 1 downTo 0)
                out.write((length ushr (8 * i)) and 0xff)
        }

        @Throws(IOException::class)
        private fun derSequence(content: ByteArray): ByteArray {
            return der(0x30, content)
        }

        @Throws(IOException::class)
        private fun derSet(content: ByteArray): ByteArray {
            return der(0x31, content)
        }

        @Throws(IOException::class)
        private fun derExplicit(number: Int, content: ByteArray): ByteArray {
            return der(0xa0 + number, content)
        }

        @Throws(IOException::class)
        private fun derInteger(value: BigInteger): ByteArray {
            return der(0x02, value.toByteArray())
        }

        @Throws(IOException::class)
        private fun derUtf8(value: String): ByteArray {
            return der(0x0c, value.toByteArray(StandardCharsets.UTF_8))
        }

        @Throws(IOException::class)
        private fun derUtcTime(date: Date): ByteArray {
            val format = SimpleDateFormat(
                "yyMMddHHmmss'Z'", Locale.US
            )
            format.setTimeZone(TimeZone.getTimeZone("UTC"))
            return der(
                0x17, format.format(date)
                    .toByteArray(StandardCharsets.US_ASCII)
            )
        }

        @Throws(IOException::class)
        private fun derOid(arcs: IntArray): ByteArray {
            val content = ByteArrayOutputStream()
            content.write(40 * arcs[0] + arcs[1])
            for (i in 2 until arcs.size) {
                var value = arcs[i]
                val stack = IntArray(5)
                var count = 0
                stack[count++] = value and 0x7f
                value = value ushr 7
                while (value > 0) {
                    stack[count++] = 0x80 or (value and 0x7f)
                    value = value ushr 7
                }
                for (j in count - 1 downTo 0)
                    content.write(stack[j])
            }
            return der(0x06, content.toByteArray())
        }
    }
}
