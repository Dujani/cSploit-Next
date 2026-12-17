package org.csploit.android.adb;

import android.content.Context;
import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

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
public final class AdbKeyStore {

    /** Nombre que el aparato muestra al pedir autorización. */
    public static final String DEVICE_NAME = "cSploit-Next";

    private static AdbKeyStore sInstance;

    private final PrivateKey mPrivateKey;
    private final PublicKey mPublicKey;
    private final Certificate mCertificate;
    private Context mContext;

    private AdbKeyStore(PrivateKey privateKey, PublicKey publicKey,
                        Certificate certificate) {
        mPrivateKey = privateKey;
        mPublicKey = publicKey;
        mCertificate = certificate;
    }

    public static synchronized AdbKeyStore get(Context context)
            throws Exception {
        if (sInstance == null) {
            sInstance = loadOrCreate(context.getApplicationContext());
            sInstance.mContext = context.getApplicationContext();
        }
        return sInstance;
    }

    public PrivateKey getPrivateKey() {
        return mPrivateKey;
    }

    public Certificate getCertificate() {
        return mCertificate;
    }

    /** Olvida el emparejamiento: borra la clave ADB local. */
    public synchronized void reset() {
        if (mContext != null) {
            File dir = new File(mContext.getFilesDir(), "adb");
            new File(dir, "adbkey.pkcs8").delete();
            new File(dir, "adbkey.cert.der").delete();
            new File(dir, "adbkey.pub.der").delete();
        }
        sInstance = null;
    }

    private static AdbKeyStore loadOrCreate(Context context)
            throws Exception {
        File dir = new File(context.getFilesDir(), "adb");
        if (!dir.exists() && !dir.mkdirs())
            throw new IOException("Cannot create private ADB directory");
        File keyFile = new File(dir, "adbkey.pkcs8");
        File certFile = new File(dir, "adbkey.cert.der");
        File pubFile = new File(dir, "adbkey.pub.der");

        if (keyFile.isFile() && certFile.isFile() && pubFile.isFile()) {
            try {
                KeyFactory factory = KeyFactory.getInstance("RSA");
                PrivateKey privateKey = factory.generatePrivate(
                        new PKCS8EncodedKeySpec(readAll(keyFile)));
                PublicKey publicKey = factory.generatePublic(
                        new java.security.spec.X509EncodedKeySpec(
                                readAll(pubFile)));
                Certificate certificate = CertificateFactory
                        .getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(
                                readAll(certFile)));
                return new AdbKeyStore(privateKey, publicKey, certificate);
            } catch (Exception e) {
                // Clave corrupta: se regenera (el aparato pedirá
                // emparejar/autorizar de nuevo, como debe ser).
            }
        }

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        byte[] certDer = buildSelfSignedCertificate(pair);
        writeAll(keyFile, pair.getPrivate().getEncoded());
        writeAll(pubFile, pair.getPublic().getEncoded());
        writeAll(certFile, certDer);
        Certificate certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certDer));
        return new AdbKeyStore(pair.getPrivate(), pair.getPublic(),
                certificate);
    }

    private static byte[] readAll(File file) throws IOException {
        FileInputStream in = new FileInputStream(file);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) != -1)
                out.write(buffer, 0, read);
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static void writeAll(File file, byte[] data)
            throws IOException {
        FileOutputStream out = new FileOutputStream(file);
        try {
            out.write(data);
            out.flush();
        } finally {
            out.close();
        }
        // Solo el dueño (la app) puede leer la clave privada.
        file.setReadable(false, false);
        file.setReadable(true, true);
        file.setWritable(false, false);
        file.setWritable(true, true);
    }

    /** Firma el token AUTH de adbd (RSA PKCS#1 v1.5 con SHA-1). */
    public byte[] signAuthToken(byte[] token) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(mPrivateKey);
        signature.update(token);
        return signature.sign();
    }

    /**
     * Clave pública en el formato que adbd espera en AUTH
     * RSAPUBLICKEY: estructura mincrypt en base64 + " nombre\0".
     */
    public byte[] adbPublicKeyPayload() {
        RSAPublicKey rsa = (RSAPublicKey) mPublicKey;
        BigInteger modulus = rsa.getModulus();
        int exponent = rsa.getPublicExponent().intValue();
        int words = 64; // 2048 bits / 32
        BigInteger two32 = BigInteger.ONE.shiftLeft(32);
        BigInteger n0inv = modulus.modInverse(two32).negate().mod(two32);
        BigInteger rr = BigInteger.ONE.shiftLeft(2 * 32 * words)
                .mod(modulus);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeLe32(out, words);
        writeLe32(out, n0inv.intValue());
        writeLePadded(out, modulus, 256);
        writeLePadded(out, rr, 256);
        writeLe32(out, exponent);
        String encoded = Base64.encodeToString(out.toByteArray(),
                Base64.NO_WRAP);
        return (encoded + " " + DEVICE_NAME + "\0")
                .getBytes(StandardCharsets.UTF_8);
    }

    private static void writeLe32(ByteArrayOutputStream out, int value) {
        out.write(value & 0xff);
        out.write((value >>> 8) & 0xff);
        out.write((value >>> 16) & 0xff);
        out.write((value >>> 24) & 0xff);
    }

    private static void writeLePadded(ByteArrayOutputStream out,
                                      BigInteger value, int length) {
        byte[] bigEndian = value.toByteArray();
        for (int i = 0; i < length; i++) {
            int index = bigEndian.length - 1 - i;
            out.write(index >= 0 ? bigEndian[index] & 0xff : 0);
        }
    }

    // ------------------------------------------------------------------
    // Certificado autofirmado X.509 en DER (sin librerías extra)
    // ------------------------------------------------------------------

    private static byte[] buildSelfSignedCertificate(KeyPair pair)
            throws Exception {
        byte[] algorithm = derSequence(concat(
                derOid(new int[]{1, 2, 840, 113549, 1, 1, 11}),
                new byte[]{0x05, 0x00})); // sha256WithRSAEncryption + NULL
        byte[] name = derSequence(derSet(derSequence(concat(
                derOid(new int[]{2, 5, 4, 3}),
                derUtf8(DEVICE_NAME)))));
        long now = java.lang.System.currentTimeMillis();
        byte[] validity = derSequence(concat(
                derUtcTime(new Date(now - 86400000L)),
                derUtcTime(new Date(now + 10L * 365L * 86400000L))));
        byte[] version = derExplicit(0, derInteger(BigInteger.valueOf(2)));
        byte[] serial = derInteger(BigInteger.valueOf(
                Math.abs(now) + 1L));
        byte[] tbs = derSequence(concat(version, serial, algorithm,
                name, validity, name, pair.getPublic().getEncoded()));

        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(pair.getPrivate());
        signer.update(tbs);
        byte[] signature = signer.sign();
        byte[] bitString = der(0x03, concat(new byte[]{0}, signature));
        return derSequence(concat(tbs, algorithm, bitString));
    }

    private static byte[] concat(byte[]... parts) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts)
            out.write(part);
        return out.toByteArray();
    }

    private static byte[] der(int tag, byte[] content)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        writeDerLength(out, content.length);
        out.write(content);
        return out.toByteArray();
    }

    private static void writeDerLength(ByteArrayOutputStream out,
                                       int length) {
        if (length < 128) {
            out.write(length);
            return;
        }
        int bytes = 0;
        int tmp = length;
        while (tmp > 0) {
            bytes++;
            tmp >>>= 8;
        }
        out.write(0x80 | bytes);
        for (int i = bytes - 1; i >= 0; i--)
            out.write((length >>> (8 * i)) & 0xff);
    }

    private static byte[] derSequence(byte[] content) throws IOException {
        return der(0x30, content);
    }

    private static byte[] derSet(byte[] content) throws IOException {
        return der(0x31, content);
    }

    private static byte[] derExplicit(int number, byte[] content)
            throws IOException {
        return der(0xa0 + number, content);
    }

    private static byte[] derInteger(BigInteger value)
            throws IOException {
        return der(0x02, value.toByteArray());
    }

    private static byte[] derUtf8(String value) throws IOException {
        return der(0x0c, value.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] derUtcTime(Date date) throws IOException {
        SimpleDateFormat format = new SimpleDateFormat(
                "yyMMddHHmmss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return der(0x17, format.format(date)
                .getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] derOid(int[] arcs) throws IOException {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        content.write(40 * arcs[0] + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int value = arcs[i];
            int[] stack = new int[5];
            int count = 0;
            stack[count++] = value & 0x7f;
            value >>>= 7;
            while (value > 0) {
                stack[count++] = 0x80 | (value & 0x7f);
                value >>>= 7;
            }
            for (int j = count - 1; j >= 0; j--)
                content.write(stack[j]);
        }
        return der(0x06, content.toByteArray());
    }
}
