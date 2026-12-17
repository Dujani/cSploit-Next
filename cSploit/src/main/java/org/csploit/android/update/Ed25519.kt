package org.csploit.android.update

import java.math.BigInteger
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException

/**
 * Fase 2: verificación Ed25519 (RFC 8032) en Java puro, sin
 * dependencias nuevas (la plataforma solo garantiza Ed25519 desde
 * API 33 y BouncyCastle completo no está en el proyecto).
 *
 * Solo verificación, nunca firma: la clave privada de
 * actualizaciones no existe en el dispositivo ni en el APK. La
 * aritmética con BigInteger es lenta comparada con una implementación
 * nativa, pero se ejecuta una vez por manifiesto de actualización
 * (decenas de ms), no en ningún camino caliente. No es de tiempo
 * constante: no maneja secretos, solo datos públicos (clave pública,
 * firma y manifiesto), así que no hay nada que filtrar por timing.
 *
 * Comprobado contra el vector de prueba 1 de RFC 8032 durante el
 * desarrollo (clave pública d75a...511a, mensaje vacío).
 */
object Ed25519 {

    private val Q: BigInteger =
        BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger =
        BigInteger.ONE.shiftLeft(252).add(
            BigInteger(
                "27742317777372353535851937790883648493"
            )
        )
    private val D: BigInteger = BigInteger.valueOf(-121665)
        .multiply(BigInteger.valueOf(121666).modInverse(Q)).mod(Q)
    private val I: BigInteger =
        BigInteger.valueOf(2).modPow(
            Q.subtract(BigInteger.ONE)
                .divide(BigInteger.valueOf(4)), Q
        )

    private class Point(
        val x: BigInteger,
        val y: BigInteger
    )

    private val IDENTITY: Point =
        Point(BigInteger.ZERO, BigInteger.ONE)

    private fun recoverX(y: BigInteger, sign: Int): BigInteger? {
        val y2 = y.multiply(y).mod(Q)
        val xx = y2.subtract(BigInteger.ONE)
            .multiply(D.multiply(y2).add(BigInteger.ONE).modInverse(Q))
            .mod(Q)
        var x = xx.modPow(
            Q.add(BigInteger.valueOf(3))
                .divide(BigInteger.valueOf(8)), Q
        )
        if (x.multiply(x).mod(Q) != xx)
            x = x.multiply(I).mod(Q)
        if (x.multiply(x).mod(Q) != xx)
            return null
        if (x.testBit(0) != (sign == 1))
            x = Q.subtract(x)
        return x
    }

    private fun decodePoint(encoded: ByteArray?): Point? {
        if (encoded == null || encoded.size != 32)
            return null
        val yBytes = encoded.clone()
        val sign = (yBytes[31].toInt() shr 7) and 1
        yBytes[31] = (yBytes[31].toInt() and 0x7F).toByte()
        val y = littleEndian(yBytes)
        if (y >= Q)
            return null
        val x = recoverX(y, sign)
        return if (x == null) null else Point(x, y)
    }

    private fun littleEndian(bytes: ByteArray): BigInteger {
        val bigEndian = ByteArray(bytes.size)
        for (i in bytes.indices)
            bigEndian[i] = bytes[bytes.size - 1 - i]
        return BigInteger(1, bigEndian)
    }

    private fun add(p: Point, q: Point): Point {
        val t = D.multiply(p.x).multiply(q.x)
            .multiply(p.y).multiply(q.y).mod(Q)
        val x = p.x.multiply(q.y).add(q.x.multiply(p.y))
            .multiply(BigInteger.ONE.add(t).modInverse(Q)).mod(Q)
        val y = p.y.multiply(q.y).add(p.x.multiply(q.x))
            .multiply(BigInteger.ONE.subtract(t).modInverse(Q)).mod(Q)
        return Point(x, y)
    }

    private fun multiply(p: Point, e: BigInteger): Point {
        var result = IDENTITY
        var current = p
        for (i in 0 until e.bitLength()) {
            if (e.testBit(i))
                result = add(result, current)
            current = add(current, current)
        }
        return result
    }

    private fun isIdentity(p: Point): Boolean {
        return p.x == BigInteger.ZERO && p.y == BigInteger.ONE
    }

    private fun basePoint(): Point {
        val by = BigInteger.valueOf(4)
            .multiply(BigInteger.valueOf(5).modInverse(Q)).mod(Q)
        return Point(recoverX(by, 0)!!, by)
    }

    /**
     * Verifica una firma Ed25519.
     *
     * @param publicKey 32 bytes de clave pública cruda
     * @param message   mensaje firmado
     * @param signature 64 bytes (R || S)
     * @return true solo si la firma es válida para esa clave y mensaje
     */
    @JvmStatic
    fun verify(
        publicKey: ByteArray?,
        message: ByteArray?,
        signature: ByteArray?
    ): Boolean {
        if (publicKey == null || publicKey.size != 32
            || message == null
            || signature == null || signature.size != 64
        )
            return false

        val a = decodePoint(publicKey)
        val rEncoded = ByteArray(32)
        System.arraycopy(signature, 0, rEncoded, 0, 32)
        val r = decodePoint(rEncoded)
        if (a == null || r == null)
            return false

        val sBytes = ByteArray(32)
        System.arraycopy(signature, 32, sBytes, 0, 32)
        val s = littleEndian(sBytes)
        if (s >= L)
            return false

        // Rechazar puntos de orden pequeño (componente de torsión).
        try {
            if (isIdentity(multiply(a, BigInteger.valueOf(8)))
                || isIdentity(multiply(r, BigInteger.valueOf(8)))
            )
                return false
        } catch (e: ArithmeticException) {
            return false
        }

        val sha512: MessageDigest
        try {
            sha512 = MessageDigest.getInstance("SHA-512")
        } catch (e: NoSuchAlgorithmException) {
            return false
        }
        sha512.update(rEncoded)
        sha512.update(publicKey)
        sha512.update(message)
        val k = littleEndian(sha512.digest()).mod(L)

        try {
            val left = multiply(basePoint(), s)
            val right = add(r, multiply(a, k))
            return left.x == right.x && left.y == right.y
        } catch (e: ArithmeticException) {
            // Punto malformado (inverso de 0): firma inválida, no excepción.
            return false
        }
    }
}
