package org.csploit.android.update;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Fase 2: verificación Ed25519 (RFC 8032) en Java puro, sin
 * dependencias nuevas (la plataforma solo garantiza Ed25519 desde
 * API 33 y BouncyCastle completo no está en el proyecto).
 *
 * <p>Solo verificación, nunca firma: la clave privada de
 * actualizaciones no existe en el dispositivo ni en el APK. La
 * aritmética con BigInteger es lenta comparada con una implementación
 * nativa, pero se ejecuta una vez por manifiesto de actualización
 * (decenas de ms), no en ningún camino caliente. No es de tiempo
 * constante: no maneja secretos, solo datos públicos (clave pública,
 * firma y manifiesto), así que no hay nada que filtrar por timing.</p>
 *
 * <p>Comprobado contra el vector de prueba 1 de RFC 8032 durante el
 * desarrollo (clave pública d75a...511a, mensaje vacío).</p>
 */
public final class Ed25519 {

  private static final BigInteger Q =
          BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
  private static final BigInteger L =
          BigInteger.ONE.shiftLeft(252).add(new BigInteger(
                  "27742317777372353535851937790883648493"));
  private static final BigInteger D = BigInteger.valueOf(-121665)
          .multiply(BigInteger.valueOf(121666).modInverse(Q)).mod(Q);
  private static final BigInteger I =
          BigInteger.valueOf(2).modPow(Q.subtract(BigInteger.ONE)
                  .divide(BigInteger.valueOf(4)), Q);

  private Ed25519() {
  }

  private static class Point {
    final BigInteger x;
    final BigInteger y;

    Point(BigInteger x, BigInteger y) {
      this.x = x;
      this.y = y;
    }
  }

  private static final Point IDENTITY =
          new Point(BigInteger.ZERO, BigInteger.ONE);

  private static BigInteger recoverX(BigInteger y, int sign) {
    BigInteger y2 = y.multiply(y).mod(Q);
    BigInteger xx = y2.subtract(BigInteger.ONE)
            .multiply(D.multiply(y2).add(BigInteger.ONE).modInverse(Q))
            .mod(Q);
    BigInteger x = xx.modPow(Q.add(BigInteger.valueOf(3))
            .divide(BigInteger.valueOf(8)), Q);
    if (!x.multiply(x).mod(Q).equals(xx))
      x = x.multiply(I).mod(Q);
    if (!x.multiply(x).mod(Q).equals(xx))
      return null;
    if (x.testBit(0) != (sign == 1))
      x = Q.subtract(x);
    return x;
  }

  private static Point decodePoint(byte[] encoded) {
    if (encoded == null || encoded.length != 32)
      return null;
    byte[] yBytes = encoded.clone();
    int sign = (yBytes[31] >> 7) & 1;
    yBytes[31] &= 0x7F;
    BigInteger y = littleEndian(yBytes);
    if (y.compareTo(Q) >= 0)
      return null;
    BigInteger x = recoverX(y, sign);
    return x == null ? null : new Point(x, y);
  }

  private static BigInteger littleEndian(byte[] bytes) {
    byte[] bigEndian = new byte[bytes.length];
    for (int i = 0; i < bytes.length; i++)
      bigEndian[i] = bytes[bytes.length - 1 - i];
    return new BigInteger(1, bigEndian);
  }

  private static Point add(Point p, Point q) {
    BigInteger t = D.multiply(p.x).multiply(q.x)
            .multiply(p.y).multiply(q.y).mod(Q);
    BigInteger x = p.x.multiply(q.y).add(q.x.multiply(p.y))
            .multiply(BigInteger.ONE.add(t).modInverse(Q)).mod(Q);
    BigInteger y = p.y.multiply(q.y).add(p.x.multiply(q.x))
            .multiply(BigInteger.ONE.subtract(t).modInverse(Q)).mod(Q);
    return new Point(x, y);
  }

  private static Point multiply(Point p, BigInteger e) {
    Point result = IDENTITY;
    Point current = p;
    for (int i = 0; i < e.bitLength(); i++) {
      if (e.testBit(i))
        result = add(result, current);
      current = add(current, current);
    }
    return result;
  }

  private static boolean isIdentity(Point p) {
    return p.x.equals(BigInteger.ZERO) && p.y.equals(BigInteger.ONE);
  }

  private static Point basePoint() {
    BigInteger by = BigInteger.valueOf(4)
            .multiply(BigInteger.valueOf(5).modInverse(Q)).mod(Q);
    return new Point(recoverX(by, 0), by);
  }

  /**
   * Verifica una firma Ed25519.
   *
   * @param publicKey 32 bytes de clave pública cruda
   * @param message   mensaje firmado
   * @param signature 64 bytes (R || S)
   * @return true solo si la firma es válida para esa clave y mensaje
   */
  public static boolean verify(byte[] publicKey, byte[] message,
                               byte[] signature) {
    if (publicKey == null || publicKey.length != 32
            || message == null
            || signature == null || signature.length != 64)
      return false;

    Point a = decodePoint(publicKey);
    byte[] rEncoded = new byte[32];
    System.arraycopy(signature, 0, rEncoded, 0, 32);
    Point r = decodePoint(rEncoded);
    if (a == null || r == null)
      return false;

    byte[] sBytes = new byte[32];
    System.arraycopy(signature, 32, sBytes, 0, 32);
    BigInteger s = littleEndian(sBytes);
    if (s.compareTo(L) >= 0)
      return false;

    // Rechazar puntos de orden pequeño (componente de torsión).
    try {
      if (isIdentity(multiply(a, BigInteger.valueOf(8)))
              || isIdentity(multiply(r, BigInteger.valueOf(8))))
        return false;
    } catch (ArithmeticException e) {
      return false;
    }

    MessageDigest sha512;
    try {
      sha512 = MessageDigest.getInstance("SHA-512");
    } catch (NoSuchAlgorithmException e) {
      return false;
    }
    sha512.update(rEncoded);
    sha512.update(publicKey);
    sha512.update(message);
    BigInteger k = littleEndian(sha512.digest()).mod(L);

    try {
      Point left = multiply(basePoint(), s);
      Point right = add(r, multiply(a, k));
      return left.x.equals(right.x) && left.y.equals(right.y);
    } catch (ArithmeticException e) {
      // Punto malformado (inverso de 0): firma inválida, no excepción.
      return false;
    }
  }
}
