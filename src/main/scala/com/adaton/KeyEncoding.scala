package com.adaton

import java.io.ByteArrayOutputStream

/** Conversions between the key and signature formats of Azure Key Vault and the ones of Canton.
  *
  * Key Vault returns public keys as JSON Web Keys and ECDSA signatures as the plain concatenation
  * `r || s` (IEEE P1363). Canton expects public keys as DER-encoded X.509 SubjectPublicKeyInfo and
  * ECDSA signatures as DER-encoded `ECDSA-Sig-Value` (RFC 3279).
  *
  * The encodings are produced by hand, instead of through the JCA, because the JDK no longer
  * supports the secp256k1 curve and the driver should not need an additional crypto provider.
  */
private[adaton] object KeyEncoding {

  /** An elliptic curve supported for signing keys. */
  sealed abstract class Curve(
      val azureName: String,
      val fieldSizeBytes: Int,
      oid: Array[Int],
  ) extends Product
      with Serializable {
    private[KeyEncoding] val encodedOid: Array[Byte] = oid.map(_.toByte)
  }

  object Curve {

    /** NIST P-256 aka secp256r1 aka prime256v1, OID 1.2.840.10045.3.1.7 */
    case object P256
        extends Curve("P-256", 32, Array(0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07))

    /** NIST P-384 aka secp384r1, OID 1.3.132.0.34 */
    case object P384 extends Curve("P-384", 48, Array(0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22))

    /** SECG secp256k1, OID 1.3.132.0.10 */
    case object Secp256k1
        extends Curve("P-256K", 32, Array(0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a))

    val all: Seq[Curve] = Seq(P256, P384, Secp256k1)

    def fromAzureName(name: String): Option[Curve] = all.find(_.azureName.equalsIgnoreCase(name))
  }

  /** OID 1.2.840.10045.2.1 (id-ecPublicKey) */
  private val IdEcPublicKey: Array[Byte] =
    Array(0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01).map(_.toByte)

  /** OID 1.2.840.113549.1.1.1 (rsaEncryption) followed by the mandatory NULL parameters */
  private val RsaEncryptionWithNullParameters: Array[Byte] =
    Array(0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00)
      .map(_.toByte)

  private val TagInteger = 0x02
  private val TagBitString = 0x03
  private val TagSequence = 0x30

  /** Encodes an EC public key as DER X.509 SubjectPublicKeyInfo with an uncompressed point.
    *
    * @param x
    *   The big-endian x coordinate, as found in the JSON Web Key.
    * @param y
    *   The big-endian y coordinate, as found in the JSON Web Key.
    */
  def ecPublicKeyToSpki(curve: Curve, x: Array[Byte], y: Array[Byte]): Array[Byte] = {
    val point =
      Array(0x04.toByte) ++ toFixedLength(x, curve.fieldSizeBytes) ++
        toFixedLength(y, curve.fieldSizeBytes)
    sequence(sequence(IdEcPublicKey, curve.encodedOid), bitString(point))
  }

  /** Encodes an RSA public key as DER X.509 SubjectPublicKeyInfo.
    *
    * @param modulus
    *   The big-endian unsigned modulus `n`, as found in the JSON Web Key.
    * @param publicExponent
    *   The big-endian unsigned public exponent `e`, as found in the JSON Web Key.
    */
  def rsaPublicKeyToSpki(modulus: Array[Byte], publicExponent: Array[Byte]): Array[Byte] = {
    val rsaPublicKey = sequence(unsignedInteger(modulus), unsignedInteger(publicExponent))
    sequence(sequence(RsaEncryptionWithNullParameters), bitString(rsaPublicKey))
  }

  /** The size in bits of an unsigned big-endian integer, e.g. of an RSA modulus. */
  def bitLength(unsigned: Array[Byte]): Int = new java.math.BigInteger(1, unsigned).bitLength()

  /** Converts an ECDSA signature from the `r || s` concatenation into its DER encoding.
    *
    * @param fieldSizeBytes
    *   The size of the curve's field, i.e. of each of `r` and `s`.
    */
  def ecdsaSignatureToDer(signature: Array[Byte], fieldSizeBytes: Int): Array[Byte] = {
    require(
      signature.length == 2 * fieldSizeBytes,
      s"Unexpected ECDSA signature length ${signature.length}, expected ${2 * fieldSizeBytes} bytes",
    )
    val (r, s) = signature.splitAt(fieldSizeBytes)
    sequence(unsignedInteger(r), unsignedInteger(s))
  }

  /** Left-pads with zeroes, or strips leading zeroes, to obtain exactly `length` bytes. */
  private def toFixedLength(unsigned: Array[Byte], length: Int): Array[Byte] = {
    val stripped = unsigned.dropWhile(_ == 0)
    require(
      stripped.length <= length,
      s"Coordinate of ${stripped.length} bytes does not fit into $length bytes",
    )
    Array.fill[Byte](length - stripped.length)(0) ++ stripped
  }

  /** DER INTEGER of a big-endian unsigned value: minimal, with a leading zero if the top bit is set */
  private def unsignedInteger(unsigned: Array[Byte]): Array[Byte] = {
    val stripped = unsigned.dropWhile(_ == 0)
    val content =
      if (stripped.isEmpty) Array[Byte](0)
      else if ((stripped(0) & 0x80) != 0) Array[Byte](0) ++ stripped
      else stripped
    tlv(TagInteger, content)
  }

  /** DER BIT STRING without unused bits */
  private def bitString(content: Array[Byte]): Array[Byte] =
    tlv(TagBitString, Array[Byte](0) ++ content)

  private def sequence(elements: Array[Byte]*): Array[Byte] =
    tlv(TagSequence, elements.foldLeft(Array.emptyByteArray)(_ ++ _))

  private def tlv(tag: Int, content: Array[Byte]): Array[Byte] = {
    val out = new ByteArrayOutputStream(content.length + 6)
    out.write(tag)
    val length = content.length
    if (length < 0x80) out.write(length)
    else {
      val lengthBytes = BigInt(length).toByteArray.dropWhile(_ == 0)
      out.write(0x80 | lengthBytes.length)
      out.write(lengthBytes, 0, lengthBytes.length)
    }
    out.write(content, 0, content.length)
    out.toByteArray
  }
}
