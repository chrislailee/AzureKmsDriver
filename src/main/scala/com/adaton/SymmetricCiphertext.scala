package com.adaton

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}
import scala.util.Try

/** The ciphertext formats produced by the driver's symmetric encryption.
  *
  * Canton treats the ciphertext as opaque bytes that it later hands back for decryption. As Azure
  * returns the parts of a ciphertext separately, the driver serializes them into a single,
  * self-describing byte string that starts with a format byte:
  *
  * {{{
  *   0x01 | iv length (1) | iv | tag length (1) | tag | ciphertext
  *   0x02 | wrapped key length (2, big-endian) | wrapped key | iv (12) | ciphertext with tag
  * }}}
  *
  *   - `0x01` [[SymmetricCiphertext.AesGcm]]: AES-256-GCM performed inside a Managed HSM with an
  *     AES key (`oct-HSM`) that never leaves the HSM.
  *   - `0x02` [[SymmetricCiphertext.RsaEnvelope]]: envelope encryption for Key Vaults, which do not
  *     offer symmetric keys. The data is encrypted locally with a fresh, random AES-256-GCM data
  *     key, and the data key is wrapped with RSA-OAEP-256 by an RSA key that never leaves the
  *     vault.
  */
private[adaton] sealed trait SymmetricCiphertext extends Product with Serializable {
  def toBytes: Array[Byte]
}

private[adaton] object SymmetricCiphertext {

  private val FormatAesGcm: Byte = 1
  private val FormatRsaEnvelope: Byte = 2

  val DataKeySizeBytes: Int = 32
  private val GcmIvSizeBytes = 12
  private val GcmTagSizeBits = 128
  private val GcmTagSizeBytes = GcmTagSizeBits / 8

  final case class AesGcm(iv: Array[Byte], tag: Array[Byte], ciphertext: Array[Byte])
      extends SymmetricCiphertext {
    require(iv.nonEmpty && iv.length <= 255, s"Invalid IV length ${iv.length}")
    require(tag.nonEmpty && tag.length <= 255, s"Invalid authentication tag length ${tag.length}")

    override def toBytes: Array[Byte] =
      ByteBuffer
        .allocate(3 + iv.length + tag.length + ciphertext.length)
        .put(FormatAesGcm)
        .put(iv.length.toByte)
        .put(iv)
        .put(tag.length.toByte)
        .put(tag)
        .put(ciphertext)
        .array()
  }

  final case class RsaEnvelope(
      wrappedKey: Array[Byte],
      iv: Array[Byte],
      ciphertextWithTag: Array[Byte],
  ) extends SymmetricCiphertext {
    require(
      wrappedKey.nonEmpty && wrappedKey.length <= 0xffff,
      s"Invalid wrapped key length ${wrappedKey.length}",
    )
    require(iv.length == GcmIvSizeBytes, s"Invalid IV length ${iv.length}")

    override def toBytes: Array[Byte] =
      ByteBuffer
        .allocate(3 + wrappedKey.length + iv.length + ciphertextWithTag.length)
        .put(FormatRsaEnvelope)
        .putShort(wrappedKey.length.toShort)
        .put(wrappedKey)
        .put(iv)
        .put(ciphertextWithTag)
        .array()
  }

  /** Parses a ciphertext that has been produced by [[SymmetricCiphertext.toBytes]]. */
  def parse(bytes: Array[Byte]): Either[String, SymmetricCiphertext] =
    Try {
      val buffer = ByteBuffer.wrap(bytes)

      def take(length: Int): Array[Byte] = {
        val out = new Array[Byte](length)
        buffer.get(out)
        out
      }
      def remaining(): Array[Byte] = take(buffer.remaining())

      buffer.get() match {
        case FormatAesGcm =>
          val iv = take(buffer.get() & 0xff)
          val tag = take(buffer.get() & 0xff)
          Right(AesGcm(iv, tag, remaining()))
        case FormatRsaEnvelope =>
          val wrappedKey = take(buffer.getShort() & 0xffff)
          val iv = take(GcmIvSizeBytes)
          val ciphertext = remaining()
          Either.cond(
            ciphertext.length >= GcmTagSizeBytes,
            RsaEnvelope(wrappedKey, iv, ciphertext),
            "The ciphertext is truncated",
          )
        case unknown =>
          Left(s"Unknown symmetric ciphertext format $unknown")
      }
    }.toEither.left.map(_ => "The ciphertext is malformed").flatMap(identity)

  /** Generates a fresh data key for the envelope encryption. */
  def newDataKey(random: SecureRandom): Array[Byte] = {
    val key = new Array[Byte](DataKeySizeBytes)
    random.nextBytes(key)
    key
  }

  /** Encrypts with AES-GCM under a data key.
    *
    * @return
    *   The random IV and the ciphertext with the appended authentication tag.
    */
  def encryptWithDataKey(
      dataKey: Array[Byte],
      plaintext: Array[Byte],
      random: SecureRandom,
  ): (Array[Byte], Array[Byte]) = {
    val iv = new Array[Byte](GcmIvSizeBytes)
    random.nextBytes(iv)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(
      Cipher.ENCRYPT_MODE,
      new SecretKeySpec(dataKey, "AES"),
      new GCMParameterSpec(GcmTagSizeBits, iv),
    )
    (iv, cipher.doFinal(plaintext))
  }

  /** Decrypts and authenticates with AES-GCM under a data key. */
  def decryptWithDataKey(
      dataKey: Array[Byte],
      iv: Array[Byte],
      ciphertextWithTag: Array[Byte],
  ): Array[Byte] = {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(
      Cipher.DECRYPT_MODE,
      new SecretKeySpec(dataKey, "AES"),
      new GCMParameterSpec(GcmTagSizeBits, iv),
    )
    cipher.doFinal(ciphertextWithTag)
  }
}
