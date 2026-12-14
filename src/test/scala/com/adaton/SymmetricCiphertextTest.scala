package com.adaton

import org.scalatest.EitherValues
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.security.SecureRandom
import javax.crypto.AEADBadTagException

class SymmetricCiphertextTest extends AnyWordSpec with Matchers with EitherValues {

  private val random = new SecureRandom()

  private def bytes(length: Int): Array[Byte] = {
    val out = new Array[Byte](length)
    random.nextBytes(out)
    out
  }

  "SymmetricCiphertext" should {

    "serialize and parse a Managed HSM AES-GCM ciphertext" in {
      val original = SymmetricCiphertext.AesGcm(bytes(12), bytes(16), bytes(100))
      val serialized = original.toBytes

      serialized.head shouldBe 1
      serialized.length shouldBe 1 + 1 + 12 + 1 + 16 + 100
      SymmetricCiphertext.parse(serialized).value match {
        case SymmetricCiphertext.AesGcm(iv, tag, ciphertext) =>
          iv shouldBe original.iv
          tag shouldBe original.tag
          ciphertext shouldBe original.ciphertext
        case other => fail(s"unexpected $other")
      }
    }

    "serialize and parse an envelope ciphertext" in {
      val original = SymmetricCiphertext.RsaEnvelope(bytes(384), bytes(12), bytes(116))
      val serialized = original.toBytes

      serialized.head shouldBe 2
      serialized.length shouldBe 1 + 2 + 384 + 12 + 116
      SymmetricCiphertext.parse(serialized).value match {
        case SymmetricCiphertext.RsaEnvelope(wrappedKey, iv, ciphertext) =>
          wrappedKey shouldBe original.wrappedKey
          iv shouldBe original.iv
          ciphertext shouldBe original.ciphertextWithTag
        case other => fail(s"unexpected $other")
      }
    }

    "stay within Canton's ciphertext limit of 6144 bytes for 4 kB of plaintext" in {
      // AES-GCM does not expand the plaintext beyond the tag, RSA-4096 is the largest wrapping key.
      SymmetricCiphertext.AesGcm(bytes(12), bytes(16), bytes(4096)).toBytes.length should be <= 6144
      SymmetricCiphertext.RsaEnvelope(bytes(512), bytes(12), bytes(4096 + 16)).toBytes.length should be <= 6144
    }

    "reject malformed ciphertexts" in {
      Seq(
        Array.emptyByteArray,
        Array[Byte](1),
        Array[Byte](1, 12, 1, 2, 3),
        Array[Byte](2, 1),
        Array[Byte](2, 0, 100, 1, 2, 3),
        SymmetricCiphertext.RsaEnvelope(bytes(256), bytes(12), bytes(16)).toBytes.dropRight(1),
      ).foreach { malformed =>
        SymmetricCiphertext.parse(malformed).left.value should (include("malformed") or include("truncated"))
      }
    }

    "reject unknown formats" in {
      SymmetricCiphertext.parse(Array[Byte](9, 1, 2, 3)).left.value should include("Unknown")
      SymmetricCiphertext.parse(Array[Byte](0)).left.value should include("Unknown")
    }

    "encrypt and decrypt with a data key" in {
      val dataKey = SymmetricCiphertext.newDataKey(random)
      dataKey.length shouldBe 32
      val plaintext = bytes(4096)

      val (iv, ciphertext) = SymmetricCiphertext.encryptWithDataKey(dataKey, plaintext, random)

      iv.length shouldBe 12
      ciphertext.length shouldBe plaintext.length + 16
      SymmetricCiphertext.decryptWithDataKey(dataKey, iv, ciphertext) shouldBe plaintext
    }

    "use a fresh data key and IV each time" in {
      SymmetricCiphertext.newDataKey(random) should not be SymmetricCiphertext.newDataKey(random)
      val dataKey = SymmetricCiphertext.newDataKey(random)
      val (iv1, _) = SymmetricCiphertext.encryptWithDataKey(dataKey, bytes(10), random)
      val (iv2, _) = SymmetricCiphertext.encryptWithDataKey(dataKey, bytes(10), random)
      iv1 should not be iv2
    }

    "detect a modified ciphertext, IV or key" in {
      val dataKey = SymmetricCiphertext.newDataKey(random)
      val (iv, ciphertext) = SymmetricCiphertext.encryptWithDataKey(dataKey, bytes(64), random)

      def flip(in: Array[Byte]): Array[Byte] = in.updated(0, (in(0) ^ 1).toByte)

      an[AEADBadTagException] should be thrownBy
        SymmetricCiphertext.decryptWithDataKey(dataKey, iv, flip(ciphertext))
      an[AEADBadTagException] should be thrownBy
        SymmetricCiphertext.decryptWithDataKey(dataKey, flip(iv), ciphertext)
      an[AEADBadTagException] should be thrownBy
        SymmetricCiphertext.decryptWithDataKey(flip(dataKey), iv, ciphertext)
    }
  }
}
