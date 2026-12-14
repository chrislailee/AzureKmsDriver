package com.adaton

import com.adaton.KeyEncoding.Curve
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.math.BigInteger
import java.security.interfaces.{ECPublicKey, RSAPublicKey}
import java.security.spec.ECGenParameterSpec
import java.security.{KeyPairGenerator, Signature}

class KeyEncodingTest extends AnyWordSpec with Matchers {

  private val bouncyCastle = new BouncyCastleProvider

  private def hex(bytes: Array[Byte]): String = bytes.map(b => f"${b & 0xff}%02x").mkString

  private def unhex(value: String): Array[Byte] =
    value.replace(" ", "").grouped(2).map(Integer.parseInt(_, 16).toByte).toArray

  private def ecKeyPair(jcaCurve: String) = {
    val generator = KeyPairGenerator.getInstance("EC", bouncyCastle)
    generator.initialize(new ECGenParameterSpec(jcaCurve))
    generator.generateKeyPair()
  }

  private val curves = Seq(Curve.P256 -> "secp256r1", Curve.P384 -> "secp384r1", Curve.Secp256k1 -> "secp256k1")

  "ecPublicKeyToSpki" should {

    curves.foreach { case (curve, jcaCurve) =>
      s"produce the same X.509 SubjectPublicKeyInfo as the JCA for ${curve.azureName}" in {
        (1 to 20).foreach { _ =>
          val publicKey = ecKeyPair(jcaCurve).getPublic.asInstanceOf[ECPublicKey]
          val x = FakeKeyVault.unsigned(publicKey.getW.getAffineX, curve.fieldSizeBytes)
          val y = FakeKeyVault.unsigned(publicKey.getW.getAffineY, curve.fieldSizeBytes)

          hex(KeyEncoding.ecPublicKeyToSpki(curve, x, y)) shouldBe hex(publicKey.getEncoded)
        }
      }
    }

    "produce a key that the JDK accepts for the NIST curves" in {
      Seq(Curve.P256 -> "secp256r1", Curve.P384 -> "secp384r1").foreach { case (curve, jcaCurve) =>
        val publicKey = ecKeyPair(jcaCurve).getPublic.asInstanceOf[ECPublicKey]
        val spki = KeyEncoding.ecPublicKeyToSpki(
          curve,
          publicKey.getW.getAffineX.toByteArray,
          publicKey.getW.getAffineY.toByteArray,
        )
        val parsed = java.security.KeyFactory
          .getInstance("EC")
          .generatePublic(new java.security.spec.X509EncodedKeySpec(spki))
          .asInstanceOf[ECPublicKey]
        parsed.getW shouldBe publicKey.getW
      }
    }

    "encode an uncompressed point and pad short coordinates" in {
      // A coordinate that starts with a zero byte may be reported without it.
      val x = unhex("00" + "11" * 31)
      val y = unhex("22" * 32)
      val padded = KeyEncoding.ecPublicKeyToSpki(Curve.P256, x, y)
      val stripped = KeyEncoding.ecPublicKeyToSpki(Curve.P256, x.drop(1), y)

      hex(stripped) shouldBe hex(padded)
      hex(padded) shouldBe
        "3059301306072a8648ce3d020106082a8648ce3d030107034200" + "04" + "00" + "11" * 31 + "22" * 32
    }

    "tolerate coordinates with a leading sign byte" in {
      val x = unhex("ff" * 32)
      val y = unhex("ee" * 32)
      hex(KeyEncoding.ecPublicKeyToSpki(Curve.P256, Array[Byte](0) ++ x, y)) shouldBe
        hex(KeyEncoding.ecPublicKeyToSpki(Curve.P256, x, y))
    }

    "reject coordinates that are too large for the curve" in {
      an[IllegalArgumentException] should be thrownBy
        KeyEncoding.ecPublicKeyToSpki(Curve.P256, unhex("11" * 33), unhex("22" * 32))
    }
  }

  "rsaPublicKeyToSpki" should {
    Seq(2048, 3072).foreach { bits =>
      s"produce the same X.509 SubjectPublicKeyInfo as the JCA for RSA $bits" in {
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(bits)
        val publicKey = generator.generateKeyPair().getPublic.asInstanceOf[RSAPublicKey]
        // JSON Web Keys carry the modulus and the exponent as unsigned big-endian integers.
        val n = publicKey.getModulus.toByteArray.dropWhile(_ == 0)
        val e = publicKey.getPublicExponent.toByteArray.dropWhile(_ == 0)

        hex(KeyEncoding.rsaPublicKeyToSpki(n, e)) shouldBe hex(publicKey.getEncoded)
        KeyEncoding.bitLength(n) shouldBe bits
      }
    }
  }

  "ecdsaSignatureToDer" should {

    "encode r and s as minimal, positive DER integers" in {
      // r has leading zeroes that must be dropped, s has its top bit set and needs a zero prefix.
      val r = unhex("00" * 30 + "0102")
      val s = unhex("80" + "00" * 31)
      hex(KeyEncoding.ecdsaSignatureToDer(r ++ s, 32)) shouldBe
        "3027" + "02020102" + "022100" + "80" + "00" * 31
    }

    "encode zero as a single zero byte" in {
      hex(KeyEncoding.ecdsaSignatureToDer(new Array[Byte](64), 32)) shouldBe "3006020100020100"
    }

    "use the long form of the length for P-384 signatures" in {
      val signature = unhex("ff" * 96)
      val der = KeyEncoding.ecdsaSignatureToDer(signature, 48)
      // 2 * (2 bytes header + 1 byte sign + 48 bytes) = 102 = 0x66 bytes of content
      hex(der).take(4) shouldBe "3066"
      der.length shouldBe 104

      // Beyond 127 bytes of content the length itself takes more than one byte:
      // 2 * (2 bytes header + 1 byte sign + 66 bytes) = 138 = 0x8a bytes of content
      hex(KeyEncoding.ecdsaSignatureToDer(unhex("ff" * 132), 66)).take(6) shouldBe "30818a"
    }

    curves.foreach { case (curve, jcaCurve) =>
      s"convert signatures on ${curve.azureName} such that the JCA verifies them" in {
        val hash = if (curve == Curve.P384) "SHA384" else "SHA256"
        val keyPair = ecKeyPair(jcaCurve)
        val data = "canton".getBytes

        (1 to 50).foreach { _ =>
          val signer = Signature.getInstance(s"${hash}withPLAIN-ECDSA", bouncyCastle)
          signer.initSign(keyPair.getPrivate)
          signer.update(data)
          val raw = signer.sign()
          raw.length shouldBe 2 * curve.fieldSizeBytes

          val der = KeyEncoding.ecdsaSignatureToDer(raw, curve.fieldSizeBytes)

          val verifier = Signature.getInstance(s"${hash}withECDSA", bouncyCastle)
          verifier.initVerify(keyPair.getPublic)
          verifier.update(data)
          verifier.verify(der) shouldBe true
          // The conversion is the inverse of the one the fake vault applies.
          hex(FakeKeyVault.derToRawSignature(der, curve.fieldSizeBytes)) shouldBe hex(raw)
        }
      }
    }

    "reject signatures of an unexpected length" in {
      an[IllegalArgumentException] should be thrownBy
        KeyEncoding.ecdsaSignatureToDer(new Array[Byte](63), 32)
      an[IllegalArgumentException] should be thrownBy
        KeyEncoding.ecdsaSignatureToDer(new Array[Byte](64), 48)
    }
  }

  "Curve" should {
    "be found by its Azure name" in {
      Curve.fromAzureName("P-256") shouldBe Some(Curve.P256)
      Curve.fromAzureName("P-384") shouldBe Some(Curve.P384)
      Curve.fromAzureName("P-256K") shouldBe Some(Curve.Secp256k1)
      Curve.fromAzureName("P-521") shouldBe None
    }
  }

  "bitLength" should {
    "ignore leading zero bytes" in {
      KeyEncoding.bitLength(BigInteger.ONE.shiftLeft(2047).toByteArray) shouldBe 2048
      KeyEncoding.bitLength(unhex("0000ff")) shouldBe 8
    }
  }
}
