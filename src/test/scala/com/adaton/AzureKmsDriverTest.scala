package com.adaton

import com.adaton.FakeKeyVault.Sku
import com.adaton.TestSupport.{FakeCredential, RecordingLogger}
import com.azure.core.credential.{AccessToken, TokenCredential, TokenRequestContext}
import com.azure.core.exception.ClientAuthenticationException
import com.azure.core.http.policy.{FixedDelayOptions, RetryOptions}
import com.digitalasset.canton.crypto.kms.driver.api.v1.{
  EncryptionAlgoSpec,
  EncryptionKeySpec,
  KmsDriverException,
  KmsDriverHealth,
  SigningAlgoSpec,
  SigningKeySpec,
}
import io.opentelemetry.api.trace.{Span, SpanContext, TraceFlags, TraceState}
import io.opentelemetry.context.Context
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.scalatest.LoneElement
import org.scalatest.concurrent.ScalaFutures
import org.scalatest.matchers.should.Matchers
import org.scalatest.time.{Millis, Seconds, Span => TimeSpan}
import org.scalatest.wordspec.AnyWordSpec
import org.slf4j.event.Level
import reactor.core.publisher.Mono

import java.io.IOException
import java.security.spec.{MGF1ParameterSpec, X509EncodedKeySpec}
import java.security.{KeyFactory, MessageDigest, SecureRandom, Signature}
import java.time.Duration
import java.util.Base64
import java.util.concurrent.{CompletionException, TimeoutException}
import javax.crypto.Cipher
import javax.crypto.spec.{OAEPParameterSpec, PSource}
import scala.concurrent.{ExecutionContext, Future}

/** Tests the driver against an in-memory fake of the Azure Key Vault service, see [[FakeKeyVault]].
  */
class AzureKmsDriverTest extends AnyWordSpec with Matchers with ScalaFutures with LoneElement {

  implicit override val patienceConfig: PatienceConfig =
    PatienceConfig(timeout = TimeSpan(30, Seconds), interval = TimeSpan(5, Millis))

  private val bouncyCastle = new BouncyCastleProvider
  private val random = new SecureRandom()
  private val root: Context = Context.root()
  private val data: Array[Byte] = "data that Canton asks the KMS to sign".getBytes

  /** A driver that is connected to its own fake vault. */
  private class Fixture(
      sku: Sku = Sku.Standard,
      configure: AzureKmsDriverConfig => AzureKmsDriverConfig = identity,
      val credential: TokenCredential = new FakeCredential,
  ) {
    val vault = new FakeKeyVault(sku)
    val logger = new RecordingLogger
    val config: AzureKmsDriverConfig = configure(TestSupport.config(vault))
    val driver: AzureKmsDriver = TestSupport.driver(vault, config, logger, credential)

    /** A second driver for the same vault, like a Canton node after a restart. */
    def newDriver(): AzureKmsDriver = TestSupport.driver(vault, config, logger, credential)

    def creations: Seq[FakeKeyVault.RecordedRequest] = vault.requests("POST", "/keys/[^/]+/create")

    def nameOf(keyId: String): String = keyId.takeWhile(_ != '/')
  }

  private def failureOf(future: Future[?]): KmsDriverException =
    future.failed.futureValue match {
      case driverException: KmsDriverException => driverException
      case other => fail(s"Expected a KmsDriverException but got $other")
    }

  private def bytes(length: Int): Array[Byte] = {
    val out = new Array[Byte](length)
    random.nextBytes(out)
    out
  }

  private def base64Url(value: Array[Byte]): String =
    Base64.getUrlEncoder.withoutPadding().encodeToString(value)

  private def verifies(
      publicKey: java.security.PublicKey,
      hash: String,
      signed: Array[Byte],
      signature: Array[Byte],
  ): Boolean = {
    val verifier = Signature.getInstance(s"${hash}withECDSA", bouncyCastle)
    verifier.initVerify(publicKey)
    verifier.update(signed)
    verifier.verify(signature)
  }

  private def rsaOaep256Encrypt(spki: Array[Byte], plaintext: Array[Byte]): Array[Byte] = {
    val publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(spki))
    val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
    cipher.init(
      Cipher.ENCRYPT_MODE,
      publicKey,
      new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT),
    )
    cipher.doFinal(plaintext)
  }

  private val signingSpecs = Seq(
    (SigningKeySpec.EcP256, "P-256", SigningAlgoSpec.EcDsaSha256, "ES256", "SHA-256"),
    (SigningKeySpec.EcP384, "P-384", SigningAlgoSpec.EcDsaSha384, "ES384", "SHA-384"),
    (SigningKeySpec.EcSecp256k1, "P-256K", SigningAlgoSpec.EcDsaSha256, "ES256K", "SHA-256"),
  )

  "The driver" should {

    "report the key and algorithm specifications that Azure Key Vault supports" in new Fixture {
      driver.supportedSigningKeySpecs shouldBe
        Set(SigningKeySpec.EcP256, SigningKeySpec.EcP384, SigningKeySpec.EcSecp256k1)
      driver.supportedSigningAlgoSpecs shouldBe Set(SigningAlgoSpec.EcDsaSha256, SigningAlgoSpec.EcDsaSha384)
      driver.supportedEncryptionKeySpecs shouldBe Set(EncryptionKeySpec.Rsa2048)
      driver.supportedEncryptionAlgoSpecs shouldBe Set(EncryptionAlgoSpec.RsaEsOaepSha256)
    }

    "authenticate with a token for the vault and identify itself" in new Fixture {
      driver.health.futureValue shouldBe KmsDriverHealth.Ok

      val request = vault.requests.loneElement
      request.headers("authorization") shouldBe "Bearer fake-access-token"
      request.headers("user-agent") should startWith("canton-azure-kms-driver azsdk-java-azure-security-keyvault-keys/")
      request.query should include("api-version=")
    }
  }

  "Generating a signing key" should {

    signingSpecs.foreach { case (keySpec, curve, _, _, _) =>
      s"create an EC key on $curve for $keySpec" in new Fixture {
        val keyId = driver.generateSigningKeyPair(keySpec, Some("participant1-signing"))(root).futureValue

        keyId should fullyMatch regex "canton-participant1-signing-[0-9a-f]{32}/[0-9a-f]{32}"

        val request = creations.loneElement
        request.path shouldBe s"/keys/${nameOf(keyId)}/create"
        request.field("kty") shouldBe Some("EC")
        request.field("crv") shouldBe Some(curve)
        request.keyOperations should contain theSameElementsAs Seq("sign", "verify")
        request.tags shouldBe Map(
          "created-by" -> "canton-azure-kms-driver",
          "canton-key-purpose" -> "signing",
          "canton-key-name" -> "participant1-signing",
        )

        // The identifier refers to the version that has been created.
        keyId shouldBe vault.key(nameOf(keyId)).driverKeyId
      }
    }

    "name the key after its purpose if Canton does not suggest a name" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue

      keyId should fullyMatch regex "canton-signing-[0-9a-f]{32}/[0-9a-f]{32}"
      creations.loneElement.tags shouldBe
        Map("created-by" -> "canton-azure-kms-driver", "canton-key-purpose" -> "signing")
    }

    "restrict the key name to the characters and the length that Key Vault allows" in new Fixture(
      configure = _.copy(keyNamePrefix = "P" * 40)
    ) {
      val names = Seq(
        "My Node::signing_key #1 (prod)!" -> s"${"p" * 40}-my-node-signing-key-1-prod-",
        "___" -> s"${"p" * 40}-signing-",
        "" -> s"${"p" * 40}-signing-",
        ("x" * 49 + "--" + "y" * 300) -> s"${"p" * 40}-${"x" * 49}-",
      )
      names.foreach { case (suggested, expectedStart) =>
        val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, Some(suggested))(root).futureValue
        val name = nameOf(keyId)

        name should startWith(expectedStart)
        name should fullyMatch regex "[0-9a-z-]{1,127}"
        name.stripPrefix(expectedStart) should fullyMatch regex "[0-9a-f]{32}"
      }
      // Tag values are limited in length, too.
      creations.last.tags("canton-key-name").length shouldBe 256
    }

    "generate a different key each time" in new Fixture {
      val first = driver.generateSigningKeyPair(SigningKeySpec.EcP256, Some("same-name"))(root).futureValue
      val second = driver.generateSigningKeyPair(SigningKeySpec.EcP256, Some("same-name"))(root).futureValue

      first should not be second
      vault.keyNames shouldBe Set(nameOf(first), nameOf(second))
    }

    "create HSM-protected keys in a Premium vault if configured" in new Fixture(
      Sku.Premium,
      _.copy(hsmProtectedKeys = true),
    ) {
      driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue
      driver.generateSymmetricKey(None)(root).futureValue

      creations.map(_.field("kty")) shouldBe Seq(Some("EC-HSM"), Some("RSA-HSM"), Some("RSA-HSM"))
    }

    "create HSM-protected keys in a Managed HSM" in new Fixture(Sku.ManagedHsm) {
      driver.generateSigningKeyPair(SigningKeySpec.EcSecp256k1, None)(root).futureValue
      driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue

      creations.map(_.field("kty")) shouldBe Seq(Some("EC-HSM"), Some("RSA-HSM"))
    }

    "reject key specifications that Azure Key Vault does not offer" in new Fixture {
      Seq(SigningKeySpec.EcCurve25519, SigningKeySpec.MlDsa65).foreach { unsupported =>
        val failure = failureOf(driver.generateSigningKeyPair(unsupported, None)(root))

        failure.retryable shouldBe false
        failure.getMessage should include(s"$unsupported is not supported by Azure Key Vault")
      }
      vault.requests shouldBe empty
    }

    "report the failure of the vault to create the key" in new Fixture {
      // A Standard vault does not offer HSM-protected keys.
      val misconfigured = TestSupport.driver(vault, config.copy(hsmProtectedKeys = true), logger)

      val failure = failureOf(misconfigured.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("generate a signing key pair with EcP256")
      failure.getMessage should include("BadParameter")
      vault.keyNames shouldBe empty
    }
  }

  "Generating an encryption key" should {

    "create an RSA key of 2048 bits" in new Fixture {
      val keyId = driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, Some("participant1-encryption"))(root).futureValue

      keyId should fullyMatch regex "canton-participant1-encryption-[0-9a-f]{32}/[0-9a-f]{32}"
      val request = creations.loneElement
      request.field("kty") shouldBe Some("RSA")
      request.field("key_size") shouldBe Some("2048")
      request.keyOperations should contain theSameElementsAs
        Seq("decrypt", "encrypt", "unwrapKey", "wrapKey")
      request.tags("canton-key-purpose") shouldBe "encryption"
    }

    "reject key specifications that Azure Key Vault does not offer" in new Fixture {
      val failure = failureOf(driver.generateEncryptionKeyPair(EncryptionKeySpec.EcP256, None)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("EcP256 is not supported by Azure Key Vault")
      vault.requests shouldBe empty
    }
  }

  "Generating a symmetric key" should {

    "create an RSA key that wraps data keys in a Key Vault, which has no symmetric keys" in new Fixture {
      val keyId = driver.generateSymmetricKey(Some("wrapper"))(root).futureValue

      keyId should fullyMatch regex "canton-wrapper-[0-9a-f]{32}/[0-9a-f]{32}"
      val request = creations.loneElement
      request.field("kty") shouldBe Some("RSA")
      request.field("key_size") shouldBe Some("3072")
      request.keyOperations should contain theSameElementsAs
        Seq("decrypt", "encrypt", "unwrapKey", "wrapKey")
      request.tags("canton-key-purpose") shouldBe "symmetric"
    }

    "create an AES-256 key in a Managed HSM" in new Fixture(Sku.ManagedHsm) {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue

      keyId should fullyMatch regex "canton-symmetric-[0-9a-f]{32}/[0-9a-f]{32}"
      val request = creations.loneElement
      request.field("kty") shouldBe Some("oct-HSM")
      request.field("key_size") shouldBe Some("256")
      request.keyOperations should contain theSameElementsAs Seq("encrypt", "decrypt")
    }
  }

  "Getting a public key" should {

    signingSpecs.foreach { case (keySpec, curve, _, _, _) =>
      s"export an EC key on $curve as DER X.509 SubjectPublicKeyInfo" in new Fixture {
        val keyId = driver.generateSigningKeyPair(keySpec, None)(root).futureValue

        val publicKey = driver.getPublicKey(keyId)(root).futureValue

        publicKey.spec shouldBe keySpec
        publicKey.key shouldBe vault.key(nameOf(keyId)).publicKey.getEncoded
      }
    }

    "export an RSA key as DER X.509 SubjectPublicKeyInfo" in new Fixture {
      val keyId = driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue

      val publicKey = driver.getPublicKey(keyId)(root).futureValue

      publicKey.spec shouldBe EncryptionKeySpec.Rsa2048
      publicKey.key shouldBe vault.key(nameOf(keyId)).publicKey.getEncoded
    }

    "not ask the vault again for a key that the driver has generated" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      vault.clearRequests()

      driver.getPublicKey(keyId)(root).futureValue
      driver.getPublicKey(keyId)(root).futureValue

      vault.requests shouldBe empty
    }

    "export a key that exists in the vault already" in new Fixture {
      val existing = vault.createKey("existing", "EC", Some("P-384"), None, Seq("sign"))

      val publicKey = driver.getPublicKey("existing")(root).futureValue

      publicKey.spec shouldBe SigningKeySpec.EcP384
      publicKey.key shouldBe existing.publicKey.getEncoded
    }

    "fail for keys that Canton cannot use" in new Fixture {
      vault.createKey("p521", "EC", Some("P-521"), None, Seq("sign"))
      vault.createKey("rsa4096", "RSA", None, Some(4096), Seq("decrypt"))
      val wrapper = driver.generateSymmetricKey(None)(root).futureValue

      Seq(
        "p521" -> "unsupported curve P-521",
        "rsa4096" -> "RSA key of 4096 bits",
        wrapper -> "RSA key of 3072 bits",
      ).foreach { case (keyId, reason) =>
        val failure = failureOf(driver.getPublicKey(keyId)(root))
        failure.retryable shouldBe false
        failure.getMessage should include(reason)
      }
    }

    "fail for a symmetric key" in new Fixture(Sku.ManagedHsm) {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue

      val failure = failureOf(driver.getPublicKey(keyId)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("is a symmetric key and has no public key")
    }

    "fail for a key that does not exist" in new Fixture {
      val failure = failureOf(driver.getPublicKey("missing")(root))

      failure.retryable shouldBe false
      failure.getMessage should include("get the public key of missing")
      failure.getMessage should include("KeyNotFound")
    }
  }

  "Signing" should {

    signingSpecs.foreach { case (keySpec, curve, algoSpec, azureAlgorithm, hash) =>
      s"return a DER-encoded $algoSpec signature of a key on $curve" in new Fixture {
        val keyId = driver.generateSigningKeyPair(keySpec, None)(root).futureValue
        vault.clearRequests()

        val signature = driver.sign(data, keyId, algoSpec)(root).futureValue

        verifies(vault.key(nameOf(keyId)).publicKey, hash.replace("-", ""), data, signature) shouldBe true

        // The vault is asked to sign the digest of the data with that exact version of the key.
        val request = vault.requests.loneElement
        request.method shouldBe "POST"
        request.path shouldBe s"/keys/$keyId/sign"
        request.field("alg") shouldBe Some(azureAlgorithm)
        request.field("value") shouldBe Some(base64Url(MessageDigest.getInstance(hash).digest(data)))
      }
    }

    "sign data of the maximum size that Canton passes to a driver" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val large = bytes(4096)

      val signature = driver.sign(large, keyId, SigningAlgoSpec.EcDsaSha256)(root).futureValue

      verifies(vault.key(nameOf(keyId)).publicKey, "SHA256", large, signature) shouldBe true
    }

    "produce valid signatures concurrently" in new Fixture {
      import ExecutionContext.Implicits.global
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val publicKey = vault.key(nameOf(keyId)).publicKey

      val signatures = Future
        .traverse((1 to 50).toList) { i =>
          val message = s"message $i".getBytes
          driver.sign(message, keyId, SigningAlgoSpec.EcDsaSha256)(root).map(message -> _)
        }
        .futureValue

      signatures.foreach { case (message, signature) =>
        verifies(publicKey, "SHA256", message, signature) shouldBe true
      }
    }

    "fail without asking the vault if the algorithm does not match the key" in new Fixture {
      val p256 = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val p384 = driver.generateSigningKeyPair(SigningKeySpec.EcP384, None)(root).futureValue
      val secp256k1 = driver.generateSigningKeyPair(SigningKeySpec.EcSecp256k1, None)(root).futureValue
      val rsa = driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue
      vault.clearRequests()

      Seq(
        p256 -> SigningAlgoSpec.EcDsaSha384,
        p256 -> SigningAlgoSpec.Ed25519,
        p256 -> SigningAlgoSpec.MlDsa65,
        p384 -> SigningAlgoSpec.EcDsaSha256,
        secp256k1 -> SigningAlgoSpec.EcDsaSha384,
        rsa -> SigningAlgoSpec.EcDsaSha256,
      ).foreach { case (keyId, algoSpec) =>
        withClue(s"$keyId with $algoSpec: ") {
          val failure = failureOf(driver.sign(data, keyId, algoSpec)(root))
          failure.retryable shouldBe false
          failure.getMessage should (include("is not compatible with key") or include("cannot be used to sign"))
        }
      }
      vault.requests shouldBe empty
    }

    "fail with a key that does not exist" in new Fixture {
      val failure = failureOf(driver.sign(data, "missing/0123456789abcdef0123456789abcdef", SigningAlgoSpec.EcDsaSha256)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("sign with key missing/0123456789abcdef0123456789abcdef")
      failure.getMessage should include("KeyNotFound")
      failure.getCause shouldBe an[AzureKmsException]
    }

    "fail with a key that must not be used for signing" in new Fixture {
      vault.createKey("verify-only", "EC", Some("P-256"), None, Seq("verify"))

      val failure = failureOf(driver.sign(data, "verify-only", SigningAlgoSpec.EcDsaSha256)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("Forbidden")
    }

    "fail with a malformed key identifier without asking the vault" in new Fixture {
      Seq("", "a/b/c", "not_a_key", "https://other-vault.vault.azure.net/keys/key").foreach { keyId =>
        val failure = failureOf(driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root))
        failure.retryable shouldBe false
      }
      vault.requests shouldBe empty
    }
  }

  "Key identifiers" should {

    "refer to a key by name, by name and version, and by its Azure identifier" in new Fixture {
      val existing = vault.createKey("Existing-Key", "EC", Some("P-256"), None, Seq("sign"))

      Seq(
        "Existing-Key",
        "existing-key",
        s"existing-key/${existing.version}",
        s"EXISTING-KEY/${existing.version.toUpperCase}",
        existing.kid(vault.vaultUrl),
        s"${vault.vaultUrl}/keys/existing-key",
      ).foreach { keyId =>
        withClue(s"key id $keyId: ") {
          val signature = newDriver().sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root).futureValue
          verifies(existing.publicKey, "SHA256", data, signature) shouldBe true
        }
      }
    }

    "look up a key in the vault only once" in new Fixture {
      vault.createKey("existing", "EC", Some("P-256"), None, Seq("sign"))

      (1 to 5).foreach(_ => driver.sign(data, "existing", SigningAlgoSpec.EcDsaSha256)(root).futureValue)
      driver.getPublicKey("existing")(root).futureValue

      vault.requests("GET", "/keys/existing.*") should have size 1
      vault.requests("POST", "/keys/existing/[^/]+/sign") should have size 5
    }

    "keep using the version of a key it was generated with when the key is rotated in Azure" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val original = vault.key(nameOf(keyId))
      val rotated = vault.rotate(nameOf(keyId))

      // Also a driver that has not seen the key before must use the version in the identifier.
      Seq(driver, newDriver()).foreach { d =>
        val signature = d.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root).futureValue

        verifies(original.publicKey, "SHA256", data, signature) shouldBe true
        verifies(rotated.publicKey, "SHA256", data, signature) shouldBe false
        d.getPublicKey(keyId)(root).futureValue.key shouldBe original.publicKey.getEncoded
      }
    }

    "pin a key that is referred to by name only to the version that is the latest on first use" in new Fixture {
      val original = vault.createKey("existing", "EC", Some("P-256"), None, Seq("sign"))
      driver.getPublicKey("existing")(root).futureValue.key shouldBe original.publicKey.getEncoded

      val rotated = vault.rotate("existing")

      // The public key and the signatures of a running driver remain consistent with each other.
      val signature = driver.sign(data, "existing", SigningAlgoSpec.EcDsaSha256)(root).futureValue
      verifies(original.publicKey, "SHA256", data, signature) shouldBe true
      driver.getPublicKey("existing")(root).futureValue.key shouldBe original.publicKey.getEncoded
      vault.requests("POST", ".*/sign").loneElement.path shouldBe s"/keys/existing/${original.version}/sign"

      // A driver that starts later picks up the new version, hence a version should be specified.
      newDriver().getPublicKey("existing")(root).futureValue.key shouldBe rotated.publicKey.getEncoded
    }
  }

  "Asymmetric decryption" should {

    "decrypt what has been encrypted for the public key with RSA-OAEP-SHA256" in new Fixture {
      val keyId = driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue
      val publicKey = driver.getPublicKey(keyId)(root).futureValue
      val plaintext = bytes(190) // the maximum for RSA-2048 with OAEP and SHA-256
      val ciphertext = rsaOaep256Encrypt(publicKey.key, plaintext)
      vault.clearRequests()

      driver.decryptAsymmetric(ciphertext, keyId, EncryptionAlgoSpec.RsaEsOaepSha256)(root).futureValue shouldBe plaintext

      val request = vault.requests.loneElement
      request.path shouldBe s"/keys/$keyId/decrypt"
      request.field("alg") shouldBe Some("RSA-OAEP-256")
      request.field("value") shouldBe Some(base64Url(ciphertext))
    }

    "fail without asking the vault if the algorithm does not match the key" in new Fixture {
      val rsa = driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue
      val ec = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      vault.clearRequests()

      Seq(
        rsa -> EncryptionAlgoSpec.EciesHkdfHmacSha256Aes128Cbc,
        ec -> EncryptionAlgoSpec.RsaEsOaepSha256,
        ec -> EncryptionAlgoSpec.EciesHkdfHmacSha256Aes128Cbc,
      ).foreach { case (keyId, algoSpec) =>
        val failure = failureOf(driver.decryptAsymmetric(bytes(256), keyId, algoSpec)(root))
        failure.retryable shouldBe false
        failure.getMessage should include("is not compatible with key")
      }
      vault.requests shouldBe empty
    }

    "fail for a ciphertext that the vault cannot decrypt" in new Fixture {
      val keyId = driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue

      val failure = failureOf(driver.decryptAsymmetric(bytes(256), keyId, EncryptionAlgoSpec.RsaEsOaepSha256)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("BadParameter")
    }

    "fail with a key that does not exist" in new Fixture {
      val failure = failureOf(driver.decryptAsymmetric(bytes(256), "missing", EncryptionAlgoSpec.RsaEsOaepSha256)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("KeyNotFound")
    }
  }

  "Symmetric encryption with a Key Vault" should {

    "encrypt locally with a data key that is wrapped by the vault" in new Fixture {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val plaintext = bytes(4096) // the maximum size that Canton passes to a driver
      vault.clearRequests()

      val ciphertext = driver.encryptSymmetric(plaintext, keyId)(root).futureValue

      ciphertext.head shouldBe 2
      ciphertext.length should be <= 6144 // the maximum size Canton accepts back
      val wrap = vault.requests.loneElement
      wrap.path shouldBe s"/keys/$keyId/wrapkey"
      wrap.field("alg") shouldBe Some("RSA-OAEP-256")
      // Only the 256-bit data key is sent to the vault, never the data.
      Base64.getUrlDecoder.decode(wrap.field("value").get).length shouldBe 32

      vault.clearRequests()
      driver.decryptSymmetric(ciphertext, keyId)(root).futureValue shouldBe plaintext

      val unwrap = vault.requests.loneElement
      unwrap.path shouldBe s"/keys/$keyId/unwrapkey"
      unwrap.field("alg") shouldBe Some("RSA-OAEP-256")
    }

    "produce a different ciphertext each time" in new Fixture {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val plaintext = bytes(100)

      val first = driver.encryptSymmetric(plaintext, keyId)(root).futureValue
      val second = driver.encryptSymmetric(plaintext, keyId)(root).futureValue

      first should not be second
      driver.decryptSymmetric(first, keyId)(root).futureValue shouldBe plaintext
      driver.decryptSymmetric(second, keyId)(root).futureValue shouldBe plaintext
    }

    "encrypt and decrypt empty data" in new Fixture {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue

      val ciphertext = driver.encryptSymmetric(Array.emptyByteArray, keyId)(root).futureValue

      driver.decryptSymmetric(ciphertext, keyId)(root).futureValue shouldBe empty
    }

    "decrypt with a driver that has not seen the key before" in new Fixture {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val ciphertext = driver.encryptSymmetric(data, keyId)(root).futureValue

      newDriver().decryptSymmetric(ciphertext, keyId)(root).futureValue shouldBe data
    }

    "detect a modified ciphertext" in new Fixture {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val ciphertext = driver.encryptSymmetric(data, keyId)(root).futureValue

      // Modify, in turn, the wrapped data key, the IV, the encrypted data and the tag.
      Seq(10, 3 + 384 + 1, 3 + 384 + 12 + 1, ciphertext.length - 1).foreach { position =>
        val modified = ciphertext.updated(position, (ciphertext(position) ^ 1).toByte)
        val failure = failureOf(driver.decryptSymmetric(modified, keyId)(root))
        failure.retryable shouldBe false
      }
    }

    "fail to decrypt with another key" in new Fixture {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val otherKeyId = driver.generateSymmetricKey(None)(root).futureValue
      val ciphertext = driver.encryptSymmetric(data, keyId)(root).futureValue

      failureOf(driver.decryptSymmetric(ciphertext, otherKeyId)(root)).retryable shouldBe false
    }

    "reject malformed ciphertexts and keys of the wrong type" in new Fixture {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val signingKeyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val ciphertext = driver.encryptSymmetric(data, keyId)(root).futureValue
      vault.clearRequests()

      Seq(
        driver.decryptSymmetric(Array.emptyByteArray, keyId)(root) -> "malformed",
        driver.decryptSymmetric(bytes(5), keyId)(root) -> "ciphertext",
        // A ciphertext in the format of a Managed HSM cannot stem from this key.
        driver.decryptSymmetric(SymmetricCiphertext.AesGcm(bytes(12), bytes(16), bytes(10)).toBytes, keyId)(root) ->
          "has not been encrypted with a key like",
        driver.decryptSymmetric(ciphertext, signingKeyId)(root) -> "has not been encrypted with a key like",
        driver.encryptSymmetric(data, signingKeyId)(root) -> "cannot be used for symmetric encryption",
      ).foreach { case (result, reason) =>
        val failure = failureOf(result)
        failure.retryable shouldBe false
        failure.getMessage should include(reason)
      }
      vault.requests shouldBe empty
    }
  }

  "Symmetric encryption with a Managed HSM" should {

    "encrypt and decrypt with AES-256-GCM inside the HSM" in new Fixture(Sku.ManagedHsm) {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val plaintext = bytes(4096)
      vault.clearRequests()

      val ciphertext = driver.encryptSymmetric(plaintext, keyId)(root).futureValue

      ciphertext.head shouldBe 1
      ciphertext.length should be <= 6144
      val encrypt = vault.requests.loneElement
      encrypt.path shouldBe s"/keys/$keyId/encrypt"
      encrypt.field("alg") shouldBe Some("A256GCM")

      vault.clearRequests()
      driver.decryptSymmetric(ciphertext, keyId)(root).futureValue shouldBe plaintext

      val decrypt = vault.requests.loneElement
      decrypt.path shouldBe s"/keys/$keyId/decrypt"
      decrypt.field("alg") shouldBe Some("A256GCM")
      decrypt.field("iv") should not be empty
      decrypt.field("tag") should not be empty
    }

    "produce a different ciphertext each time" in new Fixture(Sku.ManagedHsm) {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue

      driver.encryptSymmetric(data, keyId)(root).futureValue should not be
        driver.encryptSymmetric(data, keyId)(root).futureValue
    }

    "detect a modified ciphertext" in new Fixture(Sku.ManagedHsm) {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val ciphertext = driver.encryptSymmetric(data, keyId)(root).futureValue

      // Modify, in turn, the IV, the tag and the encrypted data.
      Seq(2, 2 + 12 + 1, ciphertext.length - 1).foreach { position =>
        val modified = ciphertext.updated(position, (ciphertext(position) ^ 1).toByte)
        val failure = failureOf(driver.decryptSymmetric(modified, keyId)(root))
        failure.retryable shouldBe false
      }
    }

    "reject a ciphertext in the format of a Key Vault" in new Fixture(Sku.ManagedHsm) {
      val keyId = driver.generateSymmetricKey(None)(root).futureValue
      val envelope = SymmetricCiphertext.RsaEnvelope(bytes(384), bytes(12), bytes(32)).toBytes

      val failure = failureOf(driver.decryptSymmetric(envelope, keyId)(root))

      failure.retryable shouldBe false
      failure.getMessage should include("has not been encrypted with a key like")
    }
  }

  "Checking that a key exists and is active" should {

    "succeed for an enabled key, and ask the vault every time" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      vault.clearRequests()

      driver.keyExistsAndIsActive(keyId)(root).futureValue
      driver.keyExistsAndIsActive(nameOf(keyId))(root).futureValue

      // The SDK asks for the latest version of a key with an empty version.
      vault.requests.map(r => r.method -> r.path) shouldBe
        Seq("GET" -> s"/keys/$keyId", "GET" -> s"/keys/${nameOf(keyId)}/")
    }

    "fail for a key that does not exist" in new Fixture {
      val failure = failureOf(driver.keyExistsAndIsActive("missing")(root))

      failure.retryable shouldBe false
      failure.getMessage should include("check that key missing exists and is active")
      failure.getMessage should include("KeyNotFound")
    }

    "fail for a key that has been disabled, has expired or is not valid yet" in new Fixture {
      val now = System.currentTimeMillis() / 1000
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val name = nameOf(keyId)
      driver.keyExistsAndIsActive(keyId)(root).futureValue

      vault.update(name)(_.copy(enabled = false))
      failureOf(driver.keyExistsAndIsActive(keyId)(root)).getMessage should include("is disabled")

      vault.update(name)(_.copy(enabled = true, expires = Some(now - 60)))
      failureOf(driver.keyExistsAndIsActive(keyId)(root)).getMessage should include("has expired")

      vault.update(name)(_.copy(expires = Some(now + 3600), notBefore = Some(now + 600)))
      val failure = failureOf(driver.keyExistsAndIsActive(keyId)(root))
      failure.getMessage should include("is not active before")
      failure.retryable shouldBe false

      vault.update(name)(_.copy(notBefore = Some(now - 600)))
      driver.keyExistsAndIsActive(keyId)(root).futureValue
    }
  }

  "Deleting a key" should {

    "soft-delete the key in the vault" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val name = nameOf(keyId)
      vault.clearRequests()

      driver.deleteKey(keyId)(root).futureValue

      vault.keyNames shouldBe empty
      vault.deletedKeyNames shouldBe Set(name)
      vault.requests("DELETE", s"/keys/$name") should have size 1
      vault.requests("DELETE", "/deletedkeys/.*") shouldBe empty
      logger.messages(Level.INFO).last should include(s"Deleted key $name")

      // The key is gone for the driver, too.
      val failure = failureOf(driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root))
      failure.retryable shouldBe false
      failure.getMessage should include("KeyNotFound")
      failureOf(driver.keyExistsAndIsActive(keyId)(root)).retryable shouldBe false
    }

    "complete only once the vault has finished the deletion" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      vault.pendingDeletionPolls = 1

      driver.deleteKey(keyId)(root).futureValue

      // The first poll found the deletion in progress, the second one found it completed.
      vault.requests("GET", s"/deletedkeys/${nameOf(keyId)}") should have size 2
    }

    "purge the key if configured" in new Fixture(configure = _.copy(purgeOnDelete = true)) {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val name = nameOf(keyId)

      driver.deleteKey(keyId)(root).futureValue

      vault.keyNames shouldBe empty
      vault.deletedKeyNames shouldBe empty
      vault.requests("DELETE", s"/deletedkeys/$name") should have size 1
      logger.messages(Level.INFO).last should include(s"Purged deleted key $name")
    }

    "succeed with a warning if the deleted key cannot be purged" in new Fixture(configure = _.copy(purgeOnDelete = true)) {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val name = nameOf(keyId)
      vault.purgeProtection = true

      driver.deleteKey(keyId)(root).futureValue

      vault.keyNames shouldBe empty
      vault.deletedKeyNames shouldBe Set(name)
      val warning = logger.messages(Level.WARN).loneElement
      warning should include(s"Key $name has been deleted")
      warning should include("could not be purged")
    }

    "delete a key that is referred to by name" in new Fixture {
      vault.createKey("existing", "EC", Some("P-256"), None, Seq("sign"))

      driver.deleteKey("existing")(root).futureValue

      vault.deletedKeyNames shouldBe Set("existing")
    }

    "fail for a key that does not exist" in new Fixture {
      val failure = failureOf(driver.deleteKey("missing")(root))

      failure.retryable shouldBe false
      failure.getMessage should include("delete key missing")
      failure.getMessage should include("KeyNotFound")
    }
  }

  "A failing operation" should {

    val failures = Seq(
      (400, "BadParameter", false),
      (403, "Forbidden", false),
      (404, "KeyNotFound", false),
      (409, "Conflict", false),
      (408, "RequestTimeout", true),
      (429, "TooManyRequests", true),
      (500, "InternalServerError", true),
      (502, "BadGateway", true),
      (503, "ServiceUnavailable", true),
      (504, "GatewayTimeout", true),
    )

    failures.foreach { case (status, code, retryable) =>
      s"be reported as ${if (retryable) "retryable" else "not retryable"} for HTTP $status $code" in new Fixture {
        val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
        vault.failNext(status, code)

        val failure = failureOf(driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root))

        failure.retryable shouldBe retryable
        failure.getMessage should include(s"retryable=$retryable")
        failure.getMessage should include(s"sign with key $keyId and EcDsaSha256")
        failure.getMessage should include(code)

        // The driver itself keeps working.
        driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root).futureValue should not be empty
      }
    }

    "be reported as retryable for a network failure" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      val publicKey = driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root).futureValue

      val operations: Seq[(String, () => Future[?])] = Seq(
        "sign" -> (() => driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root)),
        "decrypt" -> (() => driver.decryptAsymmetric(bytes(256), publicKey, EncryptionAlgoSpec.RsaEsOaepSha256)(root)),
        "generate" -> (() => driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root)),
        "generate symmetric" -> (() => driver.generateSymmetricKey(None)(root)),
        "get public key" -> (() => driver.getPublicKey("other")(root)),
        "key exists" -> (() => driver.keyExistsAndIsActive(keyId)(root)),
        "delete" -> (() => driver.deleteKey(keyId)(root)),
      )
      operations.foreach { case (name, operation) =>
        withClue(s"$name: ") {
          vault.failNextWithIoError()
          val failure = failureOf(operation())
          failure.retryable shouldBe true
          failure.getMessage should include("Connection reset by fake vault")
        }
      }
    }

    "be logged at debug level only, as it is Canton that reports the failure" in new Fixture {
      vault.failNext(500, "InternalServerError")

      failureOf(driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root))

      logger.messages(Level.WARN) shouldBe empty
      logger.messages(Level.ERROR) shouldBe empty
      logger.messages(Level.DEBUG).loneElement should include("Failed to generate a signing key pair with EcP256 (retryable=true)")
    }

    "be retried by the Azure SDK first if it is transient" in new Fixture {
      val retrying = new AzureKmsDriver(
        config,
        TestSupport.connection(
          vault,
          config,
          retryOptions = new RetryOptions(new FixedDelayOptions(2, Duration.ofMillis(1))),
        ),
        logger,
      )(ExecutionContext.global)
      val keyId = retrying.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      vault.clearRequests()

      vault.failNext(503, "ServiceUnavailable", times = 2)
      retrying.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root).futureValue should not be empty
      vault.requests should have size 3

      // Once the SDK has given up, Canton is told to retry.
      vault.failNext(503, "ServiceUnavailable", times = 3)
      failureOf(retrying.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root)).retryable shouldBe true
    }

    "be reported as a failed future even if the request cannot be built" in new Fixture {
      val failure = failureOf(driver.sign(null, "key", SigningAlgoSpec.EcDsaSha256)(root))

      failure.retryable shouldBe false
    }
  }

  "The classification of errors" should {

    "consider timeouts and I/O errors as retryable, also when they are wrapped" in {
      AzureKmsDriver.isRetryable(new IOException("connection reset")) shouldBe true
      AzureKmsDriver.isRetryable(new TimeoutException("timed out")) shouldBe true
      AzureKmsDriver.isRetryable(new java.net.http.HttpTimeoutException("request timed out")) shouldBe true
      AzureKmsDriver.isRetryable(new java.io.UncheckedIOException(new IOException("broken pipe"))) shouldBe true
      AzureKmsDriver.isRetryable(new CompletionException(new RuntimeException(new IOException("reset")))) shouldBe true
      // A failure to obtain a token because Microsoft Entra ID cannot be reached.
      AzureKmsDriver.isRetryable(
        new ClientAuthenticationException("token request failed", null, new java.net.ConnectException("refused"))
      ) shouldBe true
    }

    "consider everything else as permanent" in {
      AzureKmsDriver.isRetryable(new IllegalArgumentException("invalid key id")) shouldBe false
      AzureKmsDriver.isRetryable(new ClientAuthenticationException("invalid client secret", null)) shouldBe false
      AzureKmsDriver.isRetryable(new javax.crypto.AEADBadTagException("tag mismatch")) shouldBe false
      AzureKmsDriver.isRetryable(null) shouldBe false
    }

    "preserve the classification of a driver exception" in {
      AzureKmsDriver.isRetryable(KmsDriverException(new RuntimeException("x"), retryable = true)) shouldBe true
      AzureKmsDriver.isRetryable(KmsDriverException(new IOException("x"), retryable = false)) shouldBe false
    }

    "not loop on cyclic causes" in {
      val first = new RuntimeException("first")
      val second = new RuntimeException("second", first)
      first.initCause(second)
      AzureKmsDriver.isRetryable(first) shouldBe false
    }
  }

  "The health of the driver" should {

    "be ok if the vault can be reached and lists its keys" in new Fixture {
      driver.health.futureValue shouldBe KmsDriverHealth.Ok

      val request = vault.requests.loneElement
      request.method shouldBe "GET"
      request.path shouldBe "/keys"
    }

    "be degraded if the vault throttles the driver" in new Fixture {
      vault.failNext(429, "TooManyRequests")

      driver.health.futureValue match {
        case KmsDriverHealth.Degraded(reason) => reason should include("throttling")
        case other => fail(s"unexpected health $other")
      }
      driver.health.futureValue shouldBe KmsDriverHealth.Ok
    }

    "be failed if the driver is not authorized" in new Fixture {
      vault.failNext(403, "Forbidden")

      driver.health.futureValue match {
        case KmsDriverHealth.Failed(reason) =>
          reason should include("Not authorized to access Azure Key Vault (HTTP 403)")
        case other => fail(s"unexpected health $other")
      }
    }

    "be failed if the vault fails or cannot be reached, and recover afterwards" in new Fixture {
      vault.failNext(503, "ServiceUnavailable")
      driver.health.futureValue shouldBe a[KmsDriverHealth.Failed]

      vault.failNextWithIoError()
      driver.health.futureValue match {
        case KmsDriverHealth.Failed(reason) =>
          reason should include("Azure Key Vault is not reachable")
          reason should include("Connection reset by fake vault")
        case other => fail(s"unexpected health $other")
      }

      driver.health.futureValue shouldBe KmsDriverHealth.Ok
    }

    "be failed if no token can be obtained" in new Fixture(
      credential = (_: TokenRequestContext) =>
        Mono.error[AccessToken](new ClientAuthenticationException("AADSTS7000215: Invalid client secret provided", null))
    ) {
      driver.health.futureValue match {
        case KmsDriverHealth.Failed(reason) => reason should include("AADSTS7000215")
        case other => fail(s"unexpected health $other")
      }
      // Operations fail accordingly, and Canton is not asked to retry them.
      val failure = failureOf(driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root))
      failure.retryable shouldBe false
      failure.getMessage should include("AADSTS7000215")
    }

    "be failed once the driver is closed" in new Fixture {
      driver.close()

      driver.health.futureValue shouldBe KmsDriverHealth.Failed("The Azure KMS driver has been closed")
      vault.requests shouldBe empty
    }
  }

  "The trace context of Canton" should {

    "be propagated to Azure as a W3C traceparent header" in new Fixture {
      val traceId = "0af7651916cd43dd8448eb211c80319c"
      val spanId = "b7ad6b7169203331"
      val traceContext = root.`with`(
        Span.wrap(SpanContext.create(traceId, spanId, TraceFlags.getSampled, TraceState.getDefault))
      )

      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(traceContext).futureValue
      driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(traceContext).futureValue
      driver.keyExistsAndIsActive(keyId)(traceContext).futureValue

      vault.requests should have size 3
      vault.requests.foreach { request =>
        request.headers.get("traceparent") shouldBe Some(s"00-$traceId-$spanId-01")
      }
    }

    "be omitted if there is no trace" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(null).futureValue

      vault.requests should have size 2
      vault.requests.foreach(_.headers.get("traceparent") shouldBe None)
    }
  }

  "A closed driver" should {

    "fail all operations without asking the vault" in new Fixture {
      val keyId = driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root).futureValue
      vault.clearRequests()

      driver.close()
      driver.close() // closing twice is harmless

      Seq[Future[?]](
        driver.generateSigningKeyPair(SigningKeySpec.EcP256, None)(root),
        driver.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)(root),
        driver.generateSymmetricKey(None)(root),
        driver.sign(data, keyId, SigningAlgoSpec.EcDsaSha256)(root),
        driver.decryptAsymmetric(data, keyId, EncryptionAlgoSpec.RsaEsOaepSha256)(root),
        driver.encryptSymmetric(data, keyId)(root),
        driver.decryptSymmetric(data, keyId)(root),
        driver.getPublicKey(keyId)(root),
        driver.keyExistsAndIsActive(keyId)(root),
        driver.deleteKey(keyId)(root),
      ).foreach { result =>
        val failure = failureOf(result)
        failure.retryable shouldBe false
        failure.getMessage should include("the Azure KMS driver has been closed")
      }
      vault.requests shouldBe empty
    }
  }

  "The driver's log" should {

    "record generated keys but no key material or data" in new Fixture {
      val secret = "TOP-SECRET-PLAINTEXT".getBytes
      val keyId = driver.generateSymmetricKey(Some("wrapper"))(root).futureValue
      val ciphertext = driver.encryptSymmetric(secret, keyId)(root).futureValue
      driver.decryptSymmetric(ciphertext, keyId)(root).futureValue shouldBe secret

      logger.messages(Level.INFO).loneElement should include(s"Generated key $keyId of type RSA in ${vault.vaultUrl}")
      logger.allMessages.foreach(_ should not include "TOP-SECRET-PLAINTEXT")
      logger.allMessages.foreach(_ should not include "fake-access-token")
    }
  }
}
