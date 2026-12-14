package com.adaton

import com.azure.core.exception.HttpResponseException
import com.azure.security.keyvault.keys.cryptography.CryptographyAsyncClient
import com.azure.security.keyvault.keys.cryptography.models.{
  DecryptParameters,
  EncryptParameters,
  EncryptionAlgorithm,
  KeyWrapAlgorithm,
  SignatureAlgorithm,
}
import com.azure.security.keyvault.keys.models.{
  CreateEcKeyOptions,
  CreateOctKeyOptions,
  CreateRsaKeyOptions,
  KeyCurveName,
  KeyOperation,
  KeyType,
  KeyVaultKey,
}
import com.digitalasset.canton.crypto.kms.driver.api.v1.{
  EncryptionAlgoSpec,
  EncryptionKeySpec,
  KmsDriver,
  KmsDriverException,
  KmsDriverHealth,
  PublicKey,
  SigningAlgoSpec,
  SigningKeySpec,
}
import io.opentelemetry.context.{Context => OtelContext}
import org.slf4j.Logger
import reactor.core.publisher.Mono
import reactor.util.context.{Context => ReactorContext}

import java.io.{IOException, UncheckedIOException}
import java.security.{MessageDigest, SecureRandom}
import java.time.{Duration, OffsetDateTime}
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.{CompletionException, ConcurrentHashMap, ExecutionException, TimeoutException}
import java.util.{Locale, UUID}
import scala.annotation.tailrec
import scala.concurrent.{ExecutionContext, Future}
import scala.jdk.CollectionConverters.*
import scala.jdk.FutureConverters.*
import scala.util.control.NonFatal
import scala.util.{Failure, Success}

/** A Canton KMS driver for Azure Key Vault and Azure Key Vault Managed HSM.
  *
  * The private keys are generated in, and never leave, the vault. The driver maps the operations of
  * Canton's KMS driver API to the Key Vault keys API:
  *
  * | Canton                        | Azure Key Vault                                           |
  * |:------------------------------|:----------------------------------------------------------|
  * | signing key `EcP256`          | `EC` key on curve `P-256`, signs with `ES256`             |
  * | signing key `EcP384`          | `EC` key on curve `P-384`, signs with `ES384`             |
  * | signing key `EcSecp256k1`     | `EC` key on curve `P-256K`, signs with `ES256K`           |
  * | encryption key `Rsa2048`      | `RSA` key of 2048 bits, decrypts with `RSA-OAEP-256`      |
  * | symmetric key (Managed HSM)   | `oct-HSM` AES-256 key, encrypts with `A256GCM`            |
  * | symmetric key (Key Vault)     | `RSA` key of 3072 bits that wraps AES-256-GCM data keys   |
  *
  * Keys are identified towards Canton as `<key name>/<key version>`, see [[KeyVaultKeyId]].
  *
  * As required by the driver API, every operation that fails does so with a
  * [[com.digitalasset.canton.crypto.kms.driver.api.v1.KmsDriverException]] whose `retryable` flag
  * tells Canton whether the failure is transient.
  *
  * @param config
  *   The driver configuration.
  * @param connection
  *   The Azure SDK clients for the configured vault.
  * @param logger
  *   The logger that Canton provides for the driver.
  */
final class AzureKmsDriver private[adaton] (
    config: AzureKmsDriverConfig,
    connection: KeyVaultConnection,
    logger: Logger,
)(implicit executionContext: ExecutionContext)
    extends KmsDriver {

  import AzureKmsDriver.*

  private val closed = new AtomicBoolean(false)

  /** The keys the driver has used so far, by the identifier they were requested with as well as by
    * their versioned identifier. The type and the public part of a key version never change, which
    * makes it safe to keep them for the lifetime of the driver and saves a round trip to the vault
    * for every signature.
    */
  private val keys = new ConcurrentHashMap[KeyVaultKeyId, KeyHandle]()

  private val secureRandom = new SecureRandom()

  // The supported specifications are accessed by the constructor of the `KmsDriver` trait and
  // therefore must not be backed by fields of this class.
  override def supportedSigningKeySpecs: Set[SigningKeySpec] = SupportedSigningKeySpecs

  override def supportedSigningAlgoSpecs: Set[SigningAlgoSpec] = SupportedSigningAlgoSpecs

  override def supportedEncryptionKeySpecs: Set[EncryptionKeySpec] = SupportedEncryptionKeySpecs

  override def supportedEncryptionAlgoSpecs: Set[EncryptionAlgoSpec] = SupportedEncryptionAlgoSpecs

  /** Probes the vault by listing its keys, which exercises the network path, the authentication
    * and the authorization of the driver's identity.
    */
  override def health: Future[KmsDriverHealth] =
    if (closed.get()) Future.successful(KmsDriverHealth.Failed("The Azure KMS driver has been closed"))
    else
      toFuture(
        connection.keyClient.listPropertiesOfKeys().byPage().next().timeout(HealthCheckTimeout)
      )(OtelContext.root())
        .map(_ => KmsDriverHealth.Ok: KmsDriverHealth)
        .recover { case NonFatal(error) =>
          logger.debug(s"Health check of ${config.vaultUrl} failed", error)
          healthOf(error)
        }

  override def generateSigningKeyPair(
      signingKeySpec: SigningKeySpec,
      keyName: Option[String],
  )(traceContext: OtelContext): Future[String] =
    operation(s"generate a signing key pair with $signingKeySpec") {
      val curve = signingKeySpec match {
        case SigningKeySpec.EcP256 => KeyCurveName.P_256
        case SigningKeySpec.EcP384 => KeyCurveName.P_384
        case SigningKeySpec.EcSecp256k1 => KeyCurveName.P_256K
        case unsupported =>
          throw new IllegalArgumentException(
            s"Signing key specification $unsupported is not supported by Azure Key Vault"
          )
      }
      val options = new CreateEcKeyOptions(newKeyName(PurposeSigning, keyName))
        .setCurveName(curve)
        .setHardwareProtected(config.useHsmKeys)
        .setKeyOperations(KeyOperation.SIGN, KeyOperation.VERIFY)
        .setTags(tags(PurposeSigning, keyName))
      toFuture(connection.keyClient.createEcKey(options))(traceContext).map(created)
    }

  override def generateEncryptionKeyPair(
      encryptionKeySpec: EncryptionKeySpec,
      keyName: Option[String],
  )(traceContext: OtelContext): Future[String] =
    operation(s"generate an encryption key pair with $encryptionKeySpec") {
      encryptionKeySpec match {
        case EncryptionKeySpec.Rsa2048 => ()
        case unsupported =>
          throw new IllegalArgumentException(
            s"Encryption key specification $unsupported is not supported by Azure Key Vault"
          )
      }
      val options = new CreateRsaKeyOptions(newKeyName(PurposeEncryption, keyName))
        .setKeySize(AsymmetricEncryptionRsaKeySize)
        .setHardwareProtected(config.useHsmKeys)
        .setKeyOperations(RsaKeyOperations: _*)
        .setTags(tags(PurposeEncryption, keyName))
      toFuture(connection.keyClient.createRsaKey(options))(traceContext).map(created)
    }

  /** Generates the key for symmetric encryption: an AES-256 key in a Managed HSM, or else an RSA
    * key that wraps the AES data keys, as Key Vaults do not offer symmetric keys.
    */
  override def generateSymmetricKey(keyName: Option[String])(
      traceContext: OtelContext
  ): Future[String] =
    operation("generate a symmetric key") {
      val name = newKeyName(PurposeSymmetric, keyName)
      val key =
        if (config.isManagedHsm)
          connection.keyClient.createOctKey(
            new CreateOctKeyOptions(name)
              .setKeySize(SymmetricAesKeySize)
              .setHardwareProtected(true)
              .setKeyOperations(KeyOperation.ENCRYPT, KeyOperation.DECRYPT)
              .setTags(tags(PurposeSymmetric, keyName))
          )
        else
          connection.keyClient.createRsaKey(
            new CreateRsaKeyOptions(name)
              .setKeySize(SymmetricWrappingRsaKeySize)
              .setHardwareProtected(config.useHsmKeys)
              .setKeyOperations(RsaKeyOperations: _*)
              .setTags(tags(PurposeSymmetric, keyName))
          )
      toFuture(key)(traceContext).map(created)
    }

  override def sign(data: Array[Byte], keyId: String, algoSpec: SigningAlgoSpec)(
      traceContext: OtelContext
  ): Future[Array[Byte]] =
    operation(s"sign with key $keyId and $algoSpec") {
      for {
        handle <- resolve(keyId)(traceContext)
        curve = handle.kind match {
          case KeyKind.Ec(curve) => curve
          case other =>
            throw new IllegalArgumentException(s"Key ${handle.id} is $other and cannot be used to sign")
        }
        (algorithm, hash) = (curve, algoSpec) match {
          case (KeyEncoding.Curve.P256, SigningAlgoSpec.EcDsaSha256) =>
            (SignatureAlgorithm.ES256, "SHA-256")
          case (KeyEncoding.Curve.Secp256k1, SigningAlgoSpec.EcDsaSha256) =>
            (SignatureAlgorithm.ES256K, "SHA-256")
          case (KeyEncoding.Curve.P384, SigningAlgoSpec.EcDsaSha384) =>
            (SignatureAlgorithm.ES384, "SHA-384")
          case _ =>
            throw new IllegalArgumentException(
              s"Signing algorithm specification $algoSpec is not compatible with key ${handle.id} " +
                s"on curve ${curve.azureName}"
            )
        }
        // Key Vault signs a digest, which is computed here, rather than the data itself.
        digest = MessageDigest.getInstance(hash).digest(data)
        result <- toFuture(handle.crypto.sign(algorithm, digest))(traceContext)
      } yield KeyEncoding.ecdsaSignatureToDer(result.getSignature, curve.fieldSizeBytes)
    }

  override def decryptAsymmetric(
      ciphertext: Array[Byte],
      keyId: String,
      algoSpec: EncryptionAlgoSpec,
  )(traceContext: OtelContext): Future[Array[Byte]] =
    operation(s"decrypt with key $keyId and $algoSpec") {
      for {
        handle <- resolve(keyId)(traceContext)
        algorithm = (handle.kind, algoSpec) match {
          case (KeyKind.Rsa(_), EncryptionAlgoSpec.RsaEsOaepSha256) => EncryptionAlgorithm.RSA_OAEP_256
          case (kind, _) =>
            throw new IllegalArgumentException(
              s"Encryption algorithm specification $algoSpec is not compatible with key ${handle.id}, " +
                s"which is $kind"
            )
        }
        result <- toFuture(handle.crypto.decrypt(algorithm, ciphertext))(traceContext)
      } yield result.getPlainText
    }

  override def encryptSymmetric(data: Array[Byte], keyId: String)(
      traceContext: OtelContext
  ): Future[Array[Byte]] =
    operation(s"symmetrically encrypt with key $keyId") {
      resolve(keyId)(traceContext).flatMap { handle =>
        handle.kind match {
          case KeyKind.Aes =>
            // The Managed HSM generates the IV and returns it together with the authentication tag.
            toFuture(handle.crypto.encrypt(EncryptParameters.createA256GcmParameters(data)))(
              traceContext
            ).map { result =>
              val iv = Option(result.getIv)
              val tag = Option(result.getAuthenticationTag)
              (iv, tag) match {
                case (Some(iv), Some(tag)) =>
                  SymmetricCiphertext.AesGcm(iv, tag, result.getCipherText).toBytes
                case _ =>
                  throw new IllegalStateException(
                    "The vault did not return the IV and the authentication tag of the ciphertext"
                  )
              }
            }

          case KeyKind.Rsa(_) =>
            val dataKey = SymmetricCiphertext.newDataKey(secureRandom)
            val (iv, ciphertext) =
              try SymmetricCiphertext.encryptWithDataKey(dataKey, data, secureRandom)
              catch { case NonFatal(e) => wipe(dataKey); throw e }
            toFuture(handle.crypto.wrapKey(KeyWrapAlgorithm.RSA_OAEP_256, dataKey))(traceContext)
              .map(wrapped => SymmetricCiphertext.RsaEnvelope(wrapped.getEncryptedKey, iv, ciphertext).toBytes)
              .andThen { case _ => wipe(dataKey) }

          case other =>
            throw new IllegalArgumentException(
              s"Key ${handle.id} is $other and cannot be used for symmetric encryption"
            )
        }
      }
    }

  override def decryptSymmetric(ciphertext: Array[Byte], keyId: String)(
      traceContext: OtelContext
  ): Future[Array[Byte]] =
    operation(s"symmetrically decrypt with key $keyId") {
      resolve(keyId)(traceContext).flatMap { handle =>
        val parsed = SymmetricCiphertext.parse(ciphertext).fold(e => throw new IllegalArgumentException(e), identity)
        (handle.kind, parsed) match {
          case (KeyKind.Aes, SymmetricCiphertext.AesGcm(iv, tag, encrypted)) =>
            toFuture(
              handle.crypto.decrypt(DecryptParameters.createA256GcmParameters(encrypted, iv, tag))
            )(traceContext).map(_.getPlainText)

          case (KeyKind.Rsa(_), SymmetricCiphertext.RsaEnvelope(wrappedKey, iv, encrypted)) =>
            toFuture(handle.crypto.unwrapKey(KeyWrapAlgorithm.RSA_OAEP_256, wrappedKey))(traceContext)
              .map { unwrapped =>
                val dataKey = unwrapped.getKey
                try SymmetricCiphertext.decryptWithDataKey(dataKey, iv, encrypted)
                finally wipe(dataKey)
              }

          case (kind, _) =>
            throw new IllegalArgumentException(
              s"The ciphertext has not been encrypted with a key like ${handle.id}, which is $kind"
            )
        }
      }
    }

  override def getPublicKey(keyId: String)(traceContext: OtelContext): Future[PublicKey] =
    operation(s"get the public key of $keyId") {
      resolve(keyId)(traceContext).map { handle =>
        handle.publicKey.fold(error => throw new IllegalArgumentException(error), identity)
      }
    }

  /** Always asks the vault, as a key may have been disabled or deleted since it was last used. */
  override def keyExistsAndIsActive(keyId: String)(traceContext: OtelContext): Future[Unit] =
    operation(s"check that key $keyId exists and is active") {
      for {
        id <- Future.fromTry(parseKeyId(keyId))
        key <- fetch(id)(traceContext)
      } yield {
        val properties = key.getProperties
        val now = OffsetDateTime.now()
        if (!Option(properties.isEnabled).forall(_.booleanValue()))
          throw new IllegalStateException(s"Key $id is disabled")
        if (Option(properties.getNotBefore).exists(_.isAfter(now)))
          throw new IllegalStateException(s"Key $id is not active before ${properties.getNotBefore}")
        if (Option(properties.getExpiresOn).exists(!_.isAfter(now)))
          throw new IllegalStateException(s"Key $id has expired on ${properties.getExpiresOn}")
      }
    }

  /** Deletes all versions of the key. The vault keeps the key soft-deleted for its retention
    * period, unless the driver is configured to purge deleted keys.
    */
  override def deleteKey(keyId: String)(traceContext: OtelContext): Future[Unit] =
    operation(s"delete key $keyId") {
      for {
        id <- Future.fromTry(parseKeyId(keyId))
        _ = keys.keySet().removeIf(_.name == id.name)
        // Completes once the vault has finished the deletion.
        _ <- toFuture(connection.keyClient.beginDeleteKey(id.name).last())(traceContext)
        _ = logger.info(s"Deleted key ${id.name} from ${config.vaultUrl}")
        _ <- if (config.purgeOnDelete) purge(id.name)(traceContext) else Future.unit
      } yield ()
    }

  override def close(): Unit =
    if (closed.compareAndSet(false, true)) {
      keys.clear()
      logger.debug(s"Closed the Azure KMS driver for ${config.vaultUrl}")
    }

  /** The key has been soft-deleted at this point, hence a failure to purge it does not fail the
    * deletion. The vault purges the key itself when its retention period has passed.
    */
  private def purge(name: String)(traceContext: OtelContext): Future[Unit] =
    toFuture(connection.keyClient.purgeDeletedKey(name))(traceContext)
      .map(_ => logger.info(s"Purged deleted key $name from ${config.vaultUrl}"))
      .recover { case NonFatal(error) =>
        logger.warn(
          s"Key $name has been deleted from ${config.vaultUrl} but could not be purged, it remains " +
            s"soft-deleted until the retention period of the vault has passed: ${describe(error)}"
        )
      }

  /** Registers a newly created key and returns the identifier Canton refers to it with. */
  private def created(key: KeyVaultKey): String = {
    val handle = register(key)
    logger.info(
      s"Generated key ${handle.id} of type ${key.getKeyType} in ${config.vaultUrl}"
    )
    handle.id.render
  }

  /** Looks up a key, in the vault if the driver has not used it before. */
  private def resolve(keyId: String)(traceContext: OtelContext): Future[KeyHandle] =
    Future.fromTry(parseKeyId(keyId)).flatMap { id =>
      Option(keys.get(id)) match {
        case Some(handle) => Future.successful(handle)
        case None =>
          fetch(id)(traceContext).map { key =>
            val handle = register(key)
            // An identifier without a version is pinned to the version that is the latest now.
            keys.putIfAbsent(id, handle)
            keys.get(id)
          }
      }
    }

  private def fetch(id: KeyVaultKeyId)(traceContext: OtelContext): Future[KeyVaultKey] =
    toFuture(id.version match {
      case Some(version) => connection.keyClient.getKey(id.name, version)
      case None => connection.keyClient.getKey(id.name)
    })(traceContext)

  private def register(key: KeyVaultKey): KeyHandle = {
    val handle = toHandle(key)
    Option(keys.putIfAbsent(handle.id, handle)).getOrElse(handle)
  }

  private def toHandle(key: KeyVaultKey): KeyHandle = {
    val id = (for {
      name <- Option(key.getName)
      version <- Option(key.getProperties).flatMap(properties => Option(properties.getVersion))
    } yield KeyVaultKeyId(name, version)).getOrElse(
      throw new IllegalStateException(s"The vault returned a key without name and version: ${key.getId}")
    )
    val jwk = key.getKey
    val keyType = jwk.getKeyType

    val (kind, publicKey): (KeyKind, Either[String, PublicKey]) =
      if (keyType == KeyType.EC || keyType == KeyType.EC_HSM) {
        val curveName = Option(jwk.getCurveName).map(_.toString).getOrElse("unknown")
        KeyEncoding.Curve.fromAzureName(curveName) match {
          case Some(curve) =>
            val spec: SigningKeySpec = curve match {
              case KeyEncoding.Curve.P256 => SigningKeySpec.EcP256
              case KeyEncoding.Curve.P384 => SigningKeySpec.EcP384
              case KeyEncoding.Curve.Secp256k1 => SigningKeySpec.EcSecp256k1
            }
            val spki = KeyEncoding.ecPublicKeyToSpki(curve, jwk.getX, jwk.getY)
            KeyKind.Ec(curve) -> Right(PublicKey(spki, spec))
          case None =>
            val unsupported = KeyKind.Unsupported(s"an EC key on the unsupported curve $curveName")
            unsupported -> Left(s"Key $id is ${unsupported.description}")
        }
      } else if (keyType == KeyType.RSA || keyType == KeyType.RSA_HSM) {
        val bits = KeyEncoding.bitLength(jwk.getN)
        val publicKey =
          if (bits == AsymmetricEncryptionRsaKeySize)
            Right(
              PublicKey(KeyEncoding.rsaPublicKeyToSpki(jwk.getN, jwk.getE), EncryptionKeySpec.Rsa2048)
            )
          else
            Left(
              s"Key $id is an RSA key of $bits bits, " +
                s"Canton only supports RSA public keys of $AsymmetricEncryptionRsaKeySize bits"
            )
        KeyKind.Rsa(bits) -> publicKey
      } else if (keyType == KeyType.OCT || keyType == KeyType.OCT_HSM)
        KeyKind.Aes -> Left(s"Key $id is a symmetric key and has no public key")
      else {
        val unsupported = KeyKind.Unsupported(s"a key of the unsupported type $keyType")
        unsupported -> Left(s"Key $id is ${unsupported.description}")
      }

    KeyHandle(id, kind, publicKey, connection.cryptographyClient(key.getId))
  }

  private def parseKeyId(keyId: String): scala.util.Try[KeyVaultKeyId] =
    KeyVaultKeyId
      .parse(keyId, config.vaultUrl)
      .left
      .map(new IllegalArgumentException(_))
      .toTry

  /** The name of a new key: `<prefix>-<label>-<unique suffix>`. The label is derived from the name
    * that Canton suggests for the key, restricted to the characters Key Vault allows in key names.
    */
  private def newKeyName(purpose: String, keyName: Option[String]): String = {
    val label = keyName
      .map(_.replaceAll("[^0-9a-zA-Z]+", "-").replaceAll("^-+|-+$", "").take(MaxKeyLabelLength))
      .map(_.replaceAll("-+$", ""))
      .filter(_.nonEmpty)
      .getOrElse(purpose)
    val unique = UUID.randomUUID().toString.replace("-", "")
    s"${config.keyNamePrefix}-$label-$unique".toLowerCase(Locale.ROOT)
  }

  private def tags(purpose: String, keyName: Option[String]): java.util.Map[String, String] =
    (Map(TagCreatedBy -> TagCreatedByValue, TagPurpose -> purpose) ++
      keyName.filter(_.nonEmpty).map(name => TagKeyName -> name.take(MaxTagValueLength))).asJava

  /** Runs a driver operation such that it fails with a [[KmsDriverException]] only. */
  private def operation[A](description: => String)(body: => Future[A]): Future[A] =
    if (closed.get())
      Future.failed(
        KmsDriverException(
          new AzureKmsException(s"Failed to $description: the Azure KMS driver has been closed", null),
          retryable = false,
        )
      )
    else
      (try body
      catch { case NonFatal(error) => Future.failed(error) }).transform {
        case success @ Success(_) => success
        case Failure(error) =>
          val cause = unwrap(error)
          val retryable = isRetryable(cause)
          logger.debug(s"Failed to $description (retryable=$retryable)", cause)
          cause match {
            case driverException: KmsDriverException => Failure(driverException)
            case _ =>
              Failure(
                KmsDriverException(
                  new AzureKmsException(s"Failed to $description: ${describe(cause)}", cause),
                  retryable,
                )
              )
          }
      }

  /** Runs a call of the Azure SDK and makes Canton's trace context available to it. */
  private def toFuture[A](call: => Mono[A])(traceContext: OtelContext): Future[A] =
    try {
      val context = Option(traceContext).getOrElse(OtelContext.root())
      call
        .contextWrite(ReactorContext.of(TraceContextPolicy.ContextKey, context))
        .toFuture
        .asScala
    } catch { case NonFatal(error) => Future.failed(error) }
}

object AzureKmsDriver {

  /** The name under which the driver is referred to in the Canton configuration. */
  val Name: String = "azure-kms"

  // Curve25519 (Ed25519) and ML-DSA keys are not offered by Azure Key Vault.
  private[adaton] val SupportedSigningKeySpecs: Set[SigningKeySpec] =
    Set(SigningKeySpec.EcP256, SigningKeySpec.EcP384, SigningKeySpec.EcSecp256k1)

  private[adaton] val SupportedSigningAlgoSpecs: Set[SigningAlgoSpec] =
    Set(SigningAlgoSpec.EcDsaSha256, SigningAlgoSpec.EcDsaSha384)

  // ECIES is not offered by Azure Key Vault.
  private[adaton] val SupportedEncryptionKeySpecs: Set[EncryptionKeySpec] =
    Set(EncryptionKeySpec.Rsa2048)

  private[adaton] val SupportedEncryptionAlgoSpecs: Set[EncryptionAlgoSpec] =
    Set(EncryptionAlgoSpec.RsaEsOaepSha256)

  private val AsymmetricEncryptionRsaKeySize = 2048
  private val SymmetricAesKeySize = 256

  /** RSA key size that matches the 128-bit security level of the other keys, as the key protects
    * long-lived data.
    */
  private val SymmetricWrappingRsaKeySize = 3072

  /** The operations that are permitted on the RSA keys that the driver creates.
    *
    * The driver decrypts with encryption keys and wraps and unwraps with the keys that stand in
    * for symmetric keys. For an RSA key, encrypt and wrap are the same operation under two names,
    * and so are decrypt and unwrap. All four are permitted because the Lowkey Vault emulator checks
    * the respective other name (it demands `unwrapKey` to decrypt and `encrypt` to wrap), which
    * costs nothing in a real vault and keeps the driver usable with the emulator.
    */
  private val RsaKeyOperations: Seq[KeyOperation] = Seq(
    KeyOperation.DECRYPT,
    KeyOperation.ENCRYPT,
    KeyOperation.UNWRAP_KEY,
    KeyOperation.WRAP_KEY,
  )

  private val HealthCheckTimeout = Duration.ofSeconds(15)

  private val PurposeSigning = "signing"
  private val PurposeEncryption = "encryption"
  private val PurposeSymmetric = "symmetric"

  private[adaton] val TagCreatedBy = "created-by"
  private[adaton] val TagCreatedByValue = "canton-azure-kms-driver"
  private[adaton] val TagPurpose = "canton-key-purpose"
  private[adaton] val TagKeyName = "canton-key-name"

  private val MaxTagValueLength = 256

  /** Keeps a key name within Key Vault's limit of 127 characters: prefix (40) + label + UUID (32). */
  private val MaxKeyLabelLength = 50

  /** HTTP status codes of the vault that indicate a transient failure. */
  private val RetryableStatusCodes: Set[Int] = Set(408, 429, 500, 502, 503, 504)

  private sealed trait KeyKind extends Product with Serializable
  private object KeyKind {
    final case class Ec(curve: KeyEncoding.Curve) extends KeyKind {
      override def toString: String = s"an EC key on curve ${curve.azureName}"
    }
    final case class Rsa(bits: Int) extends KeyKind {
      override def toString: String = s"an RSA key of $bits bits"
    }
    case object Aes extends KeyKind {
      override def toString: String = "a symmetric AES key"
    }
    final case class Unsupported(description: String) extends KeyKind {
      override def toString: String = description
    }
  }

  /** What the driver knows about a specific version of a key.
    *
    * @param id
    *   The versioned identifier of the key.
    * @param publicKey
    *   The public key in the format of Canton, or why there is none.
    * @param crypto
    *   The client for the cryptographic operations with that key version.
    */
  private final case class KeyHandle(
      id: KeyVaultKeyId,
      kind: KeyKind,
      publicKey: Either[String, PublicKey],
      crypto: CryptographyAsyncClient,
  )

  /** Whether Canton should retry an operation that failed with the given error: on throttling, on
    * errors on the side of the service, and on network failures.
    */
  private[adaton] def isRetryable(error: Throwable): Boolean = {
    @tailrec
    def go(current: Throwable, depth: Int): Boolean =
      current match {
        case null => false
        case _ if depth > MaxCauseDepth => false
        case driverException: KmsDriverException => driverException.retryable
        case http: HttpResponseException if http.getResponse != null =>
          RetryableStatusCodes.contains(http.getResponse.getStatusCode)
        case _: IOException | _: UncheckedIOException | _: TimeoutException => true
        case other => go(other.getCause, depth + 1)
      }
    go(error, 0)
  }

  private val MaxCauseDepth = 20

  /** Strips the wrappers that the conversion from asynchronous Java results may add. */
  @tailrec
  private def unwrap(error: Throwable): Throwable =
    error match {
      case wrapper @ (_: CompletionException | _: ExecutionException) if wrapper.getCause != null =>
        unwrap(wrapper.getCause)
      case other => other
    }

  private def statusCode(error: Throwable): Option[Int] = {
    @tailrec
    def go(current: Throwable, depth: Int): Option[Int] =
      current match {
        case null => None
        case _ if depth > MaxCauseDepth => None
        case http: HttpResponseException if http.getResponse != null =>
          Some(http.getResponse.getStatusCode)
        case other => go(other.getCause, depth + 1)
      }
    go(error, 0)
  }

  private def describe(error: Throwable): String =
    Option(error.getMessage).filter(_.nonEmpty).getOrElse(error.getClass.getName)

  private def healthOf(error: Throwable): KmsDriverHealth = {
    val cause = unwrap(error)
    statusCode(cause) match {
      case Some(429) =>
        KmsDriverHealth.Degraded(s"Azure Key Vault is throttling requests: ${describe(cause)}")
      case Some(status @ (401 | 403)) =>
        KmsDriverHealth.Failed(
          s"Not authorized to access Azure Key Vault (HTTP $status): ${describe(cause)}"
        )
      case _ =>
        cause match {
          case _: TimeoutException =>
            KmsDriverHealth.Failed(
              s"Azure Key Vault did not respond within ${HealthCheckTimeout.getSeconds} seconds"
            )
          case other => KmsDriverHealth.Failed(s"Azure Key Vault is not reachable: ${describe(other)}")
        }
    }
  }

  /** Best-effort removal of key material from memory. */
  private def wipe(secret: Array[Byte]): Unit =
    if (secret != null) java.util.Arrays.fill(secret, 0.toByte)
}

/** The failure of a driver operation, with the operation that failed in its message. It is the
  * cause of the [[com.digitalasset.canton.crypto.kms.driver.api.v1.KmsDriverException]] that the
  * driver reports to Canton.
  */
final class AzureKmsException(message: String, cause: Throwable)
    extends RuntimeException(message, cause)
