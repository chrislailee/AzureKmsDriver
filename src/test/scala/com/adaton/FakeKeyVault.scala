package com.adaton

import com.azure.core.http.{HttpClient, HttpHeaderName, HttpHeaders, HttpRequest, HttpResponse}
import com.fasterxml.jackson.databind.node.{JsonNodeFactory, ObjectNode}
import com.fasterxml.jackson.databind.{JsonNode, ObjectMapper}
import org.bouncycastle.asn1.{ASN1Integer, ASN1Sequence}
import org.bouncycastle.jce.provider.BouncyCastleProvider
import reactor.core.publisher.{Flux, Mono}

import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.{Charset, StandardCharsets}
import java.security.interfaces.{ECPublicKey, RSAPublicKey}
import java.security.spec.{ECGenParameterSpec, MGF1ParameterSpec}
import java.security.{KeyPair, KeyPairGenerator, SecureRandom, Signature}
import java.util.concurrent.{ConcurrentLinkedQueue, CopyOnWriteArrayList}
import java.util.{Base64, Locale, UUID}
import javax.crypto.spec.{GCMParameterSpec, OAEPParameterSpec, PSource, SecretKeySpec}
import javax.crypto.{Cipher, SecretKey}
import scala.collection.concurrent.TrieMap
import scala.jdk.CollectionConverters.*
import scala.util.control.NonFatal

/** An in-memory stand-in for the Azure Key Vault service.
  *
  * It replaces the HTTP transport of the Azure SDK, so that the driver under test runs against the
  * real SDK: requests are serialized, authenticated and parsed exactly as they are in production,
  * only the network and the service behind it are faked. The fake implements the part of the Key
  * Vault REST API that the driver uses, with real cryptography, and mimics the service's behaviour
  * where the driver depends on it: the authentication challenge, the key types offered by each
  * kind of vault, the permitted operations of a key, raw `r || s` ECDSA signatures, soft-delete
  * and the error responses.
  *
  * All requests are recorded, and failures can be injected, for tests to assert on.
  */
final class FakeKeyVault(val sku: FakeKeyVault.Sku = FakeKeyVault.Sku.Standard) extends HttpClient {

  import FakeKeyVault.*

  val vaultUrl: String = sku match {
    case Sku.ManagedHsm => "https://test-hsm.managedhsm.azure.net"
    case _ => "https://test-vault.vault.azure.net"
  }

  private val challengeResource = sku match {
    case Sku.ManagedHsm => "https://managedhsm.azure.net"
    case _ => "https://vault.azure.net"
  }

  private val bouncyCastle = new BouncyCastleProvider
  private val random = new SecureRandom()
  private val json = new ObjectMapper()

  private val keys = TrieMap.empty[String, Vector[StoredKey]]
  private val deletedKeys = TrieMap.empty[String, Vector[StoredKey]]
  private val recorded = new CopyOnWriteArrayList[RecordedRequest]()
  private val faults = new ConcurrentLinkedQueue[Fault]()

  /** If set, deleted keys cannot be purged, as in a vault with purge protection. */
  @volatile var purgeProtection: Boolean = false

  /** How often the status of a deletion is reported as in progress before it completes. */
  @volatile var pendingDeletionPolls: Int = 0

  // ---------------------------------------------------------------------------------------------
  // Inspection and manipulation by tests
  // ---------------------------------------------------------------------------------------------

  /** The authenticated requests the vault has received, in order. */
  def requests: Seq[RecordedRequest] = recorded.asScala.toSeq

  def requests(method: String, pathPattern: String): Seq[RecordedRequest] =
    requests.filter(r => r.method == method && r.path.matches(pathPattern))

  def clearRequests(): Unit = recorded.clear()

  def keyNames: Set[String] = keys.keySet.toSet

  def deletedKeyNames: Set[String] = deletedKeys.keySet.toSet

  /** The latest version of a key. */
  def key(name: String): StoredKey =
    keys.getOrElse(normalize(name), sys.error(s"No key $name")).last

  def versions(name: String): Seq[StoredKey] = keys.getOrElse(normalize(name), Vector.empty)

  /** Creates a key as if it had been created by other means than the driver. */
  def createKey(
      name: String,
      keyType: String,
      curve: Option[String] = None,
      keySize: Option[Int] = None,
      operations: Seq[String] = Seq.empty,
  ): StoredKey = {
    val created = generate(name, keyType, curve, keySize, operations, Map.empty)
    keys.updateWith(normalize(name))(existing => Some(existing.getOrElse(Vector.empty) :+ created))
    created
  }

  /** Adds a new version to a key, like the rotation of a key in Azure does. */
  def rotate(name: String): StoredKey = {
    val current = key(name)
    createKey(name, current.keyType, current.curve, current.keySize, current.operations)
  }

  def update(name: String)(change: StoredKey => StoredKey): Unit =
    keys.updateWith(normalize(name))(_.map(versions => versions.init :+ change(versions.last)))

  /** Fails the next matching requests with an error response of the service. */
  def failNext(
      status: Int,
      code: String,
      times: Int = 1,
      matching: RecordedRequest => Boolean = _ => true,
  ): Unit =
    (1 to times).foreach(_ => faults.add(Fault(matching, Left(status -> code))))

  /** Fails the next matching requests like a broken network connection does. */
  def failNextWithIoError(times: Int = 1, matching: RecordedRequest => Boolean = _ => true): Unit =
    (1 to times).foreach(_ =>
      faults.add(Fault(matching, Right(new IOException("Connection reset by fake vault"))))
    )

  def clearFaults(): Unit = faults.clear()

  // ---------------------------------------------------------------------------------------------
  // HTTP transport
  // ---------------------------------------------------------------------------------------------

  override def send(request: HttpRequest): Mono[HttpResponse] =
    Mono.defer { () =>
      try {
        val body = Option(request.getBodyAsBinaryData).map(_.toBytes).filter(_.nonEmpty)
        val headers = request.getHeaders.asScala
          .map(header => header.getName.toLowerCase(Locale.ROOT) -> header.getValue)
          .toMap
        val path = request.getUrl.getPath

        if (!headers.get("authorization").exists(_.startsWith("Bearer "))) {
          // Like the service, challenge unauthenticated requests for a token of the vault's tenant.
          Mono.just[HttpResponse](
            response(
              request,
              401,
              error("Unauthorized", "AKV10000: Request is missing a Bearer or PoP token."),
              "WWW-Authenticate" ->
                s"""Bearer authorization="https://login.microsoftonline.com/$TenantId", resource="$challengeResource"""",
            )
          )
        } else {
          val record = RecordedRequest(
            request.getHttpMethod.toString,
            path,
            Option(request.getUrl.getQuery).getOrElse(""),
            headers,
            body.map(json.readTree),
          )
          recorded.add(record)

          nextFault(record) match {
            case Some(Right(ioError)) => Mono.error[HttpResponse](ioError)
            case Some(Left((status, code))) =>
              Mono.just[HttpResponse](response(request, status, error(code, s"Injected $code")))
            case None =>
              val (status, payload) =
                try route(record)
                catch { case failure: ServiceError => failure.status -> failure.payload }
              Mono.just[HttpResponse](response(request, status, payload))
          }
        }
      } catch {
        case NonFatal(e) => Mono.error[HttpResponse](e)
      }
    }

  private def nextFault(request: RecordedRequest): Option[Either[(Int, String), IOException]] = {
    val iterator = faults.iterator()
    while (iterator.hasNext) {
      val fault = iterator.next()
      if (fault.matching(request) && faults.remove(fault)) return Some(fault.failure)
    }
    None
  }

  private def response(
      request: HttpRequest,
      status: Int,
      payload: Option[JsonNode],
      extraHeaders: (String, String)*
  ): HttpResponse = {
    val headers = new HttpHeaders()
      .set(HttpHeaderName.CONTENT_TYPE, "application/json; charset=utf-8")
      .set(HttpHeaderName.fromString("x-ms-request-id"), UUID.randomUUID().toString)
    extraHeaders.foreach { case (name, value) => headers.set(HttpHeaderName.fromString(name), value) }
    new FakeResponse(request, status, headers, payload.map(json.writeValueAsBytes).getOrElse(Array.emptyByteArray))
  }

  // ---------------------------------------------------------------------------------------------
  // REST API
  // ---------------------------------------------------------------------------------------------

  private def route(request: RecordedRequest): (Int, Option[JsonNode]) = {
    val segments = request.path.split("/").toList.filter(_.nonEmpty)
    (request.method, segments) match {
      case ("GET", "keys" :: Nil) => 200 -> Some(listKeys())
      case ("POST", "keys" :: name :: "create" :: Nil) => 200 -> Some(create(name, request.json))
      case ("GET", "keys" :: name :: Nil) => 200 -> Some(bundle(find(name, None)))
      case ("GET", "keys" :: name :: version :: Nil) => 200 -> Some(bundle(find(name, Some(version))))
      case ("DELETE", "keys" :: name :: Nil) => 200 -> Some(delete(name))
      case ("GET", "deletedkeys" :: name :: Nil) => 200 -> Some(getDeleted(name))
      case ("DELETE", "deletedkeys" :: name :: Nil) => purge(name); 204 -> None
      case ("POST", "keys" :: name :: version :: operation :: Nil) =>
        200 -> Some(cryptoOperation(find(name, Some(version)), operation, request.json))
      case _ =>
        throw ServiceError(404, "NotFound", s"The fake vault does not implement ${request.method} ${request.path}")
    }
  }

  private def listKeys(): JsonNode = {
    val values = Json.arrayNode()
    keys.toSeq.sortBy(_._1).foreach { case (_, versions) =>
      val latest = versions.last
      val item = Json.objectNode()
      item.put("kid", s"$vaultUrl/keys/${latest.name}")
      item.set[JsonNode]("attributes", attributes(latest))
      item.set[JsonNode]("tags", tags(latest))
      values.add(item)
    }
    val page = Json.objectNode()
    page.set[JsonNode]("value", values)
    page.putNull("nextLink")
    page
  }

  private def create(name: String, body: JsonNode): JsonNode = {
    if (deletedKeys.contains(normalize(name)))
      throw ServiceError(409, "Conflict", s"Key $name is currently in a deleted but recoverable state")
    val operations =
      Option(body.get("key_ops")).map(_.elements().asScala.map(_.asText()).toSeq).getOrElse(Seq.empty)
    val requestedTags = Option(body.get("tags"))
      .map(_.fields().asScala.map(entry => entry.getKey -> entry.getValue.asText()).toMap)
      .getOrElse(Map.empty)
    val created = generate(
      name,
      body.get("kty").asText(),
      Option(body.get("crv")).map(_.asText()),
      Option(body.get("key_size")).map(_.asInt()),
      operations,
      requestedTags,
    )
    keys.updateWith(normalize(name))(existing => Some(existing.getOrElse(Vector.empty) :+ created))
    bundle(created)
  }

  private def generate(
      name: String,
      keyType: String,
      curve: Option[String],
      keySize: Option[Int],
      operations: Seq[String],
      keyTags: Map[String, String],
  ): StoredKey = {
    if (!name.matches("[0-9a-zA-Z-]{1,127}"))
      throw ServiceError(400, "BadParameter", s"The request URI contains an invalid name: $name")

    // Each kind of vault only offers some of the key types.
    val hsmType = keyType.endsWith("-HSM")
    sku match {
      case Sku.Standard if hsmType =>
        throw ServiceError(400, "BadParameter", s"Operation not allowed on Standard SKU: $keyType")
      case Sku.ManagedHsm if !hsmType =>
        throw ServiceError(400, "BadParameter", s"Property kty has invalid value: $keyType")
      case _ => ()
    }

    val material: KeyMaterial = keyType.stripSuffix("-HSM") match {
      case "EC" =>
        val jcaCurve = curve match {
          case Some("P-256") => "secp256r1"
          case Some("P-384") => "secp384r1"
          case Some("P-256K") => "secp256k1"
          case Some("P-521") => "secp521r1"
          case other => throw ServiceError(400, "BadParameter", s"Unsupported curve: $other")
        }
        val generator = KeyPairGenerator.getInstance("EC", bouncyCastle)
        generator.initialize(new ECGenParameterSpec(jcaCurve), random)
        KeyMaterial.Asymmetric(generator.generateKeyPair())
      case "RSA" =>
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(keySize.getOrElse(2048), random)
        KeyMaterial.Asymmetric(generator.generateKeyPair())
      case "oct" if sku == Sku.ManagedHsm =>
        val bytes = new Array[Byte](keySize.getOrElse(256) / 8)
        random.nextBytes(bytes)
        KeyMaterial.Symmetric(new SecretKeySpec(bytes, "AES"))
      case other =>
        throw ServiceError(400, "BadParameter", s"Property kty has invalid value: $other")
    }

    StoredKey(
      name = name,
      version = UUID.randomUUID().toString.replace("-", ""),
      keyType = keyType,
      curve = curve,
      keySize = keySize,
      operations = operations,
      tags = keyTags,
      material = material,
    )
  }

  private def find(name: String, version: Option[String]): StoredKey = {
    val found = for {
      versions <- keys.get(normalize(name))
      key <- version.fold(versions.lastOption)(v => versions.find(_.version.equalsIgnoreCase(v)))
    } yield key
    found.getOrElse(
      throw ServiceError(
        404,
        "KeyNotFound",
        s"A key with (name/id) ${name + version.fold("")("/" + _)} was not found in this key vault.",
      )
    )
  }

  private def delete(name: String): JsonNode = {
    val versions = keys
      .remove(normalize(name))
      .getOrElse(
        throw ServiceError(404, "KeyNotFound", s"A key with (name/id) $name was not found in this key vault.")
      )
    deletedKeys.put(normalize(name), versions)
    deletionPolls.put(normalize(name), pendingDeletionPolls)
    deletedBundle(versions.last)
  }

  private val deletionPolls = TrieMap.empty[String, Int]

  private def getDeleted(name: String): JsonNode = {
    val versions = deletedKeys.getOrElse(
      normalize(name),
      throw ServiceError(404, "KeyNotFound", s"Deleted Key not found: $name"),
    )
    val remaining = deletionPolls.getOrElse(normalize(name), 0)
    if (remaining > 0) {
      // The deletion is still in progress, during which the deleted key cannot be found yet.
      deletionPolls.put(normalize(name), remaining - 1)
      throw ServiceError(404, "KeyNotFound", s"Deleted Key not found: $name")
    }
    deletedBundle(versions.last)
  }

  private def purge(name: String): Unit = {
    if (!deletedKeys.contains(normalize(name)))
      throw ServiceError(404, "KeyNotFound", s"Deleted Key not found: $name")
    if (purgeProtection)
      throw ServiceError(403, "Forbidden", "Operation \"purge\" is not allowed because purge protection is enabled for this vault.")
    deletedKeys.remove(normalize(name)): Unit
  }

  private def cryptoOperation(key: StoredKey, operation: String, body: JsonNode): JsonNode = {
    val permitted = operation.toLowerCase(Locale.ROOT) match {
      case "wrapkey" => "wrapKey"
      case "unwrapkey" => "unwrapKey"
      case other => other
    }
    if (!key.enabled)
      throw ServiceError(403, "Forbidden", s"Operation $permitted is not allowed on a disabled key.")
    if (!key.operations.contains(permitted))
      throw ServiceError(403, "Forbidden", s"Operation $permitted is not permitted on this key.")

    val algorithm = body.get("alg").asText()
    val value = decode(body.get("value").asText())
    val result = Json.objectNode()
    result.put("kid", key.kid(vaultUrl))

    (permitted, key.material) match {
      case ("sign", KeyMaterial.Asymmetric(keyPair)) =>
        val expected = key.curve match {
          case Some("P-256") => "ES256" -> 32
          case Some("P-384") => "ES384" -> 48
          case Some("P-256K") => "ES256K" -> 32
          case Some("P-521") => "ES512" -> 64
          case _ => throw ServiceError(400, "BadParameter", s"Key type ${key.keyType} cannot sign")
        }
        if (algorithm != expected._1)
          throw ServiceError(400, "BadParameter", s"Algorithm $algorithm is not compatible with curve ${key.curve.getOrElse("")}")
        if (value.length != expected._2)
          throw ServiceError(400, "BadParameter", s"Invalid length of 'value': ${value.length} bytes. $algorithm requires ${expected._2} bytes.")
        val signer = Signature.getInstance("NONEwithECDSA", bouncyCastle)
        signer.initSign(keyPair.getPrivate, random)
        signer.update(value)
        // The service returns the signature as r || s, each of the size of the curve's field.
        result.put("value", encode(derToRawSignature(signer.sign(), expected._2)))

      case ("decrypt" | "unwrapKey", KeyMaterial.Asymmetric(keyPair)) if key.isRsa =>
        requireOaep256(algorithm)
        val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
        cipher.init(Cipher.DECRYPT_MODE, keyPair.getPrivate, Oaep256)
        val plaintext =
          try cipher.doFinal(value)
          catch {
            case NonFatal(_) => throw ServiceError(400, "BadParameter", "Decryption failed")
          }
        result.put("value", encode(plaintext))

      case ("encrypt" | "wrapKey", KeyMaterial.Asymmetric(keyPair)) if key.isRsa =>
        requireOaep256(algorithm)
        val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keyPair.getPublic, Oaep256)
        result.put("value", encode(cipher.doFinal(value)))

      case ("encrypt", KeyMaterial.Symmetric(secretKey)) =>
        requireA256Gcm(algorithm)
        // The service generates the IV unless the client provides one.
        val iv = Option(body.get("iv")).map(node => decode(node.asText())).getOrElse {
          val generated = new Array[Byte](12)
          random.nextBytes(generated)
          generated
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(128, iv))
        val (ciphertext, tag) = cipher.doFinal(value).splitAt(value.length)
        result.put("value", encode(ciphertext))
        result.put("iv", encode(iv))
        result.put("tag", encode(tag))

      case ("decrypt", KeyMaterial.Symmetric(secretKey)) =>
        requireA256Gcm(algorithm)
        val iv = Option(body.get("iv")).map(node => decode(node.asText()))
        val tag = Option(body.get("tag")).map(node => decode(node.asText()))
        if (iv.isEmpty || tag.isEmpty)
          throw ServiceError(400, "BadParameter", "AES-GCM decryption requires iv and tag")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(128, iv.get))
        val plaintext =
          try cipher.doFinal(value ++ tag.get)
          catch {
            case NonFatal(_) => throw ServiceError(400, "BadParameter", "Decryption failed: invalid tag")
          }
        result.put("value", encode(plaintext))

      case _ =>
        throw ServiceError(400, "BadParameter", s"Operation $permitted is not supported by key type ${key.keyType}")
    }
    result
  }

  private def requireOaep256(algorithm: String): Unit =
    if (algorithm != "RSA-OAEP-256")
      throw ServiceError(400, "BadParameter", s"The fake vault only implements RSA-OAEP-256, not $algorithm")

  private def requireA256Gcm(algorithm: String): Unit =
    if (algorithm != "A256GCM")
      throw ServiceError(400, "BadParameter", s"The fake vault only implements A256GCM, not $algorithm")

  // ---------------------------------------------------------------------------------------------
  // JSON representations
  // ---------------------------------------------------------------------------------------------

  private def bundle(key: StoredKey): ObjectNode = {
    val jwk = Json.objectNode()
    jwk.put("kid", key.kid(vaultUrl))
    jwk.put("kty", key.keyType)
    val operations = Json.arrayNode()
    key.operations.foreach(operations.add)
    jwk.set[JsonNode]("key_ops", operations)
    key.material match {
      case KeyMaterial.Asymmetric(keyPair) =>
        keyPair.getPublic match {
          case ec: ECPublicKey =>
            val size = key.curve match {
              case Some("P-384") => 48
              case Some("P-521") => 66
              case _ => 32
            }
            jwk.put("crv", key.curve.getOrElse(""))
            jwk.put("x", encode(unsigned(ec.getW.getAffineX, size)))
            jwk.put("y", encode(unsigned(ec.getW.getAffineY, size)))
          case rsa: RSAPublicKey =>
            jwk.put("n", encode(unsigned(rsa.getModulus, (rsa.getModulus.bitLength() + 7) / 8)))
            jwk.put("e", encode(rsa.getPublicExponent.toByteArray.dropWhile(_ == 0)))
          case other => sys.error(s"Unexpected public key $other")
        }
      case KeyMaterial.Symmetric(_) => () // the key material of a symmetric key is never returned
    }
    val result = Json.objectNode()
    result.set[JsonNode]("key", jwk)
    result.set[JsonNode]("attributes", attributes(key))
    result.set[JsonNode]("tags", tags(key))
    result
  }

  private def deletedBundle(key: StoredKey): ObjectNode = {
    val result = bundle(key)
    result.put("recoveryId", s"$vaultUrl/deletedkeys/${key.name}")
    result.put("deletedDate", key.created)
    result.put("scheduledPurgeDate", key.created + 90L * 24 * 3600)
    result
  }

  private def attributes(key: StoredKey): ObjectNode = {
    val result = Json.objectNode()
    result.put("enabled", key.enabled)
    result.put("created", key.created)
    result.put("updated", key.created)
    key.notBefore.foreach(result.put("nbf", _))
    key.expires.foreach(result.put("exp", _))
    result.put("recoveryLevel", "Recoverable+Purgeable")
    result.put("recoverableDays", 90)
    result
  }

  private def tags(key: StoredKey): ObjectNode = {
    val result = Json.objectNode()
    key.tags.foreach { case (name, value) => result.put(name, value) }
    result
  }

  private def error(code: String, message: String): Option[JsonNode] = Some(errorPayload(code, message))
}

object FakeKeyVault {

  /** The kinds of vaults, which differ in the key types they offer. */
  sealed trait Sku
  object Sku {

    /** Software-protected `EC` and `RSA` keys only. */
    case object Standard extends Sku

    /** Software-protected and HSM-protected (`EC-HSM`, `RSA-HSM`) keys. */
    case object Premium extends Sku

    /** HSM-protected keys only, including symmetric `oct-HSM` keys. */
    case object ManagedHsm extends Sku
  }

  val TenantId: String = "11111111-2222-3333-4444-555555555555"

  private val Json = JsonNodeFactory.instance

  private val Oaep256 =
    new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)

  final case class RecordedRequest(
      method: String,
      path: String,
      query: String,
      headers: Map[String, String],
      body: Option[JsonNode],
  ) {
    def json: JsonNode = body.getOrElse(Json.objectNode())

    /** A string property of the JSON body. */
    def field(name: String): Option[String] = Option(json.get(name)).map(_.asText())

    /** The `key_ops` of a request to create a key. */
    def keyOperations: Seq[String] =
      Option(json.get("key_ops")).map(_.elements().asScala.map(_.asText()).toSeq).getOrElse(Seq.empty)

    def tags: Map[String, String] =
      Option(json.get("tags"))
        .map(_.fields().asScala.map(entry => entry.getKey -> entry.getValue.asText()).toMap)
        .getOrElse(Map.empty)
  }

  sealed trait KeyMaterial
  object KeyMaterial {
    final case class Asymmetric(keyPair: KeyPair) extends KeyMaterial
    final case class Symmetric(key: SecretKey) extends KeyMaterial
  }

  final case class StoredKey(
      name: String,
      version: String,
      keyType: String,
      curve: Option[String],
      keySize: Option[Int],
      operations: Seq[String],
      tags: Map[String, String],
      material: KeyMaterial,
      enabled: Boolean = true,
      notBefore: Option[Long] = None,
      expires: Option[Long] = None,
      created: Long = System.currentTimeMillis() / 1000,
  ) {
    def kid(vaultUrl: String): String = s"$vaultUrl/keys/$name/$version"

    def isRsa: Boolean = keyType.startsWith("RSA")

    /** The identifier of this key version in the form the driver uses. */
    def driverKeyId: String = s"${name.toLowerCase(Locale.ROOT)}/$version"

    def publicKey: java.security.PublicKey = material match {
      case KeyMaterial.Asymmetric(keyPair) => keyPair.getPublic
      case KeyMaterial.Symmetric(_) => sys.error(s"Key $name is symmetric")
    }
  }

  private final case class Fault(
      matching: RecordedRequest => Boolean,
      failure: Either[(Int, String), IOException],
  )

  private final case class ServiceError(status: Int, code: String, message: String)
      extends RuntimeException(message) {
    def payload: Option[JsonNode] = Some(errorPayload(code, message))
  }

  private def errorPayload(code: String, message: String): JsonNode = {
    val detail = Json.objectNode()
    detail.put("code", code)
    detail.put("message", message)
    val result = Json.objectNode()
    result.set[JsonNode]("error", detail)
    result
  }

  private def normalize(name: String): String = name.toLowerCase(Locale.ROOT)

  private def encode(bytes: Array[Byte]): String =
    Base64.getUrlEncoder.withoutPadding().encodeToString(bytes)

  private def decode(value: String): Array[Byte] = Base64.getUrlDecoder.decode(value)

  /** The big-endian representation of a non-negative integer in exactly `size` bytes. */
  def unsigned(value: BigInteger, size: Int): Array[Byte] = {
    val bytes = value.toByteArray.dropWhile(_ == 0)
    Array.fill[Byte](size - bytes.length)(0) ++ bytes
  }

  /** Converts a DER-encoded ECDSA signature into the concatenation `r || s`. */
  def derToRawSignature(der: Array[Byte], fieldSize: Int): Array[Byte] = {
    val sequence = ASN1Sequence.getInstance(der)
    val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).getPositiveValue
    val s = ASN1Integer.getInstance(sequence.getObjectAt(1)).getPositiveValue
    unsigned(r, fieldSize) ++ unsigned(s, fieldSize)
  }

  private final class FakeResponse(
      request: HttpRequest,
      status: Int,
      headers: HttpHeaders,
      body: Array[Byte],
  ) extends HttpResponse(request) {
    override def getStatusCode: Int = status
    @deprecated("required by the HttpResponse API", "azure-core")
    override def getHeaderValue(name: String): String = headers.getValue(HttpHeaderName.fromString(name))
    override def getHeaderValue(name: HttpHeaderName): String = headers.getValue(name)
    override def getHeaders: HttpHeaders = headers
    override def getBody: Flux[ByteBuffer] =
      if (body.isEmpty) Flux.empty() else Flux.defer(() => Flux.just(ByteBuffer.wrap(body)))
    override def getBodyAsByteArray: Mono[Array[Byte]] = Mono.just(body)
    override def getBodyAsString: Mono[String] = getBodyAsString(StandardCharsets.UTF_8)
    override def getBodyAsString(charset: Charset): Mono[String] = Mono.just(new String(body, charset))
  }
}
