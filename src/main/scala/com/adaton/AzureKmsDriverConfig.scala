package com.adaton

import com.typesafe.config.{ConfigValue, ConfigValueFactory}
import pureconfig.error.{CannotConvert, UnknownKey}
import pureconfig.{ConfigCursor, ConfigObjectCursor, ConfigReader, ConfigWriter}

import java.net.URI
import java.util.Locale
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** Configuration of the Azure Key Vault KMS driver.
  *
  * In a Canton configuration file the settings are written in kebab-case below the `config` section
  * of the driver, e.g. `vault-url`.
  *
  * ==Authentication==
  * The credential is selected as follows:
  *   1. `client-secret` is set: service principal with a client secret (requires `tenant-id` and
  *      `client-id`).
  *   1. `client-certificate-path` is set: service principal with a certificate (requires
  *      `tenant-id` and `client-id`).
  *   1. otherwise: Azure's `DefaultAzureCredential` chain (environment variables, workload
  *      identity, managed identity, Azure CLI, ...). `client-id` then selects a user-assigned
  *      managed identity / workload identity and `tenant-id` pins the tenant.
  *
  * @param vaultUrl
  *   URL of the Key Vault (`https://<vault>.vault.azure.net`) or Managed HSM
  *   (`https://<hsm>.managedhsm.azure.net`).
  * @param tenantId
  *   Microsoft Entra tenant ID.
  * @param clientId
  *   Client (application) ID of the service principal or of the user-assigned managed identity.
  * @param clientSecret
  *   Client secret of the service principal. Confidential.
  * @param clientCertificatePath
  *   Path of the service principal's certificate with its private key: PEM, or PKCS#12 if the file
  *   name ends in `.pfx` or `.p12`.
  * @param clientCertificatePassword
  *   Password of the PKCS#12 certificate file. Confidential.
  * @param authorityHost
  *   Microsoft Entra authority, only required for sovereign clouds, e.g.
  *   `https://login.microsoftonline.us`.
  * @param managedHsm
  *   Whether `vaultUrl` points to a Managed HSM. Detected from the URL if not set.
  * @param hsmProtectedKeys
  *   Create HSM-protected keys (`EC-HSM` / `RSA-HSM`), which requires a Premium vault. Always the
  *   case for a Managed HSM.
  * @param keyNamePrefix
  *   Prefix of the names of the keys that the driver creates in the vault.
  * @param purgeOnDelete
  *   Purge a key after deleting it, instead of leaving it soft-deleted until the vault's retention
  *   period has passed.
  * @param disableChallengeResourceVerification
  *   Do not verify that the authentication challenge of the vault matches the vault's domain. Only
  *   meant for emulators and non-standard domains.
  */
final case class AzureKmsDriverConfig(
    vaultUrl: String,
    tenantId: Option[String] = None,
    clientId: Option[String] = None,
    clientSecret: Option[String] = None,
    clientCertificatePath: Option[String] = None,
    clientCertificatePassword: Option[String] = None,
    authorityHost: Option[String] = None,
    managedHsm: Option[Boolean] = None,
    hsmProtectedKeys: Boolean = false,
    keyNamePrefix: String = AzureKmsDriverConfig.DefaultKeyNamePrefix,
    purgeOnDelete: Boolean = false,
    disableChallengeResourceVerification: Boolean = false,
) {

  /** True if the configured vault is a Managed HSM rather than a (Standard or Premium) Key Vault. */
  def isManagedHsm: Boolean =
    managedHsm.getOrElse(
      Try(new URI(vaultUrl).getHost).toOption
        .flatMap(Option(_))
        .exists(_.toLowerCase(Locale.ROOT).contains(".managedhsm."))
    )

  /** True if asymmetric keys are created as HSM-protected keys. */
  def useHsmKeys: Boolean = hsmProtectedKeys || isManagedHsm

  /** Checks the consistency of the configuration.
    *
    * @return
    *   A description of the problem on the left if the configuration is invalid.
    */
  def validate: Either[String, AzureKmsDriverConfig] = {
    def check(condition: Boolean, error: => String): Either[String, Unit] =
      Either.cond(condition, (), error)

    val servicePrincipal = clientSecret.orElse(clientCertificatePath).isDefined

    for {
      uri <- Try(new URI(vaultUrl)).toEither.left.map(_ => s"vault-url '$vaultUrl' is not a valid URL")
      _ <- check(
        "https".equalsIgnoreCase(uri.getScheme) && Option(uri.getHost).exists(_.nonEmpty),
        s"vault-url '$vaultUrl' must be an https URL such as https://my-vault.vault.azure.net",
      )
      _ <- check(
        AzureKmsDriverConfig.KeyNamePrefixPattern.matcher(keyNamePrefix).matches(),
        s"key-name-prefix '$keyNamePrefix' must consist of 1 to ${AzureKmsDriverConfig.MaxKeyNamePrefixLength} " +
          "letters, digits and dashes",
      )
      _ <- check(
        clientSecret.isEmpty || clientCertificatePath.isEmpty,
        "client-secret and client-certificate-path are mutually exclusive",
      )
      _ <- check(
        !servicePrincipal || (tenantId.isDefined && clientId.isDefined),
        "tenant-id and client-id are required together with client-secret or client-certificate-path",
      )
      _ <- check(
        clientCertificatePassword.isEmpty || clientCertificatePath.isDefined,
        "client-certificate-password requires client-certificate-path",
      )
    } yield this
  }

  /** Never include the credentials when the configuration is printed. */
  override def toString: String = {
    def secret(value: Option[String]): String = value.fold("None")(_ => "Some(****)")
    s"AzureKmsDriverConfig(vaultUrl=$vaultUrl, tenantId=$tenantId, clientId=$clientId, " +
      s"clientSecret=${secret(clientSecret)}, clientCertificatePath=$clientCertificatePath, " +
      s"clientCertificatePassword=${secret(clientCertificatePassword)}, authorityHost=$authorityHost, " +
      s"managedHsm=$managedHsm, hsmProtectedKeys=$hsmProtectedKeys, keyNamePrefix=$keyNamePrefix, " +
      s"purgeOnDelete=$purgeOnDelete, " +
      s"disableChallengeResourceVerification=$disableChallengeResourceVerification)"
  }
}

object AzureKmsDriverConfig {

  val DefaultKeyNamePrefix: String = "canton"

  private val MaxKeyNamePrefixLength = 40
  private val KeyNamePrefixPattern =
    java.util.regex.Pattern.compile(s"[0-9a-zA-Z-]{1,$MaxKeyNamePrefixLength}")

  private object Keys {
    val VaultUrl = "vault-url"
    val TenantId = "tenant-id"
    val ClientId = "client-id"
    val ClientSecret = "client-secret"
    val ClientCertificatePath = "client-certificate-path"
    val ClientCertificatePassword = "client-certificate-password"
    val AuthorityHost = "authority-host"
    val ManagedHsm = "managed-hsm"
    val HsmProtectedKeys = "hsm-protected-keys"
    val KeyNamePrefix = "key-name-prefix"
    val PurgeOnDelete = "purge-on-delete"
    val DisableChallengeResourceVerification = "disable-challenge-resource-verification"

    val All: Set[String] = Set(
      VaultUrl,
      TenantId,
      ClientId,
      ClientSecret,
      ClientCertificatePath,
      ClientCertificatePassword,
      AuthorityHost,
      ManagedHsm,
      HsmProtectedKeys,
      KeyNamePrefix,
      PurgeOnDelete,
      DisableChallengeResourceVerification,
    )
  }

  /** Reads the driver configuration. The reader is written by hand, instead of being derived, so
    * that the driver only depends on pureconfig's core module that is part of the KMS driver API.
    */
  val reader: ConfigReader[AzureKmsDriverConfig] = ConfigReader.fromCursor { cursor =>
    for {
      obj <- cursor.asObjectCursor
      _ <- rejectUnknownKeys(obj)
      vaultUrl <- obj.atKey(Keys.VaultUrl).flatMap(_.asString)
      tenantId <- optional[String](obj, Keys.TenantId)
      clientId <- optional[String](obj, Keys.ClientId)
      clientSecret <- optional[String](obj, Keys.ClientSecret)
      clientCertificatePath <- optional[String](obj, Keys.ClientCertificatePath)
      clientCertificatePassword <- optional[String](obj, Keys.ClientCertificatePassword)
      authorityHost <- optional[String](obj, Keys.AuthorityHost)
      managedHsm <- optional[Boolean](obj, Keys.ManagedHsm)
      hsmProtectedKeys <- optional[Boolean](obj, Keys.HsmProtectedKeys)
      keyNamePrefix <- optional[String](obj, Keys.KeyNamePrefix)
      purgeOnDelete <- optional[Boolean](obj, Keys.PurgeOnDelete)
      disableVerification <- optional[Boolean](obj, Keys.DisableChallengeResourceVerification)
      config <- AzureKmsDriverConfig(
        vaultUrl = vaultUrl,
        tenantId = tenantId,
        clientId = clientId,
        clientSecret = clientSecret,
        clientCertificatePath = clientCertificatePath,
        clientCertificatePassword = clientCertificatePassword,
        authorityHost = authorityHost,
        managedHsm = managedHsm,
        hsmProtectedKeys = hsmProtectedKeys.getOrElse(false),
        keyNamePrefix = keyNamePrefix.getOrElse(DefaultKeyNamePrefix),
        purgeOnDelete = purgeOnDelete.getOrElse(false),
        disableChallengeResourceVerification = disableVerification.getOrElse(false),
      ).validate.left
        .map(error => failure(obj, CannotConvert("<azure-kms driver config>", "AzureKmsDriverConfig", error)))
    } yield config
  }

  /** Writes the driver configuration.
    *
    * @param confidential
    *   If true the credentials (client secret and certificate password) are omitted.
    */
  def writer(confidential: Boolean): ConfigWriter[AzureKmsDriverConfig] =
    ConfigWriter.fromFunction[AzureKmsDriverConfig] { config =>
      def secret(value: Option[String]): Option[String] = if (confidential) None else value

      val entries: Seq[(String, Option[Any])] = Seq(
        Keys.VaultUrl -> Some(config.vaultUrl),
        Keys.TenantId -> config.tenantId,
        Keys.ClientId -> config.clientId,
        Keys.ClientSecret -> secret(config.clientSecret),
        Keys.ClientCertificatePath -> config.clientCertificatePath,
        Keys.ClientCertificatePassword -> secret(config.clientCertificatePassword),
        Keys.AuthorityHost -> config.authorityHost,
        Keys.ManagedHsm -> config.managedHsm,
        Keys.HsmProtectedKeys -> Some(config.hsmProtectedKeys),
        Keys.KeyNamePrefix -> Some(config.keyNamePrefix),
        Keys.PurgeOnDelete -> Some(config.purgeOnDelete),
        Keys.DisableChallengeResourceVerification -> Some(config.disableChallengeResourceVerification),
      )

      val values: Map[String, ConfigValue] = entries.collect { case (key, Some(value)) =>
        key -> ConfigValueFactory.fromAnyRef(value)
      }.toMap

      ConfigValueFactory.fromMap(values.asJava)
    }

  private def optional[A](obj: ConfigObjectCursor, key: String)(implicit
      reader: ConfigReader[A]
  ): ConfigReader.Result[Option[A]] = {
    val cursor = obj.atKeyOrUndefined(key)
    if (cursor.isUndefined || cursor.isNull) Right(None) else reader.from(cursor).map(Some(_))
  }

  /** Fails on unknown settings so that a typo does not silently fall back to a default. */
  private def rejectUnknownKeys(obj: ConfigObjectCursor): ConfigReader.Result[Unit] =
    obj.keys.toSeq.sorted.find(key => !Keys.All.contains(key)) match {
      case Some(unknown) => Left(failure(obj.atKeyOrUndefined(unknown), UnknownKey(unknown)))
      case None => Right(())
    }

  private def failure(
      cursor: ConfigCursor,
      reason: pureconfig.error.FailureReason,
  ): pureconfig.error.ConfigReaderFailures =
    cursor.failed[Nothing](reason).fold(identity, (n: Nothing) => n)
}
