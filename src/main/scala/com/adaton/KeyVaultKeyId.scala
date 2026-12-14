package com.adaton

import java.net.URI
import java.util.Locale
import scala.util.Try

/** Identifies a key in the configured Key Vault.
  *
  * The driver hands out identifiers of the form `<name>/<version>` for the keys it generates. For
  * keys that were created outside of the driver, the following forms are accepted:
  *   - `<name>/<version>`: a specific version of a key (recommended)
  *   - `<name>`: the latest version of a key at the time the driver first uses it
  *   - `https://<vault>/keys/<name>[/<version>]`: the Azure key identifier, as shown in the portal
  *
  * @param name
  *   The name of the key, in lower case as Key Vault key names are case-insensitive.
  * @param version
  *   The version of the key. `None` refers to the latest version.
  */
private[adaton] final case class KeyVaultKeyId(name: String, version: Option[String]) {

  /** The identifier in the form the driver reports it to Canton. */
  def render: String = version.fold(name)(v => s"$name/$v")

  override def toString: String = render
}

private[adaton] object KeyVaultKeyId {

  private val NamePattern = java.util.regex.Pattern.compile("[0-9a-zA-Z-]{1,127}")
  private val VersionPattern = java.util.regex.Pattern.compile("[0-9a-zA-Z]{1,64}")

  def apply(name: String, version: String): KeyVaultKeyId =
    new KeyVaultKeyId(name.toLowerCase(Locale.ROOT), Some(version.toLowerCase(Locale.ROOT)))

  /** Parses a key identifier.
    *
    * @param keyId
    *   The identifier in one of the supported forms.
    * @param vaultUrl
    *   The URL of the vault the driver is configured with. An Azure key identifier must refer to
    *   that vault.
    */
  def parse(keyId: String, vaultUrl: String): Either[String, KeyVaultKeyId] = {
    val trimmed = Option(keyId).map(_.trim).getOrElse("")
    if (trimmed.isEmpty) Left("The key identifier is empty")
    else if (trimmed.contains("://")) parseUrl(trimmed, vaultUrl)
    else
      trimmed.split("/", -1).toList match {
        case name :: Nil => create(trimmed, name, None)
        case name :: version :: Nil => create(trimmed, name, Some(version))
        case _ => Left(invalid(trimmed))
      }
  }

  private def parseUrl(keyId: String, vaultUrl: String): Either[String, KeyVaultKeyId] =
    for {
      uri <- Try(new URI(keyId)).toEither.left.map(_ => invalid(keyId))
      host <- Option(uri.getHost).toRight(invalid(keyId))
      vaultHost = Try(new URI(vaultUrl).getHost).toOption.flatMap(Option(_)).getOrElse("")
      _ <- Either.cond(
        host.equalsIgnoreCase(vaultHost),
        (),
        s"The key identifier '$keyId' does not belong to the configured vault '$vaultUrl'",
      )
      segments = Option(uri.getPath).getOrElse("").split("/").toList.filter(_.nonEmpty)
      id <- segments match {
        case "keys" :: name :: Nil => create(keyId, name, None)
        case "keys" :: name :: version :: Nil => create(keyId, name, Some(version))
        case _ => Left(invalid(keyId))
      }
    } yield id

  private def create(
      keyId: String,
      name: String,
      version: Option[String],
  ): Either[String, KeyVaultKeyId] =
    if (
      NamePattern.matcher(name).matches() && version.forall(VersionPattern.matcher(_).matches())
    )
      Right(
        new KeyVaultKeyId(name.toLowerCase(Locale.ROOT), version.map(_.toLowerCase(Locale.ROOT)))
      )
    else Left(invalid(keyId))

  private def invalid(keyId: String): String =
    s"Invalid Azure Key Vault key identifier '$keyId': expected <name>, <name>/<version> or " +
      "https://<vault>/keys/<name>[/<version>]"
}
