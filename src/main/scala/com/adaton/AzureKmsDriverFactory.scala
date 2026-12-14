package com.adaton

import com.digitalasset.canton.crypto.kms.driver.api.v1.KmsDriverFactory
import org.slf4j.Logger
import pureconfig.{ConfigReader, ConfigWriter}

import scala.concurrent.ExecutionContext

/** The entry point through which Canton loads the Azure Key Vault KMS driver.
  *
  * Canton discovers the factory with Java's `ServiceLoader`, see the files below
  * `META-INF/services`, and selects it by its [[name]]:
  *
  * {{{
  * canton.participants.participant1.crypto {
  *   provider = kms
  *   kms {
  *     type = driver
  *     name = "azure-kms"
  *     config {
  *       vault-url = "https://my-vault.vault.azure.net"
  *     }
  *   }
  * }
  * }}}
  */
class AzureKmsDriverFactory extends KmsDriverFactory {

  override type Driver = AzureKmsDriver

  override type ConfigType = AzureKmsDriverConfig

  override def name: String = AzureKmsDriver.Name

  /** The version of the driver, taken from the manifest of the driver jar. */
  override def buildInfo: Option[String] =
    Option(classOf[AzureKmsDriverFactory].getPackage).flatMap(p => Option(p.getImplementationVersion))

  override def configReader: ConfigReader[AzureKmsDriverConfig] = AzureKmsDriverConfig.reader

  override def configWriter(confidential: Boolean): ConfigWriter[AzureKmsDriverConfig] =
    AzureKmsDriverConfig.writer(confidential)

  override def create(
      config: AzureKmsDriverConfig,
      loggerFactory: Class[?] => Logger,
      executionContext: ExecutionContext,
  ): AzureKmsDriver = {
    val validated =
      config.validate.fold(error => throw new IllegalArgumentException(error), identity)
    new AzureKmsDriver(
      validated,
      connect(validated),
      loggerFactory(classOf[AzureKmsDriver]),
    )(executionContext)
  }

  /** Sets up the clients for the vault. No request is made before the first driver operation. */
  protected def connect(config: AzureKmsDriverConfig): KeyVaultConnection =
    KeyVaultConnection(config)
}
