package com.adaton

import com.azure.identity.{ClientCertificateCredential, ClientSecretCredential, DefaultAzureCredential}
import com.digitalasset.canton.crypto.kms.driver.api
import com.digitalasset.canton.crypto.kms.driver.api.v1.{
  EncryptionAlgoSpec,
  EncryptionKeySpec,
  SigningAlgoSpec,
  SigningKeySpec,
}
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import org.slf4j.LoggerFactory

import java.util.ServiceLoader
import scala.concurrent.ExecutionContext
import scala.jdk.CollectionConverters.*

class AzureKmsDriverFactoryTest extends AnyWordSpec with Matchers {

  private val config = AzureKmsDriverConfig(vaultUrl = "https://my-vault.vault.azure.net")

  "AzureKmsDriverFactory" should {

    "be discovered by Canton through the service loader" in {
      // Canton looks up the versioned as well as the base driver factory interface.
      ServiceLoader.load(classOf[api.v1.KmsDriverFactory]).asScala.map(_.getClass).toSeq should
        contain(classOf[AzureKmsDriverFactory])
      ServiceLoader.load(classOf[api.KmsDriverFactory]).asScala.map(_.getClass).toSeq should
        contain(classOf[AzureKmsDriverFactory])
    }

    "identify the driver" in {
      val factory = new AzureKmsDriverFactory
      factory.name shouldBe "azure-kms"
      factory.version shouldBe 1
    }

    "create a driver for Azure without contacting Azure" in {
      val factory = new AzureKmsDriverFactory
      val driver = factory.create(config, clazz => LoggerFactory.getLogger(clazz), ExecutionContext.global)
      try {
        driver.supportedSigningKeySpecs shouldBe
          Set(SigningKeySpec.EcP256, SigningKeySpec.EcP384, SigningKeySpec.EcSecp256k1)
        driver.supportedSigningAlgoSpecs shouldBe Set(SigningAlgoSpec.EcDsaSha256, SigningAlgoSpec.EcDsaSha384)
        driver.supportedEncryptionKeySpecs shouldBe Set(EncryptionKeySpec.Rsa2048)
        driver.supportedEncryptionAlgoSpecs shouldBe Set(EncryptionAlgoSpec.RsaEsOaepSha256)
      } finally driver.close()
    }

    "refuse to create a driver from an invalid configuration" in {
      val factory = new AzureKmsDriverFactory
      val error = the[IllegalArgumentException] thrownBy factory.create(
        config.copy(vaultUrl = "http://my-vault.vault.azure.net"),
        clazz => LoggerFactory.getLogger(clazz),
        ExecutionContext.global,
      )
      error.getMessage should include("vault-url")
    }
  }

  "KeyVaultConnection" should {

    val httpClient = new FakeKeyVault()

    "connect to the configured vault" in {
      KeyVaultConnection(config).keyClient.getVaultUrl shouldBe "https://my-vault.vault.azure.net"
    }

    "authenticate a service principal with its client secret" in {
      KeyVaultConnection.createCredential(
        config.copy(tenantId = Some("my-tenant"), clientId = Some("my-client"), clientSecret = Some("my-secret")),
        httpClient,
      ) shouldBe a[ClientSecretCredential]
    }

    "authenticate a service principal with its certificate" in {
      Seq("/etc/canton/sp.pem", "/etc/canton/sp.pfx", "/etc/canton/SP.P12").foreach { path =>
        KeyVaultConnection.createCredential(
          config.copy(
            tenantId = Some("my-tenant"),
            clientId = Some("my-client"),
            clientCertificatePath = Some(path),
            clientCertificatePassword = Some("password").filterNot(_ => path.endsWith(".pem")),
          ),
          httpClient,
        ) shouldBe a[ClientCertificateCredential]
      }
    }

    "fall back to Azure's default credential chain" in {
      KeyVaultConnection.createCredential(config, httpClient) shouldBe a[DefaultAzureCredential]
      // With a client ID for a user-assigned managed identity or a workload identity.
      KeyVaultConnection.createCredential(
        config.copy(tenantId = Some("my-tenant"), clientId = Some("my-identity")),
        httpClient,
      ) shouldBe a[DefaultAzureCredential]
    }
  }
}
