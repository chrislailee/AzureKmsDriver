package com.adaton

import com.typesafe.config.{ConfigFactory, ConfigRenderOptions}
import org.scalatest.EitherValues
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import pureconfig.ConfigReader

class AzureKmsDriverConfigTest extends AnyWordSpec with Matchers with EitherValues {

  private def read(hocon: String): ConfigReader.Result[AzureKmsDriverConfig] =
    AzureKmsDriverConfig.reader.from(ConfigFactory.parseString(hocon).resolve().root())

  private def errors(hocon: String): String = read(hocon).left.value.prettyPrint()

  private val full = AzureKmsDriverConfig(
    vaultUrl = "https://my-vault.vault.azure.net",
    tenantId = Some("my-tenant"),
    clientId = Some("my-client"),
    clientSecret = Some("my-secret"),
    authorityHost = Some("https://login.microsoftonline.us"),
    managedHsm = Some(false),
    hsmProtectedKeys = true,
    keyNamePrefix = "participant1",
    purgeOnDelete = true,
    disableChallengeResourceVerification = true,
  )

  "The configuration reader" should {

    "read a minimal configuration with defaults" in {
      read("""vault-url = "https://my-vault.vault.azure.net"""").value shouldBe
        AzureKmsDriverConfig(vaultUrl = "https://my-vault.vault.azure.net")

      val defaults = AzureKmsDriverConfig(vaultUrl = "https://my-vault.vault.azure.net")
      defaults.keyNamePrefix shouldBe "canton"
      defaults.hsmProtectedKeys shouldBe false
      defaults.purgeOnDelete shouldBe false
      defaults.disableChallengeResourceVerification shouldBe false
      defaults.clientSecret shouldBe None
    }

    "read all settings" in {
      read(
        """
          |vault-url = "https://my-vault.vault.azure.net"
          |tenant-id = my-tenant
          |client-id = my-client
          |client-secret = my-secret
          |authority-host = "https://login.microsoftonline.us"
          |managed-hsm = false
          |hsm-protected-keys = true
          |key-name-prefix = participant1
          |purge-on-delete = true
          |disable-challenge-resource-verification = true
          |""".stripMargin
      ).value shouldBe full
    }

    "read a certificate credential" in {
      read(
        """
          |vault-url = "https://my-vault.vault.azure.net"
          |tenant-id = my-tenant
          |client-id = my-client
          |client-certificate-path = "/etc/canton/sp.pfx"
          |client-certificate-password = "pfx-password"
          |""".stripMargin
      ).value shouldBe AzureKmsDriverConfig(
        vaultUrl = "https://my-vault.vault.azure.net",
        tenantId = Some("my-tenant"),
        clientId = Some("my-client"),
        clientCertificatePath = Some("/etc/canton/sp.pfx"),
        clientCertificatePassword = Some("pfx-password"),
      )
    }

    "treat an optional substitution that is not set as absent" in {
      read(
        """
          |vault-url = "https://my-vault.vault.azure.net"
          |client-secret = ${?AZURE_KMS_DRIVER_TEST_UNSET_VARIABLE}
          |managed-hsm = null
          |""".stripMargin
      ).value shouldBe AzureKmsDriverConfig(vaultUrl = "https://my-vault.vault.azure.net")
    }

    "require the vault URL" in {
      errors("""tenant-id = my-tenant""") should include("vault-url")
    }

    "reject unknown settings instead of ignoring a typo" in {
      errors(
        """
          |vault-url = "https://my-vault.vault.azure.net"
          |purge-on-delet = true
          |""".stripMargin
      ) should include("purge-on-delet")
    }

    "reject values of the wrong type" in {
      errors(
        """
          |vault-url = "https://my-vault.vault.azure.net"
          |purge-on-delete = maybe
          |""".stripMargin
      ) should include("purge-on-delete")
      read("""vault-url = [1, 2]""").isLeft shouldBe true
      AzureKmsDriverConfig.reader.from(ConfigFactory.parseString("a = 1").getValue("a")).isLeft shouldBe true
    }

    "reject an inconsistent configuration" in {
      errors(
        """
          |vault-url = "https://my-vault.vault.azure.net"
          |client-secret = my-secret
          |""".stripMargin
      ) should include("tenant-id and client-id are required")
    }
  }

  "The configuration validation" should {

    val valid = AzureKmsDriverConfig(vaultUrl = "https://my-vault.vault.azure.net")

    "accept consistent configurations" in {
      valid.validate.value shouldBe valid
      full.validate.value shouldBe full
      valid.copy(clientId = Some("managed-identity-client-id")).validate.isRight shouldBe true
    }

    "require an https vault URL" in {
      Seq("http://my-vault.vault.azure.net", "my-vault.vault.azure.net", "https://", "", "https://a b").foreach {
        url =>
          withClue(s"vault url '$url': ") {
            valid.copy(vaultUrl = url).validate.left.value should include("vault-url")
          }
      }
    }

    "require the tenant and the client of a service principal" in {
      valid.copy(clientSecret = Some("s")).validate.left.value should include("tenant-id and client-id")
      valid.copy(clientSecret = Some("s"), tenantId = Some("t")).validate.left.value should
        include("tenant-id and client-id")
      valid.copy(clientCertificatePath = Some("/sp.pem"), clientId = Some("c")).validate.left.value should
        include("tenant-id and client-id")
    }

    "reject a client secret together with a client certificate" in {
      valid
        .copy(
          tenantId = Some("t"),
          clientId = Some("c"),
          clientSecret = Some("s"),
          clientCertificatePath = Some("/sp.pem"),
        )
        .validate
        .left
        .value should include("mutually exclusive")
    }

    "reject a certificate password without a certificate" in {
      valid.copy(clientCertificatePassword = Some("p")).validate.left.value should
        include("client-certificate-password requires client-certificate-path")
    }

    "restrict the key name prefix to what Key Vault allows in key names" in {
      Seq("", "with_underscore", "with space", "with.dot", "a" * 41).foreach { prefix =>
        withClue(s"prefix '$prefix': ") {
          valid.copy(keyNamePrefix = prefix).validate.left.value should include("key-name-prefix")
        }
      }
      valid.copy(keyNamePrefix = "Participant-1").validate.isRight shouldBe true
      valid.copy(keyNamePrefix = "a" * 40).validate.isRight shouldBe true
    }
  }

  "The kind of vault" should {

    "be detected from the vault URL" in {
      Seq(
        "https://my-vault.vault.azure.net" -> false,
        "https://my-vault.vault.usgovcloudapi.net" -> false,
        "https://my-vault.vault.azure.cn" -> false,
        "https://my-hsm.managedhsm.azure.net" -> true,
        "https://MY-HSM.ManagedHSM.azure.net/" -> true,
        "https://my-hsm.managedhsm.usgovcloudapi.net" -> true,
        "https://managedhsm.example.com" -> false,
      ).foreach { case (url, expected) =>
        withClue(s"$url: ") {
          AzureKmsDriverConfig(vaultUrl = url).isManagedHsm shouldBe expected
        }
      }
    }

    "be overridden by the managed-hsm setting" in {
      AzureKmsDriverConfig("https://hsm.example.com", managedHsm = Some(true)).isManagedHsm shouldBe true
      AzureKmsDriverConfig("https://my-hsm.managedhsm.azure.net", managedHsm = Some(false)).isManagedHsm shouldBe false
    }

    "imply HSM-protected keys for a Managed HSM" in {
      AzureKmsDriverConfig("https://my-hsm.managedhsm.azure.net").useHsmKeys shouldBe true
      AzureKmsDriverConfig("https://my-vault.vault.azure.net").useHsmKeys shouldBe false
      AzureKmsDriverConfig("https://my-vault.vault.azure.net", hsmProtectedKeys = true).useHsmKeys shouldBe true
    }
  }

  "The configuration writer" should {

    val withCertificate = AzureKmsDriverConfig(
      vaultUrl = "https://my-vault.vault.azure.net",
      tenantId = Some("my-tenant"),
      clientId = Some("my-client"),
      clientCertificatePath = Some("/etc/canton/sp.pfx"),
      clientCertificatePassword = Some("pfx-password"),
    )

    "write a configuration that reads back identically" in {
      Seq(full, withCertificate, AzureKmsDriverConfig(vaultUrl = "https://my-vault.vault.azure.net")).foreach {
        config =>
          AzureKmsDriverConfig.reader.from(AzureKmsDriverConfig.writer(confidential = false).to(config)).value shouldBe config
      }
    }

    "write the settings in kebab-case" in {
      val written = AzureKmsDriverConfig.writer(confidential = false).to(full).render(ConfigRenderOptions.concise())
      written should include(""""vault-url":"https://my-vault.vault.azure.net"""")
      written should include(""""client-secret":"my-secret"""")
      written should include(""""hsm-protected-keys":true""")
      written should include(""""key-name-prefix":"participant1"""")
    }

    "omit the credentials when writing confidentially" in {
      Seq(full, withCertificate).foreach { config =>
        val written = AzureKmsDriverConfig.writer(confidential = true).to(config)
        val rendered = written.render(ConfigRenderOptions.concise())

        rendered should not include "my-secret"
        rendered should not include "pfx-password"
        rendered should not include "client-secret"
        rendered should not include "client-certificate-password"
        // Everything else is retained.
        AzureKmsDriverConfig.reader.from(written).value shouldBe
          config.copy(clientSecret = None, clientCertificatePassword = None)
      }
    }
  }

  "The configuration" should {
    "not reveal the credentials when printed" in {
      val printed = full.copy(clientCertificatePassword = Some("pfx-password")).toString
      printed should not include "my-secret"
      printed should not include "pfx-password"
      printed should include("https://my-vault.vault.azure.net")
      printed should include("my-client")
    }
  }
}
