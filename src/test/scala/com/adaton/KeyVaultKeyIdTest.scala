package com.adaton

import org.scalatest.EitherValues
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class KeyVaultKeyIdTest extends AnyWordSpec with Matchers with EitherValues {

  private val vault = "https://my-vault.vault.azure.net"
  private val version = "0123456789abcdef0123456789abcdef"

  private def parse(keyId: String) = KeyVaultKeyId.parse(keyId, vault)

  "KeyVaultKeyId" should {

    "parse a key name as the latest version of the key" in {
      parse("canton-signing").value shouldBe new KeyVaultKeyId("canton-signing", None)
    }

    "parse a key name with a version" in {
      parse(s"canton-signing/$version").value shouldBe
        new KeyVaultKeyId("canton-signing", Some(version))
    }

    "parse the Azure key identifier of the configured vault" in {
      parse(s"$vault/keys/canton-signing/$version").value shouldBe
        new KeyVaultKeyId("canton-signing", Some(version))
      parse(s"$vault/keys/canton-signing").value shouldBe new KeyVaultKeyId("canton-signing", None)
      parse(s"$vault:443/keys/canton-signing/").value shouldBe
        new KeyVaultKeyId("canton-signing", None)
      parse(s"HTTPS://MY-VAULT.vault.azure.net/keys/canton-signing/$version").value shouldBe
        new KeyVaultKeyId("canton-signing", Some(version))
    }

    "normalize the case, as key names are case-insensitive in Key Vault" in {
      parse("Canton-Signing/" + version.toUpperCase).value shouldBe parse(s"canton-signing/$version").value
      KeyVaultKeyId("Canton-Signing", version.toUpperCase) shouldBe parse(s"canton-signing/$version").value
    }

    "ignore surrounding whitespace" in {
      parse(s"  canton-signing/$version \n").value shouldBe parse(s"canton-signing/$version").value
    }

    "render the identifier in the form it parses" in {
      Seq("canton-signing", s"canton-signing/$version").foreach { keyId =>
        parse(keyId).value.render shouldBe keyId
        parse(parse(keyId).value.render).value shouldBe parse(keyId).value
      }
      parse(s"$vault/keys/canton-signing/$version").value.toString shouldBe s"canton-signing/$version"
    }

    "reject an Azure key identifier of another vault" in {
      parse(s"https://other-vault.vault.azure.net/keys/canton-signing/$version").left.value should
        include("does not belong to the configured vault")
    }

    "reject malformed identifiers" in {
      Seq(
        "",
        "   ",
        null,
        "a/b/c",
        "/",
        "name/",
        "/version",
        "under_score",
        "name with space",
        "name/ver-sion",
        "a" * 128,
        s"$vault/secrets/canton-signing/$version",
        s"$vault/keys",
        s"$vault/keys/canton-signing/$version/extra",
        "https://",
        "ftp://[bad",
      ).foreach { keyId =>
        withClue(s"key id '$keyId': ") {
          parse(keyId).isLeft shouldBe true
        }
      }
    }

    "accept names of the maximum length" in {
      parse("a" * 127).value.name shouldBe "a" * 127
    }
  }
}
