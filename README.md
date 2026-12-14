# AzureKmsDriver

A [Canton KMS driver](https://docs.canton.network/global-synchronizer/reference/kms-driver-guide)
that keeps the private keys of a Canton node in **Azure Key Vault** or **Azure Managed HSM**.

The driver implements version 1 of Canton's KMS Driver API on top of the Azure SDK for Java
(`azure-security-keyvault-keys` and `azure-identity`). With it, a Canton node can

- store its signing and encryption keys in the vault and sign and decrypt there
  (*external key storage*), or
- keep its keys in its database, encrypted with a wrapper key that lives in the vault
  (*encrypted private key store*).

| | |
|---|---|
| Driver name | `azure-kms` |
| Canton version | built and tested against Canton 3.7.7 (KMS Driver API v1) |
| Runtime | Java 17 or later, Scala 2.13 (provided by Canton) |
| Signing | ECDSA with SHA-256 on P-256 and secp256k1, ECDSA with SHA-384 on P-384 |
| Asymmetric encryption | RSA-2048 with OAEP and SHA-256 |
| Symmetric encryption | AES-256-GCM in a Managed HSM, RSA-3072 envelope encryption in a Key Vault |

## Contents

1. [Build](#build)
2. [Prepare Azure](#prepare-azure)
3. [Configure Canton](#configure-canton)
4. [Run Canton with the driver](#run-canton-with-the-driver)
5. [Driver configuration reference](#driver-configuration-reference)
6. [Authentication](#authentication)
7. [Keys in the vault](#keys-in-the-vault)
8. [Operations](#operations)
9. [Limitations](#limitations)
10. [Development and tests](#development-and-tests)

## Build

Requirements: JDK 17 or later and Maven 3.9 or later.

```bash
mvn package
```

This compiles the driver, runs the tests and produces the driver jar:

```
target/AzureKmsDriver-1.0-SNAPSHOT.jar
```

The jar is self-contained. It bundles the Azure SDK and relocates the libraries that Canton ships
itself in other versions (Jackson, Reactor, MSAL4J) to `com.adaton.shaded`, so that it can be
added to the class path of a Canton node without conflicts. It does not contain Scala, SLF4J or
the KMS Driver API, which the Canton node provides.

`target/original-AzureKmsDriver-1.0-SNAPSHOT.jar` holds the driver classes only and is not meant
for deployment.

## Prepare Azure

### 1. Create a vault

Use one vault per Canton node, or at least one key name prefix per node (see `key-name-prefix`).

| Vault type | Keys are protected by | `vault-url` |
|---|---|---|
| Key Vault, Standard tier | software | `https://<vault>.vault.azure.net` |
| Key Vault, Premium tier | software, or HSM with `hsm-protected-keys = true` | `https://<vault>.vault.azure.net` |
| Managed HSM | HSM | `https://<hsm>.managedhsm.azure.net` |

Example with the Azure CLI:

```bash
az keyvault create \
  --name my-canton-vault --resource-group my-group --location westeurope \
  --sku premium --enable-rbac-authorization true --enable-purge-protection true
```

Soft-delete is always enabled on a vault. Purge protection is recommended for production: with it,
nobody can irrevocably destroy a key before the retention period has passed. It cannot be combined
with `purge-on-delete = true`.

### 2. Create an identity for the node

The node authenticates against Microsoft Entra ID as one of:

- a **managed identity** of the VM, VM scale set or container the node runs in,
- a **workload identity** if the node runs in AKS,
- a **service principal** (app registration) with a client secret or a certificate.

See [Authentication](#authentication) for how the driver picks the credential.

### 3. Grant the identity access to the keys

The driver uses the following key permissions:

| Permission | Used for | Needed |
|---|---|---|
| `list` | health check of the driver | always |
| `get` | reading public keys and key state | always |
| `create` | generating keys | unless all keys are created manually |
| `sign` | signing | external key storage |
| `decrypt` | asymmetric decryption; symmetric decryption in a Managed HSM | external key storage; Managed HSM |
| `wrapKey`, `unwrapKey` | symmetric encryption in a Key Vault | encrypted private key store |
| `encrypt` | symmetric encryption in a Managed HSM | encrypted private key store with a Managed HSM |
| `delete` | deleting keys that Canton no longer uses | always |
| `purge` | purging deleted keys | only with `purge-on-delete = true` |

With Azure role-based access control, the built-in roles that cover them are:

- Key Vault: **Key Vault Crypto Officer** on the vault.
- Managed HSM: **Managed HSM Crypto User** on the scope `/keys`, plus **Managed HSM Crypto
  Officer** if `purge-on-delete = true`.

```bash
# Key Vault
az role assignment create \
  --assignee <object-id-of-the-identity> \
  --role "Key Vault Crypto Officer" \
  --scope "$(az keyvault show --name my-canton-vault --query id --output tsv)"

# Managed HSM
az keyvault role assignment create \
  --hsm-name my-canton-hsm --assignee <object-id-of-the-identity> \
  --role "Managed HSM Crypto User" --scope /keys
```

With vault access policies instead of RBAC, grant the key permissions of the table above:

```bash
az keyvault set-policy --name my-canton-vault --object-id <object-id-of-the-identity> \
  --key-permissions get list create delete sign decrypt wrapKey unwrapKey
```

### 4. Allow network access

The node needs HTTPS access to the vault (`<vault>.vault.azure.net` or
`<hsm>.managedhsm.azure.net`) and to Microsoft Entra ID (`login.microsoftonline.com`, or the
instance metadata endpoint for managed identities). If the vault has a firewall, allow the node's
network or use a private endpoint.

## Configure Canton

A KMS is configured per node, below the node's `crypto` section. The driver is selected with
`type = driver` and `name = "azure-kms"`; everything below `config` is passed to the driver.

### External key storage

All private keys of the node are created in the vault and never leave it. Every signature and
every asymmetric decryption is a call to the vault.

```hocon
canton.participants.participant1.crypto {
  provider = kms
  kms {
    type = driver
    name = "azure-kms"
    config {
      vault-url = "https://my-canton-vault.vault.azure.net"
      # Authentication: see "Authentication". Without further settings the driver
      # uses the managed identity or workload identity of the node.
    }
  }
}
```

Apply this configuration **before the node is started for the first time**. The node then creates
its namespace, signing, sequencer authentication and encryption keys in the vault. No scheme
configuration is required: Canton derives the signing and encryption schemes from what the driver
supports.

To move an existing node to external key storage, follow Canton's guide
[Migrate to external key storage with a KMS](https://docs.canton.network/global-synchronizer/production-operations/kms-operations).

**Session signing keys.** In this mode every protocol message is signed by the vault, which adds
latency and counts against the vault's request limits. Canton can instead sign protocol messages
with short-lived in-memory keys that are certified by the key in the vault:

```hocon
canton.participants.participant1.crypto.session-signing-keys.enabled = true
```

See [Configure session keys](https://docs.canton.network/global-synchronizer/production-operations/key-management#configure-session-keys)
for the trade-off and the tuning parameters.

### Encrypted private key store

The node keeps generating and using its keys itself, but stores them encrypted in its database.
The driver creates a wrapper key in the vault, which is used when the node starts and when keys
are stored. This mode requires a node with database storage.

```hocon
canton.participants.participant1.crypto {
  kms {
    type = driver
    name = "azure-kms"
    config {
      vault-url = "https://my-canton-vault.vault.azure.net"
    }
  }
  private-key-store.encryption.type = kms
  # Optional: use an existing key of the vault instead of letting Canton create one.
  # private-key-store.encryption.wrapper-key-id = "my-wrapper-key/0123456789abcdef0123456789abcdef"
}
```

A backup of the node's database can only be restored as long as the wrapper key exists. Do not
delete it, and do not let it expire.

### Other node types

Sequencers and mediators are configured in the same way, e.g. below
`canton.sequencers.sequencer1.crypto` and `canton.mediators.mediator1.crypto`.

### Using keys that were created manually

Instead of letting Canton generate the keys, you can create them in Azure and register them with
Canton, as described in
[Run with manually-generated keys](https://docs.canton.network/global-synchronizer/production-operations/kms-operations).
The keys must be:

| Purpose | Azure key type | Permitted operations |
|---|---|---|
| Signing | `EC` or `EC-HSM` with curve `P-256`, `P-384` or `P-256K` | `sign` |
| Encryption | `RSA` or `RSA-HSM` with 2048 bits | `decrypt` |
| Wrapper key, Key Vault | `RSA` or `RSA-HSM`, 3072 bits recommended | `wrapKey`, `unwrapKey` |
| Wrapper key, Managed HSM | `oct-HSM` with 256 bits | `encrypt`, `decrypt` |

Pass the key identifier **with its version** to Canton, e.g.

```scala
participant1.keys.secret.register_kms_signing_key(
  "my-signing-key/0123456789abcdef0123456789abcdef",
  SigningKeyUsage.ProtocolOnly,
  name = "participant1-signing",
)
```

See [Key identifiers](#key-identifiers) for the accepted forms.

## Run Canton with the driver

The driver jar has to be on the class path of the Canton node. Canton finds the driver through
Java's service loader; there is nothing to install.

With the `bin/canton` launcher of a Canton release, name the jar in `EXTRA_CLASSPATH`:

```bash
EXTRA_CLASSPATH=/path/to/AzureKmsDriver-1.0-SNAPSHOT.jar \
  bin/canton daemon -c canton.conf
```

Or start the JVM directly:

```bash
java -cp "lib/canton-open-source-3.7.7.jar:/path/to/AzureKmsDriver-1.0-SNAPSHOT.jar" \
  com.digitalasset.canton.CantonCommunityApp daemon -c canton.conf
```

In a container, add the jar to the image or mount it, and set `EXTRA_CLASSPATH` (or adjust the
class path of the entry point) accordingly. Credentials are best provided by a managed identity or
workload identity; otherwise pass them as environment variables or mounted files, see
[Authentication](#authentication).

### Check that it works

The node's log shows that the driver was loaded and that it reaches the vault:

```
INFO  c.d.c.d.v.DriverLoader$ - Loaded driver azure-kms (API v1) build 1.0-SNAPSHOT
INFO  c.d.c.c.k.d.v.DriverKms - 'driver-kms' is now in state Ok(). Previous state was Not Initialized.
INFO  c.a.AzureKmsDriver - Generated key canton-participant1-signing-8bff…/d162… of type EC in https://my-canton-vault.vault.azure.net
```

In the Canton console, list the keys with their identifiers in the vault and run a ping once the
node is connected to a synchronizer:

```scala
participant1.keys.secret.list()            // kmsKeyId = <key name>/<key version>
participant1.health.ping(participant1)
```

## Driver configuration reference

All settings go below `crypto.kms.config`. Unknown settings are rejected when the node starts.

| Setting | Default | Description |
|---|---|---|
| `vault-url` | *required* | URL of the Key Vault or Managed HSM. Must be `https`. |
| `tenant-id` | | Microsoft Entra tenant ID. Required for a service principal; otherwise pins the tenant. |
| `client-id` | | Client ID of the service principal, or of the user-assigned managed identity or workload identity. |
| `client-secret` | | Client secret of the service principal. Not combinable with `client-certificate-path`. |
| `client-certificate-path` | | Certificate of the service principal with its private key: PEM, or PKCS#12 if the file name ends in `.pfx` or `.p12`. |
| `client-certificate-password` | | Password of the PKCS#12 file. |
| `authority-host` | Azure public cloud | Microsoft Entra authority of a sovereign cloud, e.g. `https://login.microsoftonline.us`. |
| `managed-hsm` | detected from `vault-url` | Whether the vault is a Managed HSM. Only needed for non-standard domains. |
| `hsm-protected-keys` | `false` | Create HSM-protected keys (`EC-HSM`, `RSA-HSM`). Requires a Premium vault. Always the case for a Managed HSM. |
| `key-name-prefix` | `canton` | Prefix of the names of the keys that the driver creates. 1 to 40 letters, digits and dashes. |
| `purge-on-delete` | `false` | Purge a key after deleting it, instead of leaving it recoverable for the vault's retention period. |
| `disable-challenge-resource-verification` | `false` | Do not verify that the vault's authentication challenge matches the vault's domain. Only for emulators and non-standard domains. |

`client-secret` and `client-certificate-password` are confidential: Canton omits them when it
logs or prints its configuration. Keep them out of the configuration file with HOCON's
environment variable substitution:

```hocon
config {
  vault-url = "https://my-canton-vault.vault.azure.net"
  tenant-id = ${AZURE_TENANT_ID}
  client-id = ${AZURE_CLIENT_ID}
  client-secret = ${AZURE_CLIENT_SECRET}
}
```

## Authentication

The driver selects the credential from its configuration:

1. **`client-secret` is set**: service principal with a client secret. Requires `tenant-id` and
   `client-id`.
2. **`client-certificate-path` is set**: service principal with a certificate. Requires
   `tenant-id` and `client-id`.
3. **Neither is set**: Azure's `DefaultAzureCredential`, which tries in this order, among others:
   - the environment variables `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` or
     `AZURE_CLIENT_CERTIFICATE_PATH`,
   - workload identity (AKS),
   - managed identity,
   - the login of the Azure CLI (`az login`), which is convenient for development.

   With a user-assigned managed identity or a workload identity, set `client-id` to select it.

Examples:

```hocon
# System-assigned managed identity, workload identity or environment variables
config {
  vault-url = "https://my-canton-vault.vault.azure.net"
}

# User-assigned managed identity
config {
  vault-url = "https://my-canton-vault.vault.azure.net"
  client-id = "11111111-2222-3333-4444-555555555555"
}

# Service principal with a certificate
config {
  vault-url = "https://my-canton-vault.vault.azure.net"
  tenant-id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
  client-id = "11111111-2222-3333-4444-555555555555"
  client-certificate-path = "/secrets/canton-kms.pem"
}

# Azure Government
config {
  vault-url = "https://my-canton-vault.vault.usgovcloudapi.net"
  authority-host = "https://login.microsoftonline.us"
}
```

Protecting and rotating the credential is the responsibility of the node operator. A credential
is only requested when the driver first talks to the vault; a wrong credential shows up as a
failed health state of the KMS, see [Health](#health).

## Keys in the vault

### Key names

The driver names the keys it generates `<prefix>-<name>-<random>`, where `<name>` is the name
Canton gives the key (which includes the node's name) and `<random>` is 32 hexadecimal digits,
for example `canton-participant1-signing-8bffa1321868476e94862d53feae64df`.

Every key carries the tags `created-by = canton-azure-kms-driver`, `canton-key-purpose`
(`signing`, `encryption` or `symmetric`) and `canton-key-name`.

### Key identifiers

Canton refers to a key by an identifier that the driver defines. The driver reports the keys it
generates as `<name>/<version>`. For keys created outside of the driver it accepts:

| Form | Refers to |
|---|---|
| `<name>/<version>` | a specific version of a key (recommended) |
| `https://<vault>/keys/<name>/<version>` | the same, as shown in the Azure portal |
| `<name>` or `https://<vault>/keys/<name>` | the latest version of the key at the time the driver first uses it |

Always prefer an identifier with a version. Canton distributes the public key of a key to the
other nodes of the network; if an identifier without a version silently moved to a new key
version, the node's signatures would no longer match the public key the network knows.

### Rotating keys

For the same reason, **do not rotate a node's keys in Azure**, neither manually nor with a
rotation policy. Rotate them through Canton, which creates a new key in the vault and announces
it to the network:

```scala
participant1.keys.secret.rotate_node_keys()
```

### Symmetric keys

Canton asks the KMS for a symmetric key to wrap the encrypted private key store.

- A **Managed HSM** has symmetric keys: the driver creates an AES-256 key (`oct-HSM`) and
  encrypts and decrypts with AES-256-GCM inside the HSM.
- A **Key Vault** has none: the driver creates an RSA-3072 key instead and uses envelope
  encryption. Data is encrypted in the node with a one-time AES-256-GCM key, which the vault wraps
  with RSA-OAEP-256. Decryption always requires the vault.

### Deleting keys

When Canton deletes a key, the driver deletes it in the vault. Because of soft-delete, the key
stays recoverable for the vault's retention period (`az keyvault key recover`). With
`purge-on-delete = true` the driver purges the key right away, which requires the `purge`
permission and a vault without purge protection. If purging fails, the driver logs a warning and
the key remains soft-deleted.

## Operations

### Health

Canton checks the driver's health periodically and reports it as component `driver-kms` of the
node's health status. The driver lists the keys of the vault for this:

| State | Meaning |
|---|---|
| `Ok` | The vault is reachable and the identity is authorized. |
| `Degraded` | The vault is throttling requests (HTTP 429). |
| `Failed` | The vault is not reachable, the credential is wrong, or the identity is not authorized (HTTP 401 or 403). |

### Errors and retries

The Azure SDK retries transient failures a few times by itself. What still fails is reported to
Canton, marked as retryable for timeouts, network failures and the HTTP status codes 408, 429,
500, 502, 503 and 504, upon which Canton retries the operation. Everything else, such as a missing
permission or a deleted key, fails the operation right away.

### Logging

The driver logs to the node's log under `com.adaton`, and the Azure SDK under `com.azure`. Token
acquisition is logged at `INFO`. To see the individual steps of the driver, set the level of
`com.adaton` to `DEBUG` in Canton's logging configuration.

The W3C trace context of a Canton request is sent to Azure as `traceparent` header, so that the
calls can be correlated with Canton's traces in the vault's diagnostic logs.

### Proxy

Requests go through an HTTP proxy if the JVM is configured with the system properties
`https.proxyHost`, `https.proxyPort` and, for exemptions, `http.nonProxyHosts`; or with the
environment variables `HTTPS_PROXY` and `NO_PROXY` if the JVM runs with
`-Djava.net.useSystemProxies=true`.

### Throughput and limits

Azure Key Vault limits the number of key operations per vault and region. A node in external key
storage mode signs every protocol message with the vault unless session signing keys are enabled.
Enable them for nodes with a relevant load, and watch for the `Degraded` health state.

### Troubleshooting

| Symptom | Likely cause |
|---|---|
| The node fails to start because it finds no KMS driver named `azure-kms` | The driver jar is not on the class path. |
| The node fails to start with a configuration error below `crypto.kms.config` | A setting is misspelled, missing or inconsistent; the message names it. |
| `driver-kms` is `Failed`: `Not authorized to access Azure Key Vault (HTTP 401 or 403)` | The identity lacks the `list` permission, or the vault's firewall blocks the node. |
| `driver-kms` is `Failed`: `Azure Key Vault is not reachable`, with a credential error | No credential is available: check the managed identity, the environment variables or the service principal settings. |
| `driver-kms` is `Failed`: `Azure Key Vault is not reachable` or `did not respond within 15 seconds` | DNS, firewall, proxy or TLS trust between the node and the vault. |
| Operations fail with status 403 | The identity lacks a key permission, see [Prepare Azure](#prepare-azure). |
| Operations fail with status 404 | The key or key version does not exist in this vault, or has been deleted. |
| Signature verification fails on other nodes after a change in Azure | The key was rotated in Azure, see [Rotating keys](#rotating-keys). |

## Limitations

- **Schemes.** Azure Key Vault supports neither Ed25519 nor ML-DSA signing keys, and no ECIES
  decryption. A node with this driver therefore signs with ECDSA and decrypts with RSA-OAEP, as
  with Canton's built-in AWS and GCP KMS support. The synchronizer the node connects to must
  permit these schemes.
- **Verification.** The driver has been tested against an in-memory fake of the Key Vault REST
  API, with Canton's conformance test suite for KMS drivers, and end to end with Canton 3.7.7
  against the [Lowkey Vault](https://github.com/nagyesta/lowkey-vault) emulator. It has not been
  run against the Azure service itself. Try it in a test environment before relying on it.
- **One vault per driver.** All keys of a node live in the vault of `vault-url`.

## Development and tests

```
src/main/scala/com/adaton
  AzureKmsDriverFactory.scala   entry point that Canton loads; creates the driver from its configuration
  AzureKmsDriverConfig.scala    driver configuration, its validation, reader and writer
  AzureKmsDriver.scala          the KMS operations
  KeyVaultConnection.scala      Azure SDK clients, credential selection, trace propagation
  JdkHttpTransport.scala        HTTP transport of the Azure SDK, on the HTTP client of the JDK
  KeyVaultKeyId.scala           key identifiers
  KeyEncoding.scala             DER encoding of public keys and signatures
  SymmetricCiphertext.scala     format of symmetric ciphertexts
src/test/scala/com/adaton
  FakeKeyVault.scala            in-memory fake of the Key Vault REST API
  *ConformanceTest.scala        Canton's KMS driver conformance suite, run against the fake
  *Test.scala                   unit tests
```

`mvn test` runs all tests. They need no Azure subscription: the tests plug `FakeKeyVault` into the
Azure SDK as its HTTP transport, so the driver and the real SDK are exercised up to the wire,
including the authentication challenge, error responses and key state. The conformance suites are
Canton's own `KmsDriverTest` and `KmsDriverFactoryTest` from `kms-driver-testing`, for a Standard
vault, a Premium vault, a Managed HSM and for predefined keys.

### Trying the driver without Azure

The [Lowkey Vault](https://github.com/nagyesta/lowkey-vault) emulator is enough to run a Canton
node with the driver locally:

```bash
docker run -d --name lowkey-vault -p 8443:8443 -p 8080:8080 nagyesta/lowkey-vault:7.4.38-ubi10-minimal
```

```hocon
config {
  vault-url = "https://localhost:8443"
  # The emulator does not issue its authentication challenge for *.vault.azure.net
  disable-challenge-resource-verification = true
}
```

Start Canton with the emulator's token endpoint standing in for a managed identity, and with a
trust store that contains the emulator's self-signed certificate:

```bash
# Fetch the certificate of the emulator into a trust store
openssl s_client -connect localhost:8443 </dev/null 2>/dev/null | openssl x509 > emulator.pem
keytool -importcert -noprompt -alias lowkey-vault -file emulator.pem \
  -keystore truststore.p12 -storetype PKCS12 -storepass changeit

EXTRA_CLASSPATH=target/AzureKmsDriver-1.0-SNAPSHOT.jar \
IDENTITY_ENDPOINT=http://localhost:8080/metadata/identity/oauth2/token \
IDENTITY_HEADER=header \
JAVA_OPTS="-Djavax.net.ssl.trustStore=truststore.p12 -Djavax.net.ssl.trustStorePassword=changeit -Djavax.net.ssl.trustStoreType=PKCS12" \
  bin/canton -c canton.conf
```

The trust store above replaces the JVM's default one, which is fine for the emulator but not for
a node that also talks to the real Azure service.
