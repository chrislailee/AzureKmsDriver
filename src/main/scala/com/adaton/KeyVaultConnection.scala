package com.adaton

import com.azure.core.credential.TokenCredential
import com.azure.core.http.policy.{
  ExponentialBackoffOptions,
  HttpPipelinePolicy,
  RetryOptions,
}
import com.azure.core.http.{
  HttpClient,
  HttpHeaderName,
  HttpPipelineCallContext,
  HttpPipelineNextPolicy,
  HttpResponse,
}
import com.azure.core.util.ClientOptions
import com.azure.identity.{
  ClientCertificateCredentialBuilder,
  ClientSecretCredentialBuilder,
  DefaultAzureCredentialBuilder,
}
import com.azure.security.keyvault.keys.cryptography.{
  CryptographyAsyncClient,
  CryptographyClientBuilder,
}
import com.azure.security.keyvault.keys.{KeyAsyncClient, KeyClientBuilder}
import io.opentelemetry.api.trace.Span
import io.opentelemetry.context.{Context => OtelContext}
import reactor.core.publisher.Mono

import java.util.Locale
import scala.util.control.NonFatal

/** The Azure SDK clients through which the driver talks to a Key Vault or Managed HSM.
  *
  * @param config
  *   The driver configuration.
  * @param credential
  *   The credential to authenticate against Microsoft Entra ID with.
  * @param httpClient
  *   The HTTP transport. Unit tests replace it with an in-memory fake of the Key Vault service.
  * @param retryOptions
  *   How the SDK retries transient failures before it reports them to the driver.
  */
private[adaton] final class KeyVaultConnection(
    config: AzureKmsDriverConfig,
    credential: TokenCredential,
    httpClient: HttpClient,
    retryOptions: RetryOptions,
) {

  private val clientOptions =
    new ClientOptions().setApplicationId(KeyVaultConnection.ApplicationId)

  /** The client for key management operations: create, get, list and delete keys. */
  val keyClient: KeyAsyncClient = {
    val builder = new KeyClientBuilder()
      .vaultUrl(config.vaultUrl)
      .credential(credential)
      .httpClient(httpClient)
      .retryOptions(retryOptions)
      .clientOptions(clientOptions)
      .addPolicy(TraceContextPolicy)
    if (config.disableChallengeResourceVerification) builder.disableChallengeResourceVerification()
    builder.buildAsyncClient()
  }

  /** Creates the client for cryptographic operations with one specific version of a key.
    *
    * Key caching is disabled so that every operation is carried out by the service, where the
    * private key resides and where the operation is recorded in the vault's audit log.
    *
    * @param keyIdentifier
    *   The Azure key identifier, i.e. `https://<vault>/keys/<name>/<version>`.
    */
  def cryptographyClient(keyIdentifier: String): CryptographyAsyncClient = {
    val builder = new CryptographyClientBuilder()
      .keyIdentifier(keyIdentifier)
      .credential(credential)
      .httpClient(httpClient)
      .retryOptions(retryOptions)
      .clientOptions(clientOptions)
      .addPolicy(TraceContextPolicy)
      .disableKeyCaching()
    if (config.disableChallengeResourceVerification) builder.disableChallengeResourceVerification()
    builder.buildAsyncClient()
  }
}

private[adaton] object KeyVaultConnection {

  /** Reported to Azure as part of the user agent. At most 24 characters. */
  private val ApplicationId = "canton-azure-kms-driver"

  /** Connects to the vault of the given configuration with the credential it selects. */
  def apply(config: AzureKmsDriverConfig): KeyVaultConnection = {
    val httpClient = JdkHttpTransport()
    new KeyVaultConnection(
      config,
      createCredential(config, httpClient),
      httpClient,
      new RetryOptions(new ExponentialBackoffOptions()),
    )
  }

  /** Creates the credential that is selected by the configuration. No request is made until the
    * first token is needed.
    */
  def createCredential(config: AzureKmsDriverConfig, httpClient: HttpClient): TokenCredential =
    (config.clientSecret, config.clientCertificatePath) match {
      case (Some(secret), _) =>
        val builder = new ClientSecretCredentialBuilder().clientSecret(secret).httpClient(httpClient)
        config.tenantId.foreach(builder.tenantId)
        config.clientId.foreach(builder.clientId)
        config.authorityHost.foreach(builder.authorityHost)
        builder.build()

      case (None, Some(path)) =>
        val builder = new ClientCertificateCredentialBuilder().httpClient(httpClient)
        val lowerCasePath = path.toLowerCase(Locale.ROOT)
        if (lowerCasePath.endsWith(".pfx") || lowerCasePath.endsWith(".p12")) {
          builder.pfxCertificate(path)
          config.clientCertificatePassword.foreach(builder.clientCertificatePassword)
        } else builder.pemCertificate(path)
        config.tenantId.foreach(builder.tenantId)
        config.clientId.foreach(builder.clientId)
        config.authorityHost.foreach(builder.authorityHost)
        builder.build()

      case (None, None) =>
        val builder = new DefaultAzureCredentialBuilder().httpClient(httpClient)
        config.tenantId.foreach(builder.tenantId)
        config.clientId.foreach { clientId =>
          builder.managedIdentityClientId(clientId)
          builder.workloadIdentityClientId(clientId)
        }
        config.authorityHost.foreach(builder.authorityHost)
        builder.build()
    }
}

/** Propagates the trace context of a Canton request to Azure as a W3C `traceparent` header.
  *
  * The driver puts the OpenTelemetry context that Canton passes to each driver operation into the
  * context of the SDK call, from where this policy picks it up for every HTTP request.
  */
private[adaton] object TraceContextPolicy extends HttpPipelinePolicy {

  /** The key below which the Azure SDK expects the parent OpenTelemetry context of a call. */
  val ContextKey: String = "trace-context"

  private val TraceParent = HttpHeaderName.fromString("traceparent")

  override def process(
      context: HttpPipelineCallContext,
      next: HttpPipelineNextPolicy,
  ): Mono[HttpResponse] = {
    try
      context
        .getData(ContextKey)
        .ifPresent(value =>
          value match {
            case otelContext: OtelContext =>
              val span = Span.fromContext(otelContext).getSpanContext
              if (span.isValid)
                context.getHttpRequest.setHeader(
                  TraceParent,
                  s"00-${span.getTraceId}-${span.getSpanId}-${span.getTraceFlags.asHex}",
                )
            case _ => ()
          }
        )
    catch {
      // Tracing must never fail a KMS operation.
      case NonFatal(_) => ()
    }
    next.process()
  }
}
