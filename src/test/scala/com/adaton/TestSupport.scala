package com.adaton

import com.azure.core.credential.{AccessToken, TokenCredential, TokenRequestContext}
import com.azure.core.http.policy.{FixedDelayOptions, RetryOptions}
import org.slf4j.Logger
import org.slf4j.event.Level
import org.slf4j.helpers.{AbstractLogger, MessageFormatter}
import org.slf4j.Marker
import reactor.core.publisher.Mono

import java.time.{Duration, OffsetDateTime}
import java.util.concurrent.CopyOnWriteArrayList
import scala.concurrent.ExecutionContext
import scala.jdk.CollectionConverters.*

/** Wires the driver to a [[FakeKeyVault]] instead of to Azure. */
object TestSupport {

  /** A credential that hands out a token without contacting Microsoft Entra ID. */
  final class FakeCredential extends TokenCredential {
    val tokenRequests = new CopyOnWriteArrayList[TokenRequestContext]()

    override def getToken(request: TokenRequestContext): Mono[AccessToken] = {
      tokenRequests.add(request)
      Mono.just(new AccessToken("fake-access-token", OffsetDateTime.now().plusHours(1)))
    }
  }

  /** Lets the SDK report a failure right away instead of retrying it with a backoff. */
  val noRetries: RetryOptions = new RetryOptions(new FixedDelayOptions(0, Duration.ofMillis(1)))

  def config(vault: FakeKeyVault): AzureKmsDriverConfig =
    AzureKmsDriverConfig(vaultUrl = vault.vaultUrl)

  def connection(
      vault: FakeKeyVault,
      config: AzureKmsDriverConfig,
      credential: TokenCredential = new FakeCredential,
      retryOptions: RetryOptions = noRetries,
  ): KeyVaultConnection =
    new KeyVaultConnection(config, credential, vault, retryOptions)

  def driver(
      vault: FakeKeyVault,
      config: AzureKmsDriverConfig,
      logger: Logger,
      credential: TokenCredential = new FakeCredential,
  ): AzureKmsDriver =
    new AzureKmsDriver(config, connection(vault, config, credential), logger)(
      ExecutionContext.global
    )

  /** A logger that keeps what the driver logs for tests to assert on. */
  final class RecordingLogger extends AbstractLogger {
    private val recorded = new CopyOnWriteArrayList[(Level, String)]()

    def entries: Seq[(Level, String)] = recorded.asScala.toSeq
    def messages(level: Level): Seq[String] = entries.collect { case (`level`, message) => message }
    def allMessages: Seq[String] = entries.map(_._2)

    override protected def getFullyQualifiedCallerName: String = null

    override protected def handleNormalizedLoggingCall(
        level: Level,
        marker: Marker,
        messagePattern: String,
        arguments: Array[AnyRef],
        throwable: Throwable,
    ): Unit = {
      val message = MessageFormatter.basicArrayFormat(messagePattern, arguments)
      recorded.add(level -> (message + Option(throwable).fold("")(t => s" [$t]")))
      ()
    }

    override def isTraceEnabled: Boolean = true
    override def isTraceEnabled(marker: Marker): Boolean = true
    override def isDebugEnabled: Boolean = true
    override def isDebugEnabled(marker: Marker): Boolean = true
    override def isInfoEnabled: Boolean = true
    override def isInfoEnabled(marker: Marker): Boolean = true
    override def isWarnEnabled: Boolean = true
    override def isWarnEnabled(marker: Marker): Boolean = true
    override def isErrorEnabled: Boolean = true
    override def isErrorEnabled(marker: Marker): Boolean = true
  }
}
