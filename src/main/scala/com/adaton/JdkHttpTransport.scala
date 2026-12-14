package com.adaton

import com.azure.core.http.{
  HttpClient,
  HttpClientProvider,
  HttpHeaderName,
  HttpHeaders,
  HttpRequest,
  HttpResponse,
  ProxyOptions,
}
import com.azure.core.util.{Configuration, Context, FluxUtil, HttpClientOptions}
import reactor.core.publisher.{Flux, Mono}

import java.net.http.HttpRequest.BodyPublishers
import java.net.http.HttpResponse.BodyHandlers
import java.net.http.{HttpRequest => JdkHttpRequest, HttpResponse => JdkHttpResponse}
import java.net.{Authenticator, PasswordAuthentication, Proxy, ProxySelector, SocketAddress, URI}
import java.nio.ByteBuffer
import java.nio.charset.{Charset, StandardCharsets}
import java.time.Duration
import java.util.Locale
import java.util.regex.Pattern
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** The HTTP transport of the Azure SDK clients, built on the HTTP client of the JDK.
  *
  * The driver brings its own transport for two reasons:
  *   - The SDK's default transport is Netty, which a Canton node ships in its own version. The JDK
  *     client has no dependencies and therefore cannot interfere with the node.
  *   - The SDK's adapter for the JDK client logs a warning for every single request, which would
  *     flood the log of the Canton node.
  *
  * Requests and responses of Key Vault and of Microsoft Entra ID are small JSON documents, which
  * allows this transport to simply buffer them.
  *
  * @param client
  *   The HTTP client of the JDK.
  * @param requestTimeout
  *   How long to wait for the response to a request.
  */
private[adaton] final class JdkHttpTransport(
    client: java.net.http.HttpClient,
    requestTimeout: Duration,
) extends HttpClient {

  override def send(request: HttpRequest): Mono[HttpResponse] = send(request, Context.NONE)

  override def send(request: HttpRequest, context: Context): Mono[HttpResponse] =
    Mono.defer { () =>
      val body: Mono[Array[Byte]] = Option(request.getBody) match {
        case Some(content) => FluxUtil.collectBytesInByteBufferStream(content)
        case None => Mono.just(Array.emptyByteArray)
      }
      body.flatMap { bytes =>
        Mono
          .fromCompletionStage(() =>
            client.sendAsync(toJdkRequest(request, bytes), BodyHandlers.ofByteArray())
          )
          .map[HttpResponse](response => new JdkHttpTransport.BufferedResponse(request, response))
      }
    }

  private def toJdkRequest(request: HttpRequest, body: Array[Byte]): JdkHttpRequest = {
    val builder = JdkHttpRequest
      .newBuilder(request.getUrl.toURI)
      .timeout(requestTimeout)
      .method(
        request.getHttpMethod.toString,
        if (body.isEmpty) BodyPublishers.noBody() else BodyPublishers.ofByteArray(body),
      )
    request.getHeaders.forEach { header =>
      // The JDK client sets these headers itself and rejects requests that try to set them.
      if (!JdkHttpTransport.RestrictedHeaders.contains(header.getName.toLowerCase(Locale.ROOT)))
        header.getValuesList.forEach(value => builder.header(header.getName, value): Unit)
    }
    builder.build()
  }
}

private[adaton] object JdkHttpTransport {

  private val RestrictedHeaders = Set("connection", "content-length", "expect", "host", "upgrade")

  private val ConnectTimeout = Duration.ofSeconds(10)
  private val RequestTimeout = Duration.ofSeconds(60)

  /** Creates the transport.
    *
    * A proxy is configured in the same way as for any other Azure SDK client: with the system
    * properties `https.proxyHost`, `https.proxyPort` and `http.nonProxyHosts` of the JVM, or with
    * the environment variables `HTTPS_PROXY` and `NO_PROXY` if the JVM runs with
    * `-Djava.net.useSystemProxies=true`.
    */
  def apply(): JdkHttpTransport =
    apply(Option(ProxyOptions.fromConfiguration(Configuration.getGlobalConfiguration)))

  def apply(proxy: Option[ProxyOptions]): JdkHttpTransport = {
    val builder = java.net.http.HttpClient
      .newBuilder()
      .connectTimeout(ConnectTimeout)
      .followRedirects(java.net.http.HttpClient.Redirect.NEVER)

    proxy.filter(_.getAddress != null).foreach { options =>
      builder.proxy(new EnvironmentProxySelector(options))
      for {
        username <- Option(options.getUsername)
        password <- Option(options.getPassword)
      } builder.authenticator(new ProxyAuthenticator(username, password))
    }

    new JdkHttpTransport(builder.build(), RequestTimeout)
  }

  /** Routes requests through the proxy unless the host is exempt from it. */
  private final class EnvironmentProxySelector(options: ProxyOptions) extends ProxySelector {
    private val proxies =
      java.util.List.of(new Proxy(options.getType.toProxyType, options.getAddress))
    private val direct = java.util.List.of(Proxy.NO_PROXY)

    // The Azure SDK reports the exempt hosts as a regular expression.
    private val nonProxyHosts: Option[Pattern] = Option(options.getNonProxyHosts)
      .filter(_.nonEmpty)
      .flatMap(hosts => Try(Pattern.compile(hosts, Pattern.CASE_INSENSITIVE)).toOption)

    override def select(uri: URI): java.util.List[Proxy] = {
      val exempt = for {
        pattern <- nonProxyHosts
        host <- Option(uri).flatMap(u => Option(u.getHost))
      } yield pattern.matcher(host).matches()
      if (exempt.contains(true)) direct else proxies
    }

    override def connectFailed(uri: URI, address: SocketAddress, error: java.io.IOException): Unit = ()
  }

  private final class ProxyAuthenticator(username: String, password: String) extends Authenticator {
    override def getPasswordAuthentication: PasswordAuthentication =
      if (getRequestorType == Authenticator.RequestorType.PROXY)
        new PasswordAuthentication(username, password.toCharArray)
      else null
  }

  /** A response whose body has been received completely. */
  private final class BufferedResponse(
      request: HttpRequest,
      response: JdkHttpResponse[Array[Byte]],
  ) extends HttpResponse(request) {

    private val headers: HttpHeaders = {
      val result = new HttpHeaders()
      response.headers().map().asScala.foreach { case (name, values) =>
        // HTTP/2 pseudo headers such as ":status" are not headers of the response.
        if (!name.startsWith(":")) result.set(HttpHeaderName.fromString(name), values)
      }
      result
    }

    private def body: Array[Byte] = Option(response.body()).getOrElse(Array.emptyByteArray)

    override def getStatusCode: Int = response.statusCode()

    @deprecated("required by the HttpResponse API", "azure-core")
    override def getHeaderValue(name: String): String =
      headers.getValue(HttpHeaderName.fromString(name))

    override def getHeaderValue(name: HttpHeaderName): String = headers.getValue(name)

    override def getHeaders: HttpHeaders = headers

    override def getBody: Flux[ByteBuffer] =
      Flux.defer(() => if (body.isEmpty) Flux.empty() else Flux.just(ByteBuffer.wrap(body)))

    override def getBodyAsByteArray: Mono[Array[Byte]] = Mono.fromSupplier(() => body)

    override def getBodyAsString: Mono[String] = getBodyAsString(StandardCharsets.UTF_8)

    override def getBodyAsString(charset: Charset): Mono[String] =
      Mono.fromSupplier(() => new String(body, charset))
  }
}

/** Makes [[JdkHttpTransport]] the default transport of the Azure SDK inside of the driver jar, for
  * any part of the SDK that is not handed the driver's transport explicitly. It is registered in
  * `META-INF/services/com.azure.core.http.HttpClientProvider`.
  */
final class JdkHttpTransportProvider extends HttpClientProvider {

  override def createInstance(): HttpClient = JdkHttpTransport()

  override def createInstance(clientOptions: HttpClientOptions): HttpClient = JdkHttpTransport()
}
