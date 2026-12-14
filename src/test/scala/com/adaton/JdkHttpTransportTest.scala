package com.adaton

import com.azure.core.http.{HttpHeaderName, HttpMethod, HttpRequest, ProxyOptions}
import com.azure.core.util.BinaryData
import com.sun.net.httpserver.{HttpExchange, HttpServer}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference
import scala.jdk.CollectionConverters.*

/** Tests the driver's HTTP transport against an HTTP server on the loopback interface. */
class JdkHttpTransportTest extends AnyWordSpec with Matchers with BeforeAndAfterAll {

  private final case class Received(
      method: String,
      path: String,
      headers: Map[String, String],
      body: String,
  )

  private val lastRequest = new AtomicReference[Received]()

  private val server: HttpServer = {
    val httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0)
    httpServer.createContext(
      "/",
      (exchange: HttpExchange) => {
        lastRequest.set(
          Received(
            exchange.getRequestMethod,
            exchange.getRequestURI.toString,
            exchange.getRequestHeaders.asScala.map { case (name, values) =>
              name.toLowerCase -> values.asScala.mkString(",")
            }.toMap,
            new String(exchange.getRequestBody.readAllBytes(), UTF_8),
          )
        )
        exchange.getRequestURI.getPath match {
          case "/empty" =>
            exchange.sendResponseHeaders(204, -1)
          case "/slow" =>
            Thread.sleep(2000)
            exchange.sendResponseHeaders(204, -1)
          case "/redirect" =>
            exchange.getResponseHeaders.add("Location", "/empty")
            exchange.sendResponseHeaders(302, -1)
          case _ =>
            val response = """{"value":"käse"}""".getBytes(UTF_8)
            exchange.getResponseHeaders.add("Content-Type", "application/json")
            exchange.getResponseHeaders.add("x-ms-request-id", "request-1")
            exchange.sendResponseHeaders(429, response.length.toLong)
            exchange.getResponseBody.write(response)
        }
        exchange.close()
      },
    )
    httpServer.start()
    httpServer
  }

  private val baseUrl = s"http://127.0.0.1:${server.getAddress.getPort}"

  // No proxy, regardless of the environment the tests run in.
  private val transport = JdkHttpTransport(None)

  override protected def afterAll(): Unit = {
    server.stop(0)
    super.afterAll()
  }

  "JdkHttpTransport" should {

    "send the method, headers and body of a request" in {
      val body = """{"alg":"ES256","value":"AQID"}"""
      val request = new HttpRequest(HttpMethod.POST, s"$baseUrl/keys/key-1/sign?api-version=7.6")
        .setHeader(HttpHeaderName.CONTENT_TYPE, "application/json")
        .setHeader(HttpHeaderName.AUTHORIZATION, "Bearer token")
        .setHeader(HttpHeaderName.fromString("traceparent"), "00-abc-def-01")
        .setBody(BinaryData.fromString(body))
      // The Azure SDK sets the length of the body, which the JDK client insists on setting itself.
      request.setHeader(HttpHeaderName.CONTENT_LENGTH, body.length.toString)

      transport.send(request).block().getStatusCode shouldBe 429

      val received = lastRequest.get()
      received.method shouldBe "POST"
      received.path shouldBe "/keys/key-1/sign?api-version=7.6"
      received.body shouldBe body
      received.headers("content-type") shouldBe "application/json"
      received.headers("authorization") shouldBe "Bearer token"
      received.headers("traceparent") shouldBe "00-abc-def-01"
      received.headers("content-length") shouldBe body.length.toString
    }

    "ignore the headers that the JDK client does not allow to be set" in {
      val request = new HttpRequest(HttpMethod.GET, s"$baseUrl/keys")
        .setHeader(HttpHeaderName.HOST, "elsewhere.example")
        .setHeader(HttpHeaderName.CONNECTION, "close")
        .setHeader(HttpHeaderName.EXPECT, "100-continue")
        .setHeader(HttpHeaderName.fromString("Upgrade"), "h2c")
        .setHeader(HttpHeaderName.CONTENT_LENGTH, "0")

      transport.send(request).block().getStatusCode shouldBe 429

      val received = lastRequest.get()
      received.method shouldBe "GET"
      received.body shouldBe empty
      received.headers("host") should startWith("127.0.0.1")
    }

    "return the status, headers and body of a response" in {
      val response = transport.send(new HttpRequest(HttpMethod.GET, s"$baseUrl/keys/key-1")).block()

      response.getStatusCode shouldBe 429
      response.getHeaderValue(HttpHeaderName.CONTENT_TYPE) shouldBe "application/json"
      response.getHeaders.getValue(HttpHeaderName.fromString("X-MS-Request-Id")) shouldBe "request-1"
      response.getBodyAsString.block() shouldBe """{"value":"käse"}"""
      new String(response.getBodyAsByteArray.block(), UTF_8) shouldBe """{"value":"käse"}"""
      response.getBodyAsBinaryData.toString shouldBe """{"value":"käse"}"""
      response.getRequest.getUrl.toString shouldBe s"$baseUrl/keys/key-1"
    }

    "return a response without a body" in {
      val response = transport.send(new HttpRequest(HttpMethod.DELETE, s"$baseUrl/empty")).block()

      response.getStatusCode shouldBe 204
      response.getBodyAsByteArray.block() shouldBe empty
      response.getBodyAsString.block() shouldBe empty
      Option(response.getBody.blockFirst()) shouldBe None
    }

    "not follow redirects, which could leak the access token to another host" in {
      val response = transport.send(new HttpRequest(HttpMethod.GET, s"$baseUrl/redirect")).block()

      response.getStatusCode shouldBe 302
      response.getHeaderValue(HttpHeaderName.LOCATION) shouldBe "/empty"
    }

    "fail with an I/O error if the service cannot be reached" in {
      val unused = new java.net.ServerSocket(0)
      val port = unused.getLocalPort
      unused.close()

      val error = the[RuntimeException] thrownBy
        transport.send(new HttpRequest(HttpMethod.GET, s"http://127.0.0.1:$port/keys")).block()

      AzureKmsDriver.isRetryable(error) shouldBe true
    }

    "fail with a timeout if the service does not respond in time" in {
      val impatient =
        new JdkHttpTransport(java.net.http.HttpClient.newHttpClient(), Duration.ofMillis(200))

      val error = the[RuntimeException] thrownBy
        impatient.send(new HttpRequest(HttpMethod.GET, s"$baseUrl/slow")).block()

      AzureKmsDriver.isRetryable(error) shouldBe true
    }

    "send requests through the configured proxy" in {
      // The test server plays the proxy: a plain HTTP request to a proxy carries the absolute URL.
      val proxy = new ProxyOptions(ProxyOptions.Type.HTTP, server.getAddress)
      val proxied = JdkHttpTransport(Some(proxy))

      proxied
        .send(new HttpRequest(HttpMethod.GET, "http://vault.example.invalid/keys"))
        .block()
        .getStatusCode shouldBe 429

      lastRequest.get().path shouldBe "http://vault.example.invalid/keys"
      lastRequest.get().headers("host") shouldBe "vault.example.invalid"
    }

    "bypass the proxy for the hosts that are exempt from it" in {
      val unused = new java.net.ServerSocket(0)
      val deadProxy = new InetSocketAddress("127.0.0.1", unused.getLocalPort)
      unused.close()
      val proxy = new ProxyOptions(ProxyOptions.Type.HTTP, deadProxy)
        .setNonProxyHosts("(127\\.0\\.0\\.1)|(.*?\\.internal\\.example)")
      val proxied = JdkHttpTransport(Some(proxy))

      proxied.send(new HttpRequest(HttpMethod.GET, s"$baseUrl/empty")).block().getStatusCode shouldBe 204
      lastRequest.get().path shouldBe "/empty"

      a[RuntimeException] should be thrownBy
        proxied.send(new HttpRequest(HttpMethod.GET, "http://vault.example.invalid/keys")).block()
    }
  }

  "JdkHttpTransportProvider" should {

    "be the default HTTP client of the Azure SDK" in {
      com.azure.core.http.HttpClient.createDefault() shouldBe a[JdkHttpTransport]
    }
  }
}
