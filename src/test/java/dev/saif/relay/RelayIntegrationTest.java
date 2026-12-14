package dev.saif.relay;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The whole service against a real Postgres and a real HTTP receiver. */
@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
      "relay.api-key=test-key-test-key-test-key-test-key",
      "relay.master-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "relay.allow-private-targets=true",
      "relay.max-attempts=3",
      "relay.first-retry=1ms",
      "relay.poll=1h",
      "relay.workers=4",
      "relay.break-after=10",
      "relay.break-for=1m"
    })
class RelayIntegrationTest {
  private static final String KEY = "test-key-test-key-test-key-test-key";

  record Received(String id, String signature, String body) {}

  @LocalServerPort int port;
  @Autowired Dispatcher dispatcher;
  @Autowired JsonMapper json;
  @Autowired JdbcClient db;

  private final HttpClient client = HttpClient.newHttpClient();
  private final List<Received> received = new CopyOnWriteArrayList<>();
  private final AtomicInteger status = new AtomicInteger(200);
  private HttpServer receiver;

  @BeforeEach
  void start() throws Exception {
    db.sql("TRUNCATE deliveries, events, endpoints").update();
    receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    receiver.createContext("/", exchange -> {
      received.add(new Received(
          exchange.getRequestHeaders().getFirst("Webhook-Id"),
          exchange.getRequestHeaders().getFirst("Webhook-Signature"),
          new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
      exchange.getResponseHeaders().add("Location", "http://127.0.0.1:1/");
      exchange.sendResponseHeaders(status.get(), -1);
      exchange.close();
    });
    receiver.start();
  }

  @AfterEach
  void stop() {
    receiver.stop(0);
  }

  private HttpResponse<String> post(String path, String body, String... headers) throws Exception {
    var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(body));
    if (headers.length > 0) {
      request.headers(headers);
    }
    return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private String register() throws Exception {
    var response = post("/api/endpoints",
        "{\"url\":\"http://127.0.0.1:" + receiver.getAddress().getPort() + "/hook\"}",
        "Authorization", "Bearer " + KEY);
    assertThat(response.statusCode()).isEqualTo(201);
    return json.readTree(response.body()).get("secret").asString();
  }

  private UUID publish(String key, String body) throws Exception {
    var response = post("/api/events", body,
        "Authorization", "Bearer " + KEY, "Idempotency-Key", key);
    assertThat(response.statusCode()).isEqualTo(202);
    return UUID.fromString(json.readTree(response.body()).get("id").asString());
  }

  private JsonNode delivery(UUID event) throws Exception {
    var request = HttpRequest
        .newBuilder(URI.create("http://127.0.0.1:" + port + "/api/events/" + event + "/deliveries"))
        .header("Authorization", "Bearer " + KEY)
        .build();
    return json.readTree(client.send(request, HttpResponse.BodyHandlers.ofString()).body()).get(0);
  }

  @Test
  void requestsWithoutTheKeyAreRefused() throws Exception {
    assertThat(post("/api/events", "{}").statusCode()).isEqualTo(401);
    assertThat(post("/api/events", "{}", "Authorization", "Bearer wrong").statusCode())
        .isEqualTo(401);
  }

  @Test
  void oversizedAndMalformedBodiesAreRefused() throws Exception {
    String[] headers = {"Authorization", "Bearer " + KEY, "Idempotency-Key", "x"};
    assertThat(post("/api/events", "{\"a\":\"" + "x".repeat(70_000) + "\"}", headers).statusCode())
        .isEqualTo(413);
    assertThat(post("/api/events", "not json", headers).statusCode()).isEqualTo(400);
  }

  @Test
  void deliversASignedEventOnceForARepeatedKey() throws Exception {
    String secret = register();
    UUID first = publish("order-1", "{\"type\":\"order.paid\"}");
    assertThat(publish("order-1", "{\"type\":\"order.paid\"}")).isEqualTo(first);
    dispatcher.dispatch();

    assertThat(received).hasSize(1);
    Received message = received.getFirst();
    assertThat(message.id()).isEqualTo(first.toString());
    assertThat(Signer.verify(secret, message.signature(), message.body(), Instant.now(),
        Duration.ofMinutes(5))).isTrue();
    assertThat(delivery(first).get("status").asString()).isEqualTo("delivered");
    byte[] stored = db.sql("SELECT sealed_secret FROM endpoints").query(byte[].class).single();
    assertThat(new String(stored, StandardCharsets.ISO_8859_1)).doesNotContain(secret);
  }

  @Test
  void retriesThenGivesUpAndDoesNotFollowRedirects() throws Exception {
    register();
    status.set(302);
    UUID event = publish("order-2", "{}");
    for (int i = 0; i < 3; i++) {
      dispatcher.dispatch();
      Thread.sleep(20);
    }
    assertThat(received).hasSize(3);
    assertThat(delivery(event).get("status").asString()).isEqualTo("dead");
    assertThat(delivery(event).get("lastResult").asString()).isEqualTo("HTTP 302");
  }

  private HttpResponse<String> get(String path, String... headers) throws Exception {
    var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
    if (headers.length > 0) {
      request.headers(headers);
    }
    return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private String registerWith(String extra) throws Exception {
    var response = post("/api/endpoints",
        "{\"url\":\"http://127.0.0.1:" + receiver.getAddress().getPort() + "/hook\"" + extra + "}",
        "Authorization", "Bearer " + KEY);
    assertThat(response.statusCode()).isEqualTo(201);
    return response.body();
  }

  @Test
  void endpointsOnlyGetTheTypesTheyAskedFor() throws Exception {
    registerWith(",\"types\":[\"order.paid\"]");
    publish("a", "{\"type\":\"user.created\"}");
    publish("b", "{\"type\":\"order.paid\"}");
    dispatcher.dispatch();
    assertThat(received).extracting(Received::body).containsExactly("{\"type\":\"order.paid\"}");
  }

  @Test
  void bothSecretsVerifyAfterARotation() throws Exception {
    JsonNode endpoint = json.readTree(registerWith(""));
    var rotated = post("/api/endpoints/" + endpoint.get("id").asString() + "/rotate", "",
        "Authorization", "Bearer " + KEY);
    assertThat(rotated.statusCode()).isEqualTo(200);
    publish("c", "{}");
    dispatcher.dispatch();
    String signature = received.getFirst().signature();
    for (String secret : List.of(endpoint.get("secret").asString(),
        json.readTree(rotated.body()).get("secret").asString())) {
      assertThat(Signer.verify(secret, signature, "{}", Instant.now(), Duration.ofMinutes(5)))
          .isTrue();
    }
  }

  @Test
  void aDeadDeliveryCanBeSentAgain() throws Exception {
    register();
    status.set(500);
    UUID event = publish("d", "{}");
    for (int i = 0; i < 3; i++) {
      dispatcher.dispatch();
      Thread.sleep(20);
    }
    String id = delivery(event).get("id").asString();
    status.set(200);
    var retry = post("/api/deliveries/" + id + "/retry", "", "Authorization", "Bearer " + KEY);
    assertThat(retry.statusCode()).isEqualTo(202);
    dispatcher.dispatch();
    assertThat(delivery(event).get("status").asString()).isEqualTo("delivered");
  }

  @Test
  void aFailingEndpointIsPaused() throws Exception {
    register();
    db.sql("UPDATE endpoints SET failures = 9").update();
    status.set(500);
    publish("e", "{}");
    dispatcher.dispatch();
    publish("f", "{}");
    dispatcher.dispatch();
    assertThat(received).hasSize(1);
  }

  @Test
  void healthIsOpenButMetricsNeedTheKey() throws Exception {
    assertThat(get("/actuator/health").statusCode()).isEqualTo(200);
    assertThat(get("/actuator/prometheus").statusCode()).isEqualTo(401);
    assertThat(get("/actuator/prometheus", "Authorization", "Bearer " + KEY).body())
        .contains("jvm_");
  }
}
