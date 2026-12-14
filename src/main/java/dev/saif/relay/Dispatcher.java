package dev.saif.relay;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadLocalRandom;
import io.micrometer.core.instrument.MeterRegistry;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.util.Timeout;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Sends due deliveries. Delivery is at least once: receivers de-duplicate on the event id. */
@Component
class Dispatcher {
  private static final Logger log = LoggerFactory.getLogger(Dispatcher.class);
  private static final Duration LEASE = Duration.ofMinutes(2);

  private final Store store;
  private final SecretBox box;
  private final RelayProperties properties;
  private final CloseableHttpClient http;
  private final MeterRegistry metrics;

  Dispatcher(Store store, SecretBox box, NetworkPolicy network, RelayProperties properties,
      MeterRegistry metrics) {
    this.metrics = metrics;
    this.store = store;
    this.box = box;
    this.properties = properties;
    this.http = client(network);
  }

  /** Every connection this makes goes through the resolver, which refuses internal addresses. */
  static CloseableHttpClient client(DnsResolver network) {
    var connections =
        PoolingHttpClientConnectionManagerBuilder.create()
            .setMaxConnTotal(64)
            .setMaxConnPerRoute(16)
            .setDnsResolver(network)
            .setDefaultConnectionConfig(
                ConnectionConfig.custom()
                    .setConnectTimeout(Timeout.ofSeconds(3))
                    .setSocketTimeout(Timeout.ofSeconds(5))
                    .build())
            .build();
    // A redirect could point somewhere internal, so it is not followed. Retries are ours.
    return HttpClients.custom()
            .setConnectionManager(connections)
            .setDefaultRequestConfig(
                RequestConfig.custom().setResponseTimeout(Timeout.ofSeconds(5)).build())
            .disableRedirectHandling()
            .disableAutomaticRetries()
            .disableCookieManagement()
            .build();
  }

  @Scheduled(fixedDelayString = "${relay.poll}")
  public void dispatch() {
    while (true) {
      var due = store.claim(properties.workers(), LEASE);
      if (due.isEmpty()) {
        return;
      }
      // One virtual thread each, so a slow receiver does not hold up the others.
      try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
        due.forEach(delivery -> pool.submit(() -> send(delivery)));
      }
      if (due.size() < properties.workers()) {
        return;
      }
    }
  }

  private void send(Store.Delivery delivery) {
    String result;
    boolean ok = false;
    try {
      var secrets = new ArrayList<String>();
      secrets.add(open(delivery, delivery.sealedSecret()));
      if (delivery.previousSecret() != null) {
        secrets.add(open(delivery, delivery.previousSecret()));
      }
      var post = new HttpPost(delivery.url());
      post.setEntity(new StringEntity(delivery.payload(), ContentType.APPLICATION_JSON));
      post.setHeader("Webhook-Id", delivery.eventId().toString());
      post.setHeader("Webhook-Signature", Signer.sign(secrets, Instant.now(), delivery.payload()));
      int status = http.execute(post, response -> response.getCode());
      ok = status >= 200 && status < 300;
      result = "HTTP " + status;
    } catch (IOException | RuntimeException e) {
      result = e.getClass().getSimpleName();
    }
    store.recordOutcome(
        delivery.endpointId(), ok, properties.breakAfter(), properties.breakFor());
    metrics.counter("relay.deliveries", "result", ok ? "delivered" : "failed").increment();
    if (ok) {
      store.finish(delivery.id(), "delivered", result, Duration.ZERO);
    } else if (delivery.attempts() >= properties.maxAttempts()) {
      store.finish(delivery.id(), "dead", result, Duration.ZERO);
      log.warn("delivery {} is dead after {} attempts: {}", delivery.id(), delivery.attempts(),
          result);
    } else {
      store.finish(delivery.id(), "pending", result, backoff(delivery.attempts()));
    }
  }

  private String open(Store.Delivery delivery, byte[] sealed) {
    byte[] context = delivery.endpointId().toString().getBytes(StandardCharsets.UTF_8);
    return new String(box.open(sealed, context), StandardCharsets.UTF_8);
  }

  /** Doubles each time, with jitter so that failed deliveries do not all return at once. */
  private Duration backoff(int attempts) {
    long base = properties.firstRetry().toMillis() << (attempts - 1);
    return Duration.ofMillis(base + ThreadLocalRandom.current().nextLong(base / 4 + 1));
  }
}
