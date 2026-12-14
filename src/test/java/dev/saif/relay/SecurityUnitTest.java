package dev.saif.relay;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.hc.client5.http.classic.methods.HttpPost;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SecurityUnitTest {
  private static final RelayProperties STRICT =
      new RelayProperties("k".repeat(32), Base64.getEncoder().encodeToString(new byte[32]), false,
          3, Duration.ofSeconds(1), Duration.ofSeconds(1), 4, 5, Duration.ofMinutes(1));

  @ParameterizedTest
  @ValueSource(strings = {
      "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
      "100.64.0.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fd00::1",
      "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2001:db8::1"})
  void internalAndSpecialAddressesAreNotPublic(String address) throws Exception {
    assertThat(NetworkPolicy.isPublic(InetAddress.getByName(address))).isFalse();
  }

  @ParameterizedTest
  @ValueSource(strings = {"93.184.215.14", "8.8.8.8", "2606:4700:4700::1111"})
  void publicAddressesArePublic(String address) throws Exception {
    assertThat(NetworkPolicy.isPublic(InetAddress.getByName(address))).isTrue();
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "http://8.8.8.8/hook", "https://127.0.0.1/hook", "https://localhost/hook",
      "https://169.254.169.254/latest/meta-data", "https://2130706433/",
      "https://user:pass@8.8.8.8/", "file:///etc/passwd", "not a url"})
  void unsafeUrlsCannotBeRegistered(String url) {
    assertThat(new NetworkPolicy(STRICT).refusal(url)).isNotNull();
  }

  @Test
  void signaturesRejectTamperingWrongSecretsAndReplays() {
    Instant now = Instant.parse("2026-01-01T00:00:00Z");
    Duration tolerance = Duration.ofMinutes(5);
    String header = Signer.sign("secret", now, "{\"a\":1}");
    assertThat(Signer.verify("secret", header, "{\"a\":1}", now, tolerance)).isTrue();
    assertThat(Signer.verify("secret", header, "{\"a\":2}", now, tolerance)).isFalse();
    assertThat(Signer.verify("other", header, "{\"a\":1}", now, tolerance)).isFalse();
    assertThat(Signer.verify("secret", header, "{\"a\":1}", now.plusSeconds(301), tolerance))
        .isFalse();
    assertThat(Signer.verify("secret", "garbage", "{}", now, tolerance)).isFalse();
  }

  @Test
  void sealedSecretsOpenOnlyForTheirOwnRowAndUnmodified() {
    SecretBox box = new SecretBox(STRICT);
    byte[] plain = "whsec_x".getBytes(StandardCharsets.UTF_8);
    byte[] row = "row-1".getBytes(StandardCharsets.UTF_8);
    byte[] sealed = box.seal(plain, row);
    assertThat(box.open(sealed, row)).isEqualTo(plain);
    assertThat(box.seal(plain, row)).isNotEqualTo(sealed);
    assertThatThrownBy(() -> box.open(sealed, "row-2".getBytes(StandardCharsets.UTF_8)))
        .isInstanceOf(IllegalStateException.class);
    sealed[sealed.length - 1] ^= 1;
    assertThatThrownBy(() -> box.open(sealed, row)).isInstanceOf(IllegalStateException.class);
  }

  /** Checked at connect time too, so a name that changes after registration gains nothing. */
  @ParameterizedTest
  @ValueSource(strings = {"127.0.0.1", "localhost", "[::1]"})
  void theHttpClientRefusesToConnectInside(String host) throws Exception {
    var hits = new AtomicInteger();
    HttpServer inside = HttpServer.create(new InetSocketAddress(0), 0);
    inside.createContext("/", exchange -> {
      hits.incrementAndGet();
      exchange.sendResponseHeaders(204, -1);
      exchange.close();
    });
    inside.start();
    try (var client = Dispatcher.client(new NetworkPolicy(STRICT))) {
      var post = new HttpPost("http://" + host + ":" + inside.getAddress().getPort() + "/");
      assertThatThrownBy(() -> client.execute(post, response -> response.getCode()))
          .isInstanceOf(UnknownHostException.class);
      assertThat(hits).hasValue(0);
    } finally {
      inside.stop(0);
    }
  }

  @Test
  void weakKeysStopStartup() {
    assertThatThrownBy(() -> new RelayProperties("short", STRICT.masterKey(), false, 1,
        Duration.ZERO, Duration.ZERO, 1, 1, Duration.ZERO)).isInstanceOf(IllegalStateException.class);
  }
}
