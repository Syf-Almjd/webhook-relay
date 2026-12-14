package dev.saif.relay;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Collectors;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** The signature header: {@code t=<unix seconds>,v1=<hex HMAC-SHA256 of "t.body">}. */
public final class Signer {
  private Signer() {}

  public static String sign(String secret, Instant at, String body) {
    long seconds = at.getEpochSecond();
    return "t=" + seconds + ",v1=" + hmac(secret, seconds + "." + body);
  }

  /** While a secret is being rotated the message is signed with the new one and the old one. */
  static String sign(List<String> secrets, Instant at, String body) {
    long seconds = at.getEpochSecond();
    return "t=" + seconds
        + secrets.stream()
            .map(secret -> ",v1=" + hmac(secret, seconds + "." + body))
            .collect(Collectors.joining());
  }

  /** What a receiver does: check the signature, then refuse old messages to stop replays. */
  public static boolean verify(
      String secret, String header, String body, Instant now, Duration tolerance) {
    if (header == null || !header.matches("t=\\d{1,12}(,v1=[0-9a-f]{64}){1,2}")) {
      return false;
    }
    String[] parts = header.split(",");
    Instant at = Instant.ofEpochSecond(Long.parseLong(parts[0].substring(2)));
    boolean fresh = Duration.between(at, now).abs().compareTo(tolerance) <= 0;
    byte[] expected = sign(secret, at, body).split(",")[1].getBytes(StandardCharsets.UTF_8);
    boolean genuine = false;
    for (int i = 1; i < parts.length; i++) {
      genuine |= MessageDigest.isEqual(expected, parts[i].getBytes(StandardCharsets.UTF_8));
    }
    return fresh && genuine;
  }

  private static String hmac(String secret, String message) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}
