package dev.saif.relay;

import java.time.Duration;
import java.util.Base64;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** Settings. Startup fails on a missing or weak key, so the service never runs open. */
@ConfigurationProperties("relay")
public record RelayProperties(
    String apiKey,
    String masterKey,
    boolean allowPrivateTargets,
    int maxAttempts,
    Duration firstRetry,
    Duration poll,
    int workers,
    int breakAfter,
    Duration breakFor) {

  public RelayProperties {
    if (apiKey == null || apiKey.length() < 32) {
      throw new IllegalStateException("RELAY_API_KEY must be at least 32 characters");
    }
    if (masterKey == null || Base64.getDecoder().decode(masterKey).length != 32) {
      throw new IllegalStateException("RELAY_MASTER_KEY must be 32 bytes, base64 encoded");
    }
  }
}
