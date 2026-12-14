package dev.saif.relay;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@RestController
@RequestMapping("/api")
class ApiController {
  record NewEndpoint(String url, List<String> types) {}

  private final Store store;
  private final SecretBox box;
  private final NetworkPolicy network;
  private final JsonMapper json;

  ApiController(Store store, SecretBox box, NetworkPolicy network, JsonMapper json) {
    this.store = store;
    this.box = box;
    this.network = network;
    this.json = json;
  }

  /** The signing secret is in this response only; afterwards it exists only encrypted. */
  @PostMapping("/endpoints")
  ResponseEntity<Map<String, Object>> register(@RequestBody NewEndpoint body) {
    String url = body.url() == null ? "" : body.url();
    String refusal = network.refusal(url);
    if (refusal != null) {
      return ResponseEntity.badRequest().body(Map.of("error", refusal));
    }
    List<String> types = body.types() == null ? List.of() : body.types();
    if (types.stream().anyMatch(type -> type == null || !type.matches("[\\w.\\-]{1,80}"))) {
      return ResponseEntity.badRequest().body(Map.of("error", "bad event type"));
    }
    UUID id = UUID.randomUUID();
    String secret = box.newSecret();
    store.addEndpoint(id, url, seal(id, secret), String.join(",", types));
    return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("id", id, "secret", secret));
  }

  /** New secret now; the old one also signs for a day, so receivers can switch without loss. */
  @PostMapping("/endpoints/{id}/rotate")
  ResponseEntity<Map<String, Object>> rotate(@PathVariable UUID id) {
    String secret = box.newSecret();
    return store.rotateSecret(id, seal(id, secret), Duration.ofHours(24))
        ? ResponseEntity.ok(Map.of("secret", secret))
        : ResponseEntity.notFound().build();
  }

  @PostMapping("/deliveries/{id}/retry")
  ResponseEntity<Void> retry(@PathVariable UUID id) {
    return store.retry(id)
        ? ResponseEntity.accepted().build()
        : ResponseEntity.notFound().build();
  }

  private byte[] seal(UUID id, String secret) {
    return box.seal(
        secret.getBytes(StandardCharsets.UTF_8), id.toString().getBytes(StandardCharsets.UTF_8));
  }

  @DeleteMapping("/endpoints/{id}")
  ResponseEntity<Void> remove(@PathVariable UUID id) {
    return store.removeEndpoint(id)
        ? ResponseEntity.noContent().build()
        : ResponseEntity.notFound().build();
  }

  @PostMapping("/events")
  ResponseEntity<Map<String, UUID>> publish(
      @RequestHeader("Idempotency-Key") String key, @RequestBody String payload) {
    if (key.isBlank() || key.length() > 200) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
    }
    String type;
    try {
      var event = json.readTree(payload);
      if (!event.isObject()) {
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
      }
      type = event.path("type").asString("");
    } catch (JacksonException e) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
    }
    return ResponseEntity.accepted().body(Map.of("id", store.publish(key, type, payload)));
  }

  @GetMapping("/events/{id}/deliveries")
  List<Store.DeliveryStatus> deliveries(@PathVariable UUID id) {
    return store.deliveries(id);
  }
}
