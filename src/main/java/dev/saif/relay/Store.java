package dev.saif.relay;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
class Store {
  record Delivery(UUID id, UUID endpointId, String url, byte[] sealedSecret, byte[] previousSecret,
      UUID eventId, String payload, int attempts) {}

  record DeliveryStatus(UUID id, UUID endpointId, String status, int attempts, String lastResult) {}

  private final JdbcClient db;

  Store(JdbcClient db) {
    this.db = db;
  }

  void addEndpoint(UUID id, String url, byte[] sealedSecret, String types) {
    db.sql("INSERT INTO endpoints (id, url, sealed_secret, types) VALUES (?, ?, ?, ?)")
        .params(id, url, sealedSecret, types)
        .update();
  }

  /** The current secret becomes the previous one, which stays valid for the overlap. */
  boolean rotateSecret(UUID id, byte[] sealedSecret, Duration overlap) {
    return db.sql(
                "UPDATE endpoints SET previous_secret = sealed_secret, sealed_secret = ?, "
                    + "previous_until = now() + make_interval(secs => ?) WHERE id = ?")
            .params(sealedSecret, overlap.toSeconds(), id)
            .update()
        == 1;
  }

  /** Counts failures in a row and pauses an endpoint that keeps failing. */
  void recordOutcome(UUID endpointId, boolean ok, int breakAfter, Duration breakFor) {
    if (ok) {
      db.sql("UPDATE endpoints SET failures = 0, paused_until = NULL WHERE id = ?")
          .param(endpointId)
          .update();
      return;
    }
    db.sql(
            "UPDATE endpoints SET failures = failures + 1, paused_until = CASE "
                + "WHEN failures + 1 >= ? THEN now() + make_interval(secs => ?) END WHERE id = ?")
        .params(breakAfter, breakFor.toSeconds(), endpointId)
        .update();
  }

  /** Puts a dead delivery back in the queue. */
  boolean retry(UUID id) {
    return db.sql(
                "UPDATE deliveries SET status = 'pending', attempts = 0, next_attempt_at = now() "
                    + "WHERE id = ? AND status = 'dead'")
            .param(id)
            .update()
        == 1;
  }

  boolean removeEndpoint(UUID id) {
    return db.sql("DELETE FROM endpoints WHERE id = ?").param(id).update() == 1;
  }

  /** Stores the event and one delivery per endpoint. A repeated key returns the first event. */
  @Transactional
  UUID publish(String idempotencyKey, String type, String payload) {
    UUID id = UUID.randomUUID();
    Optional<UUID> created =
        db.sql(
                "INSERT INTO events (id, idempotency_key, payload) VALUES (?, ?, ?) "
                    + "ON CONFLICT (idempotency_key) DO NOTHING RETURNING id")
            .params(id, idempotencyKey, payload)
            .query(UUID.class)
            .optional();
    if (created.isEmpty()) {
      return db.sql("SELECT id FROM events WHERE idempotency_key = ?")
          .param(idempotencyKey)
          .query(UUID.class)
          .single();
    }
    db.sql(
            "INSERT INTO deliveries (id, event_id, endpoint_id) "
                + "SELECT gen_random_uuid(), ?, id FROM endpoints "
                + "WHERE types = '' OR ? = ANY (string_to_array(types, ','))")
        .params(id, type)
        .update();
    return id;
  }

  /**
   * Takes due work. {@code SKIP LOCKED} lets several instances run side by side, and the lease
   * returns a delivery to the queue if the instance that took it dies.
   */
  List<Delivery> claim(int limit, Duration lease) {
    return db.sql(
            """
            WITH due AS (
                SELECT d.id FROM deliveries d JOIN endpoints e ON e.id = d.endpoint_id
                WHERE d.status IN ('pending', 'sending') AND d.next_attempt_at <= now()
                  AND (e.paused_until IS NULL OR e.paused_until <= now())
                ORDER BY d.next_attempt_at
                LIMIT ?
                FOR UPDATE OF d SKIP LOCKED
            )
            UPDATE deliveries d
            SET status = 'sending', attempts = d.attempts + 1,
                next_attempt_at = now() + make_interval(secs => ?)
            FROM due, endpoints e, events v
            WHERE d.id = due.id AND e.id = d.endpoint_id AND v.id = d.event_id
            RETURNING d.id, d.endpoint_id, e.url, e.sealed_secret,
                      CASE WHEN e.previous_until > now() THEN e.previous_secret END
                          AS previous_secret,
                      d.event_id, v.payload, d.attempts
            """)
        .params(limit, lease.toSeconds())
        .query(Delivery.class)
        .list();
  }

  void finish(UUID id, String status, String result, Duration retryIn) {
    db.sql(
            "UPDATE deliveries SET status = ?, last_result = ?, "
                + "next_attempt_at = now() + make_interval(secs => ?) WHERE id = ?")
        .params(status, result, retryIn.toMillis() / 1000.0, id)
        .update();
  }

  List<DeliveryStatus> deliveries(UUID eventId) {
    return db.sql(
            "SELECT id, endpoint_id, status, attempts, last_result FROM deliveries "
                + "WHERE event_id = ? ORDER BY id")
        .param(eventId)
        .query(DeliveryStatus.class)
        .list();
  }
}
