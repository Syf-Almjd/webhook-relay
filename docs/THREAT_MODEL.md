# Threat model

| Threat | Mitigation | What remains |
| --- | --- | --- |
| Webhook URL points at an internal system | https only; resolver refuses non-public addresses at connect time; no redirects | Public addresses that are privately routed in your network need an egress firewall |
| Forged or replayed delivery | Timestamped HMAC, constant-time check | The receiver must actually verify it |
| Stolen database | Signing secrets are encrypted; the key is not in the database | Event payloads are stored in clear |
| Stolen API key | Long key required, compared in constant time | One key with full access, rotated by restart; no rate limit |
| Oversized requests | 64 KiB limit, declared length required | Add connection limits at a proxy |
| Slow or hostile receiver | Connect and read timeouts, response body ignored | Each batch waits for its slowest receiver; failing endpoints are paused |
| Lost instance mid-delivery | Lease returns the delivery to the queue | A receiver may see it twice |

Run it behind TLS, and set `RELAY_ALLOW_PRIVATE_TARGETS` only for local development.
