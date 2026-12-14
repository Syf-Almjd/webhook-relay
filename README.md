# webhook-relay

Outbound webhooks done the way I wish every backend did them. Java 21, Spring Boot 4, Postgres. No broker.

The problem with sending webhooks is that your users pick a URL and your server calls it. That is a free tour of your internal network unless you're careful, so most of the thought here went into that, and then into not losing events.

```bash
export RELAY_API_KEY=$(openssl rand -hex 32)
export RELAY_MASTER_KEY=$(openssl rand -base64 32)
docker compose up -d --build --wait
```

## What you get

- SSRF protection at **connect** time, not only when the URL is saved, so DNS rebinding doesn't help an attacker
- `t=...,v1=...` HMAC signatures, secret rotation with a 24h overlap
- idempotent publish (`Idempotency-Key`)
- queue in Postgres (`FOR UPDATE SKIP LOCKED`), exponential backoff with jitter, dead letters you can replay
- failing endpoints get paused instead of hammered
- per endpoint event type filters
- virtual threads for sending, Prometheus metrics, health probes, k8s manifests in `deploy/`

```mermaid
flowchart LR
    P([your app]) --> API
    API --> DB[(Postgres)]
    D[dispatcher] <-->|claim / result| DB
    D --> N{{public addresses only}}
    N -->|signed POST| R([customer endpoint])
```

## API

Everything needs `Authorization: Bearer $RELAY_API_KEY`.

```
POST   /api/endpoints              {"url": "https://...", "types": ["order.paid"]}
POST   /api/endpoints/{id}/rotate
DELETE /api/endpoints/{id}
POST   /api/events                 any JSON object, "type" is used for filtering
GET    /api/events/{id}/deliveries
POST   /api/deliveries/{id}/retry  dead ones only
```

Receivers: verify `Webhook-Signature` (`Signer.verify` shows how) and de-duplicate on `Webhook-Id`. Delivery is at least once.

## Numbers

`scripts/load.py` on my MacBook, one instance, local sink: 2000 events published at 425/s, all delivered in 6.1s (about 330/s). A local sink answers instantly, so read it as an upper bound for this machine, not a promise.

## Tests

```bash
docker compose up -d --wait db && mvn test
```

43 tests against a real Postgres and a real HTTP receiver. [What it doesn't cover](docs/THREAT_MODEL.md).

## Not done

One API key for everything, no rate limiting, payloads are stored unencrypted, no UI. In that order, probably.

MIT. [Saif Almajd](https://github.com/Syf-Almjd)

Other things of mine: [Ravel](https://github.com/Syf-Almjd/Ravel), [fde-agent-kit](https://github.com/Syf-Almjd/fde-agent-kit), [agentic-clean-coded](https://github.com/Syf-Almjd/agentic-clean-coded).
