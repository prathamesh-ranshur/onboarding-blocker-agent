# AcmeCloud Webhooks Integration & Delivery Guide

## Webhook Signature Verification (HMAC-SHA256)

Every outbound webhook POST from AcmeCloud includes the `X-Acme-Signature` header formatted as `t=<unix_timestamp>,v1=<hex_hmac_sha256>`.

The signed payload string is constructed by concatenating the Unix timestamp, a literal period (`.`), and the exact raw UTF-8 request body bytes: `f"{timestamp}.{raw_body}"`. The HMAC-SHA256 digest is computed using your endpoint's signing secret (`whsec_...`).

### Error: `ERR_WEBHOOK_SIG_INVALID`
Occurs when the customer's webhook receiver rejects the `X-Acme-Signature` digest or when AcmeCloud test delivery reports a 401 signature mismatch. The most common root cause is parsing and re-serializing JSON (`json.dumps(req.json())`) before computing the HMAC instead of reading the raw request body bytes, which alters key ordering or whitespace.

**Remediation:**
1. Capture the unmodified raw request body bytes before any JSON middleware parses the payload.
2. Split `X-Acme-Signature` into `t` (timestamp) and `v1` (hex signature).
3. Compute `HMAC-SHA256(signing_secret, f"{t}.{raw_body}")` and compare using constant-time comparison (`hmac.compare_digest`).
4. Verify you are using the endpoint-specific signing secret (`whsec_...`) from AcmeCloud Dashboard -> Developers -> Webhooks, not your API key.

**Verification Command:**
```bash
acme-cli webhooks verify --endpoint https://your-service.example.com/webhooks/acme --event invoice.paid
```

## Replay Protection Window

### Error: `ERR_WEBHOOK_REPLAY_WINDOW`
AcmeCloud enforces a 300-second (5-minute) replay protection tolerance on the `t` timestamp in `X-Acme-Signature`. Requests delayed beyond 300 seconds in upstream queues or receivers with drifted system clocks will fail replay validation.

**Remediation:**
1. Confirm your webhook receiver host is NTP-synced to UTC.
2. Ensure upstream reverse proxies or WAF queues do not buffer webhook POSTs beyond 300 seconds.

## Delivery Timeouts & Async Processing

### Error: `ERR_WEBHOOK_TIMEOUT_504`
AcmeCloud enforces a strict 10-second HTTP response SLA for webhook endpoints. If your receiver performs synchronous database writes, external API calls, or heavy report generation before returning HTTP `200 OK`, AcmeCloud aborts the connection after 10 seconds with `ERR_WEBHOOK_TIMEOUT_504` and schedules exponential backoff retries (1m, 5m, 30m, 2h, 6h).

**Remediation:**
1. Acknowledge the webhook immediately with HTTP `200 OK` (or `202 Accepted`) within 2 seconds after verifying the HMAC signature.
2. Enqueue the raw event payload into a background worker queue (SQS, Redis Streams, Celery, or Kafka) for asynchronous processing.
3. Implement idempotency using the `X-Acme-Event-ID` header so retried deliveries do not duplicate side effects.

**Verification Command:**
```bash
curl -o /dev/null -s -w "HTTP %{http_code} | Total: %{time_total}s\n" -X POST https://your-service.example.com/webhooks/acme
```
