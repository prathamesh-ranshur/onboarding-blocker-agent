# Rate Limits, Quotas, and Retry Handling

Troubleshooting guide for B2B onboarding issues caused by API throttling (`429 Too Many Requests`), burst caps, daily/monthly quotas, and retry storms.

## 1. HTTP 429 Too Many Requests (Burst Limit Exceeded)

**Error signature**
- `HTTP/1.1 429 Too Many Requests`
- `{"error": "rate_limit_exceeded", "retry_after_seconds": 12}`
- Sudden spike in failed calls immediately after starting an initial customer backfill or bulk user sync.

**Root cause**
Your integration exceeded the per-second burst window or per-minute RPM limit assigned to your workspace tier, typically by dispatching unbounded parallel requests without queuing.

**Fix**
1. Read the `Retry-After` response header (seconds or HTTP date) and pause that worker before retrying.
2. Cap client concurrency (start with `max_concurrency = 4` for standard tiers) and add a token-bucket rate limiter.
3. Use exponential backoff with full jitter: `delay = min(max_delay, base * 2^attempt) * random(0.5, 1.0)`.
4. Do not retry `400`, `401`, `403`, or `404` responses—only retry `429` and transient `502`/`503`/`504`.

**Verification command**
```bash
curl -sS -D - -o /dev/null -H "Authorization: Bearer $API_TOKEN" "https://api.example.com/v1/health" | grep -iE "HTTP/|x-ratelimit|retry-after"
```

## 2. Monthly or Sandbox Quota Exhausted

**Error signature**
- `HTTP/1.1 429 Too Many Requests`
- `{"error": "quota_exceeded", "quota": "monthly_requests", "reset_at": "2027-01-01T00:00:00Z"}`
- Requests continue failing even after waiting several minutes or reducing concurrency to 1.

**Root cause**
Unlike sliding-window burst limits, hard tenant or sandbox quotas do not recover until the billing period resets or the quota tier is upgraded.

**Fix**
1. Confirm whether the traffic is hitting a sandbox key (lower default ceiling) instead of a production key.
2. Inspect the `X-RateLimit-Remaining` and `X-Quota-Reset` headers to distinguish a short burst window from a monthly cap.
3. Enable response caching for read-heavy lookup endpoints (tenant config, schema metadata) so repeated onboarding checks do not consume quota.
4. Request a temporary onboarding backfill quota bump with your expected peak RPM and duration.

**Verification command**
```bash
curl -sS -H "Authorization: Bearer $API_TOKEN" "https://api.example.com/v1/usage/quota"
```

## 3. Webhook Retry Storms and Duplicate Processing

**Error signature**
- Customer endpoint logs show dozens of identical `event_id` deliveries within minutes.
- Queue depth grows rapidly and triggers downstream `429` responses against your own API.

**Root cause**
Your webhook receiver takes longer than the 5-second acknowledgment timeout, returns a non-`2xx` status, or lacks idempotency checks, causing exponential redeliveries to pile up.

**Fix**
1. Validate the webhook signature, enqueue the raw event asynchronously, and return `200 OK` within 2 seconds.
2. Deduplicate events by storing `event_id` in Redis or a unique database column before processing.
3. Send an `Idempotency-Key` header on outbound `POST` calls triggered by webhooks so retries never create duplicate records.

**Verification command**
```bash
curl -sS -o /dev/null -w "status=%{http_code} total=%{time_total}s\n" -X POST -H "Content-Type: application/json" -d '{"event_id":"evt_test_001","type":"ping"}' "https://your-app.example.com/webhooks/ingest"
```

## 4. Pagination and Bulk Sync Efficiency

**Error signature**
- Initial sync takes hours and repeatedly hits `429` before reaching 100% of records.
- `GET /v1/users` is called repeatedly without cursor or `updated_since` parameters.

**Root cause**
Fetching small default pages (`limit=10`) or re-scanning unchanged records multiplies total API calls.

**Fix**
1. Request the maximum supported page size (`limit=100` or `limit=250`) and follow `next_cursor`.
2. Switch from full scans to incremental polling using `updated_since=<ISO-8601-timestamp>` after the initial backfill completes.
3. Prefer batch endpoints (`POST /v1/users/batch`) over one-record-per-request loops.

**Escalation criteria**
Escalate to platform engineering if `429` responses occur without `X-RateLimit-*` or `Retry-After` headers, or if usage dashboards disagree with the rejected request count.
