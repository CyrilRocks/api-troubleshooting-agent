# Payment & Partner Gateway Rate Limiting (HTTP 429)

## Symptoms & Triggers

Upstream gateways (Stripe, Adyen, partner search APIs) return `429 Too Many Requests` with
`Retry-After` or `X-RateLimit-Remaining: 0` when burst traffic exceeds per-second token buckets.

## Standard Remediation Procedure

1. Read `Retry-After` from response headers and pause worker retries for `Retry-After * 1.15` seconds with full random jitter.
2. Switch non-critical synchronous calls (analytics, receipt sync) to the async background queue (`celery-low-priority`).
3. Enable Redis read-through caching (TTL 60s) on idempotent `GET` lookups hitting partner endpoints.

## Verification

Confirm `rate_limit_429_total` counter drops to zero over 5 minutes and retry queue lag remains under 10 seconds.
