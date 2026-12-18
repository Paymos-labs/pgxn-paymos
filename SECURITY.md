# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in the `paymos` PostgreSQL extension (`Paymos-labs/pgxn-paymos`), please report it privately to **security@paymos.io** rather than opening a public GitHub issue.

Please include:

- A concise description of the issue and affected function(s) or table(s)
- A minimal SQL reproduction script
- Your PostgreSQL version (`SELECT version();`) and `paymos` / `pgcrypto` extension versions

## Security Guarantees

1. **Pure SQL/PLpgSQL Execution (Zero Custom C Code):** `paymos` ships no compiled C shared libraries and relies exclusively on PostgreSQL built-ins and the bundled `pgcrypto` contrib extension. All functions execute as `SECURITY INVOKER` with an explicit hardened `SET search_path = pg_catalog, pg_temp` and PostgreSQL 14+ OID-bound `BEGIN ATOMIC` wrappers for `pgcrypto` calls to prevent search-path hijacking even when `pgcrypto` lives in a custom schema or the caller sets `search_path = ''`.
2. **Non-Short-Circuiting Constant-Time Comparison:** `paymos.constant_time_equals` accumulates XOR differences across all UTF-8 bytes without early exit and returns `false` on `NULL` inputs.
3. **Fail-Closed `X-Webhook-Signature` Verification:** `paymos.verify_webhook_signature` strictly parses `t={unix},v1={64-lower-hex}[,v1=...]` headers and fails closed on `NULL`/empty secrets, `NULL`/empty headers, control characters, duplicate `t=` tokens, uppercase or malformed `v1` digests, invalid/negative/overflow timestamps, unknown header keys, stale timestamps (`now - t > max_age_seconds`), and future clock skew (`t - now > max_future_skew_seconds`), while supporting multi-`v1` headers and zero-downtime `previous_secret` rotation.
4. **Atomic Replay Deduplication & Backup Durability:** `paymos.claim_webhook_event` performs an atomic `INSERT ... ON CONFLICT (event_id) DO NOTHING RETURNING true` against `paymos.processed_webhook_events`, which is registered via `pg_extension_config_dump` so deduplication history is preserved across `pg_dump` / `pg_restore`.
5. **Strict Hosted Checkout URL Allowlist & Secret Redaction:** `paymos.is_valid_checkout_url` permits only lowercase `https://` URLs targeting `https://checkout.paymos.io/invoice/<id>` or `https://pay.paymos.io/i/<id>`, rejecting non-HTTPS schemes, foreign hosts, userinfo (`@`), explicit ports, dot-segments, malformed or control-byte percent escapes, percent-encoded path traversal (`%2e`, `%2f`, `%5c`), and raw or multi-pass percent-encoded secret prefixes. `paymos.redact_secrets` strips Paymos credentials, HMAC-SHA256 authorization headers, and webhook digests before logging.
6. **Production Webhook Discipline:** Always verify `X-Webhook-Signature` against the exact raw UTF-8 HTTP request body bytes and claim `event_id` in the same database transaction as order fulfillment. See [Paymos Webhook Verification Docs](https://paymos.io/docs/webhooks/verify).
