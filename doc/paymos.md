# paymos

PostgreSQL 14–17 extension (`v1.0.0`) for [Paymos](https://paymos.io) Merchant API HMAC-SHA256 request signing, fail-closed `X-Webhook-Signature` verification, transactional webhook event deduplication, and canonical domain validators.

Built in pure SQL and PL/pgSQL with zero custom C code, requiring only the bundled PostgreSQL `pgcrypto` extension.

## Overview

Paymos is a custodial crypto payment processor for merchants, maintaining unified double-entry merchant balances per asset (kept separately in the Paymos ledger) across **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) on **13 mainnet deposit networks** (**11 withdrawal networks**; `NEAR` and `SUI` are deposit-only), with invoice pricing in **45 ISO 4217 fiat currencies** and Hosted Checkout on `https://checkout.paymos.io` and `https://pay.paymos.io`.

Both Production and Sandbox traffic share the single Merchant API host `https://api.paymos.io` (selected by `pk_live_*` / `rk_live_*` vs `pk_test_*` / `rk_test_*` keys and `/v1/sandbox/...` simulation routes).

- **Incoming processing fee:** **1.0%** standard per settled incoming transfer (rounded down, configurable `0–100%` payer pass-through), reduced down to **0.3%** on request for high-volume merchants.
- **Withdrawals:** **0% Paymos withdrawal commission** (only the route's disclosed subsidised network fee applies). See [Paymos Pricing](https://paymos.io/pricing).

## Installation

### From PGXN

```bash
pgxn install paymos
```

### From Source (PGXS)

```bash
make install
```

### Enable in PostgreSQL

`paymos` installs into a dedicated `paymos` schema (`relocatable = false`) and binds `pgcrypto`'s `digest()` and `hmac()` functions by OID at install time via PostgreSQL 14+ SQL-standard `BEGIN ATOMIC` helpers, so `pgcrypto` may live in `public`, `extensions`, or any custom schema across PostgreSQL 14–17:

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION paymos;

-- Grant least-privilege access to your application role (no DELETE/UPDATE needed):
GRANT USAGE ON SCHEMA paymos TO app_webhook_role;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA paymos TO app_webhook_role;
GRANT SELECT, INSERT ON TABLE paymos.processed_webhook_events TO app_webhook_role;
```

## Reference

### `paymos.constant_time_equals(a text, b text) -> boolean`

Compares two `text` values as UTF-8 bytes using non-short-circuiting XOR accumulation over the full maximum byte length. Returns `false` if either argument is `NULL`.

```sql
SELECT paymos.constant_time_equals(expected_hex, candidate_hex);
```

### `paymos.canonical_request_string(ts bigint, http_method text, path text, query text DEFAULT '', body text DEFAULT '') -> text`

Builds the canonical Paymos Merchant API request signing string:

```text
{ts}\n{UPPER_METHOD}\n{path}\n{query}\n{body_hash}
```

- `body_hash` is lowercase hex SHA-256 of the exact UTF-8 `body` bytes when non-empty, or the empty string `''` when `body` is `NULL` or `''` (never `sha256('')`).
- `http_method` is validated as an ASCII token and uppercased.
- `path` must start with `'/'` and contain printable ASCII without whitespace, `'?'`, `'#'`, or `'\'`.
- Non-empty `query` is validated and normalized to start with `'?'` (e.g. `?limit=50&status=paid`).

### `paymos.sign_request(api_key text, api_secret text, ts bigint, http_method text, path text, query text DEFAULT '', body text DEFAULT '')`

Returns a single row `(authorization_header text, request_timestamp text, signature_base64 text, canonical_string text)`:

- `authorization_header`: `HMAC-SHA256 {api_key}:{base64}` (with PostgreSQL base64 line breaks stripped).
- `request_timestamp`: `{ts}` for the `X-Request-Timestamp` header.
- `signature_base64`: base64-encoded HMAC-SHA256 digest.
- `canonical_string`: exact canonical string signed.

```sql
SELECT authorization_header, request_timestamp
FROM paymos.sign_request(
    api_key     => 'pk_test_key',
    api_secret  => current_setting('app.paymos_api_secret'),
    ts          => floor(extract(epoch FROM clock_timestamp()))::bigint,
    http_method => 'POST',
    path        => '/v1/invoices',
    query       => '',
    body        => '{"amount":"10.00","currency":"USD"}'
);
```

### `paymos.verify_webhook_signature(...)`

```sql
paymos.verify_webhook_signature(
    signature_header        text,
    raw_body                text,
    webhook_secret          text,
    now_epoch               bigint  DEFAULT floor(extract(epoch FROM clock_timestamp()))::bigint,
    max_age_seconds         integer DEFAULT 300,
    max_future_skew_seconds integer DEFAULT 60,
    previous_secret         text    DEFAULT NULL
)
RETURNS TABLE(
    valid               boolean,
    reason              text,
    signature_timestamp bigint,
    matched_key         text
)
```

Fail-closed verifier for the `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`, signed payload `{t}.{raw_body}`):

- Rejects `NULL`/empty secrets, `NULL`/empty headers, control characters, duplicate `t=` fields, non-positive/zero/negative/leading-zero/overflow timestamps (`t <= 0` or `now_epoch <= 0`), unknown header keys, uppercase or non-64-lower-hex `v1` tokens, stale timestamps (`now_epoch - t > max_age_seconds`), and future skew (`t - now_epoch > max_future_skew_seconds`).
- Supports multiple `v1=` tokens in a single header without short-circuiting on token index.
- Supports zero-downtime secret rotation via `previous_secret`, returning `matched_key = 'primary'` or `'previous'` on match (`NULL` when invalid).
- `reason` is `'ok'` when valid, or a machine-readable failure code (`missing_secret`, `missing_body`, `missing_signature_header`, `malformed_header`, `duplicate_timestamp`, `invalid_timestamp`, `invalid_signature_format`, `missing_timestamp`, `missing_signature`, `timestamp_too_old`, `timestamp_in_future`, `signature_mismatch`, etc.).

### `paymos.processed_webhook_events` and `paymos.claim_webhook_event(p_event_id text, p_event_type text, p_raw_body text) -> boolean`

Table schema:

```sql
CREATE TABLE paymos.processed_webhook_events (
    event_id       text PRIMARY KEY,
    event_type     text NOT NULL,
    payload_sha256 text NOT NULL,
    received_at    timestamptz NOT NULL DEFAULT now()
);
```

`paymos.processed_webhook_events` is registered with `pg_extension_config_dump` so `pg_dump` preserves processed webhook records across database backups and restores.

`paymos.claim_webhook_event` atomically executes `INSERT ... ON CONFLICT (event_id) DO NOTHING RETURNING true`, returning `true` exactly once per `event_id` and `false` on duplicate deliveries. Call it inside the same transaction as your order fulfillment logic so failed transactions roll back cleanly and allow Paymos retries to succeed:

```sql
BEGIN;

-- 1. Verify X-Webhook-Signature over the exact raw UTF-8 HTTP body
WITH check_sig AS (
    SELECT * FROM paymos.verify_webhook_signature(
        signature_header => :sig_header,
        raw_body         => :raw_body,
        webhook_secret   => current_setting('app.paymos_webhook_secret')
    )
)
SELECT CASE
    WHEN NOT valid THEN (1 / 0)::text -- replace with application error handling
    ELSE 'verified'
END FROM check_sig;

-- 2. Atomically claim event_id to prevent duplicate fulfillment
SELECT paymos.claim_webhook_event(
    p_event_id   => (:raw_body::jsonb ->> 'event_id'),
    p_event_type => (:raw_body::jsonb ->> 'event_type'),
    p_raw_body   => :raw_body
) AS should_process;

COMMIT;
```

### Canonical Validators

| Function | Return Type | Behavior |
| --- | --- | --- |
| `paymos.is_valid_invoice_status(status text)` | `boolean` | Validates the exact 9 canonical `InvoiceStatus` wire values: `awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`. |
| `paymos.is_supported_stablecoin(asset text)` | `boolean` | Validates the 4 supported stablecoins: `USDT`, `USDC`, `USD1`, `DAI` (returns `false` for gold-backed `XAUT`). |
| `paymos.is_supported_asset(asset text)` | `boolean` | Validates all 5 settlement assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`. |
| `paymos.is_supported_network(network text, direction text DEFAULT 'deposit')` | `boolean` | Validates 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only). |
| `paymos.fiat_minor_units(currency text)` | `smallint` | Returns `0` (`JPY`, `KRW`, `VND`, `CLP`), `3` (`BHD`, `KWD`), or `2` (39 remaining currencies) for all 45 supported ISO 4217 fiat invoicing currencies, or `NULL` if unsupported. |
| `paymos.is_valid_checkout_url(url text)` | `boolean` | Strictly permits `https://checkout.paymos.io/invoice/<id>` and `https://pay.paymos.io/i/<id>` (optional query/fragment), rejecting insecure schemes, foreign hosts, userinfo, ports, traversal, malformed percent-escapes, and embedded secrets. |
| `paymos.redact_secrets(input text)` | `text` | Redacts `HMAC-SHA256` headers, Paymos API/payout/webhook keys, 64-hex `v1=` signatures, and JSON / key=value secret fields for safe logging. |

These `IMMUTABLE` validators can be used directly in table `CHECK` constraints:

```sql
CREATE TABLE merchant_invoices (
    invoice_id   text PRIMARY KEY,
    status       text NOT NULL CHECK (paymos.is_valid_invoice_status(status)),
    fiat_code    text NOT NULL CHECK (paymos.fiat_minor_units(fiat_code) IS NOT NULL),
    asset        text NOT NULL CHECK (paymos.is_supported_asset(asset)),
    network      text NOT NULL CHECK (paymos.is_supported_network(network, 'deposit')),
    checkout_url text NOT NULL CHECK (paymos.is_valid_checkout_url(checkout_url))
);
```

## Testing

```bash
make install
make installcheck
psql -v ON_ERROR_STOP=1 -f tests/run_conformance.sql
```

## Links

- [Paymos Home](https://paymos.io)
- [Paymos API Documentation](https://paymos.io/docs/overview)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Webhooks Reference](https://paymos.io/docs/webhooks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Testing & Sandbox](https://paymos.io/docs/testing)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)
- [GitHub Repository](https://github.com/Paymos-labs/pgxn-paymos)

## License

Copyright (c) 2026 Paymos Labs. Released under the MIT License.
