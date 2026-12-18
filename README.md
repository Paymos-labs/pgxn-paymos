# pgxn-paymos (`paymos` PostgreSQL Extension)

Pure SQL/PLpgSQL PostgreSQL 14–17 extension (`v1.0.0`) for [Paymos](https://paymos.io) Merchant API HMAC-SHA256 request signing, constant-time `X-Webhook-Signature` verification, atomic webhook deduplication, and canonical domain validators — requiring only PostgreSQL's bundled `pgcrypto` extension (zero custom C compilation).

Paymos is a custodial crypto payment processor for merchants with unified double-entry balances per asset (kept separately in the Paymos ledger), accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (**11 withdrawal networks**; `NEAR` and `SUI` are deposit-only) with invoice pricing in **45 ISO 4217 fiat currencies**.

- **API Host (Production & Sandbox):** `https://api.paymos.io`
- **Processing Fees:** **1.0%** standard per settled incoming transfer (rounded down, configurable `0–100%` payer pass-through), reduced down to **0.3%** on request for high-volume merchants, and **0% Paymos withdrawal commission** (only the route's disclosed subsidised network fee applies). See [Paymos Pricing](https://paymos.io/pricing).

## Highlights

- **Zero C build dependencies:** Pure SQL/PLpgSQL installed via PGXS (`make install`) or PGXN (`pgxn install paymos`), with PostgreSQL 14–17 OID-bound `pgcrypto` wrappers so `pgcrypto` can live in `public`, `extensions`, or any custom schema even under an empty caller `search_path`.
- **20/20 Paymos conformance vectors pinned:** Verified in CI against PostgreSQL 15, 16, and 17 for canonical `HMAC-SHA256` request signing (including empty-body `POST` signing where `body_hash` is `""`, never `sha256("")`) and all `X-Webhook-Signature` fixtures.
- **Fail-closed webhook verification & rotation:** Strictly parses `t={unix},v1={64-lower-hex}[,v1=...]`, enforces configurable replay age (`300s`) and future skew (`60s`) windows, compares digests with non-short-circuiting UTF-8 byte XOR, and supports zero-downtime `previous_secret` rotation.
- **Transactional replay protection:** `paymos.processed_webhook_events` + atomic `paymos.claim_webhook_event(...)` registered with `pg_extension_config_dump` so deduplication history survives `pg_dump` / `pg_restore`.
- **Table `CHECK`-ready canonical validators:** Exact 9 `InvoiceStatus` values, 4 stablecoins vs gold-backed `XAUT`, 13 deposit / 11 withdrawal networks, 45 ISO 4217 fiat currencies, strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/<id>` and `https://pay.paymos.io/i/<id>`), and log secret redaction.

## Installation

### Via PGXN Client

```bash
pgxn install paymos
```

### From Source (PGXS)

```bash
git clone https://github.com/Paymos-labs/pgxn-paymos.git
cd pgxn-paymos
make install
```

### Enable in Your Database

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION paymos;
```

## Quick Start

### 1. Sign a Merchant API Request

```sql
SELECT authorization_header, request_timestamp, signature_base64
FROM paymos.sign_request(
    api_key     => 'pk_test_key',
    api_secret  => 'sk_test_secret',
    ts          => 1700000000,
    http_method => 'POST',
    path        => '/v1/invoices',
    query       => '',
    body        => '{"amount":"10.00"}'
);
-- authorization_header: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=
-- request_timestamp:    1700000000 (send as X-Request-Timestamp)
```

### 2. Verify an Incoming Webhook & Deduplicate Atomically

```sql
-- Verify X-Webhook-Signature against the exact raw UTF-8 HTTP request body
SELECT valid, reason, signature_timestamp, matched_key
FROM paymos.verify_webhook_signature(
    signature_header => :x_webhook_signature,
    raw_body         => :raw_utf8_body,
    webhook_secret   => current_setting('app.paymos_webhook_secret'),
    previous_secret  => current_setting('app.paymos_previous_webhook_secret', true)
);

-- Claim event_id inside your fulfillment transaction (returns true once, false on replays)
SELECT paymos.claim_webhook_event(
    p_event_id   => (:raw_utf8_body::jsonb ->> 'event_id'),
    p_event_type => (:raw_utf8_body::jsonb ->> 'event_type'),
    p_raw_body   => :raw_utf8_body
);
```

### 3. Enforce Paymos Invariants in Schema Constraints

```sql
CREATE TABLE paymos_invoices (
    invoice_id   text PRIMARY KEY,
    status       text NOT NULL CHECK (paymos.is_valid_invoice_status(status)),
    currency     text NOT NULL CHECK (paymos.fiat_minor_units(currency) IS NOT NULL),
    asset        text NOT NULL CHECK (paymos.is_supported_asset(asset)),
    network      text NOT NULL CHECK (paymos.is_supported_network(network, 'deposit')),
    checkout_url text NOT NULL CHECK (paymos.is_valid_checkout_url(checkout_url))
);
```

## Extension API Summary

| Object | Kind | Description |
| --- | --- | --- |
| `paymos.constant_time_equals(a, b)` | Function | Non-short-circuiting XOR over UTF-8 bytes; NULL-safe (`false`). |
| `paymos.canonical_request_string(ts, http_method, path, query, body)` | Function | Canonical `{ts}\n{METHOD}\n{path}\n{query}\n{body_hash}` with empty `body_hash` on empty/NULL body. |
| `paymos.sign_request(api_key, api_secret, ts, http_method, path, query, body)` | Table Function | Returns `authorization_header` (`HMAC-SHA256 ...`), `request_timestamp` (`X-Request-Timestamp`), `signature_base64`, `canonical_string`. |
| `paymos.verify_webhook_signature(signature_header, raw_body, webhook_secret, now_epoch, max_age_seconds, max_future_skew_seconds, previous_secret)` | Table Function | Fail-closed `X-Webhook-Signature` verifier supporting multi-`v1` headers, replay/skew bounds, and secret rotation. |
| `paymos.processed_webhook_events` | Table | Deduplication registry `(event_id, event_type, payload_sha256, received_at)` backed up by `pg_dump`. |
| `paymos.claim_webhook_event(p_event_id, p_event_type, p_raw_body)` | Function | Atomic transactional `INSERT ... ON CONFLICT DO NOTHING` event claim. |
| `paymos.is_valid_invoice_status(status)` | Function | Exact 9 canonical `InvoiceStatus` wire values. |
| `paymos.is_supported_stablecoin(asset)` | Function | Exact 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`); `XAUT` returns `false`. |
| `paymos.is_supported_asset(asset)` | Function | All 5 settlement assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`. |
| `paymos.is_supported_network(network, direction)` | Function | 13 deposit networks / 11 withdrawal networks (`NEAR` and `SUI` are deposit-only). |
| `paymos.fiat_minor_units(currency)` | Function | Minor-unit decimals (`0`, `2`, `3`) for all 45 supported ISO 4217 fiat currencies, or `NULL`. |
| `paymos.is_valid_checkout_url(url)` | Function | Strictly allows `https://checkout.paymos.io/invoice/<id>` and `https://pay.paymos.io/i/<id>`. |
| `paymos.redact_secrets(input)` | Function | Redacts Paymos API keys, secrets, `HMAC-SHA256` headers, and webhook signatures before logging. |

Full reference documentation is in [doc/paymos.md](doc/paymos.md).

## Running Tests

```bash
make install
make installcheck
psql -v ON_ERROR_STOP=1 -f tests/run_conformance.sql
```

## Links

- Home: [https://paymos.io](https://paymos.io)
- Documentation: [https://paymos.io/docs/overview](https://paymos.io/docs/overview)
- Webhook Verification: [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- Webhooks Reference: [https://paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Server SDKs: [https://paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Supported Currencies & Networks: [https://paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- Sandbox & Testing: [https://paymos.io/docs/testing](https://paymos.io/docs/testing)
- Pricing: [https://paymos.io/pricing](https://paymos.io/pricing)
- Privacy Policy: [https://paymos.io/privacy](https://paymos.io/privacy)
- Terms of Service: [https://paymos.io/terms](https://paymos.io/terms)
- Repository: [https://github.com/Paymos-labs/pgxn-paymos](https://github.com/Paymos-labs/pgxn-paymos)

## License

Copyright (c) 2026 Paymos Labs. Released under the [MIT License](LICENSE).
