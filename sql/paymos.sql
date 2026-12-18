-- Regression test suite for the paymos PostgreSQL extension.
CREATE EXTENSION pgcrypto;
CREATE EXTENSION paymos;

-- 1. Constant-time comparison
SELECT
    paymos.constant_time_equals('abc', 'abc') AS eq_same,
    paymos.constant_time_equals('abc', 'abd') AS eq_diff,
    paymos.constant_time_equals('abc', 'abcd') AS eq_len,
    paymos.constant_time_equals('', '') AS eq_empty,
    paymos.constant_time_equals(NULL, 'abc') AS eq_null_a,
    paymos.constant_time_equals('abc', NULL) AS eq_null_b,
    paymos.constant_time_equals(NULL, NULL) AS eq_null_both;

-- 2. Canonical request signing vectors (post_signing, post_empty_body_signing, get_query_signing)
SELECT authorization_header, request_timestamp, signature_base64
FROM paymos.sign_request(
    'pk_test_key',
    'sk_test_secret',
    1700000000,
    'POST',
    '/v1/invoices',
    '',
    '{"amount":"10.00"}'
);

SELECT authorization_header, request_timestamp, signature_base64
FROM paymos.sign_request(
    'pk_test_key',
    'sk_test_secret',
    1700000000,
    'POST',
    '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
    '',
    ''
);

SELECT authorization_header, request_timestamp, signature_base64
FROM paymos.sign_request(
    'pk_test_key',
    'sk_test_secret',
    1700000000,
    'GET',
    '/v1/invoices',
    '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
    ''
);

-- Verify NULL body and empty body produce identical empty body_hash (never sha256(''))
SELECT
    paymos.canonical_request_string(1700000000, 'post', '/v1/time', '', NULL) =
    paymos.canonical_request_string(1700000000, 'POST', '/v1/time', '', '') AS null_eq_empty_body;

-- 3. Webhook signature verification (multi-v1, key rotation, replay/skew, malformed)
SELECT valid, reason, signature_timestamp, matched_key
FROM paymos.verify_webhook_signature(
    't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
    'whsec_test_secret',
    1700000000
);

-- Previous secret rotation match
SELECT valid, reason, signature_timestamp, matched_key
FROM paymos.verify_webhook_signature(
    't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
    'whsec_rotated_new_secret',
    1700000000,
    300,
    60,
    'whsec_test_secret'
);

-- Stale timestamp (> 300s) and future skew (> 60s)
SELECT valid, reason, signature_timestamp, matched_key
FROM paymos.verify_webhook_signature(
    't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
    'whsec_test_secret',
    1700000301
);

SELECT valid, reason, signature_timestamp, matched_key
FROM paymos.verify_webhook_signature(
    't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
    '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
    'whsec_test_secret',
    1699999939
);

-- Fail-closed malformed cases
SELECT valid, reason FROM paymos.verify_webhook_signature(NULL, '{}', 'whsec_test_secret', 1700000000);
SELECT valid, reason FROM paymos.verify_webhook_signature('t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', '{}', '', 1700000000);
SELECT valid, reason FROM paymos.verify_webhook_signature('t=1700000000,t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', '{}', 'whsec_test_secret', 1700000000);
SELECT valid, reason FROM paymos.verify_webhook_signature('t=1700000000,v1=8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B', '{}', 'whsec_test_secret', 1700000000);
SELECT valid, reason FROM paymos.verify_webhook_signature('t=0,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', '{}', 'whsec_test_secret', 1700000000);
SELECT valid, reason FROM paymos.verify_webhook_signature('t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', '{}', 'whsec_test_secret', 0);

-- 4. Atomic webhook deduplication
SELECT paymos.claim_webhook_event('evt_regress_1', 'invoice.paid', '{"event_id":"evt_regress_1"}') AS first_claim;
SELECT paymos.claim_webhook_event('evt_regress_1', 'invoice.paid', '{"event_id":"evt_regress_1"}') AS duplicate_claim;
SELECT event_id, event_type, length(payload_sha256) AS sha_len
FROM paymos.processed_webhook_events
WHERE event_id = 'evt_regress_1';

-- 5. Canonical validators
SELECT status, paymos.is_valid_invoice_status(status) AS valid
FROM unnest(ARRAY[
    'awaiting_client', 'awaiting_payment', 'confirming', 'underpaid_waiting',
    'paid', 'paid_over', 'underpaid', 'expired', 'cancelled',
    'pending', 'canceled', 'paid_late', NULL
]) AS status;

SELECT asset,
       paymos.is_supported_stablecoin(asset) AS is_stablecoin,
       paymos.is_supported_asset(asset) AS is_asset
FROM unnest(ARRAY['USDT', 'USDC', 'USD1', 'DAI', 'XAUT', 'BTC', 'ETH', NULL]) AS asset;

SELECT net,
       paymos.is_supported_network(net, 'deposit') AS deposit_ok,
       paymos.is_supported_network(net, 'withdrawal') AS withdrawal_ok
FROM unnest(ARRAY[
    'TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM',
    'BASE', 'TON', 'AVAX', 'SOL', 'NEAR', 'SUI', 'PLASMA', 'BTC'
]) AS net;

SELECT cur, paymos.fiat_minor_units(cur) AS minor_units
FROM unnest(ARRAY['USD', 'EUR', 'JPY', 'KRW', 'VND', 'CLP', 'BHD', 'KWD', 'USDT', 'ZZZ', NULL]) AS cur;

SELECT label, paymos.is_valid_checkout_url(url) AS valid
FROM (VALUES
    ('checkout_valid', 'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX'),
    ('pay_short_valid', 'https://pay.paymos.io/i/inv_prod_1'),
    ('insecure_http', 'http://checkout.paymos.io/invoice/inv_1'),
    ('wrong_root_host', 'https://' || 'paymos.io/pay/inv_1'),
    ('wrong_checkout_prefix', 'https://checkout.paymos.io/i/inv_1'),
    ('wrong_pay_prefix', 'https://pay.paymos.io/invoice/inv_1'),
    ('userinfo_rejected', 'https://user@checkout.paymos.io/invoice/inv_1'),
    ('bare_at_rejected', 'https://@checkout.paymos.io/invoice/inv_1'),
    ('double_encoded_nul', 'https://checkout.paymos.io/invoice/inv_1?x=%2500'),
    ('double_encoded_bad_pct', 'https://checkout.paymos.io/invoice/inv_1?x=%25zz'),
    ('quad_encoded_secret', 'https://checkout.paymos.io/invoice/inv_1?k=sk%2525255flive%2525255fleak'),
    ('extra_path_segment', 'https://checkout.paymos.io/invoice/inv_1/extra')
) AS t(label, url);

-- 6. Credential redaction
SELECT paymos.redact_secrets(
    'Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= secret=' || 'sk_' || 'live_' || 'fixture001==&next=1 wgt_pub.1~2== whsec_test_secret'
) AS redacted;

SELECT paymos.redact_secrets('HMAC-SHA256 verification failed') AS prose_untouched;

SELECT paymos.redact_secrets(
    E'V1 = 8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B {"secret":"part1\\"part2"} api_secret="dq val" secret=''sq val'''
) AS redacted_variants;

-- 7. Clean drop
DROP EXTENSION paymos;
DROP EXTENSION pgcrypto;
