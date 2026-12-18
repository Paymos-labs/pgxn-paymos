-- ============================================================================
-- Paymos PostgreSQL Extension — Full 20/20 Conformance & Security Test Suite
--
-- Self-contained SQL verification script pinning all 20 cryptographic vectors
-- from plugins/sdk-conformance/contract.json plus edge, security, schema
-- isolation, deduplication, and canonical catalog assertions.
--
-- Usage:
--   psql -v ON_ERROR_STOP=1 -f tests/run_conformance.sql
-- ============================================================================

\set ON_ERROR_STOP on

-- ----------------------------------------------------------------------------
-- Phase 1: Verify OID-bound pgcrypto resolution with pgcrypto in custom schema
--          AND empty caller search_path (across PostgreSQL 14-17)!
-- ----------------------------------------------------------------------------
DROP EXTENSION IF EXISTS paymos;
DROP EXTENSION IF EXISTS pgcrypto;
DROP SCHEMA IF EXISTS crypto_isolated CASCADE;

CREATE SCHEMA crypto_isolated;
CREATE EXTENSION pgcrypto SCHEMA crypto_isolated;
CREATE EXTENSION paymos;

-- Empty search_path proves all internal pgcrypto and pg_catalog calls are safe
SET search_path = '';

DO $$
DECLARE
    v_auth text;
    v_ts text;
    v_sig text;
    v_canon text;
    v_valid boolean;
    v_reason text;
    v_sig_ts bigint;
    v_matched text;
BEGIN
    SELECT authorization_header, request_timestamp, signature_base64, canonical_string
    INTO v_auth, v_ts, v_sig, v_canon
    FROM paymos.sign_request(
        'pk_test_key',
        'sk_test_secret',
        1700000000,
        'POST',
        '/v1/invoices',
        '',
        '{"amount":"10.00"}'
    );

    IF v_sig <> 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=' THEN
        RAISE EXCEPTION 'Custom-schema pgcrypto sign_request mismatch: got %', v_sig;
    END IF;

    SELECT valid, reason, signature_timestamp, matched_key
    INTO v_valid, v_reason, v_sig_ts, v_matched
    FROM paymos.verify_webhook_signature(
        't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
        'whsec_test_secret',
        1700000000
    );

    IF NOT v_valid OR v_reason <> 'ok' OR v_sig_ts <> 1700000000 OR v_matched <> 'primary' THEN
        RAISE EXCEPTION 'Custom-schema pgcrypto verify_webhook_signature failed: %, %, %, %',
            v_valid, v_reason, v_sig_ts, v_matched;
    END IF;

    IF NOT paymos.claim_webhook_event('evt_custom_schema_1', 'invoice.paid', '{"ok":true}') THEN
        RAISE EXCEPTION 'Custom-schema pgcrypto claim_webhook_event failed';
    END IF;
END;
$$;

-- Least-privilege non-superuser role with pgcrypto in custom schema & empty search_path
BEGIN;
CREATE ROLE paymos_least_priv_test NOLOGIN NOSUPERUSER;
GRANT USAGE ON SCHEMA paymos TO paymos_least_priv_test;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA paymos TO paymos_least_priv_test;
GRANT SELECT, INSERT ON TABLE paymos.processed_webhook_events TO paymos_least_priv_test;

SET LOCAL ROLE paymos_least_priv_test;
SET LOCAL search_path = '';

DO $$
DECLARE
    v_sig text;
    v_valid boolean;
    v_denied boolean := false;
BEGIN
    SELECT signature_base64 INTO v_sig
    FROM paymos.sign_request('pk_test_key', 'sk_test_secret', 1700000000, 'POST', '/v1/invoices', '', '{"amount":"10.00"}');
    IF v_sig <> 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=' THEN
        RAISE EXCEPTION 'Least-privilege sign_request failed: %', v_sig;
    END IF;

    SELECT valid INTO v_valid
    FROM paymos.verify_webhook_signature(
        't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
        'whsec_test_secret',
        1700000000
    );
    IF NOT v_valid THEN
        RAISE EXCEPTION 'Least-privilege verify_webhook_signature failed';
    END IF;

    IF NOT paymos.claim_webhook_event('evt_least_priv_1', 'invoice.paid', '{"ok":true}') THEN
        RAISE EXCEPTION 'Least-privilege claim_webhook_event failed';
    END IF;

    -- DELETE must remain denied for least-privilege webhook role
    BEGIN
        DELETE FROM paymos.processed_webhook_events WHERE event_id = 'evt_least_priv_1';
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := true;
    END;
    IF NOT v_denied THEN
        RAISE EXCEPTION 'Least-privilege role was unexpectedly permitted to DELETE processed_webhook_events';
    END IF;
END;
$$;
ROLLBACK;

-- Reset and reinstall pgcrypto in public schema for full conformance suite
SET search_path = public;
DROP EXTENSION paymos;
DROP EXTENSION pgcrypto;
DROP SCHEMA crypto_isolated;

CREATE EXTENSION pgcrypto SCHEMA public;
CREATE EXTENSION paymos;

-- ----------------------------------------------------------------------------
-- Phase 2: All 20/20 Conformance Vectors (3 request signing + 17 webhooks)
-- ----------------------------------------------------------------------------
DO $$
DECLARE
    v_auth text;
    v_ts text;
    v_sig text;
    v_canon text;
    v_valid boolean;
    v_reason text;
    v_sig_ts bigint;
    v_matched text;
    v_rec record;
    v_count integer := 0;
BEGIN
    -- Vector 1/20: post_signing
    SELECT authorization_header, request_timestamp, signature_base64, canonical_string
    INTO v_auth, v_ts, v_sig, v_canon
    FROM paymos.sign_request(
        'pk_test_key',
        'sk_test_secret',
        1700000000,
        'POST',
        '/v1/invoices',
        '',
        '{"amount":"10.00"}'
    );
    IF v_sig <> 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak='
       OR v_auth <> 'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak='
       OR v_ts <> '1700000000'
       OR v_canon <> E'1700000000\nPOST\n/v1/invoices\n\ne9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53' THEN
        RAISE EXCEPTION 'Vector 1 (post_signing) mismatch: auth=%, sig=%, canon=%', v_auth, v_sig, v_canon;
    END IF;

    -- Vector 2/20: post_empty_body_signing (body_hash MUST be '', NEVER sha256(''))
    SELECT authorization_header, request_timestamp, signature_base64, canonical_string
    INTO v_auth, v_ts, v_sig, v_canon
    FROM paymos.sign_request(
        'pk_test_key',
        'sk_test_secret',
        1700000000,
        'POST',
        '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
        '',
        ''
    );
    IF v_sig <> '3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8='
       OR v_auth <> 'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8='
       OR v_canon <> E'1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n' THEN
        RAISE EXCEPTION 'Vector 2 (post_empty_body_signing) mismatch: auth=%, sig=%', v_auth, v_sig;
    END IF;

    -- Vector 3/20: get_query_signing
    SELECT authorization_header, request_timestamp, signature_base64, canonical_string
    INTO v_auth, v_ts, v_sig, v_canon
    FROM paymos.sign_request(
        'pk_test_key',
        'sk_test_secret',
        1700000000,
        'GET',
        '/v1/invoices',
        '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
        ''
    );
    IF v_sig <> 'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0='
       OR v_auth <> 'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0='
       OR v_canon <> E'1700000000\nGET\n/v1/invoices\n?limit=50&project_id=prj%2Fa&status=paid&status=paid_over\n' THEN
        RAISE EXCEPTION 'Vector 3 (get_query_signing) mismatch: auth=%, sig=%', v_auth, v_sig;
    END IF;

    -- Vector 4/20: webhook (multi-v1 header with non-matching first token + matching second token)
    SELECT valid, reason, signature_timestamp, matched_key
    INTO v_valid, v_reason, v_sig_ts, v_matched
    FROM paymos.verify_webhook_signature(
        't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
        'whsec_test_secret',
        1700000000,
        300
    );
    IF NOT v_valid OR v_reason <> 'ok' OR v_sig_ts <> 1700000000 OR v_matched <> 'primary' THEN
        RAISE EXCEPTION 'Vector 4 (webhook) failed: valid=%, reason=%, ts=%, key=%', v_valid, v_reason, v_sig_ts, v_matched;
    END IF;

    -- Vectors 5..20/20: All 16 TON webhook conformance vectors (raw, friendly, v1, v2)
    FOR v_rec IN
        SELECT * FROM (VALUES
            (
                'invoice_raw',
                't=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c',
                '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}'
            ),
            (
                'withdrawal_raw',
                't=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26',
                '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'
            ),
            (
                'refund_raw',
                't=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649',
                '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}'
            ),
            (
                'channel_deposit_raw',
                't=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b',
                '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'
            ),
            (
                'invoice_friendly',
                't=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3',
                '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}'
            ),
            (
                'withdrawal_friendly',
                't=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e',
                '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'
            ),
            (
                'refund_friendly',
                't=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b',
                '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}'
            ),
            (
                'channel_deposit_friendly',
                't=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3',
                '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'
            ),
            (
                'invoice_v1',
                't=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196',
                '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}'
            ),
            (
                'withdrawal_v1',
                't=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63',
                '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'
            ),
            (
                'refund_v1',
                't=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba',
                '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'
            ),
            (
                'channel_deposit_v1',
                't=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557',
                '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'
            ),
            (
                'invoice_v2',
                't=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea',
                '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}'
            ),
            (
                'withdrawal_v2',
                't=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5',
                '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'
            ),
            (
                'refund_v2',
                't=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276',
                '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'
            ),
            (
                'channel_deposit_v2',
                't=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f',
                '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'
            )
        ) AS t(name, header, raw_body)
    LOOP
        SELECT valid, reason, signature_timestamp, matched_key
        INTO v_valid, v_reason, v_sig_ts, v_matched
        FROM paymos.verify_webhook_signature(
            v_rec.header,
            v_rec.raw_body,
            'whsec_sdk_fixture',
            1700000000
        );

        IF NOT v_valid OR v_reason <> 'ok' OR v_sig_ts <> 1700000000 OR v_matched <> 'primary' THEN
            RAISE EXCEPTION 'TON webhook vector % failed: valid=%, reason=%, ts=%, key=%',
                v_rec.name, v_valid, v_reason, v_sig_ts, v_matched;
        END IF;

        -- Mutated body MUST fail verification
        SELECT valid, reason
        INTO v_valid, v_reason
        FROM paymos.verify_webhook_signature(
            v_rec.header,
            v_rec.raw_body || ' ',
            'whsec_sdk_fixture',
            1700000000
        );
        IF v_valid OR v_reason <> 'signature_mismatch' THEN
            RAISE EXCEPTION 'Mutated TON vector % unexpectedly passed or wrong reason: %, %',
                v_rec.name, v_valid, v_reason;
        END IF;

        v_count := v_count + 1;
    END LOOP;

    IF v_count <> 16 THEN
        RAISE EXCEPTION 'Expected 16 TON webhook vectors, ran %', v_count;
    END IF;
END;
$$;

-- ----------------------------------------------------------------------------
-- Phase 3: Negative & Edge Cases for Signing, Webhook Verification & Constant-Time
-- ----------------------------------------------------------------------------
DO $$
DECLARE
    v_valid boolean;
    v_reason text;
    v_sig_ts bigint;
    v_matched text;
    v_body constant text := '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    v_sig_ok constant text := '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
    v_hdr_ok constant text := 't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
    v_caught boolean;
BEGIN
    -- Constant-time equals UTF-8 and NULL edge cases
    IF NOT paymos.constant_time_equals('café', 'café') THEN
        RAISE EXCEPTION 'UTF-8 equal failed';
    END IF;
    IF paymos.constant_time_equals('café', 'cafe') THEN
        RAISE EXCEPTION 'UTF-8 unequal matched';
    END IF;
    IF paymos.constant_time_equals(NULL, '') OR paymos.constant_time_equals('', NULL) THEN
        RAISE EXCEPTION 'NULL constant_time_equals must be false';
    END IF;

    -- Query normalization (without leading '?') matches query with leading '?'
    IF paymos.canonical_request_string(1700000000, 'get', '/v1/invoices', 'limit=50&project_id=prj%2Fa&status=paid&status=paid_over', NULL) <>
       paymos.canonical_request_string(1700000000, 'GET', '/v1/invoices', '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over', '') THEN
        RAISE EXCEPTION 'Query normalization mismatch';
    END IF;

    -- Invalid sign_request / canonical_request_string inputs raise 22023
    FOR v_matched IN SELECT unnest(ARRAY[
        'bad_method', 'bad_path', 'bad_path_backslash', 'bad_query',
        'bad_key', 'wgt_key_lower', 'wgt_key_upper', 'bad_secret', 'neg_ts', 'zero_ts'
    ]) LOOP
        v_caught := false;
        BEGIN
            IF v_matched = 'bad_method' THEN
                PERFORM * FROM paymos.sign_request('pk_test_key', 'sk_test_secret', 1700000000, 'GET POST', '/v1/time');
            ELSIF v_matched = 'bad_path' THEN
                PERFORM * FROM paymos.sign_request('pk_test_key', 'sk_test_secret', 1700000000, 'GET', '/v1/time?x=1');
            ELSIF v_matched = 'bad_path_backslash' THEN
                PERFORM * FROM paymos.sign_request('pk_test_key', 'sk_test_secret', 1700000000, 'GET', E'/v1/ti\\me');
            ELSIF v_matched = 'bad_query' THEN
                PERFORM * FROM paymos.sign_request('pk_test_key', 'sk_test_secret', 1700000000, 'GET', '/v1/time', '?');
            ELSIF v_matched = 'bad_key' THEN
                PERFORM * FROM paymos.sign_request('pk_test:bad', 'sk_test_secret', 1700000000, 'GET', '/v1/time');
            ELSIF v_matched = 'wgt_key_lower' THEN
                PERFORM * FROM paymos.sign_request('wgt_pub_12345', 'sk_test_secret', 1700000000, 'GET', '/v1/time');
            ELSIF v_matched = 'wgt_key_upper' THEN
                PERFORM * FROM paymos.sign_request('WGT_PUB_12345', 'sk_test_secret', 1700000000, 'GET', '/v1/time');
            ELSIF v_matched = 'bad_secret' THEN
                PERFORM * FROM paymos.sign_request('pk_test_key', '   ', 1700000000, 'GET', '/v1/time');
            ELSIF v_matched = 'neg_ts' THEN
                PERFORM * FROM paymos.sign_request('pk_test_key', 'sk_test_secret', -1, 'GET', '/v1/time');
            ELSIF v_matched = 'zero_ts' THEN
                PERFORM * FROM paymos.sign_request('pk_test_key', 'sk_test_secret', 0, 'GET', '/v1/time');
            END IF;
        EXCEPTION WHEN invalid_parameter_value THEN
            v_caught := true;
        END;
        IF NOT v_caught THEN
            RAISE EXCEPTION 'Expected invalid_parameter_value for %', v_matched;
        END IF;
    END LOOP;

    -- Exact replay and future-skew boundary inclusivity (300s old OK, 301s fails; 60s future OK, 61s fails)
    SELECT valid, reason INTO v_valid, v_reason
    FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1700000300, 300, 60);
    IF NOT v_valid THEN RAISE EXCEPTION 'Boundary max_age_seconds=300 must pass'; END IF;

    SELECT valid, reason INTO v_valid, v_reason
    FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1700000301, 300, 60);
    IF v_valid OR v_reason <> 'timestamp_too_old' THEN RAISE EXCEPTION '301s old must fail timestamp_too_old, got %', v_reason; END IF;

    SELECT valid, reason INTO v_valid, v_reason
    FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1699999940, 300, 60);
    IF NOT v_valid THEN RAISE EXCEPTION 'Boundary max_future_skew_seconds=60 must pass'; END IF;

    SELECT valid, reason INTO v_valid, v_reason
    FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1699999939, 300, 60);
    IF v_valid OR v_reason <> 'timestamp_in_future' THEN RAISE EXCEPTION '61s future must fail timestamp_in_future, got %', v_reason; END IF;

    -- Previous secret rotation
    SELECT valid, reason, matched_key INTO v_valid, v_reason, v_matched
    FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_new_secret', 1700000000, 300, 60, 'whsec_test_secret');
    IF NOT v_valid OR v_matched <> 'previous' THEN
        RAISE EXCEPTION 'Expected previous key match, got valid=%, matched=%', v_valid, v_matched;
    END IF;

    -- Fail-closed malformed header checks
    -- 1. NULL secret
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, NULL, 1700000000);
    IF v_valid OR v_reason <> 'missing_secret' THEN RAISE EXCEPTION 'NULL secret check failed: %', v_reason; END IF;

    -- 2. NULL body
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, NULL, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'missing_body' THEN RAISE EXCEPTION 'NULL body check failed: %', v_reason; END IF;

    -- 3. Duplicate t=
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000,t=1700000000,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'duplicate_timestamp' THEN RAISE EXCEPTION 'Duplicate t= check failed: %', v_reason; END IF;

    -- 4. Negative timestamp
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=-1,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_timestamp' THEN RAISE EXCEPTION 'Negative t= check failed: %', v_reason; END IF;

    -- 5. Leading-zero timestamp
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=01700000000,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_timestamp' THEN RAISE EXCEPTION 'Leading-zero t= check failed: %', v_reason; END IF;

    -- 6. Overflow int64 timestamp
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=9999999999999999999,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_timestamp' THEN RAISE EXCEPTION 'Overflow t= check failed: %', v_reason; END IF;

    -- 7. Uppercase hex v1
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000,v1=' || upper(v_sig_ok), v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_signature_format' THEN RAISE EXCEPTION 'Uppercase hex v1 check failed: %', v_reason; END IF;

    -- 8. Non-ASCII homoglyph in v1 (Cyrillic 'а' U+0430)
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000,v1=' || U&'\0430' || substr(v_sig_ok, 2), v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_signature_format' THEN RAISE EXCEPTION 'Non-ASCII v1 check failed: %', v_reason; END IF;

    -- 9. Short v1 (63 chars)
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000,v1=' || substr(v_sig_ok, 1, 63), v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_signature_format' THEN RAISE EXCEPTION 'Short v1 check failed: %', v_reason; END IF;

    -- 10. Unknown key v2=
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000,v2=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'malformed_header' THEN RAISE EXCEPTION 'Unknown key check failed: %', v_reason; END IF;

    -- 11. Control char (LF) in header
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok || E'\n', v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'malformed_header' THEN RAISE EXCEPTION 'Control char check failed: %', v_reason; END IF;

    -- 12. Missing v1
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000', v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'missing_signature' THEN RAISE EXCEPTION 'Missing v1 check failed: %', v_reason; END IF;

    -- 13. Missing t
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'missing_timestamp' THEN RAISE EXCEPTION 'Missing t check failed: %', v_reason; END IF;

    -- 14. Malformed v1 paired with valid v1 MUST still fail closed
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000,v1=nothex,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_signature_format' THEN RAISE EXCEPTION 'Mixed malformed+valid v1 check failed: %', v_reason; END IF;

    -- 15. Zero timestamp (t=0) MUST fail closed
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=0,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'invalid_timestamp' THEN RAISE EXCEPTION 'Zero t=0 check failed: %', v_reason; END IF;

    -- 16. Zero or negative now_epoch MUST fail closed
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 0);
    IF v_valid OR v_reason <> 'invalid_now_epoch' THEN RAISE EXCEPTION 'Zero now_epoch check failed: %', v_reason; END IF;

    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', -5);
    IF v_valid OR v_reason <> 'invalid_now_epoch' THEN RAISE EXCEPTION 'Negative now_epoch check failed: %', v_reason; END IF;

    -- 17. Negative max_age_seconds / max_future_skew_seconds MUST fail closed
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1700000000, -1, 60);
    IF v_valid OR v_reason <> 'invalid_max_age' THEN RAISE EXCEPTION 'Negative max_age_seconds check failed: %', v_reason; END IF;

    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1700000000, 300, -1);
    IF v_valid OR v_reason <> 'invalid_max_future_skew' THEN RAISE EXCEPTION 'Negative max_future_skew_seconds check failed: %', v_reason; END IF;

    -- 18. Header exceeding 8192 bytes MUST fail closed with header_too_long
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok || repeat(',v1=' || v_sig_ok, 130), v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'header_too_long' THEN RAISE EXCEPTION 'header_too_long check failed: %', v_reason; END IF;

    -- 19. More than 16 v1 tokens MUST fail closed with too_many_signatures
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1700000000' || repeat(',v1=' || v_sig_ok, 17), v_body, 'whsec_test_secret', 1700000000);
    IF v_valid OR v_reason <> 'too_many_signatures' THEN RAISE EXCEPTION 'too_many_signatures check failed: %', v_reason; END IF;

    -- 20. Extreme int64 age subtraction must NOT overflow bigint
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=9223372036854775807,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 1);
    IF v_valid OR v_reason <> 'timestamp_in_future' THEN RAISE EXCEPTION 'Extreme future int64 check failed: %', v_reason; END IF;

    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature('t=1,v1=' || v_sig_ok, v_body, 'whsec_test_secret', 9223372036854775807);
    IF v_valid OR v_reason <> 'timestamp_too_old' THEN RAISE EXCEPTION 'Extreme past int64 check failed: %', v_reason; END IF;

    -- 21. previous_secret with control chars or whitespace-only MUST fail closed
    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1700000000, 300, 60, 'whsec_old' || E'\n');
    IF v_valid OR v_reason <> 'invalid_previous_secret' THEN RAISE EXCEPTION 'Control char previous_secret check failed: %', v_reason; END IF;

    SELECT valid, reason INTO v_valid, v_reason FROM paymos.verify_webhook_signature(v_hdr_ok, v_body, 'whsec_test_secret', 1700000000, 300, 60, '   ');
    IF v_valid OR v_reason <> 'invalid_previous_secret' THEN RAISE EXCEPTION 'Whitespace previous_secret check failed: %', v_reason; END IF;
END;
$$;

-- ----------------------------------------------------------------------------
-- Phase 4: Atomic Webhook Deduplication & Rollback Semantics
-- ----------------------------------------------------------------------------
BEGIN;
DO $$
BEGIN
    IF NOT paymos.claim_webhook_event('evt_rollback_test', 'invoice.paid', '{"amount":"10.00"}') THEN
        RAISE EXCEPTION 'Expected claim inside rolled-back tx to succeed';
    END IF;
END;
$$;
ROLLBACK;

DO $$
DECLARE
    v_sha text;
BEGIN
    -- After rollback, claiming the same event_id MUST succeed
    IF NOT paymos.claim_webhook_event('evt_rollback_test', 'invoice.paid', '{"amount":"10.00"}') THEN
        RAISE EXCEPTION 'Claim after rollback should succeed';
    END IF;

    -- Duplicate claim MUST return false
    IF paymos.claim_webhook_event('evt_rollback_test', 'invoice.paid', '{"amount":"10.00"}') THEN
        RAISE EXCEPTION 'Duplicate claim must return false';
    END IF;

    -- Stored payload_sha256 MUST equal sha256('{"amount":"10.00"}') from contract.json
    SELECT payload_sha256 INTO v_sha
    FROM paymos.processed_webhook_events
    WHERE event_id = 'evt_rollback_test';

    IF v_sha <> 'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53' THEN
        RAISE EXCEPTION 'Stored payload_sha256 mismatch: %', v_sha;
    END IF;
END;
$$;

-- Negative validation for claim_webhook_event & table CHECK constraints
DO $$
DECLARE
    v_case text;
    v_caught boolean;
BEGIN
    FOREACH v_case IN ARRAY ARRAY[
        'null_id', 'empty_id', 'space_id', 'leading_space_id', 'ctrl_id',
        'null_type', 'empty_type', 'space_type', 'ctrl_type',
        'null_body', 'empty_body', 'ws_body', 'crlf_body'
    ] LOOP
        v_caught := false;
        BEGIN
            IF v_case = 'null_id' THEN
                PERFORM paymos.claim_webhook_event(NULL, 'invoice.paid', '{}');
            ELSIF v_case = 'empty_id' THEN
                PERFORM paymos.claim_webhook_event('', 'invoice.paid', '{}');
            ELSIF v_case = 'space_id' THEN
                PERFORM paymos.claim_webhook_event('evt 1', 'invoice.paid', '{}');
            ELSIF v_case = 'leading_space_id' THEN
                PERFORM paymos.claim_webhook_event(' evt_1', 'invoice.paid', '{}');
            ELSIF v_case = 'ctrl_id' THEN
                PERFORM paymos.claim_webhook_event(E'evt_1\n', 'invoice.paid', '{}');
            ELSIF v_case = 'null_type' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', NULL, '{}');
            ELSIF v_case = 'empty_type' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', '', '{}');
            ELSIF v_case = 'space_type' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', 'invoice paid', '{}');
            ELSIF v_case = 'ctrl_type' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', E'invoice\tpaid', '{}');
            ELSIF v_case = 'null_body' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', 'invoice.paid', NULL);
            ELSIF v_case = 'empty_body' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', 'invoice.paid', '');
            ELSIF v_case = 'ws_body' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', 'invoice.paid', '   ');
            ELSIF v_case = 'crlf_body' THEN
                PERFORM paymos.claim_webhook_event('evt_ok_1', 'invoice.paid', E' \t\r\n ');
            END IF;
        EXCEPTION WHEN invalid_parameter_value THEN
            v_caught := true;
        END;
        IF NOT v_caught THEN
            RAISE EXCEPTION 'claim_webhook_event accepted invalid case: %', v_case;
        END IF;
    END LOOP;

    -- Direct table INSERT with control char or whitespace must fail CHECK constraint
    v_caught := false;
    BEGIN
        INSERT INTO paymos.processed_webhook_events (event_id, event_type, payload_sha256)
        VALUES ('evt bad', 'invoice.paid', 'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53');
    EXCEPTION WHEN check_violation THEN
        v_caught := true;
    END;
    IF NOT v_caught THEN
        RAISE EXCEPTION 'processed_webhook_events CHECK constraint failed to reject whitespace event_id';
    END IF;
END;
$$;

-- ----------------------------------------------------------------------------
-- Phase 5: Canonical Validators (9 statuses, 4+1 assets, 13/11 networks, 45 fiats, URLs, redaction)
-- ----------------------------------------------------------------------------
DO $$
DECLARE
    v_status text;
    v_asset text;
    v_net text;
    v_cur text;
    v_expected smallint;
    v_url text;
    v_redacted text;
    v_fiat_count integer := 0;
    v_synth_live_sk text := 'sk_' || 'live_' || '0123456789abcdef';
    v_synth_live_rk text := 'rk_' || 'live_' || '0123456789abcdef';
BEGIN
    -- Exact 9 canonical InvoiceStatus values
    FOREACH v_status IN ARRAY ARRAY[
        'awaiting_client', 'awaiting_payment', 'confirming', 'underpaid_waiting',
        'paid', 'paid_over', 'underpaid', 'expired', 'cancelled'
    ] LOOP
        IF NOT paymos.is_valid_invoice_status(v_status) THEN
            RAISE EXCEPTION 'Valid invoice status rejected: %', v_status;
        END IF;
    END LOOP;

    FOREACH v_status IN ARRAY ARRAY['pending', 'canceled', 'paid_late', 'PAID', ' paid ', '', NULL] LOOP
        IF paymos.is_valid_invoice_status(v_status) THEN
            RAISE EXCEPTION 'Invalid invoice status accepted: %', COALESCE(v_status, '<NULL>');
        END IF;
    END LOOP;

    -- 4 stablecoins vs gold-backed XAUT
    FOREACH v_asset IN ARRAY ARRAY['USDT', 'USDC', 'USD1', 'DAI', 'usdt'] LOOP
        IF NOT paymos.is_supported_stablecoin(v_asset) OR NOT paymos.is_supported_asset(v_asset) THEN
            RAISE EXCEPTION 'Supported stablecoin failed: %', v_asset;
        END IF;
    END LOOP;

    -- Gold-backed asset must not be classified as a stablecoin, but must be a supported asset
    v_asset := 'XAUT';
    IF paymos.is_supported_stablecoin(v_asset) THEN
        RAISE EXCEPTION 'Gold-backed % must not be classified as a stablecoin', v_asset;
    END IF;
    IF NOT paymos.is_supported_asset(v_asset) OR NOT paymos.is_supported_asset(lower(v_asset)) THEN
        RAISE EXCEPTION 'Gold-backed % must be a supported asset', v_asset;
    END IF;

    FOREACH v_asset IN ARRAY ARRAY['BTC', 'ETH', 'TRX', 'SOL', 'USDT ', '', NULL] LOOP
        IF paymos.is_supported_stablecoin(v_asset) OR paymos.is_supported_asset(v_asset) THEN
            RAISE EXCEPTION 'Unsupported asset accepted: %', COALESCE(v_asset, '<NULL>');
        END IF;
    END LOOP;

    -- 13 deposit networks / 11 withdrawal networks (NEAR and SUI deposit-only)
    FOREACH v_net IN ARRAY ARRAY[
        'TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM',
        'BASE', 'TON', 'AVAX', 'SOL', 'PLASMA'
    ] LOOP
        IF NOT paymos.is_supported_network(v_net, 'deposit')
           OR NOT paymos.is_supported_network(v_net, 'withdrawal') THEN
            RAISE EXCEPTION 'Deposit+withdrawal network failed: %', v_net;
        END IF;
    END LOOP;

    FOREACH v_net IN ARRAY ARRAY['NEAR', 'SUI'] LOOP
        IF NOT paymos.is_supported_network(v_net, 'deposit') THEN
            RAISE EXCEPTION 'Deposit-only network rejected for deposit: %', v_net;
        END IF;
        IF paymos.is_supported_network(v_net, 'withdrawal') THEN
            RAISE EXCEPTION 'Deposit-only network MUST be rejected for withdrawal: %', v_net;
        END IF;
    END LOOP;

    IF paymos.is_supported_network('TRC20', 'invalid')
       OR paymos.is_supported_network('TRC20', NULL)
       OR paymos.is_supported_network('BTC', 'deposit')
       OR paymos.is_supported_network('TRC20 ', 'deposit') THEN
        RAISE EXCEPTION 'Invalid network or direction accepted';
    END IF;

    -- All 45 ISO 4217 fiat currencies
    FOR v_cur, v_expected IN
        SELECT * FROM (VALUES
            ('JPY', 0::smallint), ('KRW', 0::smallint), ('VND', 0::smallint), ('CLP', 0::smallint),
            ('BHD', 3::smallint), ('KWD', 3::smallint),
            ('AED', 2::smallint), ('ARS', 2::smallint), ('AUD', 2::smallint), ('BDT', 2::smallint),
            ('BMD', 2::smallint), ('BRL', 2::smallint), ('CAD', 2::smallint), ('CHF', 2::smallint),
            ('CNY', 2::smallint), ('CZK', 2::smallint), ('DKK', 2::smallint), ('EUR', 2::smallint),
            ('GBP', 2::smallint), ('GEL', 2::smallint), ('HKD', 2::smallint), ('HUF', 2::smallint),
            ('IDR', 2::smallint), ('ILS', 2::smallint), ('INR', 2::smallint), ('LKR', 2::smallint),
            ('MMK', 2::smallint), ('MXN', 2::smallint), ('MYR', 2::smallint), ('NGN', 2::smallint),
            ('NOK', 2::smallint), ('NZD', 2::smallint), ('PHP', 2::smallint), ('PKR', 2::smallint),
            ('PLN', 2::smallint), ('RUB', 2::smallint), ('SAR', 2::smallint), ('SEK', 2::smallint),
            ('SGD', 2::smallint), ('THB', 2::smallint), ('TRY', 2::smallint), ('TWD', 2::smallint),
            ('UAH', 2::smallint), ('USD', 2::smallint), ('ZAR', 2::smallint)
        ) AS f(cur, expected)
    LOOP
        IF paymos.fiat_minor_units(v_cur) IS DISTINCT FROM v_expected
           OR paymos.fiat_minor_units(lower(v_cur)) IS DISTINCT FROM v_expected THEN
            RAISE EXCEPTION 'Fiat minor units mismatch for %: got %, expected %',
                v_cur, paymos.fiat_minor_units(v_cur), v_expected;
        END IF;
        v_fiat_count := v_fiat_count + 1;
    END LOOP;

    IF v_fiat_count <> 45 THEN
        RAISE EXCEPTION 'Expected 45 fiat currencies, verified %', v_fiat_count;
    END IF;

    FOREACH v_cur IN ARRAY ARRAY['USDT', 'XAUT', 'BTC', 'ZZZ', 'US', 'USD ', '', NULL] LOOP
        IF paymos.fiat_minor_units(v_cur) IS NOT NULL THEN
            RAISE EXCEPTION 'Unsupported currency returned non-NULL minor units: %', COALESCE(v_cur, '<NULL>');
        END IF;
    END LOOP;

    -- Hosted Checkout URLs (valid)
    FOREACH v_url IN ARRAY ARRAY[
        'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX',
        'https://checkout.paymos.io/invoice/inv-01_ABC?lang=en',
        'https://pay.paymos.io/i/inv_prod_1',
        'https://pay.paymos.io/i/inv_prod_2?theme=dark#top',
        'https://CHECKOUT.PAYMOS.IO/invoice/inv_case_host'
    ] LOOP
        IF NOT paymos.is_valid_checkout_url(v_url) THEN
            RAISE EXCEPTION 'Valid checkout URL rejected: %', v_url;
        END IF;
    END LOOP;

    -- Hosted Checkout URLs (invalid / adversarial)
    FOREACH v_url IN ARRAY ARRAY[
        NULL,
        '',
        'http://checkout.paymos.io/invoice/inv_1',
        'HTTPS://checkout.paymos.io/invoice/inv_1',
        'https://' || 'paymos.io/pay/inv_1',
        'https://' || 'paymos.io/i/inv_1',
        'https://evil.checkout.paymos.io/invoice/inv_1',
        'https://checkout.paymos.io.evil.example/invoice/inv_1',
        'https://checkout.paymos.io/i/inv_1',
        'https://pay.paymos.io/invoice/inv_1',
        'https://checkout.paymos.io/invoice/',
        'https://checkout.paymos.io/invoice/inv_1/',
        'https://checkout.paymos.io/invoice/inv_1/extra',
        'https://checkout.paymos.io/invoice/..',
        'https://checkout.paymos.io/invoice/inv%2e1',
        'https://checkout.paymos.io/invoice/inv%2f1',
        'https://checkout.paymos.io/invoice/inv%5c1',
        'https://checkout.paymos.io/invoice/inv_1?x=%00',
        'https://checkout.paymos.io/invoice/inv_1?x=%zz',
        'https://checkout.paymos.io/invoice/inv_1?x=%2500',
        'https://checkout.paymos.io/invoice/inv_1?x=%250d%250a',
        'https://checkout.paymos.io/invoice/inv_1?x=%257f',
        'https://checkout.paymos.io/invoice/inv_1?x=%25zz',
        'https://checkout.paymos.io/invoice/inv_1?x=%252525252541',
        'https://@checkout.paymos.io/invoice/inv_1',
        'https://user@checkout.paymos.io/invoice/inv_1',
        'https://checkout.paymos.io:443/invoice/inv_1',
        'https://checkout.paymos.io/invoice/inv_1?k=' || v_synth_live_sk,
        'https://checkout.paymos.io/invoice/inv_1?k=sk%5Flive%5Fleak',
        'https://checkout.paymos.io/invoice/inv_1?k=sk%255Flive%255Fdouble',
        'https://checkout.paymos.io/invoice/inv_1?k=sk%2525255flive%2525255fquad',
        'https://checkout.paymos.io/invoice/inv_1?k=whsec_leak'
    ] LOOP
        IF paymos.is_valid_checkout_url(v_url) THEN
            RAISE EXCEPTION 'Adversarial/invalid checkout URL accepted: %', COALESCE(v_url, '<NULL>');
        END IF;
    END LOOP;

    -- Credential redaction
    IF paymos.redact_secrets(NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'redact_secrets(NULL) must return NULL';
    END IF;
    IF paymos.redact_secrets('') <> '' THEN
        RAISE EXCEPTION 'redact_secrets('''') must return ''''';
    END IF;

    -- Plain prose containing HMAC-SHA256 without key:sig colon MUST NOT be corrupted
    IF paymos.redact_secrets('HMAC-SHA256 verification failed') <> 'HMAC-SHA256 verification failed' THEN
        RAISE EXCEPTION 'Plain prose HMAC-SHA256 corrupted: %', paymos.redact_secrets('HMAC-SHA256 verification failed');
    END IF;

    -- Base64 padding == redacted cleanly without eating =next_param=val
    v_redacted := paymos.redact_secrets('a=' || v_synth_live_sk || '.1~2==&next=1 b=' || v_synth_live_sk || '=next_param=val');
    IF v_redacted <> 'a=[REDACTED]&next=1 b=[REDACTED]=next_param=val' THEN
        RAISE EXCEPTION 'Base64 padding / =next_param redaction mismatch: %', v_redacted;
    END IF;

    -- Widget keys (wgt_), underscore-prefixed keys, spaced/uppercase V1=, JSON escaped quotes, quoted & unquoted kv
    v_redacted := paymos.redact_secrets(
        'auth=HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= '
        || 'key1=' || v_synth_live_sk || ' key2=' || v_synth_live_rk || ' '
        || 'prefixed=foo_' || v_synth_live_sk || ' '
        || 'wgt=my_wgt_pub.1~2+3/4== '
        || 'wh=env_whsec_test_secret== '
        || 'sig1=t=1700000000,v1 = 8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b '
        || 'sig2=V1=8F62822925C2D12AF1B822EDCC1E9392CE064C20D003CBBC11F131485348005B '
        || E'{"api_secret":"raw_json_secret","secret":"part1\\"part2_LEAKED","keep":"visible"} '
        || E'api_secret="dq secret \\"inner\\"" api_secret=''sq secret'' secret="dq_sec" secret=''sq_sec'' secret=raw_kv_secret'
    );

    IF strpos(v_redacted, 'AS+pbf8Gl') > 0
       OR strpos(v_redacted, v_synth_live_sk) > 0
       OR strpos(v_redacted, v_synth_live_rk) > 0
       OR strpos(v_redacted, 'wgt_pub') > 0
       OR strpos(v_redacted, 'whsec_test_secret') > 0
       OR strpos(v_redacted, '8f62822925c2d12a') > 0
       OR strpos(v_redacted, '8F62822925C2D12A') > 0
       OR strpos(v_redacted, 'raw_json_secret') > 0
       OR strpos(v_redacted, 'part2_LEAKED') > 0
       OR strpos(v_redacted, 'dq secret') > 0
       OR strpos(v_redacted, 'sq secret') > 0
       OR strpos(v_redacted, 'dq_sec') > 0
       OR strpos(v_redacted, 'sq_sec') > 0
       OR strpos(v_redacted, 'raw_kv_secret') > 0
       OR strpos(v_redacted, '"keep":"visible"') = 0 THEN
        RAISE EXCEPTION 'Secret leaked or safe field corrupted after redact_secrets: %', v_redacted;
    END IF;

    RAISE NOTICE 'ALL 20/20 PAYMOS CONFORMANCE VECTORS AND SECURITY CHECKS PASSED';
END;
$$;
