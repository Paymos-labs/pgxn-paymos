-- complain if script is sourced in psql, rather than via CREATE EXTENSION
\echo Use "CREATE EXTENSION paymos" to load this file. \quit

-- ============================================================================
-- Paymos PostgreSQL Extension v1.0.0
-- Pure SQL/PLpgSQL helpers for Paymos Merchant API request signing,
-- X-Webhook-Signature verification, atomic webhook deduplication, and
-- canonical asset, network, fiat currency, invoice status, and checkout URL
-- validation.
--
-- Requires: PostgreSQL 14+ and bundled pgcrypto extension.
-- Schema:   paymos (non-relocatable; pgcrypto digest/hmac OIDs bound at
--           install time via SQL-standard BEGIN ATOMIC helpers so pgcrypto
--           may live in any schema on PostgreSQL 14-17).
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 0. Internal OID-bound pgcrypto wrappers (PostgreSQL 14-17 safe)
--    Resolves pgcrypto's digest() and hmac() by OID at CREATE EXTENSION time
--    using PostgreSQL's extension dependency search_path, so runtime calls
--    remain immune to caller search_path changes across PostgreSQL 14-17.
-- ----------------------------------------------------------------------------
CREATE FUNCTION paymos._sha256_bytes(data bytea)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
BEGIN ATOMIC
    SELECT digest(data, 'sha256');
END;

CREATE FUNCTION paymos._hmac_sha256_bytes(data bytea, secret bytea)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
BEGIN ATOMIC
    SELECT hmac(data, secret, 'sha256');
END;

-- ----------------------------------------------------------------------------
-- 1. Constant-time UTF-8 byte comparison
-- ----------------------------------------------------------------------------
CREATE FUNCTION paymos.constant_time_equals(a text, b text)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_a_bytes bytea;
    v_b_bytes bytea;
    v_a_len integer;
    v_b_len integer;
    v_max_len integer;
    v_diff integer;
    v_byte_a integer;
    v_byte_b integer;
    v_i integer;
BEGIN
    IF a IS NULL OR b IS NULL THEN
        RETURN false;
    END IF;

    v_a_bytes := pg_catalog.convert_to(a, 'UTF8');
    v_b_bytes := pg_catalog.convert_to(b, 'UTF8');
    v_a_len := pg_catalog.octet_length(v_a_bytes);
    v_b_len := pg_catalog.octet_length(v_b_bytes);

    -- Mix length difference first; still iterate full max length without early exit.
    v_diff := v_a_len # v_b_len;
    v_max_len := GREATEST(v_a_len, v_b_len);

    FOR v_i IN 0 .. v_max_len - 1 LOOP
        v_byte_a := CASE WHEN v_i < v_a_len THEN pg_catalog.get_byte(v_a_bytes, v_i) ELSE 0 END;
        v_byte_b := CASE WHEN v_i < v_b_len THEN pg_catalog.get_byte(v_b_bytes, v_i) ELSE 0 END;
        v_diff := v_diff | (v_byte_a # v_byte_b);
    END LOOP;

    RETURN v_diff = 0;
END;
$$;

COMMENT ON FUNCTION paymos.constant_time_equals(text, text) IS
'Non-short-circuiting XOR comparison over UTF-8 bytes; returns false on NULL.';

-- ----------------------------------------------------------------------------
-- 2. Canonical Merchant API request string
--    Format: {ts}\n{UPPER_METHOD}\n{path}\n{query}\n{body_hash}
--    body_hash is '' when body is NULL or empty (never sha256('')).
-- ----------------------------------------------------------------------------
CREATE FUNCTION paymos.canonical_request_string(
    ts bigint,
    http_method text,
    path text,
    query text DEFAULT '',
    body text DEFAULT ''
)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_method text;
    v_query text;
    v_body_hash text;
BEGIN
    IF ts IS NULL OR ts <= 0 THEN
        RAISE EXCEPTION 'ts must be a positive Unix timestamp in seconds'
            USING ERRCODE = '22023';
    END IF;

    IF http_method IS NULL OR http_method !~ '^[A-Za-z]{1,32}$' THEN
        RAISE EXCEPTION 'http_method must be a non-empty ASCII HTTP method token'
            USING ERRCODE = '22023';
    END IF;
    v_method := pg_catalog.upper(http_method);

    IF path IS NULL
       OR pg_catalog.left(path, 1) <> '/'
       OR path !~ E'^[\\x21-\\x7E]+$'
       OR path ~ E'[?#\\\\]' THEN
        RAISE EXCEPTION E'path must start with ''/'' and contain printable ASCII without whitespace, ''?'', ''#'', or ''\\'''
            USING ERRCODE = '22023';
    END IF;

    IF query IS NULL OR query = '' THEN
        v_query := '';
    ELSE
        IF query !~ E'^[\\x21-\\x7E]+$' OR pg_catalog.strpos(query, '#') > 0 THEN
            RAISE EXCEPTION 'query must contain printable ASCII without whitespace or ''#'''
                USING ERRCODE = '22023';
        END IF;

        IF pg_catalog.left(query, 1) = '?' THEN
            IF pg_catalog.char_length(query) = 1
               OR pg_catalog.strpos(pg_catalog.substr(query, 2), '?') > 0 THEN
                RAISE EXCEPTION 'non-empty query must contain parameters after a single leading ''?'''
                    USING ERRCODE = '22023';
            END IF;
            v_query := query;
        ELSE
            IF pg_catalog.strpos(query, '?') > 0 THEN
                RAISE EXCEPTION 'query must not contain embedded ''?'' characters'
                    USING ERRCODE = '22023';
            END IF;
            v_query := '?' || query;
        END IF;
    END IF;

    IF body IS NULL OR body = '' THEN
        v_body_hash := '';
    ELSE
        v_body_hash := pg_catalog.encode(
            paymos._sha256_bytes(pg_catalog.convert_to(body, 'UTF8')),
            'hex'
        );
    END IF;

    RETURN ts::text || E'\n' || v_method || E'\n' || path || E'\n' || v_query || E'\n' || v_body_hash;
END;
$$;

COMMENT ON FUNCTION paymos.canonical_request_string(bigint, text, text, text, text) IS
'Builds the canonical Paymos Merchant API signing string with empty body_hash when body is NULL or empty.';

-- ----------------------------------------------------------------------------
-- 3. Merchant API HMAC-SHA256 request signing
--    Authorization: HMAC-SHA256 {api_key}:{base64}
--    X-Request-Timestamp: {ts}
-- ----------------------------------------------------------------------------
CREATE FUNCTION paymos.sign_request(
    api_key text,
    api_secret text,
    ts bigint,
    http_method text,
    path text,
    query text DEFAULT '',
    body text DEFAULT ''
)
RETURNS TABLE(
    authorization_header text,
    request_timestamp text,
    signature_base64 text,
    canonical_string text
)
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_canonical text;
    v_mac bytea;
    v_sig_b64 text;
BEGIN
    IF api_key IS NULL OR api_key !~ E'^[\\x21-\\x39\\x3B-\\x7E]+$' THEN
        RAISE EXCEPTION 'api_key must be non-empty printable ASCII without whitespace or '':'''
            USING ERRCODE = '22023';
    END IF;

    IF api_key ~* '^wgt_' THEN
        RAISE EXCEPTION 'widget publishable keys (wgt_*) cannot be used for HMAC-SHA256 request signing'
            USING ERRCODE = '22023';
    END IF;

    IF api_secret IS NULL OR pg_catalog.btrim(api_secret) = '' OR api_secret ~ E'[\\x00-\\x1F\\x7F]' THEN
        RAISE EXCEPTION 'api_secret must be non-empty without ASCII control characters'
            USING ERRCODE = '22023';
    END IF;

    v_canonical := paymos.canonical_request_string(ts, http_method, path, query, body);
    v_mac := paymos._hmac_sha256_bytes(
        pg_catalog.convert_to(v_canonical, 'UTF8'),
        pg_catalog.convert_to(api_secret, 'UTF8')
    );
    v_sig_b64 := pg_catalog.replace(
        pg_catalog.replace(pg_catalog.encode(v_mac, 'base64'), E'\n', ''),
        E'\r',
        ''
    );

    RETURN QUERY
    SELECT
        'HMAC-SHA256 ' || api_key || ':' || v_sig_b64,
        ts::text,
        v_sig_b64,
        v_canonical;
END;
$$;

COMMENT ON FUNCTION paymos.sign_request(text, text, bigint, text, text, text, text) IS
'Signs a Paymos Merchant API request and returns Authorization (HMAC-SHA256), X-Request-Timestamp, base64 signature, and canonical string.';

-- ----------------------------------------------------------------------------
-- 4. X-Webhook-Signature verification
--    Header: t={unix},v1={64-lower-hex}[,v1=...]
--    Signed string: {t}.{raw_body}
-- ----------------------------------------------------------------------------
CREATE FUNCTION paymos.verify_webhook_signature(
    signature_header text,
    raw_body text,
    webhook_secret text,
    now_epoch bigint DEFAULT pg_catalog.floor(EXTRACT(epoch FROM pg_catalog.clock_timestamp()))::bigint,
    max_age_seconds integer DEFAULT 300,
    max_future_skew_seconds integer DEFAULT 60,
    previous_secret text DEFAULT NULL
)
RETURNS TABLE(
    valid boolean,
    reason text,
    signature_timestamp bigint,
    matched_key text
)
LANGUAGE plpgsql
STABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_parts text[];
    v_part text;
    v_eq_pos integer;
    v_key text;
    v_val text;
    v_seen_t boolean := false;
    v_t_val bigint := NULL;
    v_t_str text := NULL;
    v_v1_tokens text[] := ARRAY[]::text[];
    v_age numeric;
    v_payload_bytes bytea;
    v_expected_primary text;
    v_expected_previous text;
    v_candidate text;
    v_matched_primary boolean := false;
    v_matched_previous boolean := false;
    v_has_previous boolean := false;
BEGIN
    IF webhook_secret IS NULL OR pg_catalog.btrim(webhook_secret) = '' THEN
        RETURN QUERY SELECT false, 'missing_secret'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF webhook_secret ~ E'[\\x00-\\x1F\\x7F]' THEN
        RETURN QUERY SELECT false, 'invalid_secret'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF previous_secret IS NOT NULL AND previous_secret <> '' THEN
        IF pg_catalog.btrim(previous_secret) = '' OR previous_secret ~ E'[\\x00-\\x1F\\x7F]' THEN
            RETURN QUERY SELECT false, 'invalid_previous_secret'::text, NULL::bigint, NULL::text;
            RETURN;
        END IF;
        v_has_previous := true;
    END IF;

    IF raw_body IS NULL THEN
        RETURN QUERY SELECT false, 'missing_body'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF signature_header IS NULL OR pg_catalog.btrim(signature_header) = '' THEN
        RETURN QUERY SELECT false, 'missing_signature_header'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF pg_catalog.octet_length(pg_catalog.convert_to(signature_header, 'UTF8')) > 8192 THEN
        RETURN QUERY SELECT false, 'header_too_long'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF signature_header ~ E'[\\x00-\\x1F\\x7F]' THEN
        RETURN QUERY SELECT false, 'malformed_header'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF now_epoch IS NULL OR now_epoch <= 0 THEN
        RETURN QUERY SELECT false, 'invalid_now_epoch'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF max_age_seconds IS NULL OR max_age_seconds < 0 THEN
        RETURN QUERY SELECT false, 'invalid_max_age'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF max_future_skew_seconds IS NULL OR max_future_skew_seconds < 0 THEN
        RETURN QUERY SELECT false, 'invalid_max_future_skew'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    v_parts := pg_catalog.string_to_array(signature_header, ',');
    IF v_parts IS NULL OR pg_catalog.cardinality(v_parts) = 0 OR pg_catalog.cardinality(v_parts) > 64 THEN
        RETURN QUERY SELECT false, 'malformed_header'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    FOREACH v_part IN ARRAY v_parts LOOP
        IF v_part IS NULL OR v_part = '' THEN
            RETURN QUERY SELECT false, 'malformed_header'::text, NULL::bigint, NULL::text;
            RETURN;
        END IF;

        v_eq_pos := pg_catalog.strpos(v_part, '=');
        IF v_eq_pos <= 1 THEN
            RETURN QUERY SELECT false, 'malformed_header'::text, NULL::bigint, NULL::text;
            RETURN;
        END IF;

        v_key := pg_catalog.substr(v_part, 1, v_eq_pos - 1);
        v_val := pg_catalog.substr(v_part, v_eq_pos + 1);

        IF v_key = 't' THEN
            IF v_seen_t THEN
                RETURN QUERY SELECT false, 'duplicate_timestamp'::text, NULL::bigint, NULL::text;
                RETURN;
            END IF;

            IF v_val = ''
               OR pg_catalog.octet_length(pg_catalog.convert_to(v_val, 'UTF8')) <> pg_catalog.char_length(v_val)
               OR v_val !~ '^[1-9][0-9]{0,18}$' THEN
                RETURN QUERY SELECT false, 'invalid_timestamp'::text, NULL::bigint, NULL::text;
                RETURN;
            END IF;

            BEGIN
                v_t_val := v_val::bigint;
            EXCEPTION WHEN numeric_value_out_of_range THEN
                RETURN QUERY SELECT false, 'invalid_timestamp'::text, NULL::bigint, NULL::text;
                RETURN;
            END;

            v_seen_t := true;
            v_t_str := v_val;

        ELSIF v_key = 'v1' THEN
            IF pg_catalog.octet_length(pg_catalog.convert_to(v_val, 'UTF8')) <> 64
               OR v_val !~ '^[0-9a-f]{64}$' THEN
                RETURN QUERY SELECT false, 'invalid_signature_format'::text, NULL::bigint, NULL::text;
                RETURN;
            END IF;

            IF pg_catalog.cardinality(v_v1_tokens) >= 16 THEN
                RETURN QUERY SELECT false, 'too_many_signatures'::text, NULL::bigint, NULL::text;
                RETURN;
            END IF;

            v_v1_tokens := pg_catalog.array_append(v_v1_tokens, v_val);

        ELSE
            RETURN QUERY SELECT false, 'malformed_header'::text, NULL::bigint, NULL::text;
            RETURN;
        END IF;
    END LOOP;

    IF NOT v_seen_t THEN
        RETURN QUERY SELECT false, 'missing_timestamp'::text, NULL::bigint, NULL::text;
        RETURN;
    END IF;

    IF pg_catalog.cardinality(v_v1_tokens) = 0 THEN
        RETURN QUERY SELECT false, 'missing_signature'::text, v_t_val, NULL::text;
        RETURN;
    END IF;

    -- Overflow-safe replay and clock-skew window checks using numeric arithmetic.
    v_age := now_epoch::numeric - v_t_val::numeric;
    IF v_age > max_age_seconds::numeric THEN
        RETURN QUERY SELECT false, 'timestamp_too_old'::text, v_t_val, NULL::text;
        RETURN;
    END IF;

    IF (-v_age) > max_future_skew_seconds::numeric THEN
        RETURN QUERY SELECT false, 'timestamp_in_future'::text, v_t_val, NULL::text;
        RETURN;
    END IF;

    v_payload_bytes := pg_catalog.convert_to(v_t_str || '.' || raw_body, 'UTF8');
    v_expected_primary := pg_catalog.encode(
        paymos._hmac_sha256_bytes(
            v_payload_bytes,
            pg_catalog.convert_to(webhook_secret, 'UTF8')
        ),
        'hex'
    );

    -- Check all v1 tokens without short-circuiting so token position is not leaked.
    FOREACH v_candidate IN ARRAY v_v1_tokens LOOP
        IF paymos.constant_time_equals(v_expected_primary, v_candidate) THEN
            v_matched_primary := true;
        END IF;
    END LOOP;

    IF v_has_previous THEN
        v_expected_previous := pg_catalog.encode(
            paymos._hmac_sha256_bytes(
                v_payload_bytes,
                pg_catalog.convert_to(previous_secret, 'UTF8')
            ),
            'hex'
        );

        FOREACH v_candidate IN ARRAY v_v1_tokens LOOP
            IF paymos.constant_time_equals(v_expected_previous, v_candidate) THEN
                v_matched_previous := true;
            END IF;
        END LOOP;
    END IF;

    IF v_matched_primary THEN
        RETURN QUERY SELECT true, 'ok'::text, v_t_val, 'primary'::text;
    ELSIF v_matched_previous THEN
        RETURN QUERY SELECT true, 'ok'::text, v_t_val, 'previous'::text;
    ELSE
        RETURN QUERY SELECT false, 'signature_mismatch'::text, v_t_val, NULL::text;
    END IF;
END;
$$;

COMMENT ON FUNCTION paymos.verify_webhook_signature(text, text, text, bigint, integer, integer, text) IS
'Fail-closed constant-time verifier for Paymos X-Webhook-Signature headers with replay-window checks, multi-v1 support, and optional previous_secret rotation.';

-- ----------------------------------------------------------------------------
-- 5. Replay-safe webhook deduplication table & atomic claim function
-- ----------------------------------------------------------------------------
CREATE TABLE paymos.processed_webhook_events (
    event_id text PRIMARY KEY
        CHECK (event_id ~ E'^[\\x21-\\x7E]{1,255}$'),
    event_type text NOT NULL
        CHECK (event_type ~ E'^[\\x21-\\x7E]{1,128}$'),
    payload_sha256 text NOT NULL
        CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    received_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

CREATE INDEX processed_webhook_events_received_at_idx
    ON paymos.processed_webhook_events (received_at);

COMMENT ON TABLE paymos.processed_webhook_events IS
'Processed Paymos webhook event registry for transactional replay deduplication (dumped by pg_dump).';

SELECT pg_catalog.pg_extension_config_dump('paymos.processed_webhook_events', '');

CREATE FUNCTION paymos.claim_webhook_event(
    p_event_id text,
    p_event_type text,
    p_raw_body text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_payload_sha256 text;
    v_claimed boolean;
BEGIN
    IF p_event_id IS NULL OR p_event_id !~ E'^[\\x21-\\x7E]{1,255}$' THEN
        RAISE EXCEPTION 'p_event_id must be 1-255 printable non-whitespace ASCII characters'
            USING ERRCODE = '22023';
    END IF;

    IF p_event_type IS NULL OR p_event_type !~ E'^[\\x21-\\x7E]{1,128}$' THEN
        RAISE EXCEPTION 'p_event_type must be 1-128 printable non-whitespace ASCII characters'
            USING ERRCODE = '22023';
    END IF;

    IF p_raw_body IS NULL OR pg_catalog.btrim(p_raw_body, E' \t\r\n\f\v') = '' THEN
        RAISE EXCEPTION 'p_raw_body must be non-empty'
            USING ERRCODE = '22023';
    END IF;

    v_payload_sha256 := pg_catalog.encode(
        paymos._sha256_bytes(pg_catalog.convert_to(p_raw_body, 'UTF8')),
        'hex'
    );

    INSERT INTO paymos.processed_webhook_events (event_id, event_type, payload_sha256)
    VALUES (p_event_id, p_event_type, v_payload_sha256)
    ON CONFLICT (event_id) DO NOTHING
    RETURNING true INTO v_claimed;

    RETURN COALESCE(v_claimed, false);
END;
$$;

COMMENT ON FUNCTION paymos.claim_webhook_event(text, text, text) IS
'Atomically claims a Paymos webhook event_id inside the current transaction; returns true once and false on duplicate deliveries.';

-- ----------------------------------------------------------------------------
-- 6. Canonical Paymos validators
-- ----------------------------------------------------------------------------

-- 6a. Exact 9 canonical InvoiceStatus values
CREATE FUNCTION paymos.is_valid_invoice_status(status text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT status IS NOT NULL AND status IN (
        'awaiting_client',
        'awaiting_payment',
        'confirming',
        'underpaid_waiting',
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled'
    );
$$;

COMMENT ON FUNCTION paymos.is_valid_invoice_status(text) IS
'Returns true if status is one of the 9 canonical Paymos InvoiceStatus wire values.';

-- 6b. Exact 4 supported stablecoins: USDT, USDC, USD1, DAI; gold-backed XAUT is excluded.
CREATE FUNCTION paymos.is_supported_stablecoin(asset text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT asset IS NOT NULL
       AND asset ~ '^[A-Za-z0-9]{1,8}$'
       AND pg_catalog.upper(asset) IN ('USDT', 'USDC', 'USD1', 'DAI');
$$;

COMMENT ON FUNCTION paymos.is_supported_stablecoin(text) IS
'Returns true for the 4 supported Paymos stablecoins (USDT, USDC, USD1, DAI); returns false for gold-backed XAUT and unsupported tickers.';

-- 6c. All 5 supported settlement assets (4 stablecoins + gold-backed XAUT)
CREATE FUNCTION paymos.is_supported_asset(asset text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT paymos.is_supported_stablecoin(asset)
        OR (
            asset IS NOT NULL
            AND asset ~ '^[A-Za-z0-9]{1,8}$'
            AND pg_catalog.upper(asset) = 'XAUT'
        );
$$;

COMMENT ON FUNCTION paymos.is_supported_asset(text) IS
'Returns true for the 5 supported Paymos settlement assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.';

-- 6d. Exact 13 mainnet deposit networks / 11 mainnet withdrawal networks (NEAR and SUI are deposit-only)
CREATE FUNCTION paymos.is_supported_network(network text, direction text DEFAULT 'deposit')
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE
        WHEN network IS NULL OR direction IS NULL THEN false
        WHEN network !~ '^[A-Za-z0-9]{1,16}$' THEN false
        WHEN direction !~ '^[A-Za-z]{1,16}$' THEN false
        WHEN pg_catalog.lower(direction) = 'deposit' THEN
            pg_catalog.upper(network) IN (
                'TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM',
                'BASE', 'TON', 'AVAX', 'SOL', 'NEAR', 'SUI', 'PLASMA'
            )
        WHEN pg_catalog.lower(direction) = 'withdrawal' THEN
            pg_catalog.upper(network) IN (
                'TRC20', 'ERC20', 'BEP20', 'POLYGON', 'ARBITRUM', 'OPTIMISM',
                'BASE', 'TON', 'AVAX', 'SOL', 'PLASMA'
            )
        ELSE false
    END;
$$;

COMMENT ON FUNCTION paymos.is_supported_network(text, text) IS
'Validates Paymos mainnet networks: 13 deposit networks and 11 withdrawal networks (NEAR and SUI are deposit-only).';

-- 6e. Exact 45 ISO 4217 fiat invoicing currencies and their minor-unit decimal places
CREATE FUNCTION paymos.fiat_minor_units(currency text)
RETURNS smallint
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE
        WHEN currency IS NULL OR currency !~ '^[A-Za-z]{3}$' THEN NULL::smallint
        -- 4 zero-decimal currencies
        WHEN pg_catalog.upper(currency) IN ('JPY', 'KRW', 'VND', 'CLP') THEN 0::smallint
        -- 2 three-decimal currencies
        WHEN pg_catalog.upper(currency) IN ('BHD', 'KWD') THEN 3::smallint
        -- 39 two-decimal currencies (45 supported ISO 4217 currencies total)
        WHEN pg_catalog.upper(currency) IN (
            'AED', 'ARS', 'AUD', 'BDT', 'BMD', 'BRL', 'CAD', 'CHF', 'CNY', 'CZK',
            'DKK', 'EUR', 'GBP', 'GEL', 'HKD', 'HUF', 'IDR', 'ILS', 'INR', 'LKR',
            'MMK', 'MXN', 'MYR', 'NGN', 'NOK', 'NZD', 'PHP', 'PKR', 'PLN', 'RUB',
            'SAR', 'SEK', 'SGD', 'THB', 'TRY', 'TWD', 'UAH', 'USD', 'ZAR'
        ) THEN 2::smallint
        ELSE NULL::smallint
    END;
$$;

COMMENT ON FUNCTION paymos.fiat_minor_units(text) IS
'Returns ISO 4217 minor-unit decimals (0, 2, or 3) for the 45 supported Paymos fiat invoicing currencies, or NULL if unsupported.';

-- 6f. Strict Hosted Checkout URL allowlist
--     Allows ONLY https://checkout.paymos.io/invoice/<id> and https://pay.paymos.io/i/<id>
--     (with optional valid query/fragment; rejects raw and percent-encoded secrets/traversal).
CREATE FUNCTION paymos.is_valid_checkout_url(url text)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_rest text;
    v_slash_pos integer;
    v_query_pos integer;
    v_hash_pos integer;
    v_auth_end integer;
    v_authority text;
    v_host text;
    v_after_host text;
    v_path_end integer;
    v_path text;
    v_segments text[];
    v_expected_prefix text;
    v_candidate text;
    v_next text;
    v_pass integer;
    v_pos integer;
    v_len integer;
    v_code integer;
BEGIN
    IF url IS NULL OR url = '' OR pg_catalog.char_length(url) > 2048 THEN
        RETURN false;
    END IF;

    -- Printable ASCII only; forbid quotes, angle brackets, backslashes, carets, backticks, braces, pipes.
    IF url ~ E'[^\\x21-\\x7E]|[\\x22\\x27\\x3C\\x3E\\x5C\\x5E\\x60\\x7B\\x7C\\x7D]' THEN
        RETURN false;
    END IF;

    -- Reject malformed percent-encoding (% not followed by exactly two ASCII hex digits).
    IF url ~ '%([^0-9A-Fa-f]|$|[0-9A-Fa-f]([^0-9A-Fa-f]|$))' THEN
        RETURN false;
    END IF;

    -- Reject percent-encoded ASCII control chars (0x00..0x1F) and DEL (0x7F).
    IF url ~* '%(0[0-9a-f]|1[0-9a-f]|7f)' THEN
        RETURN false;
    END IF;

    -- Require lowercase https:// scheme.
    IF pg_catalog.left(url, 8) <> 'https://' THEN
        RETURN false;
    END IF;

    v_rest := pg_catalog.substr(url, 9);
    IF v_rest = '' THEN
        RETURN false;
    END IF;

    v_slash_pos := pg_catalog.strpos(v_rest, '/');
    v_query_pos := pg_catalog.strpos(v_rest, '?');
    v_hash_pos := pg_catalog.strpos(v_rest, '#');

    v_auth_end := pg_catalog.char_length(v_rest) + 1;
    IF v_slash_pos > 0 AND v_slash_pos < v_auth_end THEN
        v_auth_end := v_slash_pos;
    END IF;
    IF v_query_pos > 0 AND v_query_pos < v_auth_end THEN
        v_auth_end := v_query_pos;
    END IF;
    IF v_hash_pos > 0 AND v_hash_pos < v_auth_end THEN
        v_auth_end := v_hash_pos;
    END IF;

    -- Must have a '/' immediately after authority (rejects https://checkout.paymos.io?x=1).
    IF v_slash_pos = 0 OR v_slash_pos <> v_auth_end THEN
        RETURN false;
    END IF;

    v_authority := pg_catalog.substr(v_rest, 1, v_auth_end - 1);
    IF pg_catalog.strpos(v_authority, '@') > 0 OR pg_catalog.strpos(v_authority, ':') > 0 THEN
        RETURN false;
    END IF;

    v_host := pg_catalog.lower(v_authority);
    IF v_host = 'checkout.paymos.io' THEN
        v_expected_prefix := 'invoice';
    ELSIF v_host = 'pay.paymos.io' THEN
        v_expected_prefix := 'i';
    ELSE
        RETURN false;
    END IF;

    v_after_host := pg_catalog.substr(v_rest, v_auth_end);
    v_query_pos := pg_catalog.strpos(v_after_host, '?');
    v_hash_pos := pg_catalog.strpos(v_after_host, '#');
    v_path_end := pg_catalog.char_length(v_after_host) + 1;
    IF v_query_pos > 0 AND v_query_pos < v_path_end THEN
        v_path_end := v_query_pos;
    END IF;
    IF v_hash_pos > 0 AND v_hash_pos < v_path_end THEN
        v_path_end := v_hash_pos;
    END IF;

    v_path := pg_catalog.substr(v_after_host, 1, v_path_end - 1);

    -- Reject percent-encoded dots, slashes, or backslashes in path.
    IF v_path ~* '%(2[ef]|5c)' THEN
        RETURN false;
    END IF;

    v_segments := pg_catalog.string_to_array(pg_catalog.substr(v_path, 2), '/');
    IF v_segments IS NULL OR pg_catalog.cardinality(v_segments) <> 2 THEN
        RETURN false;
    END IF;

    IF v_segments[1] <> v_expected_prefix THEN
        RETURN false;
    END IF;

    IF v_segments[2] IS NULL
       OR v_segments[2] IN ('', '.', '..')
       OR v_segments[2] !~ '^[A-Za-z0-9_-]{1,128}$' THEN
        RETURN false;
    END IF;

    -- Defense-in-depth: reject raw and up to 5-pass percent-encoded secret/payout/webhook prefixes,
    -- malformed percent escapes, decoded control/DEL bytes, and excessive nested encoding.
    v_candidate := pg_catalog.lower(url);
    IF v_candidate ~ '(sk|rk|rs)_(live|test)_|whsec_' THEN
        RETURN false;
    END IF;

    FOR v_pass IN 1 .. 5 LOOP
        IF pg_catalog.strpos(v_candidate, '%') = 0 THEN
            EXIT;
        END IF;

        IF v_candidate ~ '%([^0-9a-f]|$|[0-9a-f]([^0-9a-f]|$))' THEN
            RETURN false;
        END IF;

        v_next := '';
        v_pos := 1;
        v_len := pg_catalog.char_length(v_candidate);

        WHILE v_pos <= v_len LOOP
            IF pg_catalog.substr(v_candidate, v_pos, 1) = '%'
               AND v_pos + 2 <= v_len
               AND pg_catalog.substr(v_candidate, v_pos + 1, 2) ~ '^[0-9a-f]{2}$' THEN
                v_code := pg_catalog.get_byte(
                    pg_catalog.decode(pg_catalog.substr(v_candidate, v_pos + 1, 2), 'hex'),
                    0
                );
                IF v_code < 32 OR v_code = 127 THEN
                    RETURN false;
                END IF;
                IF v_code >= 32 AND v_code <= 126 THEN
                    v_next := v_next || pg_catalog.lower(pg_catalog.chr(v_code));
                ELSE
                    v_next := v_next || pg_catalog.substr(v_candidate, v_pos, 3);
                END IF;
                v_pos := v_pos + 3;
            ELSE
                v_next := v_next || pg_catalog.substr(v_candidate, v_pos, 1);
                v_pos := v_pos + 1;
            END IF;
        END LOOP;

        IF v_next ~ '%([^0-9a-f]|$|[0-9a-f]([^0-9a-f]|$))' THEN
            RETURN false;
        END IF;

        IF v_next ~ '%(0[0-9a-f]|1[0-9a-f]|7f)' THEN
            RETURN false;
        END IF;

        IF v_next ~ '(sk|rk|rs)_(live|test)_|whsec_' THEN
            RETURN false;
        END IF;

        IF v_next = v_candidate THEN
            EXIT;
        END IF;

        IF v_pass = 5 THEN
            RETURN false;
        END IF;

        v_candidate := v_next;
    END LOOP;

    RETURN true;
END;
$$;

COMMENT ON FUNCTION paymos.is_valid_checkout_url(text) IS
'Strictly validates Paymos Hosted Checkout URLs (https://checkout.paymos.io/invoice/<id> or https://pay.paymos.io/i/<id>).';

-- 6g. Credential redaction for safe logging and audit trails
CREATE FUNCTION paymos.redact_secrets(input text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_out text;
BEGIN
    IF input IS NULL THEN
        RETURN NULL;
    END IF;

    IF input = '' THEN
        RETURN '';
    END IF;

    v_out := input;

    -- Redact Paymos HMAC-SHA256 Authorization header credentials (requires key:signature colon)
    v_out := pg_catalog.regexp_replace(
        v_out,
        E'\\mHMAC-SHA256[[:space:]]+[^[:space:],;''"}\\]:]+:[^[:space:],;''"}\\]]+',
        'HMAC-SHA256 [REDACTED]',
        'gi'
    );

    -- Redact Paymos API keys, secrets, payout keys, widget keys, and webhook signing secrets
    -- (matches at start or after any non-alphanumeric char including '_', preserving base64 '=' padding
    --  without consuming '=next_param=val')
    v_out := pg_catalog.regexp_replace(
        v_out,
        E'(^|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)|whsec|wgt)_[A-Za-z0-9._~+/-]+(?:={1,2}(?![A-Za-z0-9_=]))?',
        E'\\1[REDACTED]',
        'gi'
    );

    -- Redact 64-hex webhook v1 signature digests (case-insensitive, optional horizontal spaces around '=')
    v_out := pg_catalog.regexp_replace(
        v_out,
        E'\\mv1[[:blank:]]*=[[:blank:]]*[0-9a-fA-F]{64}\\M',
        'v1=[REDACTED]',
        'gi'
    );

    -- Redact JSON secret / authorization fields (handles escaped quotes and backslashes)
    v_out := pg_catalog.regexp_replace(
        v_out,
        E'"(api_?secret|payout_?api_?secret|webhook_?secret|previous_?secret|secret|authorization)"([[:space:]]*:[[:space:]]*)"(?:[^"\\\\]|\\\\.)*"',
        E'"\\1"\\2"[REDACTED]"',
        'gi'
    );

    -- Redact double-quoted key=value secret parameters
    v_out := pg_catalog.regexp_replace(
        v_out,
        E'\\m(api_?secret|payout_?api_?secret|webhook_?secret|previous_?secret|secret)([[:blank:]]*=[[:blank:]]*)"(?:[^"\\\\]|\\\\.)*"',
        E'\\1\\2"[REDACTED]"',
        'gi'
    );

    -- Redact single-quoted key=value secret parameters
    v_out := pg_catalog.regexp_replace(
        v_out,
        E'\\m(api_?secret|payout_?api_?secret|webhook_?secret|previous_?secret|secret)([[:blank:]]*=[[:blank:]]*)''(?:[^''\\\\]|\\\\.)*''',
        E'\\1\\2''[REDACTED]''',
        'gi'
    );

    -- Redact unquoted key=value secret parameters
    v_out := pg_catalog.regexp_replace(
        v_out,
        E'\\m(api_?secret|payout_?api_?secret|webhook_?secret|previous_?secret|secret)([[:blank:]]*=[[:blank:]]*)(?!["''])[^[:space:]&;,''"}]+',
        E'\\1\\2[REDACTED]',
        'gi'
    );

    RETURN v_out;
END;
$$;

COMMENT ON FUNCTION paymos.redact_secrets(text) IS
'Redacts Paymos API keys, secrets, webhook signing secrets, HMAC-SHA256 headers, and webhook v1 digests from log strings.';
