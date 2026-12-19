use core::str::FromStr;
use std::collections::HashSet;

use bevy_paymos::auth::{
    build_canonical_query, endpoint_auth_for_path, parse_server_time, sign_request,
    unsigned_time_request_headers, ApiCredentials, AuthError, EndpointAuth, KeyEnvironment,
    KeyRole, MAX_REQUEST_TIMESTAMP_SECONDS, MAX_SERVER_TIME_SECONDS, MIN_SERVER_TIME_SECONDS,
};
use bevy_paymos::canon::{
    asset_decimals, fiat_minor_units, is_deposit_network, is_deposit_only_network,
    is_fiat_currency, is_gold_backed_asset, is_payment_channel_network, is_stablecoin,
    is_withdrawal_network, InvoiceStatus, WebhookEventType, API_BASE_URL, CRYPTO_ASSETS,
    DEPOSIT_NETWORKS, DEPOSIT_ONLY_NETWORKS, FIAT_CURRENCIES, GOLD_BACKED_ASSETS, NETWORKS,
    PAYMENT_CHANNEL_NETWORKS, STABLECOINS, STANDARD_PROCESSING_FEE_PERCENT, WITHDRAWAL_NETWORKS,
};
use bevy_paymos::checkout::{
    build_checkout_url, build_short_checkout_url, validate_api_base_url, validate_checkout_url,
    validate_invoice_id, CheckoutError,
};
use bevy_paymos::problem::{
    problem_response_headers, redact_and_truncate, redact_secrets, ProblemDetails, REDACTED,
};
use bevy_paymos::webhook::{
    build_webhook_signature_header, extract_webhook_signature_header, parse_signature_header,
    WebhookError, WebhookVerifier, MAX_TOLERANCE_SECONDS,
};

#[test]
fn canon_assets_networks_fiats_statuses_and_events() {
    assert_eq!(API_BASE_URL, "https://api.paymos.io");
    assert_eq!(STANDARD_PROCESSING_FEE_PERCENT, "1.0%");

    // 4 stablecoins (2dp) strictly separated from gold-backed XAUT (6dp).
    assert_eq!(STABLECOINS, ["USDT", "USDC", "USD1", "DAI"]);
    assert_eq!(GOLD_BACKED_ASSETS, ["XAUT"]);
    assert_eq!(CRYPTO_ASSETS.len(), 5);
    for sc in STABLECOINS {
        assert!(is_stablecoin(sc));
        assert!(!is_gold_backed_asset(sc));
        assert_eq!(asset_decimals(sc), Some(2));
    }
    let gold_asset = "XAUT";
    assert!(!is_stablecoin(gold_asset)); // XAUT is never a stablecoin
    assert!(is_gold_backed_asset(gold_asset));
    assert_eq!(asset_decimals(gold_asset), Some(6));

    // 13 deposit networks vs 11 Payment Channel and withdrawal networks (NEAR, SUI deposit-only).
    assert_eq!(DEPOSIT_NETWORKS.len(), 13);
    assert_eq!(PAYMENT_CHANNEL_NETWORKS.len(), 11);
    assert_eq!(WITHDRAWAL_NETWORKS.len(), 11);
    assert_eq!(DEPOSIT_ONLY_NETWORKS, ["NEAR", "SUI"]);
    assert_eq!(NETWORKS.len(), 13);

    for net in DEPOSIT_NETWORKS {
        assert!(is_deposit_network(net));
    }
    for net in ["NEAR", "SUI"] {
        assert!(is_deposit_only_network(net));
        assert!(!is_payment_channel_network(net));
        assert!(!is_withdrawal_network(net));
    }
    for net in WITHDRAWAL_NETWORKS {
        assert!(is_withdrawal_network(net));
        assert!(is_payment_channel_network(net));
        assert!(!is_deposit_only_network(net));
    }

    // 45 ISO 4217 fiats: 4 at 0dp, 2 at 3dp, 39 at 2dp, zero duplicates.
    assert_eq!(FIAT_CURRENCIES.len(), 45);
    let unique_fiats: HashSet<&str> = FIAT_CURRENCIES.iter().map(|f| f.code).collect();
    assert_eq!(unique_fiats.len(), 45);

    let zero_dp: Vec<&str> = FIAT_CURRENCIES
        .iter()
        .filter(|f| f.minor_units == 0)
        .map(|f| f.code)
        .collect();
    let three_dp: Vec<&str> = FIAT_CURRENCIES
        .iter()
        .filter(|f| f.minor_units == 3)
        .map(|f| f.code)
        .collect();
    let two_dp_count = FIAT_CURRENCIES
        .iter()
        .filter(|f| f.minor_units == 2)
        .count();
    assert_eq!(zero_dp, vec!["JPY", "KRW", "VND", "CLP"]);
    assert_eq!(three_dp, vec!["BHD", "KWD"]);
    assert_eq!(two_dp_count, 39);
    for code in ["JPY", "KRW", "VND", "CLP"] {
        assert!(is_fiat_currency(code));
        assert_eq!(fiat_minor_units(code), Some(0));
    }
    for code in ["BHD", "KWD"] {
        assert_eq!(fiat_minor_units(code), Some(3));
    }
    assert_eq!(fiat_minor_units("USD"), Some(2));
    assert_eq!(fiat_minor_units("EUR"), Some(2));

    // 9 exact InvoiceStatus values.
    assert_eq!(InvoiceStatus::ALL.len(), 9);
    let final_count = InvoiceStatus::ALL.iter().filter(|s| s.is_final()).count();
    assert_eq!(final_count, 5);
    for status in InvoiceStatus::ALL {
        let roundtrip = InvoiceStatus::from_str(status.as_str()).unwrap();
        assert_eq!(roundtrip, status);
        let serialized = serde_json::to_string(&status).unwrap();
        let deserialized: InvoiceStatus = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, status);
    }

    // 18 exact WebhookEventType values (9 invoice + 6 withdrawal + 3 payment_channel).
    assert_eq!(WebhookEventType::ALL.len(), 18);
    let inv_events = WebhookEventType::ALL
        .iter()
        .filter(|e| e.as_str().starts_with("invoice."))
        .count();
    let wdr_events = WebhookEventType::ALL
        .iter()
        .filter(|e| e.as_str().starts_with("withdrawal."))
        .count();
    let pc_events = WebhookEventType::ALL
        .iter()
        .filter(|e| e.as_str().starts_with("payment_channel."))
        .count();
    assert_eq!((inv_events, wdr_events, pc_events), (9, 6, 3));
    for ev in WebhookEventType::ALL {
        assert_eq!(WebhookEventType::from_str(ev.as_str()).unwrap(), ev);
        let serialized = serde_json::to_string(&ev).unwrap();
        let deserialized: WebhookEventType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, ev);
    }
}

#[test]
fn checkout_url_allowlist_and_bypass_matrix() {
    assert_eq!(
        build_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX").unwrap(),
        "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"
    );
    assert_eq!(
        build_short_checkout_url("inv_prod_1").unwrap(),
        "https://pay.paymos.io/i/inv_prod_1"
    );
    assert_eq!(validate_invoice_id("inv_1234").unwrap(), "inv_1234");
    assert_eq!(
        validate_api_base_url("https://api.paymos.io").unwrap(),
        API_BASE_URL
    );

    // Valid uppercase hostname normalizes to canonical lowercase.
    let upper = validate_checkout_url("https://CHECKOUT.PAYMOS.IO/invoice/inv_1234").unwrap();
    assert_eq!(upper.url, "https://checkout.paymos.io/invoice/inv_1234");

    let rejected_urls = [
        "",
        "http://checkout.paymos.io/invoice/inv_1234",
        "HTTPS://checkout.paymos.io/invoice/inv_1234",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://checkout.paymos.io/invoice/inv_1234?redirect=https://evil.example",
        "https://checkout.paymos.io/invoice/inv_1234#frag",
        "https://checkout.paymos.io/invoice/inv_1234%2fextra",
        "https://checkout.paymos.io/invoice/inv_12..34",
        "https://checkout.paymos.io/../invoice/inv_1234",
        "https://checkout.paymos.io:443/invoice/inv_1234",
        "https://pay.paymos.io:443/i/inv_1234",
        "https://checkout.paymos.io./invoice/inv_1234",
        "https://pay.paymos.io./i/inv_1234",
        "https://user:pass@checkout.paymos.io/invoice/inv_1234",
        "https://checkout.paymos.io@evil.example/invoice/inv_1234",
        "https://evil.paymos.io/invoice/inv_1234",
        "https://checkout.paymos.io.evil.example/invoice/inv_1234",
        "https://checkout.paymos.io/i/inv_1234",
        "https://pay.paymos.io/invoice/inv_1234",
        "https://checkout.paymos.io/invoice/inv_1234/",
        "https://checkout.paymos.io/invoice/inv_1234/extra",
        "https://checkout.paymos.io/invoice/abc",
        "https://checkout.paymos.io/invoice/sk_live_sec123",
        "https://checkout.paymos.io/invoice/inv_1234\n",
        "https://checkout.paymos.io\\invoice\\inv_1234",
    ];

    for bad in rejected_urls {
        assert!(
            validate_checkout_url(bad).is_err(),
            "expected checkout URL to be rejected: {bad:?}"
        );
    }

    // Root domain without checkout/pay subdomain is also rejected.
    let root_domain_url = format!("https://{}/invoice/inv_1234", "paymos.io");
    assert_eq!(
        validate_checkout_url(&root_domain_url),
        Err(CheckoutError::DisallowedHost(
            "Hosted Checkout host must be checkout.paymos.io or pay.paymos.io."
        ))
    );

    assert_eq!(
        validate_invoice_id("sk_live_sec"),
        Err(CheckoutError::EmbeddedSecret)
    );
    assert!(validate_api_base_url("https://api.paymos.io:443").is_err());
    assert!(validate_api_base_url("https://api.paymos.io.").is_err());
    assert!(validate_api_base_url("https://api.paymos.io/v1").is_err());
}

#[test]
fn auth_key_pair_env_roles_paths_timestamps_and_query_sorting() {
    // Valid pairs for BOTH pk_* and rk_* with matching sk_* environment.
    let pk_live = ApiCredentials::new("pk_live_abc", "sk_live_sec").unwrap();
    assert_eq!(pk_live.role(), KeyRole::Payment);
    assert_eq!(pk_live.environment(), KeyEnvironment::Live);

    let pk_test = ApiCredentials::new("pk_test_abc", "sk_test_sec").unwrap();
    assert_eq!(pk_test.role(), KeyRole::Payment);
    assert_eq!(pk_test.environment(), KeyEnvironment::Test);

    let rk_live = ApiCredentials::new("rk_live_abc", "sk_live_sec").unwrap();
    assert_eq!(rk_live.role(), KeyRole::Payout);
    assert_eq!(rk_live.environment(), KeyEnvironment::Live);

    let rk_test = ApiCredentials::new("rk_test_abc", "sk_test_sec").unwrap();
    assert_eq!(rk_test.role(), KeyRole::Payout);
    assert_eq!(rk_test.environment(), KeyEnvironment::Test);

    // Debug output NEVER leaks credentials.
    let dbg = format!("{pk_live:?}");
    assert!(!dbg.contains("pk_live_abc"));
    assert!(!dbg.contains("sk_live_sec"));
    assert!(dbg.contains(REDACTED));

    // Mismatched environments are rejected.
    assert_eq!(
        ApiCredentials::new("pk_live_abc", "sk_test_sec"),
        Err(AuthError::EnvironmentMismatch)
    );
    assert_eq!(
        ApiCredentials::new("rk_test_abc", "sk_live_sec"),
        Err(AuthError::EnvironmentMismatch)
    );

    // Invalid key prefixes are rejected.
    assert!(ApiCredentials::new("xx_live_abc", "sk_live_sec").is_err());
    assert!(ApiCredentials::new("PK_LIVE_abc", "sk_live_sec").is_err());
    assert!(ApiCredentials::new("pk_live_", "sk_live_sec").is_err());
    assert!(ApiCredentials::new("pk_live_abc", "sk_live_").is_err());

    // /v1/balances and /v1/balances/* require rk_* (Payout key), case-insensitively.
    assert_eq!(
        sign_request(&pk_live, "GET", "/v1/balances", "", b"", 1_700_000_000),
        Err(AuthError::InvalidKeyRole {
            expected: KeyRole::Payout,
            actual: KeyRole::Payment,
        })
    );
    assert_eq!(
        sign_request(&pk_live, "GET", "/V1/BALANCES/USDT", "", b"", 1_700_000_000),
        Err(AuthError::InvalidKeyRole {
            expected: KeyRole::Payout,
            actual: KeyRole::Payment,
        })
    );
    let bal = sign_request(&rk_live, "GET", "/v1/balances", "", b"", 1_700_000_000).unwrap();
    assert!(bal.authorization.starts_with("HMAC-SHA256 rk_live_abc:"));

    // /v1/sandbox/withdrawals and /v1/sandbox/withdrawals/* require rk_test_*.
    assert_eq!(
        endpoint_auth_for_path("POST", "/v1/sandbox/withdrawals"),
        (EndpointAuth::Payout, true)
    );
    assert_eq!(
        sign_request(
            &pk_test,
            "POST",
            "/v1/sandbox/withdrawals",
            "",
            b"{}",
            1_700_000_000,
        ),
        Err(AuthError::InvalidKeyRole {
            expected: KeyRole::Payout,
            actual: KeyRole::Payment,
        })
    );

    // /v1/invoices requires pk_* (Payment key).
    assert_eq!(
        sign_request(&rk_live, "GET", "/v1/invoices", "", b"", 1_700_000_000),
        Err(AuthError::InvalidKeyRole {
            expected: KeyRole::Payment,
            actual: KeyRole::Payout,
        })
    );

    // /v1/sandbox/... requires *_test_* credentials.
    assert_eq!(
        sign_request(
            &pk_live,
            "POST",
            "/v1/sandbox/invoices/inv_1/simulate-payment",
            "",
            b"{}",
            1_700_000_000,
        ),
        Err(AuthError::SandboxRequiresTestKey)
    );
    assert!(sign_request(
        &pk_test,
        "POST",
        "/v1/sandbox/invoices/inv_1/simulate-payment",
        "",
        b"{}",
        1_700_000_000,
    )
    .is_ok());
    assert!(sign_request(
        &rk_test,
        "POST",
        "/v1/sandbox/withdrawals/wdr_1/simulate-completion",
        "",
        b"{}",
        1_700_000_000,
    )
    .is_ok());

    // H-07: /v1/time is refused regardless of HTTP method or casing.
    assert_eq!(
        sign_request(&pk_test, "GET", "/v1/time", "", b"", 1_700_000_000),
        Err(AuthError::UnsignedEndpointViolation)
    );
    assert_eq!(
        sign_request(&pk_test, "POST", "/v1/time", "", b"", 1_700_000_000),
        Err(AuthError::UnsignedEndpointViolation)
    );
    assert_eq!(
        sign_request(&pk_test, "HEAD", "/V1/TIME", "", b"", 1_700_000_000),
        Err(AuthError::UnsignedEndpointViolation)
    );

    // H-07 & M-R2-3: non-canonical and percent-encoded paths are rejected.
    for bad_path in [
        "/v1/invoices/../balances",
        "/v1/./invoices",
        "/v1//invoices",
        "/v1/invoices/%2e%2e/balances",
        "/v1/invoices%2f1",
        "/v1/%74ime",
        "/v1/%62alances",
        "/v1/%73andbox/invoices/inv_1/simulate-payment",
        "/v1/balances/",
        "/v2/invoices",
        "/health",
        "/v1",
        "/v1/",
    ] {
        assert_eq!(
            sign_request(&pk_test, "GET", bad_path, "", b"", 1_700_000_000),
            Err(AuthError::InvalidPath),
            "expected InvalidPath for {bad_path:?}"
        );
    }

    // L-5: request timestamp bounds (reject 0 and > 253_402_300_799).
    assert!(matches!(
        sign_request(&pk_test, "GET", "/v1/invoices", "", b"", 0),
        Err(AuthError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        sign_request(
            &pk_test,
            "GET",
            "/v1/invoices",
            "",
            b"",
            MAX_REQUEST_TIMESTAMP_SECONDS + 1
        ),
        Err(AuthError::InvalidTimestamp(_))
    ));
    assert!(sign_request(
        &pk_test,
        "GET",
        "/v1/invoices",
        "",
        b"",
        MAX_REQUEST_TIMESTAMP_SECONDS
    )
    .is_ok());

    // L-5: build_canonical_query encodes RFC 3986 BEFORE sorting!
    // Raw: '-' (0x2D) > ' ' (0x20) and '/' (0x2F) > '-' (0x2D),
    // Encoded: "%20" (0x25) < "%2F" (0x25) < "-" (0x2D), so "a/" -> "a%2F" sorts BEFORE "a-"!
    let encoded_order = build_canonical_query(&[("k", "a-"), ("k", "a/"), ("k", "a ")]).unwrap();
    assert_eq!(encoded_order, "?k=a%20&k=a%2F&k=a-");

    let unsigned_headers = unsigned_time_request_headers();
    assert!(!unsigned_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Authorization")
            || k.eq_ignore_ascii_case("X-Request-Timestamp")));

    // parse_server_time bounds checks.
    assert_eq!(
        parse_server_time(r#"{"server_time":1700000000}"#).unwrap(),
        1_700_000_000
    );
    assert_eq!(
        parse_server_time(&format!(r#"{{"server_time":{MIN_SERVER_TIME_SECONDS}}}"#)).unwrap(),
        MIN_SERVER_TIME_SECONDS
    );
    assert_eq!(
        parse_server_time(&format!(r#"{{"server_time":{MAX_SERVER_TIME_SECONDS}}}"#)).unwrap(),
        MAX_SERVER_TIME_SECONDS
    );
    assert!(parse_server_time(r#"{"server_time":0}"#).is_err());
    assert!(parse_server_time(r#"{"server_time":-5}"#).is_err());
    assert!(parse_server_time(r#"{"server_time":4102444801}"#).is_err());
    assert!(parse_server_time(r#"{"server_time":"1700000000"}"#).is_err());
    assert!(parse_server_time(r#"{"server_time":1700000000.5}"#).is_err());
    assert!(parse_server_time(r#"{}"#).is_err());
}

#[test]
fn webhook_rotation_replay_bounds_duplicate_headers_and_event_id_controls() {
    let primary = "whsec_primary_key_v2";
    let previous = "whsec_rotated_key_v1";
    let body = br#"{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot"}}"#;

    let verifier = WebhookVerifier::new(primary)
        .unwrap()
        .with_previous_secret(previous)
        .unwrap()
        .with_tolerance_seconds(300)
        .unwrap();

    // Signed only by rotated previous secret succeeds during rotation window.
    let prev_header = build_webhook_signature_header(previous, 1_700_000_000, body, None).unwrap();
    let res = verifier
        .verify_at(&prev_header, body, 1_700_000_120)
        .unwrap();
    assert!(res.matched_previous_secret);
    assert_eq!(res.skew_seconds, 120);

    // Multi-v1 header with both secrets matches primary.
    let dual_header =
        build_webhook_signature_header(primary, 1_700_000_000, body, Some(previous)).unwrap();
    let res_dual = verifier
        .verify_at(&dual_header, body, 1_700_000_000)
        .unwrap();
    assert!(!res_dual.matched_previous_secret);
    assert_eq!(res_dual.signature_count, 2);

    // Replay window bounds: 0..=86400 accepted, 86401 rejected.
    assert!(WebhookVerifier::new(primary)
        .unwrap()
        .with_tolerance_seconds(0)
        .is_ok());
    assert!(WebhookVerifier::new(primary)
        .unwrap()
        .with_tolerance_seconds(MAX_TOLERANCE_SECONDS)
        .is_ok());
    assert!(WebhookVerifier::new(primary)
        .unwrap()
        .with_tolerance_seconds(MAX_TOLERANCE_SECONDS + 1)
        .is_err());

    // Skew outside tolerance rejected.
    assert!(matches!(
        verifier.verify_at(&prev_header, body, 1_700_000_301),
        Err(WebhookError::TimestampOutsideTolerance { .. })
    ));

    // Malformed header cases: t=0, negative t, uppercase hex, duplicate t.
    assert!(parse_signature_header(
        "t=0,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )
    .is_err());
    assert!(parse_signature_header(
        "t=-1,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )
    .is_err());
    assert!(parse_signature_header(
        "t=1700000000,v1=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    )
    .is_err());
    assert!(parse_signature_header("t=1700000000,t=1700000000,v1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());

    // Header extractor accepts ONLY a single X-Webhook-Signature, never aliases or duplicates.
    let wrong_only = [("X-Paymos-Signature", prev_header.as_str())]; // never accept X-Paymos-Signature
    assert_eq!(extract_webhook_signature_header(wrong_only), None);

    let duplicate_headers = [
        ("X-Webhook-Signature", prev_header.as_str()),
        ("x-webhook-signature", dual_header.as_str()),
    ];
    assert_eq!(extract_webhook_signature_header(duplicate_headers), None);

    let canonical = [("x-webhook-signature", prev_header.as_str())];
    assert_eq!(
        extract_webhook_signature_header(canonical),
        Some(prev_header.as_str())
    );

    // L-6: reject control characters inside event_id.
    let ctrl_body = br#"{"event_id":"evt_\u000a123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}"#;
    let ctrl_header =
        build_webhook_signature_header(primary, 1_700_000_000, ctrl_body, None).unwrap();
    assert!(matches!(
        verifier.parse_webhook_event(&ctrl_header, ctrl_body, 1_700_000_000),
        Err(WebhookError::InvalidPayload(_))
    ));
}

#[test]
fn rfc9457_headers_and_hardened_fail_closed_redaction_and_truncation() {
    let headers = problem_response_headers();
    assert_eq!(
        headers,
        [
            ("Content-Type", "application/problem+json; charset=utf-8"),
            ("X-Content-Type-Options", "nosniff"),
            ("Cache-Control", "no-store"),
        ]
    );

    // Raw keys and webhook signatures.
    let raw = "auth failed pk_live_abc sk_live_xyz rk_test_123 whsec_999 sig t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    let clean = redact_secrets(raw, &[]);
    assert!(!clean.contains("pk_live_abc"));
    assert!(!clean.contains("sk_live_xyz"));
    assert!(!clean.contains("rk_test_123"));
    assert!(!clean.contains("whsec_999"));
    assert!(!clean.contains("8f62822925c2d12a"));
    assert!(clean.contains(REDACTED));

    // H-01: non-delimiter printable punctuation inside secrets (!, @, #, $).
    let punct_sk = format!("token={}!secret end", "sk_live_");
    assert_eq!(redact_secrets(&punct_sk, &[]), "token=[REDACTED] end");
    let punct_wh = "sig=whsec_foo@bar#baz$123, ok";
    assert_eq!(redact_secrets(punct_wh, &[]), "sig=[REDACTED], ok");

    // H-02: control-character splicing fails closed unconditionally.
    let spliced_lf = format!("err s\n{}sec123", "k_live_");
    assert_eq!(redact_secrets(&spliced_lf, &[]), REDACTED);
    let spliced_nul = "err w\x00hsec_nul999";
    assert_eq!(redact_secrets(spliced_nul, &[]), REDACTED);
    let spliced_ls = format!("err sk_\u{2028}{}", "live_ls999");
    assert_eq!(redact_secrets(&spliced_ls, &[]), REDACTED);

    // H-03: JSON \b, \f, \v, \0 escapes before secrets.
    for esc in [r"\b", r"\f", r"\v", r"\0"] {
        let sample = format!("x{esc}{}esc99", "sk_live_");
        let redacted = redact_secrets(&sample, &[]);
        assert!(
            !redacted.contains("esc99"),
            "escape {esc} leaked secret: {redacted:?}"
        );
        assert!(redacted.contains(REDACTED));
    }

    // H-04 & M-R2-2: braced \u{...}, 8-digit \UXXXXXXXX, UTF-16 surrogate pairs, and lone surrogates.
    let braced = r#"val=\u{73}\u{6b}\u{005f}live_braced42"#;
    assert_eq!(redact_secrets(braced, &[]), "val=[REDACTED]");
    let wide_u = r#"val=\U00000073\U0000006b_live_wide88"#;
    assert_eq!(redact_secrets(wide_u, &[]), "val=[REDACTED]");
    let surrogate_pair = format!(r#"{{"msg":"\uD83E\uDD80{}abc"}}"#, "sk_live_");
    assert_eq!(
        redact_secrets(&surrogate_pair, &[]),
        r#"{"msg":"\uD83E\uDD80[REDACTED]"}"#
    );
    assert_eq!(redact_secrets(r"\uD800whsec_abc", &[]), r"\uD800[REDACTED]");
    assert_eq!(redact_secrets(r"\uDC00whsec_low", &[]), r"\uDC00[REDACTED]");

    // H-05 & L-7: non-ASCII percent/unicode prefixes (%C2%A0, %E2%80%8B, \u0130, \u212a) and raw İ/K.
    let nbsp_pct = format!("x%C2%A0{}nbsp1", "sk_live_");
    assert!(!redact_secrets(&nbsp_pct, &[]).contains("nbsp1"));
    let zwsp_pct = "x%E2%80%8Bwhsec_zwsp1";
    assert!(!redact_secrets(zwsp_pct, &[]).contains("zwsp1"));
    let dotted_i_esc = format!(r#"x\u0130{}doti1"#, "sk_live_");
    assert!(!redact_secrets(&dotted_i_esc, &[]).contains("doti1"));
    let kelvin_esc = format!(r#"x\u212a{}kelv1"#, "sk_live_");
    assert!(!redact_secrets(&kelvin_esc, &[]).contains("kelv1"));
    let raw_unicode_prefixes = format!("İ{}rawi1 Kwhsec_rawk1", "sk_live_");
    let clean_uni = redact_secrets(&raw_unicode_prefixes, &[]);
    assert!(!clean_uni.contains("rawi1"));
    assert!(!clean_uni.contains("rawk1"));

    // H-06: HMAC-SHA256, Bearer, and Basic schemes + control/whitespace/+ separators; Basic realm preserved.
    let hmac_nul =
        "Authorization: HMAC-SHA256%00pk_live_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";
    let clean_hmac_nul = redact_secrets(hmac_nul, &[]);
    assert!(!clean_hmac_nul.contains("AS+pbf8GlSGee9Oh"));
    assert!(clean_hmac_nul.contains(REDACTED));

    let hmac_tab = "header HMAC-SHA256%09pk_live_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";
    let clean_hmac_tab = redact_secrets(hmac_tab, &[]);
    assert!(!clean_hmac_tab.contains("AS+pbf8GlSGee9Oh"));
    assert!(!clean_hmac_tab.contains("pk_live_key"));

    let hmac_plus = "header HMAC-SHA256+rk_live_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";
    let clean_hmac_plus = redact_secrets(hmac_plus, &[]);
    assert!(!clean_hmac_plus.contains("AS+pbf8GlSGee9Oh"));
    assert!(!clean_hmac_plus.contains("rk_live_key"));

    let bearer = "hdr Bearer%09eyJhbGciOiJIUzI1NiJ9.payload.sig";
    let clean_bearer = redact_secrets(bearer, &[]);
    assert!(!clean_bearer.contains("eyJhbGci"));
    assert!(clean_bearer.contains(REDACTED));

    let basic_cred = "hdr Basic dXNlcjpwYXNz";
    assert_eq!(redact_secrets(basic_cred, &[]), "hdr Basic [REDACTED]");

    let basic_realm = r#"WWW-Authenticate: Basic realm="Paymos""#;
    assert_eq!(redact_secrets(basic_realm, &[]), basic_realm);

    // M-R2-1: control-char-spliced auth scheme with [REDACTED] prefix cannot bypass post-verify.
    assert_eq!(
        redact_secrets(
            "Authorization: Be\x00arer [REDACTED]eyJhbGciOiJIUzI1NiJ9",
            &[]
        ),
        REDACTED
    );
    assert_eq!(
        redact_secrets("Authorization: HMAC-\x00SHA256 [REDACTED]:sig123456", &[]),
        REDACTED
    );

    // M-01: standalone v1=<>=16 hex>, reversed v1=...,t=..., spaces after commas, short intermediate segments.
    let standalone_v1 = "sig v1=8f62822925c2d12af1b822edcc1e9392";
    assert_eq!(redact_secrets(standalone_v1, &[]), "sig [REDACTED]");

    let reversed_sig =
        "hdr v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b, t=1700000000";
    assert_eq!(redact_secrets(reversed_sig, &[]), "hdr [REDACTED]");

    let spaced_multi_sig = "hdr t=1700000000, v1=abc, v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    assert_eq!(redact_secrets(spaced_multi_sig, &[]), "hdr [REDACTED]");

    // Benign short v1= token without t= is preserved.
    assert_eq!(redact_secrets("api v1=123 ok", &[]), "api v1=123 ok");

    // Multi-pass percent-encoding (%255F -> %5F -> _) & JSON \u00XX & %0A/%09.
    let multi_pct = "err=sk%255Flive%255Ftop999";
    assert_eq!(redact_secrets(multi_pct, &[]), "err=[REDACTED]");

    let json_u = r#"{"msg":"\u0073\u006b_live_j42"}"#;
    assert!(!redact_secrets(json_u, &[]).contains("j42"));

    let ctrl_lf = format!("prefix%0A{}lf9", "sk_live_");
    assert!(!redact_secrets(&ctrl_lf, &[]).contains("lf9"));

    let ctrl_tab = "prefix%09whsec_tab9";
    assert!(!redact_secrets(ctrl_tab, &[]).contains("tab9"));

    // Deeply nested non-converging percent-encoding fails closed to [REDACTED].
    let deep = "sk%252525252525255Flive_deep9";
    assert_eq!(redact_secrets(deep, &[]), REDACTED);

    // Truncation NEVER splits [REDACTED] and NEVER splits multi-byte UTF-8 scalars.
    let with_secret = format!("err {}a123456 tail", "sk_live_");
    for limit in 4..=19 {
        let truncated = redact_and_truncate(&with_secret, limit, &[]);
        assert!(truncated.len() <= limit, "limit={limit} got {truncated:?}");
        assert!(!truncated.contains("a123456"));
        if truncated.contains('[') {
            assert!(
                truncated.contains(REDACTED),
                "split [REDACTED] at limit={limit}: {truncated:?}"
            );
        }
    }

    let utf8_msg = format!("Price €10 🦀 {}tail9", "sk_live_");
    for limit in 4..=40 {
        let truncated = redact_and_truncate(&utf8_msg, limit, &[]);
        assert!(truncated.len() <= limit);
        assert!(core::str::from_utf8(truncated.as_bytes()).is_ok());
        assert!(!truncated.contains("tail9"));
    }

    // L-6: ProblemDetails::parse strictly respects max_len across all fields.
    let long_problem = r#"{"type":"https://paymos.io/docs/errors/codes#validation_failed","title":"Very Long Validation Title","status":400,"detail":"Long error detail text","code":"validation_failed_long","field":"destination_address","errors":[{"code":"field_required_long","field":"destination_address","message":"Long field message"}]}"#;
    let parsed_small = ProblemDetails::parse(long_problem, 400, &[], 12);
    assert!(parsed_small.type_uri.len() <= 12);
    assert!(parsed_small.title.len() <= 12);
    assert!(parsed_small.detail.len() <= 12);
    assert!(parsed_small.code.as_deref().unwrap().len() <= 12);
    assert!(parsed_small.field.as_deref().unwrap().len() <= 12);
    let f = parsed_small.first_field_error().unwrap();
    assert!(f.code.as_deref().unwrap().len() <= 12);
    assert!(f.field.as_deref().unwrap().len() <= 12);
    assert!(f.message.as_deref().unwrap().len() <= 12);

    // ProblemDetails::new builds canonical type URI and redacts detail.
    let p = ProblemDetails::new(
        "invalid_checkout_url",
        400,
        "Invalid Checkout URL",
        &format!("Rejected {}oops", "sk_live_"),
        Some("url"),
        &[],
    );
    assert_eq!(
        p.type_uri,
        "https://paymos.io/docs/errors/codes#invalid_checkout_url"
    );
    assert_eq!(p.detail, "Rejected [REDACTED]");
}
