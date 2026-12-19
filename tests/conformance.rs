//! Self-contained Paymos cross-SDK conformance suite pinning all 20/20 cryptographic
//! vectors (3 request signing + 1 standard multi-v1 webhook + 16 TON raw/friendly/v1/v2
//! webhooks) and RFC 9457 ProblemDetails envelopes from `sdk-conformance/contract.json`.

use bevy_paymos::auth::{build_canonical_query, sign_request, ApiCredentials};
use bevy_paymos::problem::ProblemDetails;
use bevy_paymos::webhook::WebhookVerifier;
use serde_json::{json, Value};

fn lookup_path<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = value;
    for segment in path {
        cur = cur.get(*segment)?;
    }
    Some(cur)
}

#[test]
fn vector_01_post_signing() {
    let creds = ApiCredentials::new("pk_test_key", "sk_test_secret").unwrap();
    let body = br#"{"amount":"10.00"}"#;
    let signed = sign_request(&creds, "POST", "/v1/invoices", "", body, 1_700_000_000).unwrap();

    assert_eq!(
        signed.body_hash,
        "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    );
    assert_eq!(
        signed.signature,
        "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    );
    assert_eq!(
        signed.authorization,
        "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    );
    assert_eq!(
        signed.auth_headers(),
        [
            (
                "Authorization",
                "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=".to_owned()
            ),
            ("X-Request-Timestamp", "1700000000".to_owned()),
        ]
    );
}

#[test]
fn vector_02_post_empty_body_signing() {
    let creds = ApiCredentials::new("pk_test_key", "sk_test_secret").unwrap();
    let signed = sign_request(
        &creds,
        "POST",
        "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
        "",
        b"",
        1_700_000_000,
    )
    .unwrap();

    assert_eq!(signed.body_hash, "");
    assert_eq!(
        signed.signature,
        "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    );
    assert_eq!(
        signed.authorization,
        "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    );
}

#[test]
fn vector_03_get_query_signing() {
    let creds = ApiCredentials::new("pk_test_key", "sk_test_secret").unwrap();
    let query = build_canonical_query(&[
        ("status", "paid_over"),
        ("project_id", "prj/a"),
        ("limit", "50"),
        ("status", "paid"),
    ])
    .unwrap();
    assert_eq!(
        query,
        "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    );

    let signed = sign_request(&creds, "GET", "/v1/invoices", &query, b"", 1_700_000_000).unwrap();
    assert_eq!(signed.body_hash, "");
    assert_eq!(
        signed.signature,
        "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    );
}

#[test]
fn vector_04_standard_multi_v1_webhook() {
    let verifier = WebhookVerifier::new("whsec_test_secret")
        .unwrap()
        .with_tolerance_seconds(300)
        .unwrap();
    let header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    let body = br#"{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}"#;

    let verified = verifier.verify_at(header, body, 1_700_000_000).unwrap();
    assert_eq!(verified.timestamp, 1_700_000_000);
    assert_eq!(verified.matched_signature_index, 1);
    assert_eq!(verified.signature_count, 2);
    assert!(!verified.matched_previous_secret);

    let event = verifier
        .parse_webhook_event_strict(header, body, 1_700_000_000)
        .unwrap();
    assert_eq!(event.event_id, "evt_123");
    assert_eq!(event.event_type, "invoice.paid");
    assert_eq!(event.version, 1);
    assert_eq!(event.occurred_at, 1_700_000_000);
    assert_eq!(event.invoice_id(), Some("inv_123"));
}

struct TonVector {
    name: &'static str,
    event_id: &'static str,
    event_type: &'static str,
    version: u32,
    header: &'static str,
    raw_body: &'static str,
    expect: Vec<(Vec<&'static str>, Value)>,
}

#[test]
fn vectors_05_through_20_ton_webhooks() {
    let verifier = WebhookVerifier::new("whsec_sdk_fixture").unwrap();
    let now = 1_700_000_000;

    let raw_addr = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e";
    let raw_contract = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe";
    let friendly_addr = "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA";
    let friendly_contract = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs";

    let vectors = vec![
        // 5: invoice_raw
        TonVector {
            name: "invoice_raw",
            event_id: "evt_invoice_raw",
            event_type: "invoice.paid",
            version: 1,
            header:
                "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
            raw_body: r#"{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}"#,
            expect: vec![
                (vec!["payment", "address"], json!(raw_addr)),
                (vec!["payment", "contract_address"], json!(raw_contract)),
                (vec!["payment", "expected"], json!("10.50")),
                (vec!["payment", "network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 6: withdrawal_raw
        TonVector {
            name: "withdrawal_raw",
            event_id: "evt_withdrawal_raw",
            event_type: "withdrawal.completed",
            version: 1,
            header:
                "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
            raw_body: r#"{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}"#,
            expect: vec![
                (vec!["destination_address"], json!(raw_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 7: refund_raw
        TonVector {
            name: "refund_raw",
            event_id: "evt_refund_raw",
            event_type: "withdrawal.completed",
            version: 1,
            header:
                "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
            raw_body: r#"{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}"#,
            expect: vec![
                (vec!["destination_address"], json!(raw_addr)),
                (vec!["first_sender"], json!(raw_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
                (vec!["invoice_id"], json!("inv_1")),
                (vec!["mode"], json!("overpayment")),
                (vec!["external_order_id"], json!("refund-order-1")),
                (vec!["is_final"], json!(true)),
                (vec!["created_at"], json!(1_700_000_000)),
                (vec!["completed_at"], json!(1_700_000_000)),
            ],
        },
        // 8: channel_deposit_raw
        TonVector {
            name: "channel_deposit_raw",
            event_id: "evt_channel_deposit_raw",
            event_type: "payment_channel.deposit.confirmed",
            version: 1,
            header:
                "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
            raw_body: r#"{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}"#,
            expect: vec![
                (vec!["contract_address"], json!(raw_contract)),
                (vec!["source_address"], json!(raw_addr)),
                (vec!["destination_address"], json!(raw_addr)),
                (vec!["gross"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 9: invoice_friendly
        TonVector {
            name: "invoice_friendly",
            event_id: "evt_invoice_friendly",
            event_type: "invoice.paid",
            version: 1,
            header:
                "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
            raw_body: r#"{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}"#,
            expect: vec![
                (vec!["payment", "address"], json!(friendly_addr)),
                (
                    vec!["payment", "contract_address"],
                    json!(friendly_contract),
                ),
                (vec!["payment", "expected"], json!("10.50")),
                (vec!["payment", "network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 10: withdrawal_friendly
        TonVector {
            name: "withdrawal_friendly",
            event_id: "evt_withdrawal_friendly",
            event_type: "withdrawal.completed",
            version: 1,
            header:
                "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
            raw_body: r#"{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}"#,
            expect: vec![
                (vec!["destination_address"], json!(friendly_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 11: refund_friendly
        TonVector {
            name: "refund_friendly",
            event_id: "evt_refund_friendly",
            event_type: "withdrawal.completed",
            version: 1,
            header:
                "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
            raw_body: r#"{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}"#,
            expect: vec![
                (vec!["destination_address"], json!(friendly_addr)),
                (vec!["first_sender"], json!(friendly_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
                (vec!["invoice_id"], json!("inv_1")),
                (vec!["mode"], json!("overpayment")),
                (vec!["external_order_id"], json!("refund-order-1")),
                (vec!["is_final"], json!(true)),
                (vec!["created_at"], json!(1_700_000_000)),
                (vec!["completed_at"], json!(1_700_000_000)),
                (vec!["type"], json!("refund")),
                (vec!["project_id"], json!("prj_1")),
            ],
        },
        // 12: channel_deposit_friendly
        TonVector {
            name: "channel_deposit_friendly",
            event_id: "evt_channel_deposit_friendly",
            event_type: "payment_channel.deposit.confirmed",
            version: 1,
            header:
                "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
            raw_body: r#"{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}"#,
            expect: vec![
                (vec!["contract_address"], json!(friendly_contract)),
                (vec!["source_address"], json!(friendly_addr)),
                (vec!["destination_address"], json!(friendly_addr)),
                (vec!["gross"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 13: invoice_v1
        TonVector {
            name: "invoice_v1",
            event_id: "evt_invoice_v1",
            event_type: "invoice.paid",
            version: 1,
            header:
                "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
            raw_body: r#"{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}"#,
            expect: vec![
                (vec!["payment", "address"], json!(raw_addr)),
                (vec!["payment", "contract_address"], json!(raw_contract)),
                (vec!["payment", "expected"], json!("10.50")),
                (vec!["payment", "network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 14: withdrawal_v1
        TonVector {
            name: "withdrawal_v1",
            event_id: "evt_withdrawal_v1",
            event_type: "withdrawal.completed",
            version: 1,
            header:
                "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
            raw_body: r#"{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}"#,
            expect: vec![
                (vec!["destination_address"], json!(raw_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 15: refund_v1
        TonVector {
            name: "refund_v1",
            event_id: "evt_refund_v1",
            event_type: "withdrawal.completed",
            version: 1,
            header:
                "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
            raw_body: r#"{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}"#,
            expect: vec![
                (vec!["destination_address"], json!(raw_addr)),
                (vec!["first_sender"], json!(raw_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
                (vec!["type"], json!("refund")),
                (vec!["invoice_id"], json!("inv_1")),
            ],
        },
        // 16: channel_deposit_v1
        TonVector {
            name: "channel_deposit_v1",
            event_id: "evt_channel_deposit_v1",
            event_type: "payment_channel.deposit.confirmed",
            version: 1,
            header:
                "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
            raw_body: r#"{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}"#,
            expect: vec![
                (vec!["contract_address"], json!(raw_contract)),
                (vec!["source_address"], json!(raw_addr)),
                (vec!["destination_address"], json!(raw_addr)),
                (vec!["gross"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 17: invoice_v2
        TonVector {
            name: "invoice_v2",
            event_id: "evt_invoice_v2",
            event_type: "invoice.paid",
            version: 2,
            header:
                "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
            raw_body: r#"{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}"#,
            expect: vec![
                (vec!["payment", "address"], json!(friendly_addr)),
                (
                    vec!["payment", "contract_address"],
                    json!(friendly_contract),
                ),
                (vec!["payment", "expected"], json!("10.50")),
                (vec!["payment", "network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 18: withdrawal_v2
        TonVector {
            name: "withdrawal_v2",
            event_id: "evt_withdrawal_v2",
            event_type: "withdrawal.completed",
            version: 2,
            header:
                "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
            raw_body: r#"{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}"#,
            expect: vec![
                (vec!["destination_address"], json!(friendly_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
        // 19: refund_v2
        TonVector {
            name: "refund_v2",
            event_id: "evt_refund_v2",
            event_type: "withdrawal.completed",
            version: 2,
            header:
                "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
            raw_body: r#"{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}"#,
            expect: vec![
                (vec!["destination_address"], json!(friendly_addr)),
                (vec!["first_sender"], json!(friendly_addr)),
                (vec!["amount"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
                (vec!["type"], json!("refund")),
                (vec!["invoice_id"], json!("inv_1")),
            ],
        },
        // 20: channel_deposit_v2
        TonVector {
            name: "channel_deposit_v2",
            event_id: "evt_channel_deposit_v2",
            event_type: "payment_channel.deposit.confirmed",
            version: 2,
            header:
                "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
            raw_body: r#"{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}"#,
            expect: vec![
                (vec!["contract_address"], json!(friendly_contract)),
                (vec!["source_address"], json!(friendly_addr)),
                (vec!["destination_address"], json!(friendly_addr)),
                (vec!["gross"], json!("10.50")),
                (vec!["network"], json!("TON")),
                (vec!["is_test"], json!(false)),
            ],
        },
    ];

    assert_eq!(vectors.len(), 16);

    for vec in vectors {
        let ev = verifier
            .parse_webhook_event_strict(vec.header, vec.raw_body.as_bytes(), now)
            .unwrap_or_else(|err| panic!("vector '{}' failed: {err}", vec.name));
        assert_eq!(ev.event_id, vec.event_id, "vector {}", vec.name);
        assert_eq!(ev.event_type, vec.event_type, "vector {}", vec.name);
        assert_eq!(ev.version, vec.version, "vector {}", vec.name);
        assert!(ev.known_event_type.is_some(), "vector {}", vec.name);
        for (path, expected_value) in &vec.expect {
            let actual = lookup_path(&ev.data, path);
            assert_eq!(
                actual,
                Some(expected_value),
                "vector {} path {:?}",
                vec.name,
                path
            );
        }
    }
}

#[test]
fn problem_details_flat_and_multi_conformance() {
    let flat_json = r#"{"type":"about:blank","title":"Conflict","status":409,"detail":"Conflict.","code":"conflict","field":"client_request_id"}"#;
    let flat = ProblemDetails::parse(flat_json, 409, &[], 512);
    assert_eq!(flat.type_uri, "about:blank");
    assert_eq!(flat.title, "Conflict");
    assert_eq!(flat.status, 409);
    assert_eq!(flat.category(), "conflict");
    assert_eq!(flat.code.as_deref(), Some("conflict"));
    assert_eq!(flat.field.as_deref(), Some("client_request_id"));
    assert!(flat.first_field_error().is_none());

    let multi_json = r#"{"type":"about:blank","title":"Bad Request","status":400,"detail":"Validation failed.","code":"validation_failed","errors":[{"code":"field_required","field":"address","message":"Required."}]}"#;
    let multi = ProblemDetails::parse(multi_json, 400, &[], 512);
    assert_eq!(multi.status, 400);
    assert_eq!(multi.category(), "validation");
    assert_eq!(multi.code.as_deref(), Some("validation_failed"));
    assert_eq!(multi.errors.len(), 1);
    let first = multi.first_field_error().expect("expected one field error");
    assert_eq!(first.code.as_deref(), Some("field_required"));
    assert_eq!(first.field.as_deref(), Some("address"));
    assert_eq!(first.message.as_deref(), Some("Required."));
}
