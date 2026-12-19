use bevy_app::{App, Update};
use bevy_ecs::event::{EventReader, Events};
use bevy_ecs::schedule::IntoSystemConfigs;
use bevy_ecs::system::{ResMut, Resource};
use bevy_ecs::world::World;
use bevy_paymos::canon::{
    InvoiceStatus, WebhookEventType, API_BASE_URL, CHECKOUT_HOST, SHORT_CHECKOUT_HOST,
};
use bevy_paymos::webhook::{build_webhook_signature_header, WebhookError, WebhookVerifier};
use bevy_paymos::{
    ingest_verified_webhook, PaymosAcceptedAssets, PaymosCheckoutRejected, PaymosCheckoutRequested,
    PaymosCheckoutValidated, PaymosConfig, PaymosPlugin, PaymosSet, PaymosWebhookEvent,
};

#[derive(Resource, Default)]
struct CapturedCheckoutEvents {
    validated: Vec<PaymosCheckoutValidated>,
    rejected: Vec<PaymosCheckoutRejected>,
    webhooks: Vec<PaymosWebhookEvent>,
}

fn capture_validated(
    mut reader: EventReader<PaymosCheckoutValidated>,
    mut log: ResMut<CapturedCheckoutEvents>,
) {
    for ev in reader.read() {
        log.validated.push(ev.clone());
    }
}

fn capture_rejected(
    mut reader: EventReader<PaymosCheckoutRejected>,
    mut log: ResMut<CapturedCheckoutEvents>,
) {
    for ev in reader.read() {
        log.rejected.push(ev.clone());
    }
}

fn capture_webhooks(
    mut reader: EventReader<PaymosWebhookEvent>,
    mut log: ResMut<CapturedCheckoutEvents>,
) {
    for ev in reader.read() {
        log.webhooks.push(ev.clone());
    }
}

#[test]
fn plugin_registers_resources_and_validates_in_single_ordered_update() {
    let mut app = App::new();
    app.add_plugins(PaymosPlugin::default())
        .init_resource::<CapturedCheckoutEvents>()
        .add_systems(
            Update,
            (capture_validated, capture_rejected).after(PaymosSet::ValidateCheckout),
        );

    // Verify resources were registered with canonical metadata and private api_base_url getter.
    let cfg = app.world().resource::<PaymosConfig>();
    assert_eq!(cfg.api_base_url(), API_BASE_URL);
    assert!(cfg.allow_short_checkout_host);

    let assets = app.world().resource::<PaymosAcceptedAssets>();
    assert_eq!(assets.stablecoins, &["USDT", "USDC", "USD1", "DAI"]);
    assert_eq!(assets.gold_backed_assets, &["XAUT"]);
    assert_eq!(assets.deposit_networks.len(), 13);
    assert_eq!(assets.withdrawal_networks.len(), 11);
    assert_eq!(assets.fiat_currencies.len(), 45);

    // Emit both canonical checkout URL forms into the Bevy world.
    {
        let mut reqs = app
            .world_mut()
            .resource_mut::<Events<PaymosCheckoutRequested>>();
        reqs.send(PaymosCheckoutRequested::for_order(
            "order-1001",
            "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
        ));
        reqs.send(PaymosCheckoutRequested::for_order(
            "order-1002",
            "https://pay.paymos.io/i/inv_prod_1",
        ));
    }

    // Single update is sufficient because capture systems are ordered after PaymosSet::ValidateCheckout.
    app.update();

    let captured = app.world().resource::<CapturedCheckoutEvents>();
    assert!(captured.rejected.is_empty());
    assert_eq!(captured.validated.len(), 2);

    assert_eq!(
        captured.validated[0].order_id.as_deref(),
        Some("order-1001")
    );
    assert_eq!(captured.validated[0].host, CHECKOUT_HOST);
    assert_eq!(
        captured.validated[0].invoice_id,
        "inv_74BPZFhr9qy9Uz2fbRkdJX"
    );
    assert_eq!(
        captured.validated[0].url,
        "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"
    );

    assert_eq!(
        captured.validated[1].order_id.as_deref(),
        Some("order-1002")
    );
    assert_eq!(captured.validated[1].host, SHORT_CHECKOUT_HOST);
    assert_eq!(captured.validated[1].invoice_id, "inv_prod_1");
    assert_eq!(
        captured.validated[1].url,
        "https://pay.paymos.io/i/inv_prod_1"
    );
}

#[test]
fn plugin_rejects_malicious_urls_and_redacts_accidental_secrets() {
    let mut app = App::new();
    app.add_plugins(PaymosPlugin::default())
        .init_resource::<CapturedCheckoutEvents>()
        .add_systems(
            Update,
            (capture_validated, capture_rejected).after(PaymosSet::ValidateCheckout),
        );

    let synth_secret = format!("{}{}", "sk_live_", "demo999");

    {
        let mut reqs = app
            .world_mut()
            .resource_mut::<Events<PaymosCheckoutRequested>>();
        reqs.send(PaymosCheckoutRequested::for_order(
            "bad-js",
            "javascript:alert(1)",
        ));
        reqs.send(PaymosCheckoutRequested::for_order(
            "bad-query",
            "https://checkout.paymos.io/invoice/inv_1234?next=https://evil.example",
        ));
        reqs.send(PaymosCheckoutRequested::for_order(
            "bad-port",
            "https://checkout.paymos.io:443/invoice/inv_1234",
        ));
        reqs.send(PaymosCheckoutRequested::for_order(
            format!("leaked-{synth_secret}"),
            format!("https://checkout.paymos.io/invoice/{synth_secret}"),
        ));
    }

    app.update();

    let captured = app.world().resource::<CapturedCheckoutEvents>();
    assert!(captured.validated.is_empty());
    assert_eq!(captured.rejected.len(), 4);

    assert_eq!(captured.rejected[0].code, "invalid_scheme");
    assert_eq!(captured.rejected[1].code, "disallowed_url_component");
    assert_eq!(captured.rejected[2].code, "disallowed_authority");
    assert_eq!(captured.rejected[3].code, "embedded_secret_rejected");
    assert_eq!(
        captured.rejected[3].order_id.as_deref(),
        Some("leaked-[REDACTED]")
    );
    assert!(!captured.rejected[3].reason.contains(&synth_secret));
}

#[test]
fn config_respects_short_host_flag_and_validates_api_base_url() {
    let mut config = PaymosConfig::default()
        .with_allow_short_checkout_host(false)
        .with_prefer_short_checkout_url(true);

    // checkout_url_for_invoice never produces a short URL when allow_short_checkout_host is false.
    assert_eq!(
        config.checkout_url_for_invoice("inv_prod_1").unwrap(),
        "https://checkout.paymos.io/invoice/inv_prod_1"
    );
    assert!(config.set_api_base_url("https://evil.paymos.io").is_err());
    assert_eq!(config.api_base_url(), API_BASE_URL);
    assert!(config.set_api_base_url("https://api.paymos.io").is_ok());

    let mut app = App::new();
    app.add_plugins(PaymosPlugin::new(config))
        .init_resource::<CapturedCheckoutEvents>()
        .add_systems(
            Update,
            (capture_validated, capture_rejected).after(PaymosSet::ValidateCheckout),
        );

    {
        let mut reqs = app
            .world_mut()
            .resource_mut::<Events<PaymosCheckoutRequested>>();
        reqs.send(PaymosCheckoutRequested::new(
            "https://pay.paymos.io/i/inv_prod_1",
        ));
        reqs.send(PaymosCheckoutRequested::new(
            "https://checkout.paymos.io/invoice/inv_prod_1",
        ));
    }

    app.update();

    let captured = app.world().resource::<CapturedCheckoutEvents>();
    assert_eq!(captured.validated.len(), 1);
    assert_eq!(captured.validated[0].host, CHECKOUT_HOST);
    assert_eq!(captured.rejected.len(), 1);
    assert_eq!(captured.rejected[0].code, "short_checkout_host_disabled");
}

#[test]
fn webhook_ingestion_delivers_events_and_fails_closed_when_queue_missing() {
    let verifier = WebhookVerifier::new("whsec_test_secret").unwrap();
    let header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    let body = br#"{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}"#;

    // M-02: bare World without PaymosPlugin fails closed rather than dropping the verified event.
    let mut bare_world = World::new();
    let err = ingest_verified_webhook(&mut bare_world, &verifier, header, body, 1_700_000_000)
        .unwrap_err();
    assert!(matches!(err, WebhookError::Configuration(_)));

    let mut app = App::new();
    app.add_plugins(PaymosPlugin::default())
        .init_resource::<CapturedCheckoutEvents>()
        .add_systems(Update, capture_webhooks);

    let emitted =
        ingest_verified_webhook(app.world_mut(), &verifier, header, body, 1_700_000_000).unwrap();
    assert_eq!(emitted.event_id, "evt_123");
    assert_eq!(
        emitted.known_event_type,
        Some(WebhookEventType::InvoicePaid)
    );
    assert_eq!(emitted.invoice_id(), Some("inv_123"));

    // L-6: invoice_status() returns Some only on invoice.* events, never on withdrawal.* events.
    let wdr_body = br#"{"event_id":"evt_wdr_1","event_type":"withdrawal.cancelled","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"cancelled"}}"#;
    let wdr_header =
        build_webhook_signature_header("whsec_test_secret", 1_700_000_000, wdr_body, None).unwrap();
    let wdr_ev = ingest_verified_webhook(
        app.world_mut(),
        &verifier,
        &wdr_header,
        wdr_body,
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(wdr_ev.invoice_status(), None);

    let inv_body = br#"{"event_id":"evt_inv_2","event_type":"invoice.cancelled","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2","status":"cancelled"}}"#;
    let inv_header =
        build_webhook_signature_header("whsec_test_secret", 1_700_000_000, inv_body, None).unwrap();
    let inv_ev = ingest_verified_webhook(
        app.world_mut(),
        &verifier,
        &inv_header,
        inv_body,
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(inv_ev.invoice_status(), Some(InvoiceStatus::Cancelled));

    app.update();

    let captured = app.world().resource::<CapturedCheckoutEvents>();
    assert_eq!(captured.webhooks.len(), 3);
    assert_eq!(captured.webhooks[0].event_id, "evt_123");
    assert_eq!(captured.webhooks[1].event_id, "evt_wdr_1");
    assert_eq!(captured.webhooks[2].event_id, "evt_inv_2");
}
