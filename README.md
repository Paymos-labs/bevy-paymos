# bevy_paymos

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Bevy 0.15](https://img.shields.io/badge/Bevy-0.15-232326.svg)](https://bevy.org)

Official [Paymos](https://paymos.io) plugin for the [Bevy](https://bevy.org) game engine (Bevy `0.15`, headless `bevy_app` + `bevy_ecs`, `#![forbid(unsafe_code)]`, pure-Rust zero-C cryptography).

`bevy_paymos` bridges Bevy ECS game clients and Rust/Bevy dedicated servers with Paymos Hosted Checkout, canonical `HMAC-SHA256` Merchant API v1 request signing, constant-time `X-Webhook-Signature` verification, and RFC 9457 `ProblemDetails` fail-closed secret redaction.

---

## Security Architecture: Keep Secrets Off Game Clients

> **Critical rule:** Paymos API keys and secrets (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`, `sk_live_*`, `sk_test_*`, and `whsec_*`) **MUST stay strictly on your trusted game backend or headless dedicated server**. **NEVER** embed Paymos credentials in a distributed Bevy game client binary (desktop, mobile, console, or WebAssembly).

1. **Bevy game client (`PaymosPlugin`):**
   - Stores **zero** secrets in `PaymosConfig` (whose `api_base_url` is private and validated against `https://api.paymos.io`).
   - Inserts the canonical `PaymosAcceptedAssets` resource for in-game store UI.
   - Strictly validates every `PaymosCheckoutRequested` URL in `PaymosSet::ValidateCheckout` against the Paymos Hosted Checkout allowlist (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` only) and emits either `PaymosCheckoutValidated` or a secret-redacted `PaymosCheckoutRejected`.
2. **Trusted game backend / Bevy dedicated server (`auth` + `webhook`):**
   - Calls `https://api.paymos.io` (single shared host for both Production `*_live_*` and Sandbox `*_test_*` keys) with `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp: {unix_seconds}`.
   - Calls `GET /v1/time` unsigned (never attaches auth headers).
   - Verifies incoming `X-Webhook-Signature` webhooks in constant time (with optional rotated `previous_secret` and replay window `0..=86400`s) and injects verified `PaymosWebhookEvent` items into Bevy `Events<PaymosWebhookEvent>` (failing closed if `PaymosPlugin` has not registered the event queue).

---

## Installation

Add `bevy_paymos` to your `Cargo.toml` from GitHub:

```toml
[dependencies]
bevy_paymos = { git = "https://github.com/Paymos-labs/bevy-paymos", tag = "v1.0.0" }
```

`bevy_paymos` depends only on headless `bevy_app = "0.15"`, `bevy_ecs = "0.15"`, `serde`, and `serde_json` — no OS windowing, audio, GPU, or OpenSSL/C libraries are required, so both game clients and headless dedicated servers compile cleanly. Tested in CI on Rust `1.85.1` and `stable` (`Cargo.toml` declares `rust-version = "1.80"`).

---

## Quickstart: Bevy Game Client (Client-Safe Checkout Validation)

Order your producer and consumer systems around `PaymosSet::ValidateCheckout` for deterministic single-frame delivery:

```rust
use bevy_app::{App, Update};
use bevy_ecs::event::{EventReader, EventWriter};
use bevy_ecs::schedule::IntoSystemConfigs;
use bevy_paymos::{
    PaymosCheckoutRejected, PaymosCheckoutRequested, PaymosCheckoutValidated, PaymosPlugin,
    PaymosSet,
};

fn request_checkout(mut writer: EventWriter<PaymosCheckoutRequested>) {
    // URL returned by your trusted game backend after calling POST https://api.paymos.io/v1/invoices
    writer.send(PaymosCheckoutRequested::for_order(
        "order-42",
        "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
    ));
}

fn on_checkout_validated(mut events: EventReader<PaymosCheckoutValidated>) {
    for ev in events.read() {
        // Safe to launch `ev.url` in the player's external browser.
        println!("Opening Paymos checkout {} for order {:?}", ev.url, ev.order_id);
    }
}

fn on_checkout_rejected(mut events: EventReader<PaymosCheckoutRejected>) {
    for ev in events.read() {
        eprintln!("Rejected checkout [{}]: {}", ev.code, ev.reason);
    }
}

fn main() {
    let mut app = App::new();
    app.add_plugins(PaymosPlugin::default())
        .add_systems(Update, request_checkout.before(PaymosSet::ValidateCheckout))
        .add_systems(
            Update,
            (on_checkout_validated, on_checkout_rejected).after(PaymosSet::ValidateCheckout),
        );
    app.update();
}
```

---

## Quickstart: Trusted Game Server (Signing & Webhooks)

### Signing Merchant API v1 Requests (`https://api.paymos.io`)

```rust
use bevy_paymos::auth::{sign_request, ApiCredentials, AuthError};

fn sign_invoice_create(
    api_key: &str,
    api_secret: &str,
    timestamp_unix: u64,
) -> Result<[(&'static str, String); 2], AuthError> {
    let creds = ApiCredentials::new(api_key, api_secret)?;
    let body = br#"{"project_id":"prj_1","amount":"10.00","currency":"USD","external_order_id":"order-42"}"#;
    let signed = sign_request(&creds, "POST", "/v1/invoices", "", body, timestamp_unix)?;
    Ok(signed.auth_headers())
}
```

- Payment keys (`pk_live_*` / `pk_test_*`) sign `/v1/invoices*`, `/v1/refunds*`, and `/v1/payment-channels*`.
- Payout keys (`rk_live_*` / `rk_test_*`) sign `/v1/balances*`, `/v1/withdrawals*`, and `/v1/sandbox/withdrawals*`.
- `/v1/time` is always unsigned (`unsigned_time_request_headers()` + `parse_server_time()`).

### Verifying Webhooks and Delivering `PaymosWebhookEvent` into Bevy ECS

```rust
use bevy_app::App;
use bevy_paymos::webhook::{WebhookError, WebhookVerifier};
use bevy_paymos::{ingest_verified_webhook, PaymosPlugin, PaymosWebhookEvent};

fn handle_webhook(
    server_app: &mut App,
    signature_header: &str,
    raw_body_bytes: &[u8],
    now_unix_seconds: i64,
) -> Result<PaymosWebhookEvent, WebhookError> {
    let verifier = WebhookVerifier::new("whsec_live_primary")?
        .with_previous_secret("whsec_live_previous")?
        .with_tolerance_seconds(300)?;

    let event = ingest_verified_webhook(
        server_app.world_mut(),
        &verifier,
        signature_header,
        raw_body_bytes,
        now_unix_seconds,
    )?;
    server_app.update();
    Ok(event)
}

fn build_server_app() -> App {
    let mut app = App::new();
    app.add_plugins(PaymosPlugin::default());
    app
}
```

---

## Paymos Platform Overview

- **Custody & Balances:** Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger). No reserves, no rolling reserves, no forced asset conversion.
- **Supported Assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and **gold-backed `XAUT`** (6 invoice decimal places).
- **Supported Networks:** **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); **11 Payment Channel and withdrawal networks** (`NEAR` and `SUI` are deposit-only).
- **Fiat Pricing Currencies:** **45 ISO 4217 currencies** (`JPY`, `KRW`, `VND`, `CLP` at 0 decimals; `BHD`, `KWD` at 3 decimals; 39 currencies at 2 decimals).
- **Pricing:** 1.0% standard incoming processing fee per settled incoming transfer (reduced down to 0.3% on request for high-volume merchants); 0% Paymos withdrawal commission (disclosed subsidised network fee only).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

### Documentation Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & Wire Contract](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks) & [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

---

## License

Dual-licensed under either of:

- MIT license ([LICENSE-MIT](https://github.com/Paymos-labs/bevy-paymos/blob/main/LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](https://github.com/Paymos-labs/bevy-paymos/blob/main/LICENSE-APACHE))

at your option, following standard Bevy ecosystem licensing.
