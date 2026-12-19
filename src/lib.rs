//! Paymos Hosted Checkout, HMAC-SHA256 backend signing, and webhook verification plugin for Bevy.
//!
//! # Security Architecture (Client vs. Server Separation)
//!
//! Paymos API keys and secrets (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`,
//! `sk_live_*`, `sk_test_*`, and `whsec_*`) **MUST stay strictly on your trusted game backend
//! or headless dedicated server**. **NEVER** ship Paymos credentials inside a distributed
//! Bevy game client binary (desktop, mobile, console, or WASM).
//!
//! - **In Bevy game clients:** Add [`PaymosPlugin`] (which stores zero secrets in
//!   [`PaymosConfig`] and inserts [`PaymosAcceptedAssets`]), request a Hosted Checkout URL
//!   from your own game backend, emit [`PaymosCheckoutRequested`], and open the validated URL
//!   from [`PaymosCheckoutValidated`] in the player's browser.
//! - **In Bevy dedicated servers / game backends:** Use [`auth::ApiCredentials`] +
//!   [`auth::sign_request`] to call `https://api.paymos.io` and [`webhook::WebhookVerifier`] +
//!   [`ingest_verified_webhook`] to verify `X-Webhook-Signature` payloads and emit
//!   [`PaymosWebhookEvent`] into your Bevy ECS world.
//!
//! # Deterministic ECS Ordering Example
//!
//! ```
//! use bevy_app::{App, Update};
//! use bevy_ecs::event::{EventReader, EventWriter};
//! use bevy_ecs::schedule::IntoSystemConfigs;
//! use bevy_paymos::{
//!     PaymosCheckoutRequested, PaymosCheckoutValidated, PaymosPlugin, PaymosSet,
//! };
//!
//! fn emit_checkout(mut writer: EventWriter<PaymosCheckoutRequested>) {
//!     writer.send(PaymosCheckoutRequested::for_order(
//!         "order-42",
//!         "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
//!     ));
//! }
//!
//! fn read_validated(mut reader: EventReader<PaymosCheckoutValidated>) {
//!     let events: Vec<_> = reader.read().collect();
//!     assert_eq!(events.len(), 1);
//!     assert_eq!(events[0].invoice_id, "inv_74BPZFhr9qy9Uz2fbRkdJX");
//! }
//!
//! let mut app = App::new();
//! app.add_plugins(PaymosPlugin::default())
//!     .add_systems(Update, emit_checkout.before(PaymosSet::ValidateCheckout))
//!     .add_systems(Update, read_validated.after(PaymosSet::ValidateCheckout));
//! app.update();
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod auth;
pub mod canon;
pub mod checkout;
pub mod crypto;
pub mod problem;
pub mod webhook;

use core::str::FromStr;

use bevy_app::{App, Plugin, Update};
use bevy_ecs::event::{Event, EventReader, EventWriter, Events};
use bevy_ecs::schedule::{IntoSystemConfigs, SystemSet};
use bevy_ecs::system::{Res, Resource};
use bevy_ecs::world::World;

use crate::canon::{
    CryptoAsset, FiatCurrency, InvoiceStatus, NetworkInfo, WebhookEventType, API_BASE_URL,
    CHECKOUT_HOST, CRYPTO_ASSETS, DEPOSIT_NETWORKS, DEPOSIT_ONLY_NETWORKS, FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS, NETWORKS, PAYMENT_CHANNEL_NETWORKS, STABLECOINS, WITHDRAWAL_NETWORKS,
};
use crate::checkout::{validate_api_base_url, validate_checkout_url, CheckoutError};
use crate::problem::redact_and_truncate;
use crate::webhook::{WebhookError, WebhookVerifier};

/// Bevy ECS system sets registered by [`PaymosPlugin`].
#[derive(SystemSet, Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PaymosSet {
    /// Validates incoming [`PaymosCheckoutRequested`] events and emits
    /// [`PaymosCheckoutValidated`] or [`PaymosCheckoutRejected`].
    ValidateCheckout,
}

/// Client-safe Paymos Bevy plugin configuration resource.
///
/// Intentionally holds **zero** API keys, API secrets, or webhook secrets so client builds
/// cannot accidentally embed credentials in ECS resources. The API base URL field is private
/// and always validated against `https://api.paymos.io`.
#[derive(Resource, Clone, Debug, Eq, PartialEq)]
pub struct PaymosConfig {
    api_base_url: String,
    /// When `true` (default), allows both `https://checkout.paymos.io/invoice/{id}` and
    /// `https://pay.paymos.io/i/{id}`. When `false`, restricts checkout URLs strictly to
    /// `https://checkout.paymos.io/invoice/{id}`.
    pub allow_short_checkout_host: bool,
    /// When `true` (and `allow_short_checkout_host` is also `true`), helper builders prefer
    /// `https://pay.paymos.io/i/{id}`; otherwise they emit
    /// `https://checkout.paymos.io/invoice/{id}` (default).
    pub prefer_short_checkout_url: bool,
}

impl Default for PaymosConfig {
    fn default() -> Self {
        Self {
            api_base_url: API_BASE_URL.to_owned(),
            allow_short_checkout_host: true,
            prefer_short_checkout_url: false,
        }
    }
}

impl PaymosConfig {
    /// Constructs a validated [`PaymosConfig`] with an explicit API base URL.
    ///
    /// Only `https://api.paymos.io` is permitted (Production and Sandbox share this host).
    ///
    /// # Errors
    ///
    /// Returns [`CheckoutError`] if `api_base_url` is not strictly `https://api.paymos.io`.
    pub fn with_api_base_url(api_base_url: &str) -> Result<Self, CheckoutError> {
        let canonical = validate_api_base_url(api_base_url)?;
        Ok(Self {
            api_base_url: canonical.to_owned(),
            ..Self::default()
        })
    }

    /// Returns the validated Paymos Merchant API base URL (`https://api.paymos.io`).
    #[must_use]
    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    /// Updates the Paymos Merchant API base URL after strict validation.
    ///
    /// # Errors
    ///
    /// Returns [`CheckoutError`] if `api_base_url` is not strictly `https://api.paymos.io`.
    pub fn set_api_base_url(&mut self, api_base_url: &str) -> Result<(), CheckoutError> {
        let canonical = validate_api_base_url(api_base_url)?;
        self.api_base_url = canonical.to_owned();
        Ok(())
    }

    /// Configures whether short `https://pay.paymos.io/i/{id}` URLs are accepted.
    #[must_use]
    pub const fn with_allow_short_checkout_host(mut self, allow: bool) -> Self {
        self.allow_short_checkout_host = allow;
        self
    }

    /// Configures whether helper builders prefer `https://pay.paymos.io/i/{id}` when allowed.
    #[must_use]
    pub const fn with_prefer_short_checkout_url(mut self, prefer: bool) -> Self {
        self.prefer_short_checkout_url = prefer;
        self
    }

    /// Builds a validated Hosted Checkout URL respecting both `allow_short_checkout_host` and
    /// `prefer_short_checkout_url`.
    ///
    /// When `allow_short_checkout_host` is `false`, this always builds the canonical
    /// `https://checkout.paymos.io/invoice/{id}` URL so emitted URLs are never self-rejected.
    ///
    /// # Errors
    ///
    /// Returns [`CheckoutError`] if `invoice_id` is invalid.
    pub fn checkout_url_for_invoice(&self, invoice_id: &str) -> Result<String, CheckoutError> {
        if self.prefer_short_checkout_url && self.allow_short_checkout_host {
            checkout::build_short_checkout_url(invoice_id)
        } else {
            checkout::build_checkout_url(invoice_id)
        }
    }
}

/// Bevy ECS resource exposing Paymos's canonical accepted assets, networks, and fiat currencies.
///
/// Automatically inserted by [`PaymosPlugin`]. Strictly separates the 4 stablecoins
/// (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) from gold-backed `XAUT` (6 invoice
/// decimals), and separates the 13 deposit networks from the 11 Payment Channel and
/// withdrawal networks (`NEAR` and `SUI` are deposit-only).
#[derive(Resource, Clone, Debug, Eq, PartialEq)]
pub struct PaymosAcceptedAssets {
    /// The 4 supported stablecoins (2 invoice decimal places).
    pub stablecoins: &'static [&'static str],
    /// The 1 supported gold-backed asset (`XAUT`, 6 invoice decimal places).
    pub gold_backed_assets: &'static [&'static str],
    /// Metadata for all 5 supported crypto assets.
    pub crypto_assets: &'static [CryptoAsset],
    /// All 13 mainnet deposit networks.
    pub deposit_networks: &'static [&'static str],
    /// All 11 Payment Channel networks (`NEAR` and `SUI` excluded).
    pub payment_channel_networks: &'static [&'static str],
    /// All 11 withdrawal networks (`NEAR` and `SUI` excluded).
    pub withdrawal_networks: &'static [&'static str],
    /// The 2 deposit-only networks (`NEAR`, `SUI`).
    pub deposit_only_networks: &'static [&'static str],
    /// Full metadata for all 13 mainnet networks.
    pub networks: &'static [NetworkInfo],
    /// All 45 supported ISO 4217 fiat invoice pricing currencies and minor units.
    pub fiat_currencies: &'static [FiatCurrency],
}

impl Default for PaymosAcceptedAssets {
    fn default() -> Self {
        Self {
            stablecoins: &STABLECOINS,
            gold_backed_assets: &GOLD_BACKED_ASSETS,
            crypto_assets: &CRYPTO_ASSETS,
            deposit_networks: &DEPOSIT_NETWORKS,
            payment_channel_networks: &PAYMENT_CHANNEL_NETWORKS,
            withdrawal_networks: &WITHDRAWAL_NETWORKS,
            deposit_only_networks: &DEPOSIT_ONLY_NETWORKS,
            networks: &NETWORKS,
            fiat_currencies: &FIAT_CURRENCIES,
        }
    }
}

impl PaymosAcceptedAssets {
    /// Returns `true` if `code` is one of the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`).
    #[must_use]
    pub fn is_stablecoin(&self, code: &str) -> bool {
        canon::is_stablecoin(code)
    }

    /// Returns `true` if `code` is gold-backed `XAUT`.
    #[must_use]
    pub fn is_gold_backed_asset(&self, code: &str) -> bool {
        canon::is_gold_backed_asset(code)
    }

    /// Returns invoice decimal places for a supported crypto asset (`2` for stablecoins, `6` for `XAUT`).
    #[must_use]
    pub fn asset_decimals(&self, code: &str) -> Option<u8> {
        canon::asset_decimals(code)
    }

    /// Returns `true` if `code` is one of the 13 deposit networks.
    #[must_use]
    pub fn is_deposit_network(&self, code: &str) -> bool {
        canon::is_deposit_network(code)
    }

    /// Returns `true` if `code` is one of the 11 withdrawal networks.
    #[must_use]
    pub fn is_withdrawal_network(&self, code: &str) -> bool {
        canon::is_withdrawal_network(code)
    }

    /// Returns ISO 4217 minor units (`0`, `2`, or `3`) for one of the 45 supported fiat currencies.
    #[must_use]
    pub fn fiat_minor_units(&self, code: &str) -> Option<u8> {
        canon::fiat_minor_units(code)
    }
}

/// Event emitted by game UI or store systems requesting validation of a Paymos Hosted Checkout URL.
#[derive(Event, Clone, Debug, Eq, PartialEq)]
pub struct PaymosCheckoutRequested {
    /// Optional game/merchant order identifier for correlating validated/rejected events.
    pub order_id: Option<String>,
    /// Candidate Hosted Checkout URL returned by your trusted game backend.
    pub checkout_url: String,
}

impl PaymosCheckoutRequested {
    /// Creates a checkout request without an order correlation ID.
    #[must_use]
    pub fn new(checkout_url: impl Into<String>) -> Self {
        Self {
            order_id: None,
            checkout_url: checkout_url.into(),
        }
    }

    /// Creates a checkout request tagged with a merchant/game order identifier.
    #[must_use]
    pub fn for_order(order_id: impl Into<String>, checkout_url: impl Into<String>) -> Self {
        Self {
            order_id: Some(order_id.into()),
            checkout_url: checkout_url.into(),
        }
    }
}

/// Event emitted by [`validate_checkout_requests`] when a Hosted Checkout URL passes strict
/// Paymos allowlist validation (`https://checkout.paymos.io/invoice/{id}` or
/// `https://pay.paymos.io/i/{id}`).
#[derive(Event, Clone, Debug, Eq, PartialEq)]
pub struct PaymosCheckoutValidated {
    /// Redacted optional order correlation identifier copied from [`PaymosCheckoutRequested`].
    pub order_id: Option<String>,
    /// Validated Paymos invoice identifier.
    pub invoice_id: String,
    /// Validated lowercase Hosted Checkout hostname (`checkout.paymos.io` or `pay.paymos.io`).
    pub host: String,
    /// Canonical validated HTTPS URL safe to hand to an external browser launcher.
    pub url: String,
}

/// Event emitted by [`validate_checkout_requests`] when a Hosted Checkout URL fails validation.
///
/// The `reason` and `order_id` fields are always passed through fail-closed secret redaction
/// before emission so accidental secret leakage cannot reach logs or HUD diagnostics.
#[derive(Event, Clone, Debug, Eq, PartialEq)]
pub struct PaymosCheckoutRejected {
    /// Redacted optional order correlation identifier copied from [`PaymosCheckoutRequested`].
    pub order_id: Option<String>,
    /// Stable machine-readable rejection code.
    pub code: &'static str,
    /// Redacted human-readable explanation of why the checkout URL was rejected.
    pub reason: String,
}

/// Verified Paymos webhook event delivered into Bevy ECS systems (server-side).
#[derive(Event, Clone, Debug, PartialEq)]
pub struct PaymosWebhookEvent {
    /// Stable Paymos event identifier for idempotent deduplication.
    pub event_id: String,
    /// Exact wire event type string (e.g. `invoice.paid`, `payment_channel.deposit.confirmed`).
    pub event_type: String,
    /// Parsed canonical [`WebhookEventType`] when recognized (`None` for forward-compatible newer types).
    pub known_event_type: Option<WebhookEventType>,
    /// Webhook payload schema version (`>= 1`).
    pub version: u32,
    /// Event creation timestamp in Unix seconds.
    pub occurred_at: i64,
    /// Verified JSON object `data` payload.
    pub data: serde_json::Value,
}

impl PaymosWebhookEvent {
    /// Returns `data.invoice_id` when present as a string.
    #[must_use]
    pub fn invoice_id(&self) -> Option<&str> {
        self.data
            .get("invoice_id")
            .and_then(serde_json::Value::as_str)
    }

    /// Returns `data.withdrawal_id` when present as a string.
    #[must_use]
    pub fn withdrawal_id(&self) -> Option<&str> {
        self.data
            .get("withdrawal_id")
            .and_then(serde_json::Value::as_str)
    }

    /// Returns `data.is_test` when present as a boolean.
    #[must_use]
    pub fn is_test(&self) -> Option<bool> {
        self.data
            .get("is_test")
            .and_then(serde_json::Value::as_bool)
    }

    /// Returns `data.is_final` when present as a boolean.
    #[must_use]
    pub fn is_final(&self) -> Option<bool> {
        self.data
            .get("is_final")
            .and_then(serde_json::Value::as_bool)
    }

    /// Parses `data.status` as a canonical [`InvoiceStatus`] when this event is an
    /// `invoice.*` event and `data.status` is recognized.
    #[must_use]
    pub fn invoice_status(&self) -> Option<InvoiceStatus> {
        if !self.event_type.starts_with("invoice.") {
            return None;
        }
        self.data
            .get("status")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| InvoiceStatus::from_str(s).ok())
    }
}

/// Bevy ECS plugin registering Paymos resources, checkout/webhook events, and the
/// [`validate_checkout_requests`] system in [`PaymosSet::ValidateCheckout`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PaymosPlugin {
    config: PaymosConfig,
}

impl PaymosPlugin {
    /// Creates a [`PaymosPlugin`] with an explicit client-safe [`PaymosConfig`].
    #[must_use]
    pub const fn new(config: PaymosConfig) -> Self {
        Self { config }
    }
}

impl Plugin for PaymosPlugin {
    fn build(&self, app: &mut App) {
        app.insert_resource(self.config.clone())
            .init_resource::<PaymosAcceptedAssets>()
            .add_event::<PaymosCheckoutRequested>()
            .add_event::<PaymosCheckoutValidated>()
            .add_event::<PaymosCheckoutRejected>()
            .add_event::<PaymosWebhookEvent>()
            .add_systems(
                Update,
                validate_checkout_requests.in_set(PaymosSet::ValidateCheckout),
            );
    }
}

/// Bevy `Update` system that strictly validates every [`PaymosCheckoutRequested`] event and emits
/// either [`PaymosCheckoutValidated`] or a redacted [`PaymosCheckoutRejected`].
pub fn validate_checkout_requests(
    config: Res<PaymosConfig>,
    mut requests: EventReader<PaymosCheckoutRequested>,
    mut validated: EventWriter<PaymosCheckoutValidated>,
    mut rejected: EventWriter<PaymosCheckoutRejected>,
) {
    for req in requests.read() {
        let safe_order_id = req
            .order_id
            .as_deref()
            .map(|id| redact_and_truncate(id, 128, &[]));

        match validate_checkout_url(&req.checkout_url) {
            Ok(valid) if config.allow_short_checkout_host || valid.host == CHECKOUT_HOST => {
                validated.send(PaymosCheckoutValidated {
                    order_id: safe_order_id,
                    invoice_id: valid.invoice_id,
                    host: valid.host,
                    url: valid.url,
                });
            }
            Ok(_) => {
                rejected.send(PaymosCheckoutRejected {
                    order_id: safe_order_id,
                    code: "short_checkout_host_disabled",
                    reason: redact_and_truncate(
                        "Short checkout host pay.paymos.io is disabled by PaymosConfig; use https://checkout.paymos.io/invoice/{id}.",
                        256,
                        &[],
                    ),
                });
            }
            Err(err) => {
                let raw_reason = format!("{err}");
                rejected.send(PaymosCheckoutRejected {
                    order_id: safe_order_id,
                    code: err.code(),
                    reason: redact_and_truncate(&raw_reason, 256, &[]),
                });
            }
        }
    }
}

/// Verifies an incoming `X-Webhook-Signature` + raw UTF-8 body on a Bevy server and emits the
/// resulting [`PaymosWebhookEvent`] into `world`'s `Events<PaymosWebhookEvent>` queue.
///
/// Fails closed with [`WebhookError::Configuration`] if `Events<PaymosWebhookEvent>` is not
/// registered in `world` (add [`PaymosPlugin`] first) so verified webhooks are never silently
/// dropped.
///
/// # Errors
///
/// Returns [`WebhookError`] if signature verification, envelope decoding, or Bevy event queue
/// lookup fails.
pub fn ingest_verified_webhook(
    world: &mut World,
    verifier: &WebhookVerifier,
    signature_header: &str,
    raw_body: &[u8],
    now_unix: i64,
) -> Result<PaymosWebhookEvent, WebhookError> {
    let event = verifier.parse_webhook_event(signature_header, raw_body, now_unix)?;
    let Some(mut queue) = world.get_resource_mut::<Events<PaymosWebhookEvent>>() else {
        return Err(WebhookError::Configuration(
            "Events<PaymosWebhookEvent> is not registered in the Bevy World; add PaymosPlugin first.",
        ));
    };
    queue.send(event.clone());
    Ok(event)
}
