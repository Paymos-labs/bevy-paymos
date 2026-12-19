# Changelog

All notable changes to `bevy_paymos` are documented in this file.

## [1.1.0] - 2026-12-20

### Changed
- Upgraded headless Bevy dependencies to Bevy `0.20` (`bevy_app = "0.20"`, `bevy_ecs = "0.20"`, MSRV Rust `1.95`), migrating buffered ECS queues to `Message` / `MessageReader` / `MessageWriter` / `Messages<T>` (`add_message`).

## [1.0.0] - 2026-12-19

### Added
- Headless Bevy `0.15` plugin (`PaymosPlugin`) registering `PaymosConfig`, `PaymosAcceptedAssets`, `PaymosCheckoutRequested`, `PaymosCheckoutValidated`, `PaymosCheckoutRejected`, `PaymosWebhookEvent`, and the `validate_checkout_requests` update system.
- Pure-Rust `#![forbid(unsafe_code)]` SHA-256, HMAC-SHA256, Base64, constant-time equality, RFC 3986 encoding, and byte-span escape decoder in `crypto`.
- Canonical Paymos platform catalog (`canon`) covering the 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2dp) separated from gold-backed `XAUT` (6dp), 13 deposit networks vs. 11 Payment Channel and withdrawal networks (`NEAR` and `SUI` deposit-only), all 45 ISO 4217 fiat currencies, 9 `InvoiceStatus` variants, and 18 `WebhookEventType` variants.
- Strict Hosted Checkout URL validator and builder (`checkout`) enforcing `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` only.
- Canonical backend Merchant API v1 request signer (`auth`) supporting `pk_*` and `rk_*` credentials paired with matching `sk_*` secrets, empty-body `""` hashing, route role enforcement (`/v1/balances` requires `rk_*`), and unsigned `GET /v1/time` parsing with timestamp bounds checks.
- Constant-time `X-Webhook-Signature` verifier (`webhook`) supporting multi-`v1` headers, rotated `previous_secret`, replay windows (`0..=86400`s), and Bevy ECS `ingest_verified_webhook`.
- Strict RFC 9457 `ProblemDetails` model, canonical headers, and fail-closed `O(N)` secret redaction + boundary-safe truncation (`problem`).
- Self-contained 20/20 Paymos cross-SDK conformance test suite and Bevy ECS update-loop integration tests.
- Official Bevy Assets directory submission files (`bevy-assets/bevy_paymos.toml` and `bevy-assets/bevy_paymos.png`).
