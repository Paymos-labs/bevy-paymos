//! Canonical Paymos platform metadata, asset/network catalogs, fiat minor units,
//! invoice statuses, and webhook event types.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

/// Single shared Paymos Merchant API host for both Production and Sandbox.
///
/// Production vs. Sandbox is selected solely by the API key prefix
/// (`pk_live_*` / `rk_live_*` vs. `pk_test_*` / `rk_test_*`).
pub const API_BASE_URL: &str = "https://api.paymos.io";

/// Paymos Merchant Dashboard host.
pub const DASHBOARD_URL: &str = "https://app.paymos.io";

/// Primary Hosted Checkout hostname (`https://checkout.paymos.io/invoice/{id}`).
pub const CHECKOUT_HOST: &str = "checkout.paymos.io";

/// Short Hosted Checkout hostname (`https://pay.paymos.io/i/{id}`).
pub const SHORT_CHECKOUT_HOST: &str = "pay.paymos.io";

/// Canonical `Authorization` header scheme (`HMAC-SHA256 {api_key}:{base64_hmac_sha256}`).
pub const AUTH_SCHEME: &str = "HMAC-SHA256";

/// Canonical request timestamp header name (`X-Request-Timestamp`).
pub const TIMESTAMP_HEADER: &str = "X-Request-Timestamp";

/// Canonical webhook signature header name (`X-Webhook-Signature`).
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-Webhook-Signature";

/// Canonical RFC 9457 error type URI prefix.
pub const PROBLEM_TYPE_BASE: &str = "https://paymos.io/docs/errors/codes#";

/// Default HTTP `User-Agent` header value for backend integrations using `bevy_paymos`.
pub const USER_AGENT: &str = concat!("paymos-bevy/", env!("CARGO_PKG_VERSION"));

/// Standard Paymos incoming processing fee per settled incoming transfer.
pub const STANDARD_PROCESSING_FEE_PERCENT: &str = "1.0%";

/// High-volume processing fee floor available on request.
pub const HIGH_VOLUME_PROCESSING_FEE_FLOOR: &str = "0.3% on request";

/// Canonical Paymos withdrawal commission disclosure.
pub const WITHDRAWAL_COMMISSION_NOTE: &str =
    "0% Paymos withdrawal commission (disclosed subsidised network fee only)";

/// Canonical Paymos custody and ledger model description.
pub const CUSTODY_MODEL: &str =
    "Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger)";

/// Canonical Paymos self-serve onboarding description (present tense).
pub const ONBOARDING_MODEL: &str =
    "Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up";

/// Classification of a supported Paymos crypto asset.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// USD-pegged stablecoin (2 invoice decimal places).
    Stablecoin,
    /// Gold-backed asset (`XAUT`, 6 invoice decimal places).
    GoldBacked,
}

/// Metadata for a supported Paymos crypto asset.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CryptoAsset {
    /// Asset symbol (e.g. `USDT`, `XAUT`).
    pub code: &'static str,
    /// Human-readable asset name.
    pub name: &'static str,
    /// Asset class (`Stablecoin` vs `GoldBacked`).
    pub kind: AssetKind,
    /// Canonical invoice decimal places (`2` for stablecoins, `6` for `XAUT`).
    pub invoice_decimals: u8,
}

/// The 4 supported stablecoins (2 invoice decimal places).
///
/// Gold-backed `XAUT` is tracked separately in [`GOLD_BACKED_ASSETS`].
pub const STABLECOINS: [&str; 4] = ["USDT", "USDC", "USD1", "DAI"];

/// The 1 supported gold-backed asset (6 invoice decimal places).
pub const GOLD_BACKED_ASSETS: [&str; 1] = ["XAUT"];

/// All 5 supported Paymos crypto assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
/// and gold-backed `XAUT`.
pub const CRYPTO_ASSETS: [CryptoAsset; 5] = [
    CryptoAsset {
        code: "USDT",
        name: "Tether USD",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "USDC",
        name: "USD Coin",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "USD1",
        name: "World Liberty Financial USD",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "DAI",
        name: "Dai",
        kind: AssetKind::Stablecoin,
        invoice_decimals: 2,
    },
    CryptoAsset {
        code: "XAUT",
        name: "Tether Gold",
        kind: AssetKind::GoldBacked,
        invoice_decimals: 6,
    },
];

/// Blockchain address family for a supported Paymos network.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressGroup {
    /// Tron (`TRC20`).
    Tron,
    /// Ethereum Virtual Machine chains (`ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `PLASMA`).
    Evm,
    /// TON (`TON`).
    Ton,
    /// Solana (`SOL`).
    Solana,
    /// NEAR (`NEAR`, deposit-only).
    Near,
    /// Sui (`SUI`, deposit-only).
    Sui,
}

/// Metadata for a supported Paymos mainnet network.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NetworkInfo {
    /// Canonical network code (e.g. `TRC20`, `TON`).
    pub code: &'static str,
    /// Human-readable network name.
    pub name: &'static str,
    /// Whether invoice deposits are supported.
    pub supports_deposit: bool,
    /// Whether Payment Channels are supported (`false` for `NEAR` and `SUI`).
    pub supports_payment_channel: bool,
    /// Whether withdrawals are supported (`false` for `NEAR` and `SUI`).
    pub supports_withdrawal: bool,
    /// Address family used by this network.
    pub address_group: AddressGroup,
}

/// All 13 mainnet networks supported for invoice deposits.
pub const DEPOSIT_NETWORKS: [&str; 13] = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL",
    "NEAR", "SUI", "PLASMA",
];

/// All 11 mainnet networks supported for Payment Channels (`NEAR` and `SUI` are deposit-only).
pub const PAYMENT_CHANNEL_NETWORKS: [&str; 11] = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL",
    "PLASMA",
];

/// All 11 mainnet networks supported for withdrawals (`NEAR` and `SUI` are deposit-only).
pub const WITHDRAWAL_NETWORKS: [&str; 11] = [
    "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM", "BASE", "TON", "AVAX", "SOL",
    "PLASMA",
];

/// The 2 deposit-only networks (supported for invoice deposits, not Payment Channels or withdrawals).
pub const DEPOSIT_ONLY_NETWORKS: [&str; 2] = ["NEAR", "SUI"];

/// Full metadata catalog for all 13 Paymos mainnet networks.
pub const NETWORKS: [NetworkInfo; 13] = [
    NetworkInfo {
        code: "TRC20",
        name: "Tron",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Tron,
    },
    NetworkInfo {
        code: "ERC20",
        name: "Ethereum",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
    NetworkInfo {
        code: "BEP20",
        name: "BNB Smart Chain",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
    NetworkInfo {
        code: "POLYGON",
        name: "Polygon",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
    NetworkInfo {
        code: "ARBITRUM",
        name: "Arbitrum",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
    NetworkInfo {
        code: "OPTIMISM",
        name: "Optimism",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
    NetworkInfo {
        code: "BASE",
        name: "Base",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
    NetworkInfo {
        code: "TON",
        name: "TON",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Ton,
    },
    NetworkInfo {
        code: "AVAX",
        name: "Avalanche",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
    NetworkInfo {
        code: "SOL",
        name: "Solana",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Solana,
    },
    NetworkInfo {
        code: "NEAR",
        name: "NEAR",
        supports_deposit: true,
        supports_payment_channel: false,
        supports_withdrawal: false,
        address_group: AddressGroup::Near,
    },
    NetworkInfo {
        code: "SUI",
        name: "Sui",
        supports_deposit: true,
        supports_payment_channel: false,
        supports_withdrawal: false,
        address_group: AddressGroup::Sui,
    },
    NetworkInfo {
        code: "PLASMA",
        name: "Plasma",
        supports_deposit: true,
        supports_payment_channel: true,
        supports_withdrawal: true,
        address_group: AddressGroup::Evm,
    },
];

/// Supported ISO 4217 fiat currency metadata for Paymos invoice pricing.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FiatCurrency {
    /// Three-letter ISO 4217 currency code.
    pub code: &'static str,
    /// Decimal minor units (`0`, `2`, or `3`).
    pub minor_units: u8,
}

/// All 45 ISO 4217 fiat currencies supported for Paymos invoice pricing:
/// - `0` decimals (4): `JPY`, `KRW`, `VND`, `CLP`
/// - `3` decimals (2): `BHD`, `KWD`
/// - `2` decimals (39): remaining supported fiat currencies
pub const FIAT_CURRENCIES: [FiatCurrency; 45] = [
    FiatCurrency {
        code: "USD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "EUR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "GBP",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CHF",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CAD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "AUD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "NZD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "JPY",
        minor_units: 0,
    },
    FiatCurrency {
        code: "PLN",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CZK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "DKK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "SEK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "NOK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "HUF",
        minor_units: 2,
    },
    FiatCurrency {
        code: "RUB",
        minor_units: 2,
    },
    FiatCurrency {
        code: "UAH",
        minor_units: 2,
    },
    FiatCurrency {
        code: "GEL",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CNY",
        minor_units: 2,
    },
    FiatCurrency {
        code: "HKD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "KRW",
        minor_units: 0,
    },
    FiatCurrency {
        code: "INR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "IDR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "MYR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "PHP",
        minor_units: 2,
    },
    FiatCurrency {
        code: "THB",
        minor_units: 2,
    },
    FiatCurrency {
        code: "VND",
        minor_units: 0,
    },
    FiatCurrency {
        code: "PKR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "SGD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "BRL",
        minor_units: 2,
    },
    FiatCurrency {
        code: "MXN",
        minor_units: 2,
    },
    FiatCurrency {
        code: "ARS",
        minor_units: 2,
    },
    FiatCurrency {
        code: "CLP",
        minor_units: 0,
    },
    FiatCurrency {
        code: "TRY",
        minor_units: 2,
    },
    FiatCurrency {
        code: "AED",
        minor_units: 2,
    },
    FiatCurrency {
        code: "ILS",
        minor_units: 2,
    },
    FiatCurrency {
        code: "NGN",
        minor_units: 2,
    },
    FiatCurrency {
        code: "ZAR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "BDT",
        minor_units: 2,
    },
    FiatCurrency {
        code: "BHD",
        minor_units: 3,
    },
    FiatCurrency {
        code: "BMD",
        minor_units: 2,
    },
    FiatCurrency {
        code: "KWD",
        minor_units: 3,
    },
    FiatCurrency {
        code: "LKR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "MMK",
        minor_units: 2,
    },
    FiatCurrency {
        code: "SAR",
        minor_units: 2,
    },
    FiatCurrency {
        code: "TWD",
        minor_units: 2,
    },
];

/// Error returned when parsing an unrecognized canonical enum string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseCanonError {
    /// Expected canonical type name.
    pub kind: &'static str,
}

impl fmt::Display for ParseCanonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown Paymos {} value", self.kind)
    }
}

impl std::error::Error for ParseCanonError {}

/// All 9 canonical Paymos invoice lifecycle statuses.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceStatus {
    /// Invoice created; payer has not yet selected asset and network.
    AwaitingClient,
    /// Asset and network selected; awaiting incoming on-chain transfer.
    AwaitingPayment,
    /// Incoming transfer observed on-chain; awaiting confirmations.
    Confirming,
    /// Partial transfer received; waiting for remainder before expiry.
    UnderpaidWaiting,
    /// Expected amount settled within configured tolerance.
    Paid,
    /// Settled above expected amount; full net amount credited.
    PaidOver,
    /// Expired with confirmed amount below tolerance.
    Underpaid,
    /// Invoice deadline elapsed without full settlement.
    Expired,
    /// Cancelled by merchant before payment confirmation.
    Cancelled,
}

impl InvoiceStatus {
    /// All 9 canonical invoice statuses in lifecycle order.
    pub const ALL: [Self; 9] = [
        Self::AwaitingClient,
        Self::AwaitingPayment,
        Self::Confirming,
        Self::UnderpaidWaiting,
        Self::Paid,
        Self::PaidOver,
        Self::Underpaid,
        Self::Expired,
        Self::Cancelled,
    ];

    /// Returns the exact wire string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingClient => "awaiting_client",
            Self::AwaitingPayment => "awaiting_payment",
            Self::Confirming => "confirming",
            Self::UnderpaidWaiting => "underpaid_waiting",
            Self::Paid => "paid",
            Self::PaidOver => "paid_over",
            Self::Underpaid => "underpaid",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// Returns `true` if this invoice status is terminal (`paid`, `paid_over`,
    /// `underpaid`, `expired`, or `cancelled`).
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(
            self,
            Self::Paid | Self::PaidOver | Self::Underpaid | Self::Expired | Self::Cancelled
        )
    }
}

impl fmt::Display for InvoiceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InvoiceStatus {
    type Err = ParseCanonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "awaiting_client" => Ok(Self::AwaitingClient),
            "awaiting_payment" => Ok(Self::AwaitingPayment),
            "confirming" => Ok(Self::Confirming),
            "underpaid_waiting" => Ok(Self::UnderpaidWaiting),
            "paid" => Ok(Self::Paid),
            "paid_over" => Ok(Self::PaidOver),
            "underpaid" => Ok(Self::Underpaid),
            "expired" => Ok(Self::Expired),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(ParseCanonError {
                kind: "InvoiceStatus",
            }),
        }
    }
}

/// All 18 canonical Paymos webhook event types (9 invoice + 6 withdrawal + 3 payment channel).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum WebhookEventType {
    /// `invoice.awaiting_payment`
    #[serde(rename = "invoice.awaiting_payment")]
    InvoiceAwaitingPayment,
    /// `invoice.confirming`
    #[serde(rename = "invoice.confirming")]
    InvoiceConfirming,
    /// `invoice.underpaid_waiting`
    #[serde(rename = "invoice.underpaid_waiting")]
    InvoiceUnderpaidWaiting,
    /// `invoice.paid`
    #[serde(rename = "invoice.paid")]
    InvoicePaid,
    /// `invoice.paid_over`
    #[serde(rename = "invoice.paid_over")]
    InvoicePaidOver,
    /// `invoice.underpaid`
    #[serde(rename = "invoice.underpaid")]
    InvoiceUnderpaid,
    /// `invoice.expired`
    #[serde(rename = "invoice.expired")]
    InvoiceExpired,
    /// `invoice.cancelled`
    #[serde(rename = "invoice.cancelled")]
    InvoiceCancelled,
    /// `invoice.paid_late`
    #[serde(rename = "invoice.paid_late")]
    InvoicePaidLate,
    /// `withdrawal.created`
    #[serde(rename = "withdrawal.created")]
    WithdrawalCreated,
    /// `withdrawal.processing`
    #[serde(rename = "withdrawal.processing")]
    WithdrawalProcessing,
    /// `withdrawal.completed`
    #[serde(rename = "withdrawal.completed")]
    WithdrawalCompleted,
    /// `withdrawal.failed`
    #[serde(rename = "withdrawal.failed")]
    WithdrawalFailed,
    /// `withdrawal.cancelled`
    #[serde(rename = "withdrawal.cancelled")]
    WithdrawalCancelled,
    /// `withdrawal.completion_rewound`
    #[serde(rename = "withdrawal.completion_rewound")]
    WithdrawalCompletionRewound,
    /// `payment_channel.deposit.confirming`
    #[serde(rename = "payment_channel.deposit.confirming")]
    PaymentChannelDepositConfirming,
    /// `payment_channel.deposit.reorged`
    #[serde(rename = "payment_channel.deposit.reorged")]
    PaymentChannelDepositReorged,
    /// `payment_channel.deposit.confirmed`
    #[serde(rename = "payment_channel.deposit.confirmed")]
    PaymentChannelDepositConfirmed,
}

impl WebhookEventType {
    /// All 18 canonical Paymos webhook event types.
    pub const ALL: [Self; 18] = [
        Self::InvoiceAwaitingPayment,
        Self::InvoiceConfirming,
        Self::InvoiceUnderpaidWaiting,
        Self::InvoicePaid,
        Self::InvoicePaidOver,
        Self::InvoiceUnderpaid,
        Self::InvoiceExpired,
        Self::InvoiceCancelled,
        Self::InvoicePaidLate,
        Self::WithdrawalCreated,
        Self::WithdrawalProcessing,
        Self::WithdrawalCompleted,
        Self::WithdrawalFailed,
        Self::WithdrawalCancelled,
        Self::WithdrawalCompletionRewound,
        Self::PaymentChannelDepositConfirming,
        Self::PaymentChannelDepositReorged,
        Self::PaymentChannelDepositConfirmed,
    ];

    /// Returns the exact dot-separated wire string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvoiceAwaitingPayment => "invoice.awaiting_payment",
            Self::InvoiceConfirming => "invoice.confirming",
            Self::InvoiceUnderpaidWaiting => "invoice.underpaid_waiting",
            Self::InvoicePaid => "invoice.paid",
            Self::InvoicePaidOver => "invoice.paid_over",
            Self::InvoiceUnderpaid => "invoice.underpaid",
            Self::InvoiceExpired => "invoice.expired",
            Self::InvoiceCancelled => "invoice.cancelled",
            Self::InvoicePaidLate => "invoice.paid_late",
            Self::WithdrawalCreated => "withdrawal.created",
            Self::WithdrawalProcessing => "withdrawal.processing",
            Self::WithdrawalCompleted => "withdrawal.completed",
            Self::WithdrawalFailed => "withdrawal.failed",
            Self::WithdrawalCancelled => "withdrawal.cancelled",
            Self::WithdrawalCompletionRewound => "withdrawal.completion_rewound",
            Self::PaymentChannelDepositConfirming => "payment_channel.deposit.confirming",
            Self::PaymentChannelDepositReorged => "payment_channel.deposit.reorged",
            Self::PaymentChannelDepositConfirmed => "payment_channel.deposit.confirmed",
        }
    }
}

impl fmt::Display for WebhookEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WebhookEventType {
    type Err = ParseCanonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "invoice.awaiting_payment" => Ok(Self::InvoiceAwaitingPayment),
            "invoice.confirming" => Ok(Self::InvoiceConfirming),
            "invoice.underpaid_waiting" => Ok(Self::InvoiceUnderpaidWaiting),
            "invoice.paid" => Ok(Self::InvoicePaid),
            "invoice.paid_over" => Ok(Self::InvoicePaidOver),
            "invoice.underpaid" => Ok(Self::InvoiceUnderpaid),
            "invoice.expired" => Ok(Self::InvoiceExpired),
            "invoice.cancelled" => Ok(Self::InvoiceCancelled),
            "invoice.paid_late" => Ok(Self::InvoicePaidLate),
            "withdrawal.created" => Ok(Self::WithdrawalCreated),
            "withdrawal.processing" => Ok(Self::WithdrawalProcessing),
            "withdrawal.completed" => Ok(Self::WithdrawalCompleted),
            "withdrawal.failed" => Ok(Self::WithdrawalFailed),
            "withdrawal.cancelled" => Ok(Self::WithdrawalCancelled),
            "withdrawal.completion_rewound" => Ok(Self::WithdrawalCompletionRewound),
            "payment_channel.deposit.confirming" => Ok(Self::PaymentChannelDepositConfirming),
            "payment_channel.deposit.reorged" => Ok(Self::PaymentChannelDepositReorged),
            "payment_channel.deposit.confirmed" => Ok(Self::PaymentChannelDepositConfirmed),
            _ => Err(ParseCanonError {
                kind: "WebhookEventType",
            }),
        }
    }
}

/// Returns `true` if `code` is one of the 4 supported stablecoins (`USDT`, `USDC`, `USD1`, `DAI`).
///
/// Gold-backed `XAUT` returns `false`.
#[must_use]
pub fn is_stablecoin(code: &str) -> bool {
    STABLECOINS.contains(&code)
}

/// Returns `true` if `code` is a supported gold-backed asset (`XAUT`).
#[must_use]
pub fn is_gold_backed_asset(code: &str) -> bool {
    GOLD_BACKED_ASSETS.contains(&code)
}

/// Returns `true` if `code` is any of the 5 supported Paymos crypto assets.
#[must_use]
pub fn is_crypto_asset(code: &str) -> bool {
    crypto_asset(code).is_some()
}

/// Looks up canonical metadata for a supported Paymos crypto asset.
#[must_use]
pub fn crypto_asset(code: &str) -> Option<CryptoAsset> {
    CRYPTO_ASSETS.iter().copied().find(|a| a.code == code)
}

/// Returns the canonical invoice decimal places for a supported crypto asset
/// (`2` for stablecoins, `6` for gold-backed `XAUT`).
#[must_use]
pub fn asset_decimals(code: &str) -> Option<u8> {
    crypto_asset(code).map(|a| a.invoice_decimals)
}

/// Returns `true` if `code` is one of the 13 supported mainnet deposit networks.
#[must_use]
pub fn is_deposit_network(code: &str) -> bool {
    DEPOSIT_NETWORKS.contains(&code)
}

/// Returns `true` if `code` is one of the 11 Payment Channel networks (`NEAR` and `SUI` excluded).
#[must_use]
pub fn is_payment_channel_network(code: &str) -> bool {
    PAYMENT_CHANNEL_NETWORKS.contains(&code)
}

/// Returns `true` if `code` is one of the 11 withdrawal networks (`NEAR` and `SUI` excluded).
#[must_use]
pub fn is_withdrawal_network(code: &str) -> bool {
    WITHDRAWAL_NETWORKS.contains(&code)
}

/// Returns `true` if `code` is a deposit-only network (`NEAR` or `SUI`).
#[must_use]
pub fn is_deposit_only_network(code: &str) -> bool {
    DEPOSIT_ONLY_NETWORKS.contains(&code)
}

/// Looks up canonical metadata for a supported Paymos mainnet network.
#[must_use]
pub fn network_info(code: &str) -> Option<NetworkInfo> {
    NETWORKS.iter().copied().find(|n| n.code == code)
}

/// Returns `true` if `code` is one of the 45 supported ISO 4217 fiat currencies.
#[must_use]
pub fn is_fiat_currency(code: &str) -> bool {
    fiat_minor_units(code).is_some()
}

/// Returns the canonical ISO 4217 minor units (`0`, `2`, or `3`) for a supported fiat currency.
#[must_use]
pub fn fiat_minor_units(code: &str) -> Option<u8> {
    FIAT_CURRENCIES
        .iter()
        .find(|f| f.code == code)
        .map(|f| f.minor_units)
}

/// Returns `true` if `code` is a valid Paymos invoice pricing currency (crypto or fiat).
#[must_use]
pub fn is_supported_invoice_currency(code: &str) -> bool {
    is_crypto_asset(code) || is_fiat_currency(code)
}

/// Maps an HTTP status code to its canonical Paymos SDK error category.
#[must_use]
pub const fn error_category_for_status(status: u16) -> &'static str {
    match status {
        400 => "validation",
        401 => "authentication",
        403 => "permission",
        404 => "not_found",
        409 => "conflict",
        410 => "gone",
        429 => "rate_limit",
        500 => "server",
        503 => "unavailable",
        501..=599 => "server",
        402 | 405..=408 | 411..=428 | 430..=499 => "client",
        _ => "unknown",
    }
}
