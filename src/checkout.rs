//! Strict Paymos Hosted Checkout URL and API base URL validator and builder.
//!
//! Only two Hosted Checkout URL forms are accepted:
//! - `https://checkout.paymos.io/invoice/{invoice_id}`
//! - `https://pay.paymos.io/i/{invoice_id}`
//!
//! Every other host, scheme, port, userinfo, trailing dot, query string (`?`),
//! fragment (`#`), percent-encoding (`%`), path traversal (`..`), or secret prefix
//! is rejected unconditionally.

use core::fmt;

use crate::canon::{API_BASE_URL, CHECKOUT_HOST, SHORT_CHECKOUT_HOST};

const MAX_URL_LEN: usize = 2048;
const MIN_INVOICE_ID_LEN: usize = 4;
const MAX_INVOICE_ID_LEN: usize = 128;

const FORBIDDEN_SECRET_PREFIXES: [&str; 9] = [
    "sk_live_", "sk_test_", "rs_live_", "rs_test_", "pk_live_", "pk_test_", "rk_live_", "rk_test_",
    "whsec_",
];

/// Error returned when a Paymos invoice ID, Hosted Checkout URL, or API base URL is invalid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckoutError {
    /// The input URL or invoice ID is empty or exceeds length bounds.
    InvalidLength(&'static str),
    /// The input contains whitespace, control characters, non-ASCII bytes, or forbidden characters.
    DisallowedCharacters(&'static str),
    /// The URL does not use the exact lowercase `https://` scheme.
    InvalidScheme,
    /// The URL authority contains userinfo (`@`), a port (`:`), or an IPv6 literal (`[... ]`).
    DisallowedAuthority(&'static str),
    /// The hostname is malformed (trailing dot, empty label, IP literal, or invalid characters).
    MalformedHost(&'static str),
    /// The hostname is not on the canonical Paymos allowlist.
    DisallowedHost(&'static str),
    /// The URL contains a query string (`?`), fragment (`#`), percent-encoding (`%`), or `..`.
    DisallowedUrlComponent(&'static str),
    /// The URL path does not match the canonical route for the host.
    InvalidPath(&'static str),
    /// The invoice identifier does not match `^[A-Za-z0-9_-]{4,128}$`.
    InvalidInvoiceId(&'static str),
    /// The input contains a Paymos key or webhook secret prefix and was rejected fail-closed.
    EmbeddedSecret,
}

impl CheckoutError {
    /// Returns a stable machine-readable error code suitable for RFC 9457 and Bevy events.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidLength(_) => "invalid_length",
            Self::DisallowedCharacters(_) => "disallowed_characters",
            Self::InvalidScheme => "invalid_scheme",
            Self::DisallowedAuthority(_) => "disallowed_authority",
            Self::MalformedHost(_) => "malformed_host",
            Self::DisallowedHost(_) => "disallowed_host",
            Self::DisallowedUrlComponent(_) => "disallowed_url_component",
            Self::InvalidPath(_) => "invalid_path",
            Self::InvalidInvoiceId(_) => "invalid_invoice_id",
            Self::EmbeddedSecret => "embedded_secret_rejected",
        }
    }
}

impl fmt::Display for CheckoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(msg)
            | Self::DisallowedCharacters(msg)
            | Self::DisallowedAuthority(msg)
            | Self::MalformedHost(msg)
            | Self::DisallowedHost(msg)
            | Self::DisallowedUrlComponent(msg)
            | Self::InvalidPath(msg)
            | Self::InvalidInvoiceId(msg) => f.write_str(msg),
            Self::InvalidScheme => f.write_str("URL must use the lowercase https:// scheme."),
            Self::EmbeddedSecret => f.write_str(
                "URL or invoice identifier must not contain Paymos API keys or secrets.",
            ),
        }
    }
}

impl std::error::Error for CheckoutError {}

/// A validated canonical Paymos Hosted Checkout URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedCheckoutUrl {
    /// Canonical normalized HTTPS URL (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`).
    pub url: String,
    /// Lowercase validated host (`checkout.paymos.io` or `pay.paymos.io`).
    pub host: String,
    /// Validated path (`/invoice/{id}` or `/i/{id}`).
    pub path: String,
    /// Extracted and validated Paymos invoice identifier.
    pub invoice_id: String,
}

fn contains_secret_prefix(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    FORBIDDEN_SECRET_PREFIXES
        .iter()
        .any(|prefix| lower.contains(prefix))
}

fn validate_strict_ascii_url_chars(url: &str) -> Result<(), CheckoutError> {
    if url.is_empty() || url.len() > MAX_URL_LEN {
        return Err(CheckoutError::InvalidLength(
            "URL must be between 1 and 2048 bytes.",
        ));
    }
    for &b in url.as_bytes() {
        if b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'<' | b'>' | b'"' | b'\'' | b'`') {
            return Err(CheckoutError::DisallowedCharacters(
                "URL contains whitespace, control characters, quotes, backslashes, or non-ASCII bytes.",
            ));
        }
    }
    if url.contains('%') {
        return Err(CheckoutError::DisallowedUrlComponent(
            "Percent-encoding (%) is not allowed in Paymos checkout or base URLs.",
        ));
    }
    if url.contains("..") {
        return Err(CheckoutError::DisallowedUrlComponent(
            "Path traversal sequences (..) are not allowed in URLs.",
        ));
    }
    if url.contains('?') {
        return Err(CheckoutError::DisallowedUrlComponent(
            "Query strings (?) are not allowed in Paymos checkout or base URLs.",
        ));
    }
    if url.contains('#') {
        return Err(CheckoutError::DisallowedUrlComponent(
            "URL fragments (#) are not allowed in Paymos checkout or base URLs.",
        ));
    }
    if contains_secret_prefix(url) {
        return Err(CheckoutError::EmbeddedSecret);
    }
    Ok(())
}

fn parse_authority_and_path(url: &str) -> Result<(String, &str), CheckoutError> {
    validate_strict_ascii_url_chars(url)?;
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(CheckoutError::InvalidScheme);
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() {
        return Err(CheckoutError::MalformedHost("URL host must not be empty."));
    }
    if authority.contains('@') {
        return Err(CheckoutError::DisallowedAuthority(
            "Userinfo and embedded credentials (@) are not allowed in URLs.",
        ));
    }
    if authority.contains(':') || authority.contains('[') || authority.contains(']') {
        return Err(CheckoutError::DisallowedAuthority(
            "Explicit ports (such as :443) and IPv6 literals are not allowed in URLs.",
        ));
    }

    let host = authority.to_ascii_lowercase();
    if host.len() > 253 || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(CheckoutError::MalformedHost(
            "Hostname must not start or end with a dot or contain empty labels.",
        ));
    }

    let mut all_numeric = true;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CheckoutError::MalformedHost("Malformed hostname label."));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(CheckoutError::MalformedHost(
                "Hostname labels must start and end with ASCII alphanumeric characters.",
            ));
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CheckoutError::MalformedHost(
                "Hostname contains disallowed characters.",
            ));
        }
        if !bytes.iter().all(u8::is_ascii_digit) {
            all_numeric = false;
        }
    }
    if all_numeric {
        return Err(CheckoutError::MalformedHost(
            "IP literal hostnames are not allowed.",
        ));
    }

    Ok((host, path))
}

/// Validates a Paymos invoice identifier (`4..=128` ASCII `[A-Za-z0-9_-]`, no secret prefixes).
///
/// # Errors
///
/// Returns [`CheckoutError`] if `invoice_id` violates length, character, or secret-prefix rules.
pub fn validate_invoice_id(invoice_id: &str) -> Result<&str, CheckoutError> {
    if invoice_id.len() < MIN_INVOICE_ID_LEN || invoice_id.len() > MAX_INVOICE_ID_LEN {
        return Err(CheckoutError::InvalidInvoiceId(
            "invoice_id must be 4 to 128 ASCII characters.",
        ));
    }
    if invoice_id.contains("..") {
        return Err(CheckoutError::InvalidInvoiceId(
            "invoice_id must not contain '..'.",
        ));
    }
    if !invoice_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CheckoutError::InvalidInvoiceId(
            "invoice_id must contain only ASCII letters, digits, underscores, or hyphens.",
        ));
    }
    if contains_secret_prefix(invoice_id) {
        return Err(CheckoutError::EmbeddedSecret);
    }
    Ok(invoice_id)
}

/// Builds a canonical Hosted Checkout URL (`https://checkout.paymos.io/invoice/{invoice_id}`).
///
/// # Errors
///
/// Returns [`CheckoutError`] if `invoice_id` is invalid.
pub fn build_checkout_url(invoice_id: &str) -> Result<String, CheckoutError> {
    let valid = validate_invoice_id(invoice_id)?;
    Ok(format!("https://{CHECKOUT_HOST}/invoice/{valid}"))
}

/// Builds a canonical short Hosted Checkout URL (`https://pay.paymos.io/i/{invoice_id}`).
///
/// # Errors
///
/// Returns [`CheckoutError`] if `invoice_id` is invalid.
pub fn build_short_checkout_url(invoice_id: &str) -> Result<String, CheckoutError> {
    let valid = validate_invoice_id(invoice_id)?;
    Ok(format!("https://{SHORT_CHECKOUT_HOST}/i/{valid}"))
}

/// Strictly validates a Paymos Hosted Checkout URL.
///
/// Accepts ONLY:
/// - `https://checkout.paymos.io/invoice/{id}`
/// - `https://pay.paymos.io/i/{id}`
///
/// # Errors
///
/// Returns [`CheckoutError`] for any non-canonical host, scheme, port, userinfo,
/// trailing dot, query string, fragment, percent-encoding, traversal, or invalid invoice ID.
pub fn validate_checkout_url(url: &str) -> Result<ValidatedCheckoutUrl, CheckoutError> {
    let (host, path) = parse_authority_and_path(url)?;

    let raw_id = match host.as_str() {
        CHECKOUT_HOST => path
            .strip_prefix("/invoice/")
            .ok_or(CheckoutError::InvalidPath(
                "checkout.paymos.io URLs must match /invoice/{invoice_id}.",
            ))?,
        SHORT_CHECKOUT_HOST => path.strip_prefix("/i/").ok_or(CheckoutError::InvalidPath(
            "pay.paymos.io URLs must match /i/{invoice_id}.",
        ))?,
        _ => {
            return Err(CheckoutError::DisallowedHost(
                "Hosted Checkout host must be checkout.paymos.io or pay.paymos.io.",
            ));
        }
    };

    if raw_id.contains('/') {
        return Err(CheckoutError::InvalidPath(
            "Hosted Checkout URL must not contain extra path segments or trailing slashes.",
        ));
    }

    let invoice_id = validate_invoice_id(raw_id)?;
    let normalized = format!("https://{host}{path}");

    Ok(ValidatedCheckoutUrl {
        url: normalized,
        host,
        path: path.to_owned(),
        invoice_id: invoice_id.to_owned(),
    })
}

/// Validates that a Paymos Merchant API base URL is strictly `https://api.paymos.io`.
///
/// Both Production and Sandbox share `https://api.paymos.io`.
///
/// # Errors
///
/// Returns [`CheckoutError`] if the URL is not `https://api.paymos.io` (or `https://api.paymos.io/`).
pub fn validate_api_base_url(url: &str) -> Result<&'static str, CheckoutError> {
    let (host, path) = parse_authority_and_path(url)?;
    if host != "api.paymos.io" {
        return Err(CheckoutError::DisallowedHost(
            "Paymos Merchant API host must be https://api.paymos.io (Production and Sandbox share this host).",
        ));
    }
    if !path.is_empty() && path != "/" {
        return Err(CheckoutError::InvalidPath(
            "Paymos API base URL must not include a path suffix.",
        ));
    }
    Ok(API_BASE_URL)
}
