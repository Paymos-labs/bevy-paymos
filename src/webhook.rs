//! Constant-time Paymos `X-Webhook-Signature` verification and Bevy event decoding.
//!
//! # Security Warning — Server-Side Only
//!
//! Webhook signing secrets (`whsec_*`) MUST stay on your trusted game backend or dedicated
//! server. NEVER embed `whsec_*` secrets inside a distributed Bevy game client binary.
//!
//! Canonical header format:
//! `X-Webhook-Signature: t={unix_seconds},v1={64_lower_hex}[,v1=...]`
//!
//! Signed string: `{t}.{raw_utf8_body}`

use core::fmt;
use core::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::canon::{WebhookEventType, WEBHOOK_SIGNATURE_HEADER};
use crate::crypto::{constant_time_eq, hmac_sha256_hex};
use crate::problem::REDACTED;
use crate::PaymosWebhookEvent;

/// Default replay protection window in seconds (5 minutes).
pub const DEFAULT_TOLERANCE_SECONDS: u64 = 300;

/// Maximum permitted replay protection window in seconds (24 hours).
pub const MAX_TOLERANCE_SECONDS: u64 = 86_400;

/// Default maximum accepted webhook payload size (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;

/// Hard upper bound on configurable `max_body_bytes` (10 MiB).
pub const MAX_ALLOWED_BODY_BYTES: usize = 10_485_760;

const MAX_HEADER_LENGTH: usize = 8192;
const MAX_SIGNATURES: usize = 16;

/// Errors returned while configuring a [`WebhookVerifier`] or verifying/decoding a webhook.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WebhookError {
    /// Verifier secret or option configuration is invalid.
    Configuration(&'static str),
    /// Raw webhook payload exceeds `max_body_bytes`.
    PayloadTooLarge,
    /// `X-Webhook-Signature` header is missing, empty, or syntactically invalid.
    MalformedHeader(&'static str),
    /// Event timestamp `t` lies outside the configured replay window.
    TimestampOutsideTolerance {
        /// Parsed Unix timestamp `t` from the header.
        timestamp: i64,
        /// Absolute skew in seconds relative to `now_unix`.
        skew_seconds: u64,
    },
    /// None of the `v1` signatures matched the raw payload under any configured secret.
    SignatureMismatch,
    /// Verified payload bytes are not a valid Paymos webhook event envelope.
    InvalidPayload(&'static str),
    /// Strict event type validation rejected an unrecognized `event_type`.
    UnknownEventType,
    /// System clock is before the Unix epoch or overflowed `i64`.
    InvalidClock,
}

impl fmt::Display for WebhookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(msg) | Self::MalformedHeader(msg) | Self::InvalidPayload(msg) => {
                f.write_str(msg)
            }
            Self::PayloadTooLarge => {
                f.write_str("webhook payload exceeds maximum configured byte length")
            }
            Self::TimestampOutsideTolerance { skew_seconds, .. } => {
                write!(
                    f,
                    "webhook timestamp skew ({skew_seconds}s) exceeds allowed replay window"
                )
            }
            Self::SignatureMismatch => f.write_str("webhook signature did not match raw body"),
            Self::UnknownEventType => f.write_str("unrecognized Paymos webhook event_type"),
            Self::InvalidClock => f.write_str("local system clock is invalid"),
        }
    }
}

impl std::error::Error for WebhookError {}

/// Metadata returned when [`WebhookVerifier::verify_at`] succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedSignature {
    /// Positive Unix timestamp `t` extracted from `X-Webhook-Signature`.
    pub timestamp: i64,
    /// Zero-based index of the matching `v1=` signature in the header.
    pub matched_signature_index: usize,
    /// `true` if the signature matched the rotated `previous_secret` rather than `primary_secret`.
    pub matched_previous_secret: bool,
    /// Total number of `v1=` signatures present in the header.
    pub signature_count: usize,
    /// Absolute skew in seconds between `now_unix` and `timestamp`.
    pub skew_seconds: u64,
}

/// Parsed representation of a valid `X-Webhook-Signature` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedSignatureHeader<'a> {
    /// Strictly positive Unix timestamp (`t > 0`).
    pub timestamp: i64,
    /// One or more 64-character lowercase hexadecimal `v1` signatures.
    pub signatures: Vec<&'a str>,
}

fn validate_webhook_secret(secret: &str) -> Result<(), WebhookError> {
    if !secret.starts_with("whsec_") {
        return Err(WebhookError::Configuration(
            "webhook secret must start with 'whsec_'.",
        ));
    }
    let suffix = &secret["whsec_".len()..];
    if suffix.is_empty() {
        return Err(WebhookError::Configuration(
            "webhook secret must have a non-empty suffix after 'whsec_'.",
        ));
    }
    if !secret.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(WebhookError::Configuration(
            "webhook secret must contain only printable non-whitespace ASCII characters.",
        ));
    }
    Ok(())
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strictly parses an `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}[,v1=...]`).
///
/// Rejects `t <= 0`, duplicate `t=`, leading-zero `t=`, uppercase hex, wrong signature lengths,
/// unknown keys, whitespace, control characters, empty segments, and more than 16 `v1=` entries.
///
/// # Errors
///
/// Returns [`WebhookError::MalformedHeader`] if the header violates the canonical format.
pub fn parse_signature_header(header: &str) -> Result<ParsedSignatureHeader<'_>, WebhookError> {
    if header.is_empty() {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature header is missing or empty.",
        ));
    }
    if header.len() > MAX_HEADER_LENGTH {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature header exceeds maximum length.",
        ));
    }
    if !header.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature header contains whitespace, control chars, or non-ASCII bytes.",
        ));
    }

    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<&str> = Vec::new();

    for segment in header.split(',') {
        if segment.is_empty() {
            return Err(WebhookError::MalformedHeader(
                "X-Webhook-Signature contains an empty segment.",
            ));
        }
        let Some((key, val)) = segment.split_once('=') else {
            return Err(WebhookError::MalformedHeader(
                "X-Webhook-Signature segment is missing '='.",
            ));
        };
        if key.is_empty() || val.is_empty() || val.contains('=') {
            return Err(WebhookError::MalformedHeader(
                "X-Webhook-Signature segment is malformed.",
            ));
        }

        match key {
            "t" => {
                if timestamp.is_some() {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature must contain exactly one 't=' timestamp.",
                    ));
                }
                let bytes = val.as_bytes();
                if bytes.len() > 16
                    || !(b'1'..=b'9').contains(&bytes[0])
                    || !bytes.iter().all(u8::is_ascii_digit)
                {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature 't=' must be a strictly positive canonical Unix timestamp.",
                    ));
                }
                let parsed: i64 = val.parse().map_err(|_| {
                    WebhookError::MalformedHeader("X-Webhook-Signature 't=' timestamp overflow.")
                })?;
                if parsed <= 0 {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature 't=' must be strictly positive.",
                    ));
                }
                timestamp = Some(parsed);
            }
            "v1" => {
                if !is_lower_hex64(val) {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature 'v1=' must be 64 lowercase hexadecimal characters.",
                    ));
                }
                if signatures.len() >= MAX_SIGNATURES {
                    return Err(WebhookError::MalformedHeader(
                        "X-Webhook-Signature exceeds maximum allowed 'v1=' entries.",
                    ));
                }
                signatures.push(val);
            }
            _ => {
                return Err(WebhookError::MalformedHeader(
                    "X-Webhook-Signature contains an unsupported key.",
                ));
            }
        }
    }

    let Some(ts) = timestamp else {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature is missing 't='.",
        ));
    };
    if signatures.is_empty() {
        return Err(WebhookError::MalformedHeader(
            "X-Webhook-Signature is missing at least one 'v1=' signature.",
        ));
    }

    Ok(ParsedSignatureHeader {
        timestamp: ts,
        signatures,
    })
}

/// Extracts ONLY the canonical `X-Webhook-Signature` header (case-insensitive header name).
///
/// Explicitly ignores non-canonical aliases (never accepts alternative signature header names).
#[must_use]
pub fn extract_webhook_signature_header<'a, I>(headers: I) -> Option<&'a str>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut found: Option<&'a str> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case(WEBHOOK_SIGNATURE_HEADER) {
            if found.is_some() {
                // Ambiguous duplicate signature headers fail closed.
                return None;
            }
            found = Some(value);
        }
    }
    found
}

/// Computes a lowercase hex HMAC-SHA256 webhook signature (`v1` value) for `{t}.{raw_body}`.
///
/// # Errors
///
/// Returns [`WebhookError::Configuration`] if `secret` is not a valid `whsec_*` secret or
/// `timestamp <= 0`.
pub fn sign_webhook_payload(
    secret: &str,
    timestamp: i64,
    raw_body: &[u8],
) -> Result<String, WebhookError> {
    validate_webhook_secret(secret)?;
    if timestamp <= 0 {
        return Err(WebhookError::Configuration(
            "webhook signing timestamp must be strictly positive.",
        ));
    }
    let mut payload = timestamp.to_string().into_bytes();
    payload.push(b'.');
    payload.extend_from_slice(raw_body);
    Ok(hmac_sha256_hex(secret.as_bytes(), &payload))
}

/// Builds a canonical `X-Webhook-Signature` header for testing or server-side simulation,
/// optionally appending a second rotated `v1=` signature.
///
/// # Errors
///
/// Returns [`WebhookError::Configuration`] if any secret or timestamp is invalid.
pub fn build_webhook_signature_header(
    primary_secret: &str,
    timestamp: i64,
    raw_body: &[u8],
    secondary_secret: Option<&str>,
) -> Result<String, WebhookError> {
    let primary = sign_webhook_payload(primary_secret, timestamp, raw_body)?;
    match secondary_secret {
        Some(sec) => {
            let secondary = sign_webhook_payload(sec, timestamp, raw_body)?;
            Ok(format!("t={timestamp},v1={primary},v1={secondary}"))
        }
        None => Ok(format!("t={timestamp},v1={primary}")),
    }
}

/// Constant-time Paymos webhook signature verifier supporting secret rotation and replay
/// window enforcement (`0..=86400` seconds).
#[derive(Clone, Eq, PartialEq)]
pub struct WebhookVerifier {
    primary_secret: String,
    previous_secret: Option<String>,
    tolerance_seconds: u64,
    max_body_bytes: usize,
}

impl fmt::Debug for WebhookVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookVerifier")
            .field("primary_secret", &REDACTED)
            .field(
                "previous_secret",
                &self.previous_secret.as_ref().map(|_| REDACTED),
            )
            .field("tolerance_seconds", &self.tolerance_seconds)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

impl WebhookVerifier {
    /// Creates a new verifier with the default 300-second replay window and 1 MiB body limit.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if `primary_secret` is not a valid `whsec_*` secret.
    pub fn new(primary_secret: impl Into<String>) -> Result<Self, WebhookError> {
        let primary_secret = primary_secret.into();
        validate_webhook_secret(&primary_secret)?;
        Ok(Self {
            primary_secret,
            previous_secret: None,
            tolerance_seconds: DEFAULT_TOLERANCE_SECONDS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        })
    }

    /// Configures an optional previous `whsec_*` secret accepted during zero-downtime key rotation.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if `previous_secret` is not a valid `whsec_*` secret.
    pub fn with_previous_secret(
        mut self,
        previous_secret: impl Into<String>,
    ) -> Result<Self, WebhookError> {
        let previous_secret = previous_secret.into();
        validate_webhook_secret(&previous_secret)?;
        self.previous_secret = Some(previous_secret);
        Ok(self)
    }

    /// Sets the allowed replay tolerance window in seconds (`0..=86400`).
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if `tolerance_seconds > 86400`.
    pub fn with_tolerance_seconds(mut self, tolerance_seconds: u64) -> Result<Self, WebhookError> {
        if tolerance_seconds > MAX_TOLERANCE_SECONDS {
            return Err(WebhookError::Configuration(
                "replay tolerance must be between 0 and 86400 seconds.",
            ));
        }
        self.tolerance_seconds = tolerance_seconds;
        Ok(self)
    }

    /// Sets the maximum allowed raw webhook body size in bytes (`1..=10485760`).
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError::Configuration`] if `max_body_bytes` is `0` or exceeds 10 MiB.
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Result<Self, WebhookError> {
        if max_body_bytes == 0 || max_body_bytes > MAX_ALLOWED_BODY_BYTES {
            return Err(WebhookError::Configuration(
                "max_body_bytes must be between 1 and 10485760.",
            ));
        }
        self.max_body_bytes = max_body_bytes;
        Ok(self)
    }

    /// Verifies `X-Webhook-Signature` against the exact raw UTF-8 body using the current system clock.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] on header, replay-window, size, clock, or signature failure.
    pub fn verify(
        &self,
        signature_header: &str,
        raw_body: &[u8],
    ) -> Result<VerifiedSignature, WebhookError> {
        self.verify_at(signature_header, raw_body, unix_now()?)
    }

    /// Verifies `X-Webhook-Signature` against the exact raw UTF-8 body at an explicit Unix timestamp.
    ///
    /// Evaluates every configured secret against every `v1=` signature in constant time without
    /// short-circuiting so verification timing does not leak which signature or secret matched.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] on size, header, replay-window, or signature mismatch failure.
    pub fn verify_at(
        &self,
        signature_header: &str,
        raw_body: &[u8],
        now_unix: i64,
    ) -> Result<VerifiedSignature, WebhookError> {
        if raw_body.len() > self.max_body_bytes {
            return Err(WebhookError::PayloadTooLarge);
        }
        if now_unix < 0 {
            return Err(WebhookError::InvalidClock);
        }

        let parsed = parse_signature_header(signature_header)?;
        let skew_seconds = now_unix.abs_diff(parsed.timestamp);
        if skew_seconds > self.tolerance_seconds {
            return Err(WebhookError::TimestampOutsideTolerance {
                timestamp: parsed.timestamp,
                skew_seconds,
            });
        }

        let mut signed_payload = parsed.timestamp.to_string().into_bytes();
        signed_payload.push(b'.');
        signed_payload.extend_from_slice(raw_body);

        let mut matched: Option<(usize, bool)> = None;

        let primary_expected = hmac_sha256_hex(self.primary_secret.as_bytes(), &signed_payload);
        for (idx, candidate) in parsed.signatures.iter().enumerate() {
            if constant_time_eq(candidate.as_bytes(), primary_expected.as_bytes())
                && matched.is_none()
            {
                matched = Some((idx, false));
            }
        }

        if let Some(prev) = &self.previous_secret {
            let prev_expected = hmac_sha256_hex(prev.as_bytes(), &signed_payload);
            for (idx, candidate) in parsed.signatures.iter().enumerate() {
                if constant_time_eq(candidate.as_bytes(), prev_expected.as_bytes())
                    && matched.is_none()
                {
                    matched = Some((idx, true));
                }
            }
        }

        match matched {
            Some((matched_signature_index, matched_previous_secret)) => Ok(VerifiedSignature {
                timestamp: parsed.timestamp,
                matched_signature_index,
                matched_previous_secret,
                signature_count: parsed.signatures.len(),
                skew_seconds,
            }),
            None => Err(WebhookError::SignatureMismatch),
        }
    }

    /// Verifies `X-Webhook-Signature` FIRST, then decodes the canonical Paymos webhook envelope
    /// into a [`PaymosWebhookEvent`] ready to emit into a Bevy `App`.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] if signature verification or JSON envelope validation fails.
    pub fn parse_webhook_event(
        &self,
        signature_header: &str,
        raw_body: &[u8],
        now_unix: i64,
    ) -> Result<PaymosWebhookEvent, WebhookError> {
        self.verify_at(signature_header, raw_body, now_unix)?;
        decode_verified_event(raw_body, false)
    }

    /// Same as [`Self::parse_webhook_event`], additionally rejecting any `event_type` outside the
    /// 18 canonical [`WebhookEventType`] variants.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] if signature verification, envelope validation, or strict
    /// event-type validation fails.
    pub fn parse_webhook_event_strict(
        &self,
        signature_header: &str,
        raw_body: &[u8],
        now_unix: i64,
    ) -> Result<PaymosWebhookEvent, WebhookError> {
        self.verify_at(signature_header, raw_body, now_unix)?;
        decode_verified_event(raw_body, true)
    }

    /// Verifies and parses a [`PaymosWebhookEvent`] using the current system clock.
    ///
    /// # Errors
    ///
    /// Returns [`WebhookError`] if clock reading, signature verification, or JSON decoding fails.
    pub fn parse_webhook_event_now(
        &self,
        signature_header: &str,
        raw_body: &[u8],
    ) -> Result<PaymosWebhookEvent, WebhookError> {
        self.parse_webhook_event(signature_header, raw_body, unix_now()?)
    }
}

fn decode_verified_event(
    raw_body: &[u8],
    strict_types: bool,
) -> Result<PaymosWebhookEvent, WebhookError> {
    let raw_str = core::str::from_utf8(raw_body)
        .map_err(|_| WebhookError::InvalidPayload("webhook payload must be valid UTF-8"))?;
    let serde_json::Value::Object(mut obj) = serde_json::from_str::<serde_json::Value>(raw_str)
        .map_err(|_| WebhookError::InvalidPayload("webhook payload is not a valid JSON object"))?
    else {
        return Err(WebhookError::InvalidPayload(
            "webhook payload root must be a JSON object",
        ));
    };

    let event_id = obj
        .remove("event_id")
        .and_then(|v| match v {
            serde_json::Value::String(s)
                if !s.trim().is_empty() && !s.chars().any(char::is_control) =>
            {
                Some(s)
            }
            _ => None,
        })
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing valid string 'event_id'",
        ))?;

    let event_type = obj
        .remove("event_type")
        .and_then(|v| match v {
            serde_json::Value::String(s)
                if !s.trim().is_empty() && !s.chars().any(char::is_control) =>
            {
                Some(s)
            }
            _ => None,
        })
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing valid string 'event_type'",
        ))?;

    let known_event_type = WebhookEventType::from_str(&event_type).ok();
    if strict_types && known_event_type.is_none() {
        return Err(WebhookError::UnknownEventType);
    }

    let version = obj
        .remove("version")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&v| v >= 1)
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing positive integer 'version'",
        ))?;

    let occurred_at = obj
        .remove("occurred_at")
        .and_then(|v| v.as_i64())
        .filter(|&ts| ts >= 0)
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing non-negative integer 'occurred_at'",
        ))?;

    let data = obj
        .remove("data")
        .filter(serde_json::Value::is_object)
        .ok_or(WebhookError::InvalidPayload(
            "webhook envelope missing JSON object 'data'",
        ))?;

    Ok(PaymosWebhookEvent {
        event_id,
        event_type,
        known_event_type,
        version,
        occurred_at,
        data,
    })
}

fn unix_now() -> Result<i64, WebhookError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| WebhookError::InvalidClock)?
        .as_secs();
    i64::try_from(secs).map_err(|_| WebhookError::InvalidClock)
}
