//! Canonical backend Paymos Merchant API v1 request signer and `GET /v1/time` validator.
//!
//! # Security Warning — Server-Side Only
//!
//! API keys (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`) and API secrets
//! (`sk_live_*`, `sk_test_*`) MUST stay on your trusted game backend or dedicated server.
//! **NEVER** embed credentials or call [`sign_request`] inside a distributed Bevy game
//! client binary. Game clients should only receive validated Hosted Checkout URLs from
//! your backend and emit [`crate::PaymosCheckoutRequested`].

use core::fmt;

use crate::canon::{AUTH_SCHEME, TIMESTAMP_HEADER, USER_AGENT};
use crate::crypto::{hmac_sha256_base64, rfc3986_encode, sha256_body_hash};
use crate::problem::REDACTED;

/// Minimum accepted Unix timestamp returned by `GET /v1/time`.
pub const MIN_SERVER_TIME_SECONDS: i64 = 1;

/// Maximum accepted Unix timestamp returned by `GET /v1/time` (`2100-01-01T00:00:00Z`).
pub const MAX_SERVER_TIME_SECONDS: i64 = 4_102_444_800;

/// Maximum accepted request signing timestamp (`9999-12-31T23:59:59Z`).
pub const MAX_REQUEST_TIMESTAMP_SECONDS: u64 = 253_402_300_799;

/// Functional role of a Paymos API key.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum KeyRole {
    /// Payment key (`pk_live_*` / `pk_test_*`) for invoices, refunds, and payment channels.
    Payment,
    /// Payout key (`rk_live_*` / `rk_test_*`) for balances and withdrawals.
    Payout,
}

/// Environment selected by a Paymos API key or secret prefix on `https://api.paymos.io`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum KeyEnvironment {
    /// Production credentials (`pk_live_*`, `rk_live_*`, `sk_live_*`).
    Live,
    /// Sandbox credentials (`pk_test_*`, `rk_test_*`, `sk_test_*`).
    Test,
}

/// Classification of a validated Paymos API key.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ApiKeyInfo {
    /// Key functional role (`Payment` or `Payout`).
    pub role: KeyRole,
    /// Key environment (`Live` or `Test`).
    pub environment: KeyEnvironment,
}

/// Authentication requirement of a Paymos Merchant API endpoint.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EndpointAuth {
    /// Anonymous unsigned endpoint (`/v1/time`).
    Unsigned,
    /// Requires a Payment key (`pk_live_*` or `pk_test_*`).
    Payment,
    /// Requires a Payout key (`rk_live_*` or `rk_test_*`).
    Payout,
}

/// Errors produced by API credential validation, request signing, or `GET /v1/time` parsing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthError {
    /// API key is empty, malformed, or lacks a canonical lowercase `pk_*` / `rk_*` prefix.
    InvalidApiKey(&'static str),
    /// API secret is empty, malformed, or lacks a canonical lowercase `sk_live_*` / `sk_test_*` prefix.
    InvalidApiSecret(&'static str),
    /// API key environment (`live` vs `test`) does not match API secret environment.
    EnvironmentMismatch,
    /// Endpoint requires a different key role (e.g. `rk_*` required on `/v1/balances`).
    InvalidKeyRole {
        /// Key role required by the route.
        expected: KeyRole,
        /// Key role supplied by the caller.
        actual: KeyRole,
    },
    /// Sandbox simulation routes (`/v1/sandbox/...`) require `*_test_*` credentials.
    SandboxRequiresTestKey,
    /// Attempted to sign an anonymous endpoint (`/v1/time`) that must be called unsigned.
    UnsignedEndpointViolation,
    /// HTTP method is empty or not ASCII letters.
    InvalidMethod,
    /// Request path is non-canonical (not `/v1/...`, traversal, `//`, `%`, trailing `/`, etc.).
    InvalidPath,
    /// Request query contains disallowed characters, empty keys, or malformed `??`.
    InvalidQuery(&'static str),
    /// Request signing timestamp is zero or exceeds `253_402_300_799`.
    InvalidTimestamp(&'static str),
    /// `GET /v1/time` JSON payload was malformed or `server_time` was out of bounds.
    InvalidServerTime(&'static str),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidApiKey(msg)
            | Self::InvalidApiSecret(msg)
            | Self::InvalidQuery(msg)
            | Self::InvalidTimestamp(msg)
            | Self::InvalidServerTime(msg) => f.write_str(msg),
            Self::EnvironmentMismatch => f.write_str(
                "API key and API secret environments must match (live with sk_live_*, test with sk_test_*).",
            ),
            Self::InvalidKeyRole { expected, actual } => write!(
                f,
                "endpoint requires a {expected:?} key, but a {actual:?} key was provided"
            ),
            Self::SandboxRequiresTestKey => f.write_str(
                "sandbox simulation routes (/v1/sandbox/...) require test credentials (pk_test_* or rk_test_*).",
            ),
            Self::UnsignedEndpointViolation => f.write_str(
                "/v1/time is an unsigned anonymous endpoint and must not carry Authorization or X-Request-Timestamp headers.",
            ),
            Self::InvalidMethod => f.write_str("HTTP method must be a non-empty ASCII token."),
            Self::InvalidPath => f.write_str(
                "request path must be a canonical /v1/... route without '..', '.', '//', '%', trailing '/', whitespace, '?', '#', or control characters.",
            ),
        }
    }
}

impl std::error::Error for AuthError {}

/// Validated backend Paymos Merchant API credential pair (`pk_*`/`rk_*` + matching `sk_*`).
///
/// `Debug` output is unconditionally redacted.
#[derive(Clone, Eq, PartialEq)]
pub struct ApiCredentials {
    api_key: String,
    api_secret: String,
    info: ApiKeyInfo,
}

impl fmt::Debug for ApiCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiCredentials")
            .field("api_key", &REDACTED)
            .field("api_secret", &REDACTED)
            .field("role", &self.info.role)
            .field("environment", &self.info.environment)
            .finish()
    }
}

/// Classifies and validates a canonical Paymos API key (`pk_live_*`, `pk_test_*`,
/// `rk_live_*`, or `rk_test_*`).
///
/// # Errors
///
/// Returns [`AuthError::InvalidApiKey`] when the key is empty, contains disallowed bytes
/// (whitespace, control chars, `:`, non-ASCII), or lacks a canonical lowercase prefix.
pub fn validate_api_key(api_key: &str) -> Result<ApiKeyInfo, AuthError> {
    if api_key.is_empty() {
        return Err(AuthError::InvalidApiKey("api_key must be non-empty."));
    }
    if !api_key
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b':')
    {
        return Err(AuthError::InvalidApiKey(
            "api_key must be printable ASCII without whitespace, control characters, or ':'.",
        ));
    }

    if let Some(rest) = api_key.strip_prefix("pk_live_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payment,
                environment: KeyEnvironment::Live,
            });
        }
    } else if let Some(rest) = api_key.strip_prefix("pk_test_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payment,
                environment: KeyEnvironment::Test,
            });
        }
    } else if let Some(rest) = api_key.strip_prefix("rk_live_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payout,
                environment: KeyEnvironment::Live,
            });
        }
    } else if let Some(rest) = api_key.strip_prefix("rk_test_") {
        if !rest.is_empty() {
            return Ok(ApiKeyInfo {
                role: KeyRole::Payout,
                environment: KeyEnvironment::Test,
            });
        }
    }

    Err(AuthError::InvalidApiKey(
        "api_key must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by a non-empty suffix.",
    ))
}

/// Validates a canonical Paymos API secret (`sk_live_*` or `sk_test_*`, used with both
/// `pk_*` and `rk_*` keys).
///
/// # Errors
///
/// Returns [`AuthError::InvalidApiSecret`] when the secret is malformed or lacks a canonical prefix.
pub fn validate_api_secret(api_secret: &str) -> Result<KeyEnvironment, AuthError> {
    if api_secret.is_empty() {
        return Err(AuthError::InvalidApiSecret("api_secret must be non-empty."));
    }
    if api_secret.starts_with(' ') || api_secret.ends_with(' ') {
        return Err(AuthError::InvalidApiSecret(
            "api_secret must not have leading or trailing whitespace.",
        ));
    }
    if !api_secret.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(AuthError::InvalidApiSecret(
            "api_secret must be printable ASCII without control characters.",
        ));
    }

    if let Some(rest) = api_secret.strip_prefix("sk_live_") {
        if !rest.is_empty() && !rest.bytes().any(|b| b.is_ascii_whitespace()) {
            return Ok(KeyEnvironment::Live);
        }
    } else if let Some(rest) = api_secret.strip_prefix("sk_test_") {
        if !rest.is_empty() && !rest.bytes().any(|b| b.is_ascii_whitespace()) {
            return Ok(KeyEnvironment::Test);
        }
    }

    Err(AuthError::InvalidApiSecret(
        "api_secret must start with sk_live_ or sk_test_ followed by a non-empty suffix.",
    ))
}

impl ApiCredentials {
    /// Creates a validated credential pair, enforcing matching `live`/`test` environments.
    ///
    /// Both `pk_*` (Payment) and `rk_*` (Payout) keys pair with `sk_*` secrets of the same
    /// environment.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError`] if either credential is invalid or their environments mismatch.
    pub fn new(
        api_key: impl Into<String>,
        api_secret: impl Into<String>,
    ) -> Result<Self, AuthError> {
        let api_key = api_key.into();
        let api_secret = api_secret.into();
        let info = validate_api_key(&api_key)?;
        let secret_env = validate_api_secret(&api_secret)?;
        if info.environment != secret_env {
            return Err(AuthError::EnvironmentMismatch);
        }
        Ok(Self {
            api_key,
            api_secret,
            info,
        })
    }

    /// Returns the validated key role (`Payment` or `Payout`).
    #[must_use]
    pub const fn role(&self) -> KeyRole {
        self.info.role
    }

    /// Returns the validated key environment (`Live` or `Test`).
    #[must_use]
    pub const fn environment(&self) -> KeyEnvironment {
        self.info.environment
    }

    /// Returns the validated [`ApiKeyInfo`].
    #[must_use]
    pub const fn info(&self) -> ApiKeyInfo {
        self.info
    }
}

/// Encodes and sorts query parameters per the Paymos SDK contract: RFC 3986 percent-encoding
/// applied before lexicographic sorting by encoded `(key, value)` pairs, with a leading `?`
/// included when non-empty.
///
/// # Errors
///
/// Returns [`AuthError::InvalidQuery`] if any key or value is empty or contains control characters.
pub fn build_canonical_query(pairs: &[(&str, &str)]) -> Result<String, AuthError> {
    if pairs.is_empty() {
        return Ok(String::new());
    }
    let mut encoded: Vec<(String, String)> = Vec::with_capacity(pairs.len());
    for &(k, v) in pairs {
        if k.is_empty() || k.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(AuthError::InvalidQuery(
                "query parameter keys must be non-empty without control characters.",
            ));
        }
        if v.is_empty() || v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(AuthError::InvalidQuery(
                "query parameter values must be non-empty without control characters.",
            ));
        }
        encoded.push((rfc3986_encode(k), rfc3986_encode(v)));
    }
    encoded.sort_unstable();

    let mut out = String::from("?");
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    Ok(out)
}

/// Validates and normalizes a raw pre-encoded query string (`""`, `"?"`, `"a=1"`, or `"?a=1"`).
///
/// # Errors
///
/// Returns [`AuthError::InvalidQuery`] for `??`, whitespace, control chars, `#`, or non-ASCII.
pub fn normalize_raw_query(query: &str) -> Result<String, AuthError> {
    if query.is_empty() || query == "?" {
        return Ok(String::new());
    }
    let body = query.strip_prefix('?').unwrap_or(query);
    if body.is_empty() {
        return Ok(String::new());
    }
    if body.starts_with('?') {
        return Err(AuthError::InvalidQuery("query must not start with '??'."));
    }
    if !body
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
    {
        return Err(AuthError::InvalidQuery(
            "query must contain only printable non-whitespace ASCII without '#'.",
        ));
    }
    Ok(format!("?{body}"))
}

fn validate_canonical_api_path(path: &str) -> Result<(), AuthError> {
    if !path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'#' | b'\\' | b'%'))
    {
        return Err(AuthError::InvalidPath);
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(AuthError::InvalidPath);
    }
    let lower = path.to_ascii_lowercase();
    if !lower.starts_with("/v1/") || lower.len() <= 4 {
        return Err(AuthError::InvalidPath);
    }
    Ok(())
}

/// Determines the canonical authentication requirement and sandbox flag for a Merchant API route.
///
/// Classification is performed case-insensitively on the normalized lowercase path:
/// - `/v1/time` (and `/v1/time/*`) is always [`EndpointAuth::Unsigned`] regardless of HTTP method.
/// - `/v1/balances`, `/v1/balances/*`, `/v1/withdrawals`, `/v1/withdrawals/*` require [`EndpointAuth::Payout`].
/// - `/v1/sandbox/withdrawals` and `/v1/sandbox/withdrawals/*` require [`EndpointAuth::Payout`] + sandbox test key.
/// - Other `/v1/sandbox/*` routes require [`EndpointAuth::Payment`] + sandbox test key.
/// - All other `/v1/*` routes require [`EndpointAuth::Payment`].
#[must_use]
pub fn endpoint_auth_for_path(_method: &str, path: &str) -> (EndpointAuth, bool) {
    let lower = path.trim_end_matches('/').to_ascii_lowercase();
    if lower == "/v1/time" || lower.starts_with("/v1/time/") {
        return (EndpointAuth::Unsigned, false);
    }
    if lower == "/v1/balances"
        || lower.starts_with("/v1/balances/")
        || lower == "/v1/withdrawals"
        || lower.starts_with("/v1/withdrawals/")
    {
        return (EndpointAuth::Payout, false);
    }
    if lower == "/v1/sandbox/withdrawals" || lower.starts_with("/v1/sandbox/withdrawals/") {
        return (EndpointAuth::Payout, true);
    }
    if lower == "/v1/sandbox" || lower.starts_with("/v1/sandbox/") {
        return (EndpointAuth::Payment, true);
    }
    (EndpointAuth::Payment, false)
}

/// Signed request metadata and canonical headers produced by [`sign_request`].
#[derive(Clone, Eq, PartialEq)]
pub struct SignedRequest {
    /// Uppercase HTTP method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Normalized query string (leading `?` when non-empty, `""` otherwise).
    pub query: String,
    /// Unix timestamp in seconds as decimal string (`X-Request-Timestamp`).
    pub timestamp: String,
    /// Canonical body hash (lowercase hex SHA-256 or `""` for empty body).
    pub body_hash: String,
    /// Exact canonical string signed by HMAC-SHA256.
    pub string_to_sign: String,
    /// Base64-encoded HMAC-SHA256 signature.
    pub signature: String,
    /// Full `Authorization` header value (`HMAC-SHA256 {api_key}:{signature}`).
    pub authorization: String,
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("timestamp", &self.timestamp)
            .field("body_hash", &self.body_hash)
            .field("authorization", &REDACTED)
            .finish()
    }
}

impl SignedRequest {
    /// Returns the canonical Paymos authentication headers to attach to the HTTP request.
    #[must_use]
    pub fn auth_headers(&self) -> [(&'static str, String); 2] {
        [
            ("Authorization", self.authorization.clone()),
            (TIMESTAMP_HEADER, self.timestamp.clone()),
        ]
    }
}

/// Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256.
///
/// Enforces:
/// - Strict canonical `/v1/...` path (rejects `..`, `.`, `//`, `%2e`, `%2f`, trailing `/`, non-`/v1/`).
/// - Request timestamp strictly within `1..=253_402_300_799`.
/// - Empty request body hashes to `""` (never `sha256("")`).
/// - `/v1/time` is rejected with [`AuthError::UnsignedEndpointViolation`] regardless of HTTP method.
/// - `/v1/balances`, `/v1/balances/*`, `/v1/withdrawals*`, and `/v1/sandbox/withdrawals*` require a Payout key (`rk_*`).
/// - `/v1/invoices*`, `/v1/refunds*`, and `/v1/payment-channels*` require a Payment key (`pk_*`).
/// - `/v1/sandbox/...` requires a test key (`*_test_*`).
///
/// # Errors
///
/// Returns [`AuthError`] if method, path, timestamp, query, key role, environment, or unsigned-route rules fail.
pub fn sign_request(
    creds: &ApiCredentials,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    timestamp_unix: u64,
) -> Result<SignedRequest, AuthError> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(AuthError::InvalidMethod);
    }
    validate_canonical_api_path(path)?;
    if timestamp_unix == 0 || timestamp_unix > MAX_REQUEST_TIMESTAMP_SECONDS {
        return Err(AuthError::InvalidTimestamp(
            "request timestamp must be between 1 and 253402300799 Unix seconds.",
        ));
    }

    let upper_method = method.to_ascii_uppercase();
    let (required_auth, is_sandbox) = endpoint_auth_for_path(&upper_method, path);
    match required_auth {
        EndpointAuth::Unsigned => return Err(AuthError::UnsignedEndpointViolation),
        EndpointAuth::Payment if creds.role() != KeyRole::Payment => {
            return Err(AuthError::InvalidKeyRole {
                expected: KeyRole::Payment,
                actual: creds.role(),
            });
        }
        EndpointAuth::Payout if creds.role() != KeyRole::Payout => {
            return Err(AuthError::InvalidKeyRole {
                expected: KeyRole::Payout,
                actual: creds.role(),
            });
        }
        EndpointAuth::Payment | EndpointAuth::Payout => {}
    }
    if is_sandbox && creds.environment() != KeyEnvironment::Test {
        return Err(AuthError::SandboxRequiresTestKey);
    }

    let norm_query = normalize_raw_query(query)?;
    let ts_str = timestamp_unix.to_string();
    let body_hash = sha256_body_hash(body);
    let string_to_sign = format!("{ts_str}\n{upper_method}\n{path}\n{norm_query}\n{body_hash}");
    let signature = hmac_sha256_base64(creds.api_secret.as_bytes(), string_to_sign.as_bytes());
    let authorization = format!("{AUTH_SCHEME} {}:{signature}", creds.api_key);

    Ok(SignedRequest {
        method: upper_method,
        path: path.to_owned(),
        query: norm_query,
        timestamp: ts_str,
        body_hash,
        string_to_sign,
        signature,
        authorization,
    })
}

/// Returns the unsigned headers for anonymous `GET /v1/time` requests.
///
/// Guarantees that neither `Authorization` nor `X-Request-Timestamp` is sent.
#[must_use]
pub const fn unsigned_time_request_headers() -> [(&'static str, &'static str); 2] {
    [("Accept", "application/json"), ("User-Agent", USER_AGENT)]
}

/// Parses and bounds-checks the JSON body returned by `GET /v1/time`:
/// `{"server_time": <int64>}`.
///
/// # Errors
///
/// Returns [`AuthError::InvalidServerTime`] if the body is not a JSON object, `server_time`
/// is missing or non-integer, or the value lies outside
/// [`MIN_SERVER_TIME_SECONDS`]..=[`MAX_SERVER_TIME_SECONDS`].
pub fn parse_server_time(raw_json: &str) -> Result<i64, AuthError> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw_json)
    else {
        return Err(AuthError::InvalidServerTime(
            "GET /v1/time response must be a JSON object.",
        ));
    };
    let Some(val) = map.get("server_time") else {
        return Err(AuthError::InvalidServerTime(
            "GET /v1/time response missing 'server_time'.",
        ));
    };
    let Some(ts) = val.as_i64() else {
        return Err(AuthError::InvalidServerTime(
            "GET /v1/time 'server_time' must be an exact 64-bit integer.",
        ));
    };
    if !(MIN_SERVER_TIME_SECONDS..=MAX_SERVER_TIME_SECONDS).contains(&ts) {
        return Err(AuthError::InvalidServerTime(
            "GET /v1/time 'server_time' is outside valid Unix timestamp bounds.",
        ));
    }
    Ok(ts)
}
