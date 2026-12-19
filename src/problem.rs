//! Strict RFC 9457 `ProblemDetails` model, canonical response headers, and fail-closed
//! linear-time (`O(N)`) secret redaction.
//!
//! Redaction ALWAYS runs on the full input string BEFORE any truncation, handles raw,
//! multi-pass `%XX`, JSON `\u00XX` / `\u{...}` / `\UXXXXXXXX`, control-byte prefixes
//! (`%0A`, `%09`, `\b`, `\f`, `\v`, `\0`), non-ASCII prefixes (`%C2%A0`, `%E2%80%8B`,
//! `\u0130`, `\u212a`), `HMAC-SHA256` / `Bearer` / `Basic` auth headers, and `t=` / `v1=`
//! webhook signatures in any order, and NEVER splits `[REDACTED]` or UTF-8 scalar boundaries.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::canon::{error_category_for_status, PROBLEM_TYPE_BASE};
use crate::crypto::{parse_hex_u8, rfc3986_encode, SpanDecoded};

/// Replacement sentinel emitted for redacted secrets.
pub const REDACTED: &str = "[REDACTED]";

/// Default maximum diagnostic length in bytes for `redact_and_truncate`.
pub const DEFAULT_MAX_DIAGNOSTIC_LENGTH: usize = 512;

/// Canonical RFC 9457 `Content-Type` header value.
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json; charset=utf-8";

const MAX_DECODE_PASSES: usize = 6;
const POST_VERIFY_DECODE_PASSES: usize = 2;

const SECRET_PREFIXES: [&str; 9] = [
    "sk_live_", "sk_test_", "rs_live_", "rs_test_", "pk_live_", "pk_test_", "rk_live_", "rk_test_",
    "whsec_",
];

const AUTH_SCHEMES: [&[u8]; 3] = [b"hmac-sha256", b"bearer", b"basic"];

/// Returns the canonical HTTP headers for RFC 9457 `ProblemDetails` responses:
/// - `Content-Type: application/problem+json; charset=utf-8`
/// - `X-Content-Type-Options: nosniff`
/// - `Cache-Control: no-store`
#[must_use]
pub const fn problem_response_headers() -> [(&'static str, &'static str); 3] {
    [
        ("Content-Type", PROBLEM_CONTENT_TYPE),
        ("X-Content-Type-Options", "nosniff"),
        ("Cache-Control", "no-store"),
    ]
}

/// Strips ASCII C0 controls, DEL (`0x7F`), Unicode C1 controls (`U+0080..=U+009F`),
/// and Unicode line/paragraph separators (`U+2028`, `U+2029`) safely across UTF-8 boundaries.
#[must_use]
pub fn strip_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if !ch.is_control() && ch != '\u{2028}' && ch != '\u{2029}' {
            out.push(ch);
        }
    }
    out
}

const fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Printable non-delimiter ASCII characters that may appear inside Paymos keys or secrets.
const fn is_secret_token_byte(b: u8) -> bool {
    matches!(b, 0x21..=0x7e)
        && !matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b','
                | b';'
                | b'&'
                | b'<'
                | b'>'
                | b'\\'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'('
                | b')'
                | b':'
                | b'?'
                | b'%'
        )
}

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|rel| start + rel)
}

fn json_escape_secret(secret: &str) -> String {
    let mut out = String::with_capacity(secret.len());
    for ch in secret.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

fn collect_literal_spans(
    haystack: &[u8],
    lower_haystack: &[u8],
    needle: &str,
    case_insensitive: bool,
    starts: &[usize],
    ends: &[usize],
    spans: &mut Vec<(usize, usize)>,
) {
    if needle.is_empty() || needle.len() > haystack.len() {
        return;
    }
    let lowered_needle;
    let (search_h, search_n): (&[u8], &[u8]) = if case_insensitive {
        lowered_needle = needle.to_ascii_lowercase();
        (lower_haystack, lowered_needle.as_bytes())
    } else {
        (haystack, needle.as_bytes())
    };

    let mut pos = 0;
    while let Some(idx) = find_subslice(search_h, search_n, pos) {
        let end_idx = idx + search_n.len() - 1;
        spans.push((starts[idx], ends[end_idx]));
        pos = end_idx + 1;
    }
}

fn collect_prefixed_tokens(
    bytes: &[u8],
    lower: &[u8],
    starts: &[usize],
    ends: &[usize],
    spans: &mut Vec<(usize, usize)>,
) {
    let len = bytes.len();
    for prefix in SECRET_PREFIXES {
        let pbytes = prefix.as_bytes();
        let plen = pbytes.len();
        let mut pos = 0;
        while pos + plen <= len {
            let Some(idx) = find_subslice(lower, pbytes, pos) else {
                break;
            };
            let prev_ok = idx == 0 || !is_ascii_word_byte(bytes[idx - 1]);
            if prev_ok {
                let mut j = idx + plen;
                while j < len {
                    let b = bytes[j];
                    if is_secret_token_byte(b) {
                        j += 1;
                    } else if b == b'%' {
                        if let Some(cp) = parse_hex_u8(bytes, j + 1) {
                            if is_secret_token_byte(cp) || cp >= 0x80 {
                                j += 3;
                                continue;
                            }
                        }
                        break;
                    } else {
                        break;
                    }
                }
                if j > idx + plen {
                    spans.push((starts[idx], ends[j - 1]));
                    pos = j;
                } else {
                    pos = idx + plen;
                }
            } else {
                pos = idx + plen;
            }
        }
    }
}

fn collect_auth_header_spans(
    bytes: &[u8],
    lower: &[u8],
    starts: &[usize],
    ends: &[usize],
    spans: &mut Vec<(usize, usize)>,
    skip_redacted: bool,
) {
    let len = bytes.len();
    for scheme in AUTH_SCHEMES {
        let slen = scheme.len();
        let mut pos = 0;
        while pos + slen <= len {
            let Some(s) = find_subslice(lower, scheme, pos) else {
                break;
            };
            let prev_ok = s == 0 || !is_ascii_word_byte(bytes[s - 1]);
            if !prev_ok {
                pos = s + slen;
                continue;
            }

            let mut j = s + slen;
            let ws_start = j;
            while j < len && (bytes[j] <= 0x20 || bytes[j] == b'+') {
                j += 1;
            }
            if j > ws_start && j < len {
                let tok_start = j;
                while j < len {
                    let b = bytes[j];
                    if b <= 0x20
                        || matches!(
                            b,
                            b'"' | b'\'' | b',' | b';' | b'&' | b'<' | b'>' | b'\\' | b'}'
                        )
                    {
                        break;
                    }
                    j += 1;
                }
                if j > tok_start {
                    let token = &bytes[tok_start..j];
                    let lower_token = &lower[tok_start..j];
                    let is_basic_realm = scheme == b"basic"
                        && (lower_token.starts_with(b"realm=")
                            || (lower_token == b"realm"
                                && bytes[j..].iter().find(|&&c| c != b' ' && c != b'\t')
                                    == Some(&b'=')));
                    let is_redacted_marker = skip_redacted && token == REDACTED.as_bytes();
                    if !is_basic_realm && !is_redacted_marker {
                        spans.push((starts[tok_start], ends[j - 1]));
                    }
                }
            }
            pos = j.max(s + slen);
        }
    }
}

/// Parses a single `t=<digits>` or `v1=<token>` segment inside a webhook signature cluster.
/// Returns `Some((is_t, v1_hex_len, next_idx))` where `v1_hex_len` is the exact length of a
/// pure-hex `v1` value (or `0` for `t=` or a non-hex `v1=` value).
fn parse_sig_segment(bytes: &[u8], lower: &[u8], start: usize) -> Option<(bool, usize, usize)> {
    let len = bytes.len();
    if start + 2 < len && &lower[start..start + 2] == b"t=" {
        let mut j = start + 2;
        while j < len && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j > start + 2 {
            return Some((true, 0, j));
        }
    } else if start + 3 < len && &lower[start..start + 3] == b"v1=" {
        let val_start = start + 3;
        let mut j = val_start;
        let mut all_hex = true;
        while j < len && bytes[j].is_ascii_alphanumeric() {
            if !lower[j].is_ascii_hexdigit() {
                all_hex = false;
            }
            j += 1;
        }
        if j > val_start {
            let hex_len = if all_hex { j - val_start } else { 0 };
            return Some((false, hex_len, j));
        }
    }
    None
}

fn collect_webhook_sig_spans(
    bytes: &[u8],
    lower: &[u8],
    starts: &[usize],
    ends: &[usize],
    spans: &mut Vec<(usize, usize)>,
) {
    let len = bytes.len();
    let mut i = 0;
    while i + 2 < len {
        let prev_ok = i == 0 || !is_ascii_word_byte(bytes[i - 1]);
        if prev_ok {
            if let Some((first_is_t, first_hex_len, mut cur)) = parse_sig_segment(bytes, lower, i) {
                let mut has_t = first_is_t;
                let mut max_v1_hex = first_hex_len;
                let mut cluster_end = cur;

                loop {
                    let mut next = cur;
                    if next >= len || bytes[next] != b',' {
                        break;
                    }
                    next += 1;
                    while next < len && matches!(bytes[next], b' ' | b'\t') {
                        next += 1;
                    }
                    let Some((seg_is_t, seg_hex_len, seg_end)) =
                        parse_sig_segment(bytes, lower, next)
                    else {
                        break;
                    };
                    has_t |= seg_is_t;
                    if seg_hex_len > max_v1_hex {
                        max_v1_hex = seg_hex_len;
                    }
                    cluster_end = seg_end;
                    cur = seg_end;
                }

                if (has_t && max_v1_hex >= 8) || max_v1_hex >= 16 {
                    spans.push((starts[i], ends[cluster_end - 1]));
                    i = cluster_end;
                    continue;
                }
                i = cur;
                continue;
            }
        }
        i += 1;
    }
}

fn build_decoded_states(input: &str, max_passes: usize) -> (Vec<SpanDecoded>, bool) {
    let initial = SpanDecoded::identity(input);
    let mut states = vec![initial];
    if !input.contains('%') && !input.contains('\\') {
        return (states, true);
    }
    let mut converged = false;
    for _ in 0..max_passes {
        let (next, changed) = states[states.len() - 1].decode_one_pass();
        if !changed {
            converged = true;
            break;
        }
        states.push(next);
    }
    if !converged {
        let (_, still_changing) = states[states.len() - 1].decode_one_pass();
        converged = !still_changing;
    }
    (states, converged)
}

fn normalize_extra_secrets<'a>(extra_secrets: &[&'a str]) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = extra_secrets
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect();
    out.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

fn collect_all_spans(
    states: &[SpanDecoded],
    extra_secrets: &[&str],
    skip_redacted: bool,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for state in states {
        let lower: Vec<u8> = state.bytes.iter().map(u8::to_ascii_lowercase).collect();
        for &sec in extra_secrets {
            collect_literal_spans(
                &state.bytes,
                &lower,
                sec,
                false,
                &state.starts,
                &state.ends,
                &mut spans,
            );
            let jesc = json_escape_secret(sec);
            if jesc != sec {
                collect_literal_spans(
                    &state.bytes,
                    &lower,
                    &jesc,
                    false,
                    &state.starts,
                    &state.ends,
                    &mut spans,
                );
            }
            let uenc = rfc3986_encode(sec);
            if uenc != sec {
                collect_literal_spans(
                    &state.bytes,
                    &lower,
                    &uenc,
                    true,
                    &state.starts,
                    &state.ends,
                    &mut spans,
                );
                let form_enc = uenc.replace("%20", "+");
                if form_enc != uenc {
                    collect_literal_spans(
                        &state.bytes,
                        &lower,
                        &form_enc,
                        true,
                        &state.starts,
                        &state.ends,
                        &mut spans,
                    );
                }
            }
            if sec.contains('_') {
                let pct_under = sec.replace('_', "%5F");
                collect_literal_spans(
                    &state.bytes,
                    &lower,
                    &pct_under,
                    true,
                    &state.starts,
                    &state.ends,
                    &mut spans,
                );
            }
        }
        collect_auth_header_spans(
            &state.bytes,
            &lower,
            &state.starts,
            &state.ends,
            &mut spans,
            skip_redacted,
        );
        collect_prefixed_tokens(&state.bytes, &lower, &state.starts, &state.ends, &mut spans);
        collect_webhook_sig_spans(&state.bytes, &lower, &state.starts, &state.ends, &mut spans);
    }
    spans
}

fn expand_to_char_boundaries(input: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    start = start.min(input.len());
    end = end.min(input.len());
    while start > 0 && !input.is_char_boundary(start) {
        start -= 1;
    }
    while end < input.len() && !input.is_char_boundary(end) {
        end += 1;
    }
    (start, end)
}

fn merge_spans(input: &str, spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if spans.is_empty() {
        return Vec::new();
    }
    let mut normalized: Vec<(usize, usize)> = spans
        .into_iter()
        .filter(|(s, e)| e > s)
        .map(|(s, e)| expand_to_char_boundaries(input, s, e))
        .collect();
    if normalized.is_empty() {
        return Vec::new();
    }
    normalized.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut merged = Vec::with_capacity(normalized.len());
    let mut current = normalized[0];
    for &(s, e) in &normalized[1..] {
        if s <= current.1 {
            if e > current.1 {
                current.1 = e;
            }
        } else {
            merged.push(current);
            current = (s, e);
        }
    }
    merged.push(current);
    merged
}

/// Fail-closed linear-time (`O(N)`) secret redactor.
///
/// Redacts raw and obfuscated Paymos keys (`sk_*`, `rs_*`, `pk_*`, `rk_*`, `whsec_*`),
/// `HMAC-SHA256`, `Bearer`, and `Basic` authorization credentials (preserving
/// `Basic realm="..."`), `t=` / `v1=` webhook signatures in any order, and any
/// caller-provided `extra_secrets` across raw text, multi-pass `%XX` percent-encoding,
/// `\xXX`, `\uXXXX`, `\u{...}`, `\UXXXXXXXX`, and control-character splicing.
/// Fails closed to `[REDACTED]` if deeply nested encodings refuse to converge or any secret
/// survives unconditional post-redaction verification.
#[must_use]
pub fn redact_secrets(input: &str, extra_secrets: &[&str]) -> String {
    if input.is_empty() {
        return String::new();
    }

    let secrets = normalize_extra_secrets(extra_secrets);
    let (states, converged) = build_decoded_states(input, MAX_DECODE_PASSES);
    if !converged {
        return REDACTED.to_owned();
    }

    let spans = collect_all_spans(&states, &secrets, false);
    let candidate = if spans.is_empty() {
        strip_control_chars(input)
    } else {
        let merged = merge_spans(input, spans);
        let mut out = String::with_capacity(input.len());
        let mut cursor = 0;
        for (s, e) in merged {
            if s > cursor {
                out.push_str(&input[cursor..s]);
            }
            out.push_str(REDACTED);
            cursor = e;
        }
        if cursor < input.len() {
            out.push_str(&input[cursor..]);
        }
        strip_control_chars(&out)
    };

    // Unconditional post-redaction verification defeats control-character splicing
    // (e.g. `s\nk_live_...`, `w\x00hsec_...`, `sk_\u{2028}live_...`) as well as residual escapes.
    let (verify_states, verify_converged) =
        build_decoded_states(&candidate, POST_VERIFY_DECODE_PASSES);
    let residual = collect_all_spans(&verify_states, &secrets, true);
    if !residual.is_empty() {
        return REDACTED.to_owned();
    }
    if !verify_converged {
        let (deep_states, deep_converged) = build_decoded_states(&candidate, MAX_DECODE_PASSES);
        if !deep_converged || !collect_all_spans(&deep_states, &secrets, true).is_empty() {
            return REDACTED.to_owned();
        }
    }

    candidate
}

/// Redacts all secrets on the FULL input first, then truncates safely to at most `max_bytes`
/// UTF-8 bytes without ever splitting `[REDACTED]` or a multi-byte Unicode scalar value.
#[must_use]
pub fn redact_and_truncate(input: &str, max_bytes: usize, extra_secrets: &[&str]) -> String {
    let clean = redact_secrets(input, extra_secrets);
    if clean.len() <= max_bytes {
        return clean;
    }
    if max_bytes < 4 {
        return "...".chars().take(max_bytes).collect();
    }

    let mut cut = max_bytes - 3;
    while cut > 0 && !clean.is_char_boundary(cut) {
        cut -= 1;
    }

    let mut search_from = 0;
    while let Some(rel) = clean[search_from..].find(REDACTED) {
        let s = search_from + rel;
        let e = s + REDACTED.len();
        if s < cut && cut < e {
            if s == 0 {
                return if max_bytes >= REDACTED.len() {
                    REDACTED.to_owned()
                } else {
                    "...".to_owned()
                };
            }
            cut = s;
            break;
        }
        search_from = e;
    }

    if cut == 0 {
        return "...".to_owned();
    }
    let mut out = String::with_capacity(cut + 3);
    out.push_str(&clean[..cut]);
    out.push_str("...");
    out
}

/// One field-level validation error inside an RFC 9457 [`ProblemDetails`] document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProblemFieldError {
    /// Machine-readable field error code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Field name associated with this error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Redacted human-readable field error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Strict RFC 9457 `ProblemDetails` error envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProblemDetails {
    /// RFC 9457 problem type URI (e.g. `https://paymos.io/docs/errors/codes#invalid_checkout_url` or `about:blank`).
    #[serde(rename = "type")]
    pub type_uri: String,
    /// Short summary of the problem type.
    pub title: String,
    /// HTTP status code (`400..=599` for HTTP problems, `0` for local transport errors).
    pub status: u16,
    /// Redacted human-readable explanation of this occurrence.
    pub detail: String,
    /// Optional stable Paymos error code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Optional single offending field name (flat form).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Optional server trace identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Field-level errors (multi-error form). Always iterate safely rather than indexing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ProblemFieldError>,
}

impl ProblemDetails {
    /// Constructs a redacted RFC 9457 `ProblemDetails` value with a canonical Paymos error type URI.
    #[must_use]
    pub fn new(
        code: &str,
        status: u16,
        title: &str,
        detail: &str,
        field: Option<&str>,
        extra_secrets: &[&str],
    ) -> Self {
        let clean_code = if code.is_empty() {
            "client_error".to_owned()
        } else {
            redact_and_truncate(code, 128, extra_secrets)
        };
        Self {
            type_uri: format!("{PROBLEM_TYPE_BASE}{clean_code}"),
            title: redact_and_truncate(title, 128, extra_secrets),
            status,
            detail: redact_and_truncate(detail, DEFAULT_MAX_DIAGNOSTIC_LENGTH, extra_secrets),
            code: Some(clean_code),
            field: field.map(|f| redact_and_truncate(f, 128, extra_secrets)),
            trace_id: None,
            errors: Vec::new(),
        }
    }

    /// Returns the canonical Paymos error category for this problem's HTTP status code.
    #[must_use]
    pub const fn category(&self) -> &'static str {
        error_category_for_status(self.status)
    }

    /// Parses an RFC 9457 JSON response body (supporting both flat and multi-error forms),
    /// redacting every string field before truncating strictly within `max_len`.
    #[must_use]
    pub fn parse(
        raw_body: &str,
        fallback_status: u16,
        extra_secrets: &[&str],
        max_len: usize,
    ) -> Self {
        let short_limit = max_len.min(128);
        let uri_limit = max_len.min(256);

        if raw_body.trim().is_empty() {
            return Self {
                type_uri: redact_and_truncate("about:blank", uri_limit, extra_secrets),
                title: redact_and_truncate("HTTP Error", short_limit, extra_secrets),
                status: fallback_status,
                detail: redact_and_truncate("Empty error response.", max_len, extra_secrets),
                code: None,
                field: None,
                trace_id: None,
                errors: Vec::new(),
            };
        }

        let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(raw_body)
        else {
            return Self {
                type_uri: redact_and_truncate("about:blank", uri_limit, extra_secrets),
                title: redact_and_truncate("HTTP Error", short_limit, extra_secrets),
                status: fallback_status,
                detail: redact_and_truncate("Non-JSON error response.", max_len, extra_secrets),
                code: None,
                field: None,
                trace_id: None,
                errors: Vec::new(),
            };
        };

        let status = map
            .get("status")
            .and_then(serde_json::Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .filter(|&s| (400..=599).contains(&s))
            .unwrap_or(fallback_status);

        let type_uri = map
            .get("type")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || redact_and_truncate("about:blank", uri_limit, extra_secrets),
                |s| redact_and_truncate(s, uri_limit, extra_secrets),
            );
        let title = map
            .get("title")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || redact_and_truncate("HTTP Error", short_limit, extra_secrets),
                |s| redact_and_truncate(s, short_limit, extra_secrets),
            );
        let detail = map
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .map_or_else(String::new, |s| {
                redact_and_truncate(s, max_len, extra_secrets)
            });
        let code = map
            .get("code")
            .and_then(serde_json::Value::as_str)
            .map(|s| redact_and_truncate(s, short_limit, extra_secrets));
        let field = map
            .get("field")
            .and_then(serde_json::Value::as_str)
            .map(|s| redact_and_truncate(s, short_limit, extra_secrets));
        let trace_id = map
            .get("trace_id")
            .and_then(serde_json::Value::as_str)
            .map(|s| redact_and_truncate(s, short_limit, extra_secrets));

        let mut errors = Vec::new();
        if let Some(serde_json::Value::Array(items)) = map.get("errors") {
            for item in items {
                if let serde_json::Value::Object(entry) = item {
                    errors.push(ProblemFieldError {
                        code: entry
                            .get("code")
                            .and_then(serde_json::Value::as_str)
                            .map(|s| redact_and_truncate(s, short_limit, extra_secrets)),
                        field: entry
                            .get("field")
                            .and_then(serde_json::Value::as_str)
                            .map(|s| redact_and_truncate(s, short_limit, extra_secrets)),
                        message: entry
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .map(|s| redact_and_truncate(s, max_len, extra_secrets)),
                    });
                }
            }
        }

        Self {
            type_uri,
            title,
            status,
            detail,
            code,
            field,
            trace_id,
            errors,
        }
    }

    /// Returns the first field error, if any, without unchecked indexing.
    #[must_use]
    pub fn first_field_error(&self) -> Option<&ProblemFieldError> {
        self.errors.first()
    }
}

impl fmt::Display for ProblemDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {} {}", self.status, self.title)?;
        if let Some(code) = &self.code {
            write!(f, " [{code}]")?;
        }
        if !self.detail.is_empty() {
            write!(f, ": {}", self.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for ProblemDetails {}
