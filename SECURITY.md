# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `bevy_paymos`, please report it privately to **security@paymos.io**. Do not open a public GitHub issue for undisclosed security vulnerabilities.

## Client vs. Server Security Boundaries

- **Never ship Paymos API keys or secrets inside a Bevy game client binary.**
  `pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`, `sk_live_*`, `sk_test_*`, and `whsec_*` must remain strictly on your trusted game backend or dedicated server.
- **Hosted Checkout URL validation:**
  `PaymosPlugin` rejects any checkout URL outside `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` (including query strings, fragments, percent-encoding, ports, trailing dots, userinfo, non-HTTPS schemes, and embedded secret prefixes).
- **Webhook verification:**
  Always verify `X-Webhook-Signature` against the exact raw UTF-8 HTTP request body bytes before parsing JSON or mutating game/ledger state. Never accept non-canonical signature header aliases.
- **Fail-closed diagnostic redaction:**
  Use `bevy_paymos::problem::redact_secrets` and `redact_and_truncate` whenever surfacing error text to logs or telemetry.
