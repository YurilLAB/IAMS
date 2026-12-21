# Roadmap

Ordered by priority. Each milestone keeps the rule that every security
property ships with a test proving it.

## v0.2: production storage and operations

- PostgreSQL `Store` backend (sqlx), with migrations, row-level tenant scoping
  and atomic code and refresh-token redemption.
- Health/readiness endpoints with dependency checks; Prometheus metrics.
- Trusted reverse-proxy configuration (`X-Forwarded-For` from listed proxies only).
- Per-IP and per-tenant rate limiting; progressive delays instead of hard lockout.
- Container image (distroless, non-root) and a systemd unit.

## v0.3: stronger authentication

- WebAuthn / passkeys (platform and roaming authenticators) as a second or only factor.
- Regenerate recovery codes; admin-initiated MFA reset with audit trail.
- Breached-password screening (k-anonymity range queries) and a configurable block-list.
- Password reset by e-mail with single-use, short-lived tokens.

## v0.4: sessions and federation

- SSO sessions with `prompt`, `max_age` and `acr_values` support; RP-initiated logout.
- Token introspection (RFC 7662) and access-token revocation lists.
- Resource indicators (RFC 8707) so access tokens can target other APIs.
- Upstream identity providers (OIDC/SAML federation) per tenant.
- SCIM 2.0 provisioning API.

## v0.5: governance

- Admin web console.
- Attribute-based policies layered on RBAC (time, network, device posture).
- Access reviews and expiring role grants.
- Audit log streaming (syslog / OTLP / SIEM) and external MAC anchoring.
- KMS / HSM-backed signing and sealing keys.

## Ongoing

- Fuzzing of every parser that takes untrusted input (JWT, forms, config).
- OpenID Foundation conformance-suite runs in CI.
- Third-party security review before 1.0.
