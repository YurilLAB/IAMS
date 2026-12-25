# Roadmap

Ordered by priority. Each milestone keeps the rule that every security
property ships with a test proving it.

## Done

- **v0.1**: OIDC provider (code + PKCE), RBAC, TOTP MFA, hash-chained audit log.
- **v0.2**: adversarial review with 11 fixes, property-based tests, PostgreSQL
  backend + storage conformance suite, revocable access tokens, RFC 7662
  introspection, per-client rate limiting, trusted proxies, readiness probe,
  admin unlock / MFA reset / role removal / client-secret rotation, recovery
  code regeneration, sign out everywhere, automatic Argon2 upgrades.
- **v0.3, so far**: passkeys (passwordless and as a second factor; offered or
  required; no downgrade to TOTP) and offline breached-password screening.

## v0.3: stronger authentication

- E-mail notice when a passkey is added or a recovery code is used.
- Password reset by e-mail with single-use, short-lived tokens.
- Progressive delays and risk signals instead of hard lockout.
- Container image (distroless, non-root), systemd unit, Prometheus metrics.

## v0.4: sessions and federation

- SSO sessions with `prompt`, `max_age` and `acr_values` support; RP-initiated logout.
- Resource indicators (RFC 8707) so access tokens can target other APIs.
- Upstream identity providers (OIDC/SAML federation) per tenant.
- SCIM 2.0 provisioning API.
- Shared rate-limit state across instances (PostgreSQL or Redis).

## v0.5: governance

- Admin web console.
- Attribute-based policies layered on RBAC (time, network, device posture).
- Access reviews and expiring role grants.
- Audit log streaming (syslog / OTLP / SIEM), a database-backed audit chain
  for multi-instance deployments, and external MAC anchoring.
- KMS / HSM-backed signing and sealing keys.

## Ongoing

- Coverage-guided fuzzing (cargo-fuzz) of every untrusted-input parser.
- OpenID Foundation conformance-suite runs in CI.
- Third-party security review before 1.0.
