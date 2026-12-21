# Threat model

This document lists what IAMS defends against, how, and what it currently does
**not** defend against. It should be updated with every security-relevant change.

## Assets

1. User credentials: passwords, TOTP seeds, recovery codes.
2. Token signing keys, and the integrity of issued tokens.
3. Authorization state: who holds which role in which tenant.
4. The audit trail.
5. Availability of sign-in.

## Trust boundaries

- **Browser ↔ IAMS**: untrusted input; sign-in pages and form posts.
- **Relying party ↔ IAMS**: semi-trusted; confidential clients authenticate,
  public clients only prove possession via PKCE.
- **Admin/account API callers**: authenticated by bearer token + scope + live RBAC.
- **Host / data directory**: trusted. Anyone who can read `data/master.key` can
  decrypt sealed secrets and forge audit records.

## Threats and mitigations

| Threat | Mitigation | Tested |
| --- | --- | --- |
| Authorization code interception | Mandatory PKCE S256; `plain` refused; code bound to client and redirect URI; 60 s lifetime | yes |
| Code replay | Atomic single-use redemption; replay revokes every refresh token issued from that code | yes |
| Refresh token theft | Rotation on every use; reuse of an old token revokes the whole family; client binding; absolute lifetime | yes |
| Open redirect / token leakage | Exact-match redirect URIs; registration requires HTTPS (except loopback); invalid client or redirect never redirects | yes |
| Mix-up attacks | `iss` returned in authorization responses (RFC 9207) | yes |
| Login CSRF / session fixation | Flow handle bound to an HttpOnly, SameSite=Strict cookie | yes |
| Credential stuffing / brute force | Per-flow attempt limit; per-account lockout; Argon2id cost; generic errors | yes |
| User enumeration | Identical messages for unknown/wrong/locked/disabled; dummy Argon2 verification equalises timing | yes (message) |
| TOTP brute force | Failures count toward lockout; counters reset only after all factors succeed; ±1 step window | yes |
| TOTP replay | Last used time step stored; equal or older steps refused | yes |
| JWT forgery / alg confusion | Key decides algorithm; `alg:none` and mismatched `alg` refused; embedded-key headers refused; strict Ed25519 verification | yes |
| Token type confusion | `typ` enforced (`at+jwt` vs `JWT`); `aud` and `iss` checked | yes |
| Cross-tenant access | Tenant ID in every record; RBAC denies cross-tenant; roles from other tenants ignored | yes |
| Privilege escalation by admins | Escalation guard on role creation and assignment | yes |
| Confused deputy (app token used on admin API) | Admin API requires the `iams:admin` scope as well as permissions | yes |
| Stale permissions in tokens | Permissions are not in tokens; RBAC evaluated live on every call; disabled users rejected immediately | yes |
| Lost updates (e.g. re-enabling a disabled user) | Optimistic concurrency on users; atomic counter operations | yes |
| XSS on sign-in pages | No JavaScript; all output HTML-escaped; CSP `default-src 'none'` with a hashed stylesheet | yes |
| Clickjacking | `frame-ancestors 'none'` + `X-Frame-Options: DENY` | yes |
| Secrets at rest | Argon2id, SHA-256 fingerprints, XChaCha20-Poly1305 sealing bound to owner; files 0600, dir 0700 | yes |
| Audit tampering | HMAC hash chain; startup and CLI verification; server refuses to start on a broken chain | yes |
| Request flooding (body) | 64 KiB body limit; 30 s request timeout | yes |
| Vulnerable dependencies | `cargo audit` in CI | CI |

## Known gaps (v0.1)

These are accepted for the foundation release and tracked in the roadmap:

- **Access tokens can't be revoked** before expiry (10 min default). Disabled users
  are still refused by IAMS's own APIs immediately, but third-party resource
  servers that only verify the JWT will accept it until `exp`. Planned:
  introspection (RFC 7662) and short-TTL guidance.
- **No IP-based rate limiting.** Lockout is per account, which lets an attacker
  lock out a known user (a denial-of-service trade-off). Planned: per-IP and
  per-tenant throttling, and progressive delays instead of hard locks.
- **Audit tail truncation** is not detectable on its own. Mitigation: ship the
  `last MAC` from `iams audit verify` to an external system, or use append-only
  storage. Planned: periodic external anchoring.
- **Key compromise.** Anyone with `master.key` can decrypt sealed secrets and
  re-MAC the audit log. Planned: KMS/HSM-backed keys and separate audit-signing keys.
- **Single node.** `MemoryStore` isn't shared across instances. Planned: PostgreSQL.
- **No SSO session.** Every authorization requests a fresh sign-in (`prompt=none`
  returns `login_required`).
- **Proxy awareness.** The audit log records the TCP peer address; behind a
  reverse proxy that is the proxy's IP. Planned: trusted-proxy configuration.
- **Breached-password screening** is limited to a small built-in list.
  Planned: k-anonymity HIBP check and a configurable list.
- **No WebAuthn / passkeys** yet.

## Reporting

See [SECURITY.md](../SECURITY.md).
