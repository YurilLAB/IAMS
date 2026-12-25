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
| Phishing, including look-alike sites and proxies that relay the real sign-in page | Passkeys: the browser puts the true origin in what is signed; origin, RP ID, ceremony type, challenge and framing are all checked | yes (unit, flow and real-browser tests) |
| Downgrade from a passkey to something phishable | An account with a passkey refuses TOTP codes, valid or not; only a single-use recovery code remains. Turning the feature off in the config doesn't lift this | yes |
| Passkey response captured or replayed | 256-bit challenge bound to one flow and browser, replaced before every check; empty or short challenges never match | yes (concurrency tests) |
| Cloned authenticator | Signature counters must increase when the authenticator keeps one | yes |
| Skipping a mandatory passkey, or registering one before all factors have passed | Registration and "continue" are valid only in the stage reached after a complete sign-in, and are re-checked on the flow record actually taken | yes |
| Leaked passwords (credential stuffing with a correct password) | Optional offline breached-password list: refused for new passwords, audited at sign-in; an unreadable or wrongly sorted list is an error, never a pass | yes |
| Authorization code interception | Mandatory PKCE S256; `plain` refused; code bound to client and redirect URI; 60 s lifetime | yes |
| Code replay | Atomic single-use redemption; replay revokes every refresh token issued from that code | yes |
| Refresh token theft | Rotation on every use; reuse of an old token revokes the whole family; client binding; absolute lifetime | yes |
| Open redirect / token leakage | Exact-match redirect URIs; registration requires HTTPS (except loopback) and **canonical form** (what is registered is exactly where the browser goes); OAuth response parameters (`code`, `state`, `iss`, ...) may not appear in a registered query; invalid client or redirect never redirects | yes |
| Response-mode confusion | Only `response_mode=query` is accepted; others are rejected, not ignored | yes |
| Mix-up attacks | `iss` returned in authorization responses (RFC 9207) | yes |
| Login CSRF / session fixation | Flow handle bound to an HttpOnly, SameSite=Strict cookie | yes |
| Credential stuffing / brute force | Per-flow attempt limit; per-account lockout; Argon2id cost; generic errors | yes |
| Parallel guessing (racing the lockout) | Attempts are **reserved atomically before** any credential is checked; failures and in-flight checks share one budget (`failed + in_flight <= max`), so a burst of N parallel requests gets at most `max` verdicts | yes (concurrency + property tests) |
| User enumeration | Identical messages for unknown/wrong/locked/disabled; dummy Argon2 verification; **minimum response time** on every sign-in submission masks store-latency differences | yes (timing test with a slow store) |
| TOTP brute force | Failures count toward lockout; counters reset only after all factors succeed; ±1 step window | yes |
| Sign-in flow races | Version-checked flow updates (no rewinding a stage or resurrecting a finished flow); a flow is completed only by the request that atomically takes it, so one request mints one code | yes |
| TOTP replay | Last used time step stored; equal or older steps refused | yes |
| JWT forgery / alg confusion | Key decides algorithm; `alg:none` and mismatched `alg` refused; embedded-key headers refused; strict Ed25519 verification | yes |
| Token type confusion | `typ` enforced (`at+jwt` vs `JWT`); `aud` and `iss` checked | yes |
| Cross-tenant access | Tenant ID in every record; RBAC denies cross-tenant; roles from other tenants ignored | yes |
| Privilege escalation by admins | Escalation guard on role creation and assignment | yes |
| Lateral action against superiors | Disabling/enabling (and other actions *on* an account) require the caller to hold every permission the target holds | yes |
| Stolen or refreshed token used to take over MFA | Enrolling, confirming, disabling TOTP and regenerating recovery codes require a sign-in within `step_up_max_age_secs`; refreshed tokens keep the original `auth_time` | yes |
| Guessing secrets with a stolen token | Current-password and TOTP proofs in the account API use the same reserve-then-verify lockout | yes |
| Confused deputy (app token used on admin API) | Admin API requires the `iams:admin` scope as well as permissions | yes |
| Stale permissions in tokens | Permissions are not in tokens; RBAC evaluated live on every call; disabled users rejected immediately | yes |
| Lost updates (e.g. re-enabling a disabled user) | Optimistic concurrency on users; atomic counter operations | yes |
| Partial writes | Snapshot writes are all-or-nothing: a change is applied to a copy, fsynced (file and directory) and only then made visible | yes |
| XSS on sign-in pages | One constant script, allowed by hash (needed for passkeys); all output HTML-escaped; CSP `default-src 'none'` with a hashed stylesheet | yes |
| Clickjacking | `frame-ancestors 'none'` + `X-Frame-Options: DENY` | yes |
| Secrets at rest | Argon2id, SHA-256 fingerprints, XChaCha20-Poly1305 sealing bound to owner; files 0600, dir 0700 | yes |
| Audit tampering | HMAC hash chain; startup and CLI verification; server refuses to start on a broken chain | yes |
| Request flooding (body) | 64 KiB body limit; 30 s request timeout | yes |
| Online guessing / credential stuffing at volume | Per-client token-bucket rate limit on sign-in, token, revoke and introspection endpoints (IPv6 keyed per /64) | yes |
| Spoofed client address | `X-Forwarded-For` honoured only from configured trusted proxies, read right-to-left; client-written entries cannot influence the result | yes |
| Stolen access token after revocation | Per-user `tokens_valid_after`; enforced by IAMS APIs and introspection | yes |
| Token probing by other tenants | Introspection requires a confidential client and only describes same-tenant tokens; refresh tokens only to their own client | yes |
| Vulnerable dependencies | `cargo audit` in CI | CI |

## How this is tested

- **Attack tests** (`tests/adversarial.rs` in `iams-oidc` and `iams-server`):
  every row above marked *yes* that came from a review finding was first
  reproduced as a failing test, then fixed. Concurrency tests use a deliberately
  slow hasher so every parallel request reads state before any finishes.
- **Property tests** (`tests/properties.rs` in each crate, proptest): JWT
  mutation resistance, forged headers, sealing tamper-resistance, permission
  prefix containment and transitivity, RBAC decision table, the lockout
  invariant under arbitrary interleavings, canonical redirect URIs, TOTP
  window and replay, recovery single-use, bit-flips and garbage in every part
  of a passkey response, breached-list search against a set, audit-chain edit/drop/swap detection,
  Basic-auth round trips.
- **Mutation checks**: key checks (PKCE, flow cookie, escalation guard, code
  single use, tenant isolation, every passkey rule) are deliberately broken to confirm the suite fails.

## Known gaps

Tracked in the roadmap:

- **Local-only JWT validation.** Resource servers that verify access tokens
  themselves (without `/introspect`) accept a revoked token until `exp`
  (10 minutes by default). Use introspection where that matters.
- **Lockout DoS.** Lockout is per account, so anyone can lock out a known
  username for `lockout_secs`. Passkey sign-in is unaffected by the lockout. Rate limiting reduces this; progressive delays
  and risk-based challenges are planned.
- **Audit tail truncation** isn't detectable on its own. Ship the `last MAC`
  from `iams audit verify` to an external system, or use append-only storage.
  External anchoring is planned. With several instances, each keeps its own
  audit chain.
- **Key compromise.** Anyone with `master.key` can decrypt sealed secrets and
  re-MAC the audit log. KMS/HSM-backed keys and separate audit-signing keys
  are planned.
- **No SSO session.** Every authorization requests a fresh sign-in
  (`prompt=none` returns `login_required`).
- **Breached-password screening is opt-in.** Without a configured list, only a
  small built-in one applies. A leaked password noticed at sign-in is audited
  but not blocked.
- **First passkey on a password-only account.** Whoever signs in first with the
  password can register a passkey, the owner or somebody who stole the
  password. Registration is audited (`mfa.passkey_registered`), and an
  administrator can reset MFA. Notifying the user by e-mail is planned.
- **Recovery codes can be phished**, unlike passkeys. Each works once and its
  use is audited.
- **Passkey attestation is not evaluated**, so IAMS can't enforce particular
  authenticator models.
- **Rate limits are per instance.** Behind a load balancer, the effective
  limit is multiplied by the number of instances.

## Reporting

See [SECURITY.md](../SECURITY.md).
