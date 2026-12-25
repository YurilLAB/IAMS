# IAMS

**An open-source, security-first foundation for Identity and Access Management.**

IAMS is an OpenID Connect identity provider, a multi-tenant user/role
directory and a tamper-evident audit trail, built in Rust by
[YurilLAB](https://github.com/YurilLAB). It is meant to be the secure core a
company can build its sign-in, access control and audit story on, rather than
another kitchen-sink IdP with every legacy protocol switched on.

> **Status: v0.2 foundation.** The protocol and security core is implemented,
> attack-tested and runs on PostgreSQL (multi-instance) or a single-node file
> store. There is no admin web UI yet and it has not had an external security
> review. See [the roadmap](docs/ROADMAP.md) before running it for anything important.

## What you get

| Area | Included |
| --- | --- |
| **OAuth 2.0 / OIDC** | Authorization code flow with **mandatory PKCE (S256)**, ID tokens, JWT access tokens (RFC 9068), UserInfo, discovery, JWKS, token revocation (RFC 7009), `iss` in authorization responses (RFC 9207) |
| **Tokens** | EdDSA (Ed25519) or ES256 signing, key rotation with retired-key verification, rotating refresh tokens with **reuse detection** that revokes the whole token family, **revocable access tokens** (sign-out everywhere, disable, password change, MFA reset) and RFC 7662 **introspection** for resource servers |
| **Directory** | Tenants (organisations), users, roles; usernames, slugs and redirect URIs strictly validated |
| **Access control** | Deny-by-default, tenant-isolated RBAC with wildcard grants, evaluated live on every request, with a **privilege-escalation guard** (admins can't grant what they don't hold) |
| **Passkeys** | WebAuthn sign-in that **phishing sites cannot relay**: passwordless, or after a password; offered or required by policy; accounts that have one stop accepting authenticator-app codes, which can be phished |
| **Authentication** | Argon2id passwords (OWASP parameters, upgraded automatically on sign-in), NIST 800-63B password rules, **offline breached-password screening** (Have I Been Pwned list, nothing leaves your server), race-proof account lockout, **TOTP MFA** with replay protection, single-use recovery codes, step-up (recent sign-in) for MFA changes |
| **Audit** | HMAC-SHA256 **hash-chained audit log**; the server refuses to start if the chain has been tampered with |
| **Storage** | **PostgreSQL** (atomic single-use redemption, optimistic concurrency, row-locked counters, automatic migrations) or an all-or-nothing JSON snapshot for single-node setups; both pass the same conformance suite |
| **Operations** | One static binary, TOML config with strict validation, per-client **rate limiting**, trusted-proxy handling, `/healthz` + `/readyz`, `iams` CLI for hashing secrets, rotating keys and verifying the audit log |

Deliberately **not** supported: implicit and password grants, `plain` PKCE,
wildcard redirect URIs, `alg` negotiation in tokens, request objects.

## Security design in one screen

- **The key decides the algorithm.** JWT verification looks up the key by `kid`
  and requires the header `alg` to match it. `alg: none`, algorithm confusion
  and embedded-key headers (`jku`, `jwk`, `x5u`, ...) are rejected.
- **No secrets at rest in the clear.** Passwords and client secrets are Argon2id;
  codes, refresh tokens and recovery codes are SHA-256 fingerprints; TOTP seeds
  and signing keys are sealed with XChaCha20-Poly1305 under a key derived from
  `master.key`, bound to their owner so ciphertexts can't be swapped.
- **Single use means single use.** Authorization codes and refresh tokens are
  redeemed atomically. A replayed code revokes every token issued from it; a
  reused refresh token revokes its whole family.
- **Sign-in flows are bound to one browser** with an HttpOnly, SameSite=Strict
  cookie, which blocks login CSRF. Failure messages are identical for unknown users,
  wrong passwords, locked and disabled accounts, and timing is equalised with a
  dummy Argon2 verification.
- **Lockout holds under parallel attack.** Attempts are reserved atomically
  *before* a credential is checked, so a burst of parallel guesses gets no more
  verdicts than the lockout budget. Every sign-in submission also takes a
  minimum time, so latency can't reveal which accounts exist.
- **MFA can't be brute-forced around.** TOTP failures count toward account
  lockout, lockout counters only reset after *all* factors pass, and changing
  MFA needs a recent sign-in (a stolen or refreshed token isn't enough).
- **Passkeys can't be phished.** The browser signs the site's real
  origin, so a look-alike page or relay proxy gets nothing usable. Each
  challenge works once. Accounts with a passkey refuse authenticator-app codes
  (they can be phished) and can't be locked out by someone guessing passwords.
  Password plus a single-use recovery code is the one fallback, and is audited.
- **No lost updates.** User records use optimistic concurrency, so a slow request
  can never overwrite a newer change (for example, quietly re-enabling a
  disabled account).
- **Fail closed.** If the audit log can't be written, the action is refused.

The full analysis is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Quick start

```sh
# Build (Rust 1.89+)
cargo build --release
export PATH="$PWD/target/release:$PATH"

# Create a config and fill in the two hashes it asks for
cp config/iams.example.toml iams.toml
echo 'a long admin passphrase' | iams hash-password    # -> tenants.users.password_hash
iams new-client-secret                                   # -> tenants.clients.secret_hash
iams check-config -c iams.toml

# Run
iams serve -c iams.toml
```

On first start IAMS creates `./data/` (mode 0700) with a master key, an initial
signing key, the store snapshot and the audit log. **Back up `master.key`**:
without it the sealed TOTP seeds and signing keys can't be decrypted.

### PostgreSQL

```toml
[storage]
backend = "postgres"
database_url_env = "IAMS_DATABASE_URL"   # the URL is read from the environment, never the file
```

```sh
export IAMS_DATABASE_URL='postgres://iams:secret@db.internal/iams?sslmode=require'
iams serve -c iams.toml     # applies schema migrations on start
```

Run several instances against one database by giving them the same `data_dir`
key material (`master.key` and `signing/`); each instance keeps its own audit log.

### Passkeys

On by default: after signing in, people without a passkey are offered one and
can decline. To make them mandatory:

```toml
[security]
passkeys = "require"     # "off" | "offer" (default) | "require"
```

Passkeys belong to the issuer's domain name. They need HTTPS and a real host
name (or `localhost`), and **changing the issuer's host name later makes every
registered passkey stop working**, so settle on it first. IAMS shows ten
single-use recovery codes when someone registers their first passkey.

**Upgrading from v0.2 with several instances:** stop all of them before
starting the new version. An older instance doesn't know about passkeys and
would drop them from any user record it saves.

### Refuse leaked passwords

Most account takeovers use passwords that have already leaked elsewhere. Give
IAMS a list and it refuses them for new passwords, and writes
`auth.breached_password` to the audit log when somebody signs in with one.
Lookups happen on your own disk; nothing is sent anywhere.

```sh
# The full Have I Been Pwned list (tens of gigabytes), with its official tool:
haveibeenpwned-downloader pwnedpasswords --single
# ...or any plain list of leaked passwords, one per line:
iams import-breached-passwords leaked.txt breached.txt
```

```toml
[security]
breached_passwords_file = "/var/lib/iams/pwnedpasswords.txt"
```

### Connect an application

Point any standard OIDC client library at the issuer. It discovers everything
from `/.well-known/openid-configuration`.

| Endpoint | Path |
| --- | --- |
| Discovery | `GET /.well-known/openid-configuration` |
| Authorization | `GET /authorize` (`response_type=code`, PKCE S256 required) |
| Token | `POST /token` (`client_secret_basic`, `client_secret_post` or `none` for public clients) |
| UserInfo | `GET` / `POST /userinfo` |
| JWKS | `GET /jwks.json` |
| Revocation | `POST /revoke` |
| Introspection | `POST /introspect` (confidential clients; same-tenant tokens only) |
| Health / readiness | `GET /healthz`, `GET /readyz` |

Scopes: `openid`, `profile`, `email`, `offline_access` (refresh token),
`iams:account` (self-service API), `iams:admin` (admin API).

### Admin API (`/admin/v1`, needs the `iams:admin` scope and a permission)

| Method & path | Permission |
| --- | --- |
| `GET /users` · `GET /users/{id}` | `iams:users:read` |
| `POST /users` | `iams:users:write` (+ `iams:roles:assign` to set roles) |
| `POST /users/{id}/disable` · `/enable` · `/unlock` | `iams:users:write` (disabling revokes every token) |
| `POST /users/{id}/mfa/reset` | `iams:users:mfa-reset` + recent sign-in; never on yourself |
| `POST /users/{id}/roles` · `DELETE /users/{id}/roles/{role}` | `iams:roles:assign` |
| `GET /roles` · `POST /roles` | `iams:roles:read` · `iams:roles:write` |
| `GET /clients` | `iams:clients:read` |
| `POST /clients` · `POST /clients/{id}/rotate-secret` | `iams:clients:write` (secrets are returned once) |

Every action *on* another account also requires the caller to hold all of that
account's permissions, and nobody can grant a permission they don't hold.

### Account API (`/account/v1`, needs the `iams:account` scope)

`GET /me` · `POST /password` · `POST /mfa/totp/enroll` ·
`POST /mfa/totp/confirm` (returns 10 recovery codes) · `POST /mfa/totp/disable` ·
`POST /mfa/recovery-codes` · `POST /sessions/revoke` (sign out everywhere) ·
`GET /mfa/passkeys` · `POST /mfa/passkeys` (offers to add one at the next
sign-in) · `DELETE /mfa/passkeys/{id}`.
MFA changes need a sign-in within the last 10 minutes.

### CLI

```text
iams serve            -c iams.toml   run the server
iams check-config     -c iams.toml   validate configuration
iams hash-password                   Argon2id hash a password from stdin
iams new-client-secret               generate a client secret + hash
iams import-breached-passwords IN OUT   convert a plain password list for screening
iams keys rotate      -c iams.toml   new active signing key (old keys still verify)
iams audit verify     -c iams.toml   verify the audit hash chain
```

## Project layout

```text
crates/
  iams-crypto   JWT sign/verify, key rings + JWKS, sealing, HKDF, constant-time helpers
  iams-mfa      RFC 6238 TOTP, recovery codes
  iams-webauthn passkey (WebAuthn) verification
  iams-audit    HMAC hash-chained audit log + verifier
  iams-core     tenants, users, roles, RBAC, Argon2id, policies, storage trait + backend
  iams-oidc     OAuth 2.0 / OIDC provider logic (framework-independent)
  iams-server   HTTP server (axum), sign-in pages, admin/account APIs, rate limits, `iams` CLI
  iams-store-postgres  PostgreSQL storage backend with migrations
docs/           architecture, threat model, roadmap
config/         example configuration
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how they fit together.

## Testing

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit

# The same protocol, attack and HTTP suites against PostgreSQL:
export IAMS_TEST_DATABASE_URL=postgres://postgres:pw@127.0.0.1/iams_test
IAMS_TEST_STORE=postgres cargo test -p iams-store-postgres -p iams-oidc -p iams-server
```

The suite has four layers:

- **Published test vectors** (RFC 4226, 6238, 7636, 8037, 4231, and the W3C
  WebAuthn Level 3 vectors).
- **Attack tests** for every class of bypass found in review: parallel brute
  force against the lockout, timing-based account enumeration, code replay,
  refresh-token reuse, login CSRF, double code issuance, PKCE downgrade, open
  redirects, algorithm confusion, privilege escalation and lateral action
  against superiors, stale-token MFA takeover, cross-tenant access, passkey
  phishing, replay, cloning and downgrade.
- **Property tests** (proptest) for every parser and security invariant.
- **A storage conformance suite** that both backends must pass, including
  concurrency (one winner per code, exactly the lockout budget in flight).

## Contributing and security

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md). Please
report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
