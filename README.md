# IAMS

**An open-source, security-first foundation for Identity and Access Management.**

IAMS is an OpenID Connect identity provider, a multi-tenant user/role
directory and a tamper-evident audit trail, built in Rust by
[YurilLAB](https://github.com/YurilLAB). It is meant to be the secure core a
company can build its sign-in, access control and audit story on, rather than
another kitchen-sink IdP with every legacy protocol switched on.

> **Status: v0.1 foundation.** The protocol and security core is implemented and
> tested end to end, but storage is single-node (in memory, persisted to a JSON
> snapshot in which every secret is hashed or sealed) and there is no admin UI yet. See [the roadmap](docs/ROADMAP.md)
> before running it for anything important.

## What you get

| Area | Included in v0.1 |
| --- | --- |
| **OAuth 2.0 / OIDC** | Authorization code flow with **mandatory PKCE (S256)**, ID tokens, JWT access tokens (RFC 9068), UserInfo, discovery, JWKS, token revocation (RFC 7009), `iss` in authorization responses (RFC 9207) |
| **Tokens** | EdDSA (Ed25519) or ES256 signing, key rotation with retired-key verification, rotating refresh tokens with **reuse detection** that revokes the whole token family |
| **Directory** | Tenants (organisations), users, roles; usernames, slugs and redirect URIs strictly validated |
| **Access control** | Deny-by-default, tenant-isolated RBAC with wildcard grants, evaluated live on every request, with a **privilege-escalation guard** (admins can't grant what they don't hold) |
| **Authentication** | Argon2id passwords (OWASP parameters), NIST 800-63B password rules, account lockout, **TOTP MFA** with replay protection, single-use recovery codes |
| **Audit** | HMAC-SHA256 **hash-chained audit log**; the server refuses to start if the chain has been tampered with |
| **Operations** | One static binary, TOML config with strict validation, `iams` CLI for hashing secrets, rotating keys and verifying the audit log |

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

Scopes: `openid`, `profile`, `email`, `offline_access` (refresh token),
`iams:account` (self-service API), `iams:admin` (admin API).

### Admin API (`/admin/v1`, needs the `iams:admin` scope and a permission)

| Method & path | Permission |
| --- | --- |
| `GET /users` | `iams:users:read` |
| `POST /users` | `iams:users:write` (+ `iams:roles:assign` to set roles) |
| `POST /users/{id}/disable` · `/enable` | `iams:users:write` (disabling revokes refresh tokens) |
| `POST /users/{id}/roles` | `iams:roles:assign` |
| `GET /roles` | `iams:roles:read` |
| `POST /roles` | `iams:roles:write` |
| `POST /clients` | `iams:clients:write` (client secret is returned once) |

### Account API (`/account/v1`, needs the `iams:account` scope)

`GET /me` · `POST /password` · `POST /mfa/totp/enroll` ·
`POST /mfa/totp/confirm` (returns 10 recovery codes) · `POST /mfa/totp/disable`

### CLI

```text
iams serve            -c iams.toml   run the server
iams check-config     -c iams.toml   validate configuration
iams hash-password                   Argon2id hash a password from stdin
iams new-client-secret               generate a client secret + hash
iams keys rotate      -c iams.toml   new active signing key (old keys still verify)
iams audit verify     -c iams.toml   verify the audit hash chain
```

## Project layout

```text
crates/
  iams-crypto   JWT sign/verify, key rings + JWKS, sealing, HKDF, constant-time helpers
  iams-mfa      RFC 6238 TOTP, recovery codes
  iams-audit    HMAC hash-chained audit log + verifier
  iams-core     tenants, users, roles, RBAC, Argon2id, policies, storage trait + backend
  iams-oidc     OAuth 2.0 / OIDC provider logic (framework-independent)
  iams-server   HTTP server (axum), sign-in pages, admin/account APIs, `iams` CLI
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
```

The suite covers RFC test vectors (RFC 4226, 6238, 7636, 8037, 4231), and
attack-driven protocol tests: code replay, refresh-token reuse, login CSRF,
PKCE downgrade, open redirects, algorithm confusion, privilege escalation,
cross-tenant access, TOTP brute force and audit tampering.

## Contributing and security

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md). Please
report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
