# Architecture

## Crates

```mermaid
flowchart TD
    server["iams-server<br/>axum HTTP, sign-in pages,<br/>admin/account APIs, CLI"]
    oidc["iams-oidc<br/>OAuth 2.0 / OIDC protocol logic"]
    core["iams-core<br/>model, RBAC, Argon2id,<br/>policies, Store trait"]
    mfa["iams-mfa<br/>TOTP, recovery codes"]
    audit["iams-audit<br/>hash-chained audit log"]
    crypto["iams-crypto<br/>JWT, keys, JWKS, sealing"]

    server --> oidc
    server --> core
    server --> audit
    oidc --> core
    oidc --> mfa
    oidc --> audit
    oidc --> crypto
    mfa --> crypto
    audit --> crypto
```

Two rules shape the layout:

1. **Protocol logic has no HTTP in it.** `iams-oidc` takes plain structs and
   returns outcomes such as "show the login form", "redirect here" or "OAuth
   error X". The server is a thin adapter, so the security-relevant decisions
   can be unit-tested without sockets and reused by other front-ends.
2. **Crypto is centralised.** Only `iams-crypto` touches signature, AEAD and
   KDF primitives. Everything else calls small, opinionated functions.

## Request flow: authorization code + PKCE

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Application
    participant I as IAMS
    A->>B: redirect to /authorize (client_id, redirect_uri, scope, state, nonce, S256 challenge)
    B->>I: GET /authorize
    I->>I: validate client + exact redirect_uri, scopes, PKCE
    I->>B: login page + HttpOnly flow cookie
    B->>I: POST /login (pending, username, password) + cookie
    alt TOTP enrolled
        I->>B: second-factor page
        B->>I: POST /login/mfa (code) + cookie
    end
    I->>I: issue single-use code (stored as SHA-256 fingerprint)
    I->>B: 303 redirect_uri?code&state&iss
    B->>A: code
    A->>I: POST /token (code, redirect_uri, code_verifier, client auth)
    I->>I: atomic redeem, check client, expiry, redirect_uri, PKCE
    I->>A: access token (at+jwt), ID token, rotating refresh token
```

## Storage

`iams_core::Store` is an async trait. Two operations must be atomic in every
backend: `redeem_code` and `consume_refresh`. They are what make replay and
reuse detection sound. `update_user` is version-checked (optimistic
concurrency); login counters use dedicated atomic operations.

The v0.1 backend, `MemoryStore`, keeps everything in memory and writes durable
records (tenants, users, roles, clients, refresh tokens) to `store.json` after
each change. It writes a temporary file, fsyncs it, renames it over the old one,
and sets mode 0600. Sign-in flows and authorization codes stay in memory only.
A PostgreSQL backend is the top roadmap item.

## Keys and secrets

```text
master.key  ──HKDF──►  seal key   (XChaCha20-Poly1305: TOTP seeds, signing keys)
             └─HKDF──►  audit key  (HMAC-SHA256 audit chain)
```

Signing keys live in `data/signing/*.json`, sealed. The newest is active; older
ones are published in JWKS and accepted for verification until their files are
removed. Key IDs are RFC 7638 thumbprints, so a `kid` is derived from the key
itself.

## Authorization model

- A **permission** is `segment:segment:...` (lower-case). A trailing `*` in a
  *grant* covers everything below it; checks are always for concrete permissions.
- A **role** is a named set of permissions inside one tenant.
- `rbac::authorize(user, roles, tenant, permission)` denies by default and
  ignores roles from other tenants or not assigned to the user.
- `rbac::first_uncovered` powers the escalation guard: to create or assign a
  role, the caller must already hold every permission in it.
- Admin calls also need the `iams:admin` **scope** in the token, so a token
  issued to an ordinary app can't drive the admin API even for an admin user.

## Audit

Every security-relevant event is recorded with actor, tenant, target, source
IP and outcome. Records chain through their MACs. On startup the server
verifies the whole log and refuses to run if it's broken. `iams audit verify`
does the same offline.
