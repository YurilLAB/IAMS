# Contributing to IAMS

Thanks for helping build a safer identity foundation.

## Ground rules

1. **Security properties need tests.** If a change adds or relies on a security
   property (a check, a limit, an invariant), add a test that fails without it.
   Attack-style tests ("replayed code is rejected and revokes tokens") are preferred.
2. **No new protocol surface without a reason.** IAMS supports a deliberately
   small subset of OAuth/OIDC. Proposals to add grant types, parameters or
   algorithms should explain the threat-model impact.
3. **Crypto goes through `iams-crypto`.** Don't call primitives directly from
   other crates.
4. **Never log or audit secrets.** No passwords, codes, tokens or seeds in logs,
   audit details, error messages or `Debug` output.
5. **No `unsafe`.** The workspace forbids it.

## Before opening a pull request

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit

# The same protocol, attack and HTTP suites against PostgreSQL:
export IAMS_TEST_DATABASE_URL=postgres://postgres:pw@127.0.0.1/iams_test
IAMS_TEST_STORE=postgres cargo test -p iams-store-postgres -p iams-oidc -p iams-server --locked
# The whole program once more, with the filter in front of the porter
IAMS_TEST_SCAN=1 cargo test -p iams-server --test isolation --locked
```

See [CI and coverage](docs/CI.md) to reproduce the PostgreSQL and minimum Rust
checks, verify release features and Rust documentation, interpret optional Linux
results and measure the affected lines.
When changing workspace dependencies, also check the [standalone lockfile](fuzz/Cargo.lock)
with `cargo fetch --locked --manifest-path fuzz/Cargo.toml`.

If you have changed how something from outside is read, let the [fuzzer](fuzz/README.md)
have it for some minutes, too.

Take `Mutex` and `RwLock` from `iams_fault`, and `iams_fault::blocking` for work that somebody waits for: they
decide [what a mistake costs](docs/ARCHITECTURE.md#when-something-fails).

Update `docs/THREAT_MODEL.md` when you change a security boundary, and the guide in
[`docs/`](docs) that is about it when you change user-facing behaviour. The README stays short: it
says what IAMS is, and where to read on.

## Where things are

```text
crates/
  iams-fault    what a mistake in the program costs: one answer, or the process
  iams-crypto   JWT sign/verify, key rings + JWKS, sealing, HKDF, constant-time helpers
  iams-mfa      RFC 6238 TOTP, recovery codes
  iams-webauthn passkey (WebAuthn) verification
  iams-audit    HMAC hash-chained audit log + verifier
  iams-core     tenants, users, roles, RBAC, Argon2id, policies, storage trait + backend
  iams-saml     reads SAML requests and writes signed statements, without believing any XML
  iams-oidc     OAuth 2.0 / OIDC provider logic (framework-independent)
  iams-server   HTTP server (axum), sign-in pages, admin/account APIs, rate limits, `iams` CLI
  iams-store-postgres  PostgreSQL storage backend with migrations
docs/           guides, architecture, threat model, roadmap
config/         example configuration, also for a collector of audit logs
deploy/         systemd units with tests for several distributions, container file
fuzz/           the fuzzer, with a workspace of its own
```

[Architecture](docs/ARCHITECTURE.md) says how they fit together.

## Licence

By contributing you agree that your contributions are licensed under the
Apache License 2.0, as described in [LICENSE](LICENSE).
