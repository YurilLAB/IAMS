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
```

See [CI and coverage](docs/CI.md) to reproduce the PostgreSQL and minimum Rust
checks, verify release features and Rust documentation, interpret optional Linux
results and measure the affected lines.
When changing workspace dependencies, also check the [standalone lockfile](fuzz/Cargo.lock)
with `cargo fetch --locked --manifest-path fuzz/Cargo.toml`.

If you have changed how something from outside is read, let the [fuzzer](fuzz/README.md)
have it for some minutes, too.

Update `docs/THREAT_MODEL.md` when you change a security boundary, and the
README when you change user-facing behaviour.

## Licence

By contributing you agree that your contributions are licensed under the
Apache License 2.0, as described in [LICENSE](LICENSE).
