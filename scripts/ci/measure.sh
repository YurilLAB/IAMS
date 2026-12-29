#!/bin/bash
# Run from the repository root with the PostgreSQL test URL set.
set -euo pipefail
report=${1:?specify the LCOV output path}
# A confined voter cannot write an LLVM profile at exit. Compile the actual
# worker from this same tree without profiling hooks before measuring its driver.
cargo build --locked -p iams-server --bin iams
IAMS_COVERAGE_WORKER=$(realpath "${CARGO_TARGET_DIR:-target}/debug/iams")
export IAMS_COVERAGE_WORKER
test -x "$IAMS_COVERAGE_WORKER"
python3 scripts/ci/evidence.py coverage cargo llvm-cov --workspace --locked --no-fail-fast \
    --lib --test properties --test flows --test sessions --test approvals --test revocation \
    --test scim --test provisioning --test passkeys --test conformance --test copies \
    --test keeper_membership --test http --test backup --test quorum --test password_js \
    --test features --test alerts --test policies --test client_keys --test invitations \
    --test metrics --test outside --test unused --test waiting --test confirmed --test typed \
    --test renewals --test intruder --lcov --output-path "$report"
# Export file totals from the same profiles without running any tests again.
cargo llvm-cov report --json --summary-only --output-path "$report.json"
