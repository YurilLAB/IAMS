# Validating a change

[CI](../.github/workflows/ci.yml) runs for pull requests and each push to
`main`. Superseded runs of the same PR can be cancelled. Check the job
summary for the **tested checkout**. On a PR, GitHub usually tests a merge
of the proposed head and the target branch. Test, coverage and release
reports compare the checkout to the workflow revision. On a PR they check
both parent IDs against the event's base and proposed head, including in
a shallow checkout. A mismatch or uncommitted files fail the job. Local reports identify worktrees with edits.
A green run on an earlier head says nothing about a later one.

| Check | What it runs |
|---|---|
| Workflow and operation inventory | Check the workflow and test scripts, verify the coverage and evidence readers, and compare the approval matrix with the dispatchers, HTTP paths, verbs and handlers |
| fmt, clippy, test | Format and lint all targets, check Rust documentation, run workspace tests, then rerun the memory and private filesystem tests with the required Linux privileges |
| minimum supported Rust | Compile all targets on Rust 1.89 and run library tests, the browser script, scanner, keeper admission, five voters, provisioning, authentication, renewal and human approvals |
| tests on PostgreSQL | Exercise the complete store, OIDC and server suites including the process fixture against PostgreSQL 16 |
| PostgreSQL keeper processes and privileged isolation | Verify PostgreSQL 16 over TCP and a Unix socket, check the store and restricted role, repeat the scanner and process fixtures with the optimized executable and run Linux isolation with elevated privileges, once directly and once with everything going through the filter in front of the porter |
| Rust line coverage | Measure library and binary tests, discovered integration suites and the quorum driver with an independent PostgreSQL 16 service |
| systemd service | Check release features, install in a disposable VM, exercise the original configuration, enable the scanner, check restart after scanner loss, verify clean group shutdown and test encrypted credentials |
| static build | Test the workspace natively on x86-64 and ARM64 under musl, exercise the optimized scanner and voters, check hardware and exercise it in older distribution containers |
| fuzzing | Check the separate lockfile, enumerate all registered targets and use their seed corpora |
| dependency audit | Fetch and audit both lockfiles against the same advisory database |

## How to read a result

A local test can return early if a database, privilege or Linux feature
is missing. [The runner](../scripts/ci/evidence.py) gives each test command
a fresh private directory. Test-only code creates an empty file with a
fixed name after it reaches a required condition. Only single-link,
regular, empty files with known names are accepted. A failed command,
missing condition or changed revision fails that step. Markers cannot
carry a password, connection URL or application data. They describe
particular conditions. They are neither a count of passed tests nor
independent attestations against malicious test code.

The [operation index](QUORUM.md#http-handler-index) lists the full paths.
The static check understands the current rustfmt-formatted registrations,
constants, decoys, prefixes and chained methods. It is a review aid for the
supported Axum syntax. New routing conventions need explicit coverage.

The `http_routes` test checks IAMS's actual responses to OPTIONS on each
indexed path against its expected methods, including implicit HEAD on GET.
It checks the shared application with SCIM and decoys, the public application
without them and the separate admin router. The PostgreSQL fixture checks
the isolated grant and personal OIDC listeners independently. A route
meant only for one listener must be absent on the others. These checks
exercise routing. Handler authorization and final effects need their own
tests.

The two PostgreSQL jobs and the coverage job each have a separate service.
This allows a repeat to finish even when an unrelated suite fails. The
privileged run still executes after a failed process test unless the
workflow was cancelled. A job retains every failure. Each command reports
its duration and conditions separately. Both screened paths have to
complete the real HTTP issuer checks at two and three votes.

The process job mounts the disposable server's socket directory and uses
SCRAM authentication for local connections. It waits for the TCP listener
to avoid the initialization server. The store test verifies a local
connection in PostgreSQL's session view from a TCP connection and checks
that both transports see the same committed data. CI requires two real
socket sign-ins in the service's network namespace, first as an ordinary
user and then under a root harness with IAMS running as a different ordinary
account. The latter verifies a query as that account too. The driver takes
both executables from Cargo, mounts them and the socket directory read-only
in a fresh container using the service image, and returns evidence through
a separate scratch directory. It shares no database files. The full
privileged host suite runs independently over TCP. This verifies local
socket use within the service environment. A confined process on the hosted
runner connecting across the Docker boundary received a permission error.
Cross-boundary application sign-in remains unverified. If the kernel
permits unprivileged user namespaces, the additional `pg-socket-isolation`
condition tests private mounts with and without Landlock.

Both database suites require local and split sign-in with a local list,
shared sign-in and limits, account and store rollback checks, shared alarms,
incident recovery and stopping after an alarm through each entry point.
The native workspace checks also require the OpenSSH signing agent, the
administrator console script and the disposable Git history test to run.

The PostgreSQL suite checks the connected server's major version,
store conformance with owner and limited logins, concurrent migration,
refresh ordering, actual HTTP and OIDC database connections, backup,
recovery with an independent instance’s audit log, file and TCP
restrictions, the isolated role, grants and issuance. A separate cold
grant exercise changes the startup record and shortens the lease fence
in the disposable owner session. The already running worker must reject
both a new grant and return of a recorded result in each state.
The evidence connection test verifies the restricted login, backend
process, schema path and statement, lock and idle timeouts. It rejects
pools that can return more than one session or recycle it on a timer.
The same database login must complete one valid TOTP update and reject
attempts to skip the reservation, change the signed card or last-use
record, or move outside the allowed time window. Each check rolls back.
The quorum fixture also runs on its own. Both executions have to succeed.
Each requires independent evidence for authorization code replay, refresh
reuse via the split relay and a client that never asks for revocation.
An additional test stops the JWT signer, restarts a pending journal and
requires a signed termination using the confined recovery worker. The
coverage driver exercises the same four conditions and instruments a
second session for concurrent delivery. It also checks the real issuer
status command with both worker signatures and rejects changed challenges,
a stale publication and a grant profile used with an issuer proof.
Both service profiles must verify fresh voter responses during partitions
and recovery. No survey can increment the vote or submission counters.
The direct OIDC test waits six seconds between password and MFA. The
test account is enrolled in a previous TOTP step. Interactive HTTP,
authority and store checks use wall time like the independent workers.
The five-second evidence freshness condition still applies to each new
request.
Isolated personal OIDC and administrative grant installations share a
machine during testing. These tests establish no multi-host availability.

The service, independent database and native static jobs build the release with
[`release.py`](../scripts/ci/release.py). It checks Cargo's compiler
artifacts, including fresh cache hits, for every IAMS library and the
server executable. It rejects test profiles, unoptimized builds, missing
artifacts and any IAMS `test-util` feature. Those features provide
test-only password costs, signing helpers and a software authenticator.
Both native static jobs and the database repeat run the scanner and
quorum drivers against that executable. The drivers check their selected
path and SHA-256 digest before recording successful process checks. The
runner rechecks the file after the tests and reports its digest. This
covers the current Cargo invocation. It cannot attest to the provenance
of a deployed binary. The release script uses Python 3.11 or newer.

Some kernels lack the newer Landlock service restrictions. Some runners
deny unprivileged user namespaces. Read the separate optional results.
The privileged mount namespace test is required. Ordinary local
`cargo test` still works without the CI runner or PostgreSQL.

The first coverage table includes every tracked Rust file under each
crate's `src` directory, including unit tests there. A second table
restricts those same counters to the files in Cargo's dependency rule
for the normal server executable. Separate test modules and helpers
absent from this build cannot inflate that measure. Both tables still
include inline tests and conditional code inside those files. They measure
test execution. Neither measures live production traffic or code exercised
only in an uninstrumented child. A missing or inconsistent dependency rule
fails the run. Both tables use LLVM's file totals. Each file must agree
with LLVM's native JSON summary. The
changed-line column uses the PR base and distinct new or modified lines
with a position counter. Those counters and LLVM file totals can differ
in either direction. Added lines with no mapping, including comments,
are reported separately. The report lists up to 15 files with the most
mapped changes that saw zero hits and the first eight ranges per file.
It excludes source text, untracked files and unmapped additions from that
list. Removed lines have no coverage value. A missing
crate, mismatched export or corrupt report fails the job. The percentages are measurements, with no arbitrary pass
threshold. The [measurement script](../scripts/ci/measure.py)
uses locked Cargo metadata to discover integration targets. The isolation,
memory and own_root targets run separately with uninstrumented executables.
An obsolete exclusion, conflicting target name or suite requiring an
unselected feature fails the inventory. The job cleans raw counters and
uses fresh, private report files. Only verified reports can be copied
to the optional output path. The driver obtains the normal worker path
from Cargo's build report and checks that all workspace libraries were
built without `test-util`. The scanner and quorum drivers each confirm
the selected path and SHA-256 before recording separate evidence. The
measurement script checks the file again before exporting coverage.
Profiling hooks would try to write files when a confined process exits,
so only the drivers run with profiling enabled in those process tests. Required library
tests also exercise the issuer's launch, signed enrollment, authority filter,
discovery, key publication, lease expiry and private audit protocol directly.
These use synthetic records, ephemeral keys and in-memory exchanges. They
cannot replace the separate end-to-end process tests. Systemd, root and separate
process behavior need their own checks even when a coverage figure is high.

## Releases

[The release workflow](../.github/workflows/release.yml) makes the programs that people download. It starts with a
tag such as `v0.3.0`, and goes on only if that is the version in `Cargo.toml` and CI has passed for the same commit
on `main`. For both processors it then

1. builds the static program without any cache, checks it with [`release.py`](../scripts/ci/release.py) and runs the
   scanner and the voters with it,
2. packs it with [`package.py`](../scripts/ci/package.py): with the guides, the examples, the systemd units and the licence of every
   library that is in it. A library without one, or a program that needs a C library, ends the build,
3. unpacks that again, installs it as the archive says, and tries the service there and in older distributions.

A job of its own, which runs nothing of all that, has GitHub sign the checksums together with the commit and the workflow that
they come from, and adds everything to a draft. It never touches a release that is already public. Somebody reads the
draft and publishes it.

To make one: change the version in `Cargo.toml` and describe it in [CHANGELOG.md](../CHANGELOG.md), wait for CI on
`main`, and push the tag. Started by hand, the workflow does everything up to step 3 and keeps the archives for a day.

## What the tests look for

The tests have several layers:

- **Published test vectors** (RFC 4226, 6238, 7636, 8037, 4231, and the W3C
  WebAuthn Level 3 vectors).
- **Attack tests** for every class of bypass found in review: parallel brute
  force against the lockout, timing-based account enumeration, code replay,
  refresh-token reuse, login CSRF, double code issuance, PKCE downgrade, open
  redirects, algorithm confusion, privilege escalation and lateral action
  against superiors, stale-token MFA takeover, cross-tenant access, passkey
  phishing, replay, cloning and downgrade, crossing between admin areas,
  account takeover through an alert link, password attacks spread over many
  accounts and addresses, quickly or slowly, guessing the codes that come by e-mail or from an
  app, hanging up before an answer, requests in the name of other people's visitors, using or
  reviving accounts that nobody uses, restarting IAMS for new tries, and keeping others out with
  connections that never end.
- **Property tests** (proptest) for every parser and security invariant.
- **Fuzzing** of [whatever strangers can send](../fuzz/README.md): whole requests, tokens,
  passkeys and fields, by a program that learns from the code which input leads further.
- **A storage conformance suite** that both backends must pass, including
  concurrency (one winner per code, exactly the lockout budget in flight).

## Reproduce

Run these checks from the repository root. The documentation checks
treat stale or private links as errors. The release build uses the default
host target unless `CARGO_BUILD_TARGET` is set.

```sh
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --document-private-items
python3 -B scripts/ci/release.py --exercise native
```

For the workflow scripts and test profiles use the following commands.

```sh
python3 -B -m unittest discover -s scripts/ci
python3 scripts/check-quorum-inventory.py
cargo +1.89 check --workspace --all-targets --locked
shellcheck deploy/*.sh
cargo fmt --manifest-path fuzz/Cargo.toml --check
python3 scripts/ci/evidence.py msrv cargo +1.89 test --workspace --locked --no-fail-fast \
    --lib --test scanner --test quorum --test password_js --test scim \
    --test keeper_membership --test flows --test renewals --test approvals --test http_routes
cargo fetch --manifest-path fuzz/Cargo.toml --locked
cargo audit
cargo audit --no-fetch --file fuzz/Cargo.lock
```

For the database tests export `IAMS_TEST_DATABASE_URL` pointing at an
**isolated, disposable PostgreSQL 16** database. The setup role must be
able to create roles and schemas. Use a Linux machine with Landlock ABI 4
or newer and install `psql`, Git, OpenSSH client tools and Node.js. The full hosted run also uses
privileged disposable VMs. Never run deployment test scripts on a live host.

```sh
IAMS_TEST_STORE=postgres python3 scripts/ci/evidence.py postgres-store \
    cargo test -p iams-store-postgres --test conformance --locked
IAMS_TEST_STORE=postgres python3 -B scripts/ci/release.py --exercise postgres
IAMS_TEST_STORE=postgres python3 scripts/ci/evidence.py quorum \
    cargo test -p iams-server --test quorum --locked
IAMS_TEST_STORE=postgres python3 scripts/ci/evidence.py postgres \
    cargo test -p iams-store-postgres -p iams-oidc -p iams-server --locked --no-fail-fast
```

To repeat the socket check, set `IAMS_TEST_PG_SOCKET` to the absolute host
directory containing the same server's `.s.PGSQL.<port>`. Keep the URL
pointing at its TCP address. Use a dedicated scratch directory and require
password authentication over the socket.

```sh
IAMS_TEST_STORE=postgres python3 scripts/ci/evidence.py postgres-socket \
    cargo test -p iams-store-postgres --test conformance --locked
```

For a local Linux Docker service, set `IAMS_TEST_PG_CONTAINER` to its full ID
and use the same internal and published port. Run the two application checks
with the same URL and socket directory.

```sh
export IAMS_TEST_STORE=postgres
python3 -B scripts/ci/evidence.py postgres-login python3 -B scripts/ci/pg_socket.py ordinary
python3 -B scripts/ci/evidence.py postgres-child python3 -B scripts/ci/pg_socket.py privileged
```

To reproduce coverage, leave the disposable URL set and unset
`IAMS_TEST_STORE`. Protocol tests use memory while store conformance,
backup and the quorum fixture exercise PostgreSQL. Use Rust stable.

```sh
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --version 0.9.4 --locked
report="$(mktemp -d)/iams.lcov"
python3 -B scripts/ci/measure.py --base "$(git merge-base HEAD origin/main)" --output "$report"
```

For stacked work, use the merge base with the target branch of the PR.
When changing the workflow, update pinned action revisions and tool
versions together. Verify the published checksum before changing the
workflow linter. Only dependency fetches are retried. A failed test stays
visible.
