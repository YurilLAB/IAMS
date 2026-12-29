# Local comparison with five voting processes

On 29 December 2026 the Linux benchmark at
[`2c0fe0b0a3ff791eb09538c505e77a847654eea6`](https://github.com/YurilLAB/IAMS/tree/2c0fe0b0a3ff791eb09538c505e77a847654eea6)
completed 2,400 timed operations on disposable accounts. This is a
sequential, single-machine experiment. It does not measure availability
across five hosts, network zones or independently administered services.

## Measurements

Each row contains 100 observations. Time and CPU are milliseconds, RSS is
MiB. Rates use the sum of timed operation durations. The two peak columns
show maximum outstanding requests at the instrumented scanner client and
parallel collection coordinator. A dash indicates no instrument. Every
row recorded zero queue overflows and zero coordinator timeouts. The
test requires successful completion. A timeout that fails the test would
invalidate a run. These are observed zeroes under this workload, with no
estimate for production failure rates.

### Sign-in through token exchange

| Condition | Ops/s | p50 | p95 | p99 | CPU/op | RSS | Scan peak | Vote peak |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Existing | 38.68 | 23.20 | 38.04 | 73.99 | 8.28 | 18.5 | - | 0 |
| Scanner only | 33.03 | 28.05 | 44.35 | 58.83 | 13.78 | 27.9 | 1 | 0 |
| Five reachable | 8.53 | 107.06 | 188.84 | 248.90 | 52.99 | 86.1 | 1 | 1 |
| Four reachable | 8.56 | 101.80 | 191.44 | 275.87 | 50.28 | 85.3 | 1 | 1 |
| Three reachable | 9.11 | 100.18 | 164.23 | 224.19 | 45.92 | 84.9 | 1 | 1 |
| Five, two slow | 9.27 | 97.16 | 162.35 | 268.69 | 45.27 | 84.8 | 1 | 1 |
| Three, one slow | 3.14 | 307.41 | 378.40 | 476.97 | 50.36 | 85.1 | 1 | 1 |
| Two then five | 8.38 | 112.10 | 170.25 | 211.26 | 57.77 | 85.9 | 1 | 1 |

### Refresh

| Condition | Ops/s | p50 | p95 | p99 | CPU/op | RSS | Scan peak | Vote peak |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Existing | 222.68 | 3.92 | 7.79 | 10.16 | 1.77 | 18.5 | - | 0 |
| Scanner only | 213.85 | 4.27 | 7.12 | 8.63 | 2.11 | 27.9 | 1 | 0 |
| Five reachable | 24.07 | 38.27 | 68.93 | 77.44 | 23.65 | 86.1 | 1 | 1 |
| Four reachable | 25.03 | 36.96 | 52.72 | 58.35 | 21.65 | 85.3 | 1 | 1 |
| Three reachable | 26.15 | 34.92 | 53.80 | 84.34 | 19.32 | 84.9 | 1 | 1 |
| Five, two slow | 23.38 | 35.35 | 82.97 | 108.49 | 21.96 | 84.8 | 1 | 1 |
| Three, one slow | 7.04 | 137.03 | 165.17 | 188.00 | 22.35 | 85.1 | 1 | 1 |
| Two then five | 22.19 | 41.21 | 67.19 | 87.47 | 26.65 | 85.9 | 1 | 1 |

### Administrative role grant

| Condition | Ops/s | p50 | p95 | p99 | CPU/op | RSS | Scan peak | Vote peak |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Existing | 143.60 | 5.75 | 13.69 | 20.08 | 3.67 | 18.3 | - | 0 |
| Scanner only | 137.34 | 6.14 | 10.57 | 26.81 | 3.93 | 27.8 | 1 | 0 |
| Five reachable | 21.59 | 42.52 | 74.91 | 96.40 | 25.76 | 92.6 | 1 | 1 |
| Four reachable | 22.56 | 41.13 | 62.79 | 90.83 | 24.28 | 92.5 | 1 | 1 |
| Three reachable | 23.87 | 39.32 | 60.10 | 86.91 | 21.36 | 92.3 | 1 | 1 |
| Five, two slow | 24.59 | 38.05 | 59.67 | 72.62 | 20.99 | 92.5 | 1 | 1 |
| Three, one slow | 6.88 | 140.28 | 167.56 | 260.93 | 23.74 | 92.4 | 1 | 1 |
| Two then five | 18.33 | 50.66 | 73.13 | 151.38 | 31.22 | 92.6 | 1 | 1 |

## Reading the results

With five reachable voters the sign-in median was
107.06 ms, compared with 28.05 ms
through the scanner alone. Sign-in needs two separate decisions. A
refresh and a grant need one each. The approved path adds pinned TLS,
five independent verifiers, synchronized journals, serializable reservations,
a challenged signing process and final checks. Their costs are combined.
Ranking individual bottlenecks requires tracing.

With exactly three reachable, one delayed voter became necessary for
every approval. The median increase from that schedule was
207.23 ms for sign-in,
102.11 ms for refresh and
100.96 ms for a role grant. With
five reachable, three fast voters could complete the voting step. Two
reachable never suffice. The recovery row includes a refused attempt
at two followed by the same proposal with all five reachable. It does
not simulate restoring a failed issuer, orderer or database.

## Method

- Debian 13 on x86-64 Linux 6.18.64, AMD EPYC 9V45, a four-core CPU
  quota and 16 GiB memory limit. Rust 1.101.0 release build with LTO
  disabled and 16 codegen units. PostgreSQL 16.16 in a local container.
- Each of 100 rounds rotated the starting condition. The harness reset
  synthetic accounts and schemas between conditions. Provisioning,
  process creation, prior administrator login and teardown were outside
  the timer. It used one client, local Axum handlers and the real
  IAMS service code for the selected paths. The ordinary control used
  the Store adapter with existing checks. The screened control inserted
  the confined scanner on that channel. There was no browser, internet
  connection or external identity service in these timings.
- The sign-in timer included authorization, password, TOTP, PKCE and
  a DPoP-bound token exchange for `openid offline_access`. The refresh
  used the same application key. The harness verified token signatures
  and replacement after each timer stopped. Password costs were synthetic.
- The administrative timer used the same intended role assignment.
  The approved path uses an independent, prepared projection and a
  restricted writer, and returns 204. Ordinary mode returns 200.
  The measured difference includes those differences in implementation.
- Voting used five confined processes and pinned TLS on loopback. Four
  and three remove the leading peers from reach. Slow schedules add
  100 ms on the K1 and K2 paths with all five, or the K3 path with
  only K3, K4 and K5. Recovery includes a rejected collection for each
  OIDC decision. The grant repeats the HTTP request after a 403.
- Percentiles are nearest-rank. CPU uses the observed change in Linux
  thread scheduler runtime summed across the harness and participating
  children. RSS uses the largest summed endpoint sample, including
  shared pages. Neither includes the PostgreSQL processes. Threads
  that finish between samples and transient memory peaks can be missed.
  The sign-in and refresh share collector high-water marks. This test
  cannot establish saturated throughput or queue behavior under load.

## Reproduction

At the revision above use a disposable PostgreSQL 16 instance with
the repository's test permissions, including creation of a temporary
NOLOGIN role. Set `IAMS_TEST_DATABASE_URL` for that instance. Run alone
on a Linux host that supports the required isolation.

```sh
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  CARGO_BUILD_JOBS=3 IAMS_BENCH_N=100 \
  cargo test --release -p iams-server --test quorum --locked -- --measure
```

Require `completed round 100 of 100` and all 24 `SAMPLE` rows. A failed
or interrupted run is excluded in full. The earlier [file-store
experiment](QUORUM.md#local-timing-sample) measures a different workload.
