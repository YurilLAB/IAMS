# Experimental OIDC release

This experiment supports one narrowly scoped grant on a separate Linux
listener. The ordinary server cannot turn on distributed mode. See the [decision record and runbook](QUORUM.md) for the
other paths and activation requirements.

## What the client sees

The application requests `openid offline_access` from a confidential client
with one pinned redirect. The user signs in with a password and TOTP. The
client redeems the code using PKCE S256, client authentication and DPoP.
The response contains ordinary signed access and ID tokens and a single-use
refresh token. Refresh requires the same application key. The access token
keeps the IAMS run mark. No additional claim needs client support.

There are three separate issuance decisions. A login approval cannot mint a token.
A token approval cannot authorize a later refresh. The new refresh token,
access token and ID token form one explicitly enumerated result.

| Decision | Evidence the voters check | What the final executors verify |
|---|---|---|
| Login | Signed verifier result, subject and signed account revision, tenant, exact client and redirect, MFA methods and time, PKCE challenge, nonce, ticket fingerprint, scopes and expiry | The authority checks the signed completion and votes before returning a sealed code grant. The Porter and writer compare every code field before insertion. No browser session is issued. |
| Redeem | The preceding authorized code, the verified client, PKCE and device proof, plus a live state attestation | The orderer checks the consumed code and that replay has not ended its family. The signer rechecks the bundle, challenge, actual marked access body and ID body. The writer checks the exact replacement credential. |
| Refresh | The preceding authorized refresh, client, original factors and time, device, scopes, series, family and absolute expiry | Lock the consumed token and live family. Refuse a changed device, ended family or extended expiry. Run the same signing and storage checks for the exact successor. |
| End one family | Previously approved login, live state signed by the orderer, operator threshold over the exact family and revision, fresh keeper votes | The orderer locks the login and generation, checks all version conditions again and permanently closes the family with a signed receipt. |

The v2 policy digest pins the subject as well as the tenant. Every voter
checks the account ID. Both the evidence reader and the orderer check
the signed account, active TOTP enrollment and the same confidential
client with a single approved redirect. A v1 experiment requires fresh
enrollment in a separate realm. Only a non-emergency user without roles is eligible. Other scopes, other
factor combinations, reusable browser sessions, extra profile fields and
unbound tokens are outside this policy. The suite uses a new disposable
installation for each scenario. It does not combine the administrator and
personal-client policies into one deployed cluster.

## Who verifies each fact

1. The existing authority verifies actual factors, login tickets, policy,
   client, grants, proof of possession and replay state. Its separately pinned
   Ed25519 evidence key attests to that result. It must be trusted to check
   facts the other keepers cannot see. DPoP does not independently sign the
   request body. No password, TOTP seed, raw code, JWT or refresh token goes
   over the vote channel.
2. The state service verifies the evidence and locks the authoritative
   PostgreSQL epoch pointer, current user and signed client. For redemption
   and rotation it verifies the preceding decision at its original completion
   time, the exact stored row and live consumption and revocation columns.
   The transaction ends before the network round. Each voter verifies both
   independent attestations, its own pinned issuer policy, tenant, scope,
   device and lifetime constraints and the exact proposal. The state service
   is trusted for its database observations.
3. A serializable transaction claims a unique proposal ID, input, output and
   digest. Whole transactions retry on SQLSTATE 40001. Immediately before
   signing, the service checks the same facts again under locks and answers
   a fresh signer challenge for that reservation. All issuer checks fail
   closed. A separate command creates a dedicated Ed25519 JWT key. The
   [signing process](QUORUM.md#independent-signing-processes) loads and
   locks it, enters confinement and authenticates the current lease.
   It accepts a single typed operation and checks the votes,
   policy, challenge and exact bodies itself. The synthetic HTTP process
   receives only the JWT verification key.
4. The orderer records the signed completion and seals the signed JWT pair
   with a separate result key. The issuer checks the votes, receipt, exact
   JWT bytes, signatures and required audit append before returning. A retry
   with the same authorized proposal can return the same signed pair while
   current. A fresh HTTP replay still encounters normal one-use checks.
   Receipt data excludes raw credential and token bodies. The encrypted
   result is sensitive service state and must stay outside audit exports.
5. The existing `put_code` or `put_refresh` errand crosses the scanner.
   The restricted Porter looks up the decision independently and compares
   every field. The writer checks again under the epoch and state locks,
   inserts the exact record and marks the work applied in one transaction.
   The provider requires that write to succeed before replying to the client.
   A duplicate checks the existing live row. It cannot recreate a deleted,
   used, consumed or revoked credential.

### Supervised HTTP listener

The [test launcher](../crates/iams-server/tests/quorum/fixture/issuance/supervised.rs)
starts a real loopback HTTP service using the public Linux supervisor API.
Its command line alone cannot start it. The HTTP process has no local
authentication, record or JWT signing key. Its two connections to the
private verifier are for login questions and bounded audit observations.
It can read sensitive evidence through the scanner, so access to this
component and its host must be restricted.

Use this command with the disposable PostgreSQL 16 setup below.

```sh
cargo test -p iams-server --locked --test quorum -- --oidc --supervised
```

For each of the local and pinned TLS back-relay paths the test starts
separate installations. Two voters cannot release a code or add a row.
Three voters excluding K1 release a code, redeem it and rotate the refresh
token. Two cannot rotate the next one. The test checks token signatures,
preparation, approval, storage and release counts. The test owner can
administer every worker. The TLS hop connects the HTTP worker to the back
relay. The test uses plain HTTP on loopback for the browser.

| Mounted interface | Behavior |
|---|---|
| GET `/authorize`, POST `/login`, POST `/login/mfa` | One signed confidential client and a pre-enrolled TOTP account. No permanent browser session |
| POST `/token` | Code redemption and refresh only. Each requires a separate decision |
| GET `/.well-known/openid-configuration` and `/jwks.json` | Public capabilities of this listener and the current public key |
| GET `/healthz` and `/readyz` | Local liveness and screened, fenced database readiness. Neither reports a number of reachable voters |

The listener reuses the ordinary site's request limits, IP handling,
security headers, rate limits, origin checks, deadlines and connection
accounting. Unsupported operations cannot fall through to a general
router. The test verifies that administration, SCIM, account operations,
passkeys, user info, token inspection and session endpoints are absent.

A form can have at most 8 KiB here. That is far more than a sign-in or a
token request needs and always fits into one question to the verifier. A
token request without a DPoP proof is refused before the code or refresh
token is used up. Unknown clients, wrong secrets and requests at the same
moment are ordinary refusals. They wait for their turn for up to 10
seconds, raise no alarm and do not end the service. The connection between
the two processes ends only after an actual error on it. The service then
stops as a whole instead of going on without its verifier.

No browser is remembered. Cookies of another IAMS service on the same host
are ignored, and none that lasts is set. All sign-ins therefore share the
attempts that the lockout policy has for new browsers. Whoever knows the
user name can use them up and delay the owner until the lockout is over.

#### Trusted launch sequence

1. Prepare a **separate** synthetic realm and a private, existing audit
   file. Provision the signed tenant, subject, active TOTP enrollment,
   single-redirect client, operator set, public JWT key, ordering key and
   five keeper identities independently. Pin the approved cluster. Use the
   recommended IAMS Argon2id parameters for the account and client. This
   service cannot authorize a password upgrade or replace a passkey.
2. Call `entry::Prepared::new` with the public enrollment and independent
   random verifier material through the trusted local launcher. Never place
   this material in command arguments, the profile or any voter process.
   The verifier uses a factor attestation key, a record signing
   key, sealing, typing, decoy and audit keys. All six must be distinct.
   Before opening to requests it exclusively locks and authenticates the
   private audit file against the supplied `iams_audit::End`. A missing
   checkpoint is valid only for an empty file. A missing file, partial
   record, wrong end, second owner or log over 8 MiB blocks this launch.
3. Fetch `Prepared::policy`. The run public key was generated inside the
   verifier. Authenticate and approve the complete policy, carry out the
   initial installation and publish all five readiness proofs. Start
   the journal, two screened Porters, orderer, signer and pinned vote
   relays. Keep enrollment, domain and startup pins independently.
   Do not derive them from the restore being tested.
4. Use `Prepared::start` with the pinned profile, lease and private links.
   The launcher invokes `iams serve --quorum-issuer=<plan-pin> -c issuer.toml`
   with an inherited loopback listener, a scanner front and private
   channels. The verifier and HTTP worker each challenge the orderer and
   JWT signer independently before accepting requests. The HTTP side also
   checks the current signed account, client and database fence.
5. Keep the launcher's supervisory socket open. Record `Service::checkpoint`
   off-host after changes. On shutdown, stop admission in front of the
   listener and drain outstanding requests, because `Service::stop` cuts off
   what is still under way. It returns `audit_head`, the end of the log after
   the last request. Record this one, not an earlier checkpoint. With
   `is_clean=false` a worker reported an error or had to be ended after 30
   seconds. TERM, INT and HUP to the workers have no effect, so that a signal
   to the whole group cannot cut off a request half way. Ending the launcher
   ends them. If the file advanced after the last recorded head, preserve the
   suffix for independent review. Never silently adopt the restored file's end.

The launcher has to be trusted for descriptor routing and key custody.
The example uses a local HTTP origin on the exact bound port. HTTPS
origins require a dedicated trusted TLS terminator on the same host.
The listener binds only to loopback and accepts no forwarded IP assertions.
Calls through a terminator share its network limits. A lease can last at
most 60 seconds. The service closes on expiry or loss of supervision.
Restarting the verifier changes the run key, so publication must be
approved again. There is no automatic renewal, production credential
provisioner or application failover in this experiment.

### Verifier and collector

`issuer::gate::Gate` implements the authority's bounded release interface.
Its own view pins the leased membership, policy and JWT verification key.
It verifies the factor attestation and exact intended contents before
requesting live state. It sends only the resulting pair of attestations
on a single-purpose Unix stream to `Network::collect_issuer`. That task
uses five pinned TLS relays and can be replaced by an untrusted forwarder.
Each response must carry the actual votes. A boolean or a list that repeats
a voter cannot initiate release. A deadline or framing error permanently
closes that connection. The verifier checks the signed results, bundle,
receipt and its lease again on return.

### Private orderer

The Linux `token-orderer` runs with a dedicated ordering key. The trusted
supervisor pins the entire plan, including the policy, public signer, lease,
initial publication checkpoint, PostgreSQL endpoint, roles and the digest of
a random 32-byte result encryption key. It supplies that key and the worker
password once over a private Unix socket. The result key must survive a
legitimate restart. Keep it separate from all IAMS server and signing keys.

The supervisor passes a read-only family check channel at startup.
The worker connects to PostgreSQL on loopback before confinement, verifies
the lease fence, publication and grants and serves one bounded submission at
a time. Its other two sockets carry submissions from the trusted authority
and challenges from the JWT signer. Supervision alone can inspect status, request an end
proposal and reconcile a family. Preparing evidence precedes the
network round. A release requires a second independent check of the stored
statement, input, output, digest, votes and current state, including on retry.
Expiry or loss of a channel requires a new supervised launch.
All three online database workers check the externally pinned publication,
minimum fence, live epoch and login inside each authorization transaction.
A plan accepted at launch cannot keep working against a rolled back startup
record or a shorter database lease. The register and database administrator
remain trusted for ordering and durability.

### Check a live issuer

Prepare a separate [issuer profile](../config/iams.issuer.example.toml).
Verify the three pins independently. Keep the expected enrollment, current
domain and original launch record outside database backups. Include only
one of `[quorum_oidc]` or `[quorum_grants]`. Changing the profile cannot
enable quorum, issue a token or start the ordinary server.

```sh
iams check-config -c issuer.toml
iams quorum-status -c issuer.toml
iams quorum-status -c issuer.toml --challenge="$CHALLENGE" <issuer-proof.json
```

The second command reports `live_proof=false`. For the third command the
trusted monitor chooses 32 fresh random bytes, sends them once with
`Control::observe` and sets `CHALLENGE` to their unpadded base64url
encoding. Supply the canonical JSON of the returned proof immediately.
Reject an absent proof and never cache the response or reuse a challenge.
Transport this evidence on the private management channel only.
For [redacted Prometheus output](QUORUM.md#monitor-a-supervised-service),
add `--metrics` to the challenged command and use a fresh proof.
Voter response gauges require a verified survey.

A live proof lasts at most five seconds. The signing service covers the
challenge, scope, enrollment, policy, membership and validity interval.
The orderer rechecks the restricted login, epoch, lease floor and startup
record in PostgreSQL. It checks that the family journal and incident
reporter are available, then signs the observation, signer evidence and
launch checkpoint. Signing purposes are different for grants, issuer
health, decisions and tokens. An issuer handling a reservation can decline
a concurrent probe. The recovery-only worker cannot return a live proof.

Look for `scope=oidc_issuer`, `signer_and_orderer_verified=true` and the
expected `active_epoch`. The five eligible identities come from a pinned
current roster. `reachability=unknown` means this check made no round trip
to the voters. To check responder signatures for that same receipt,
[observe the voters](QUORUM.md#observe-the-voters) and submit the resulting
survey with the issuer profile. A diagnostic cannot attest to a particular user, credential writer,
HTTP listener or successful token release. Check these components and the
independent checkpoints separately. `service_wide_enforcement=false` remains
true of this experiment.

### Evidence Porter

In the test realm, the supervisor pins one account and one client for a
password and TOTP flow. The private Linux `evidence-porter` starts a
scanner before connecting under the authentication login. It uses a
preconfigured single connection. The HTTP or split-relay test has only
the scanner front. The reader checks the signed active account, exact
client, tenant, redirect, scopes and permitted pending stages. Both the
authority and the reader require a canonical S256 challenge and browser
fingerprint. Pending work expires within 15 minutes. A second-factor
ticket must name the subject and carry a password time within that flow.
The verifier opens the sealed request and ticket before release.

The reader accepts the default lockout policy and a new browser. It
reconstructs the advancing TOTP replay watermark and the completion
of one reserved attempt. Attempts by others for the same account may be
under way at that moment and keep counting. The PostgreSQL trigger also
requires that reservation, ends exactly one, and requires a current time
step and unchanged signed account card and last-use record. The two checks assume the default 30-second TOTP period
with one adjacent step on either side. Allow at most five seconds between
the attempt timestamp and the checking clock. Stop admission on clock
disagreement. The 60-second reservation timeout still applies. Test the
trigger and the verifier together when changing these defaults. Code and
refresh writes go to a second scanner, never to the evidence login.

The reader can see sealed internal records. Its channel must stay inside
the trusted authentication service. It cannot be exposed as a public
account lookup endpoint. Its status counts dispatched and refused requests
and alarms. A sign-in page that was left open for too long is refused
without an alarm. A failure can be investigated without exposing the account,
arguments or a session identifier. The tests reject reading a second user,
role lookup, a signed no-op account write and a caller-supplied lockout
rule. They then run a wrong password followed by successful MFA and check
that the correct attempt counter is cleared.
The supervisor still owns the disposable test database for setup,
negative tests and verification.

### Credential Porter

`credential-porter` receives a supervisor socket and a read-only connection
to the family journal at startup. It creates
its own scanner, passes the scanner front and alarm channel to supervision
and then receives its own password. Its plan pins the storage role and
contains no retry key. The supervisor releases the scanner front to its
caller only after the worker verifies the installation and enters confinement.
The Porter accepts only `put_code` and `put_refresh`. Other errands end the
connection. Its fixed management response reports the epoch, lease status
and counts of accepted writes (including retries), refusals and alarms.
The application cannot submit its own receipt or vote count.

### Immediate family holds

The supervisor starts `family-holds` with a private existing journal and an
independently retained head. The journal runs under keeper confinement with
no key, vote socket, network access or database. It checks two independent
read-only streams. Both the token orderer and the credential writer must
obtain a fresh answer for the authorization code fingerprint. The same
fingerprint identifies all subsequent refreshes, scoped to the deployment,
tenant, issuer and client. A new sign-in has a different identifier.

Hand the single endpoint from `Supervisor::take_reporter` to the evidence
Porter during startup. It has its own connection to the journal. Until
the scoped handshake completes, and after a disconnect, both executors
refuse every family. A replayed authorization code or refresh token
increments a bounded alarm counter. Before returning the replay result,
the evidence Porter sends only the family fingerprint, scope and a fresh
correlation nonce. It waits for an acknowledgement after the journal
syncs. This works with no voters reachable even if the caller never asks
to revoke. A later scoped `revoke_family` also requests a local hold and
returns an error while shared revocation is outstanding. It cannot claim
a successful revocation or supply a count. A replay check requires a
current lease and the original credential record. If the store itself is
unavailable, use the supervisor's offline channel.

On suspected compromise use the supervisor's dedicated hold command with
that fingerprint. It waits for local durable storage only. Record the
returned head separately. Restarting from a different head stops startup.
A broken, cross-wired or stale check blocks release, including authorized
retries. The credential writer counts a genuine refusal separately from
a malformed credential. The journal stores session and family fingerprints,
never the code, refresh secret or JWT. It has no clear operation.

This hold covers future decisions and delivery by the connected workers.
Operations that already passed their last check can be in flight. Existing
self-contained JWTs may be accepted until expiry. A local hold cannot
recall those JWTs or update another host. Do not release the refusal when
the shared decision is committed. The supervised grant profile has its own
revocation protocol.

### Reconcile a family after quorum loss

These are the trusted supervisor interfaces in the isolated experiment.
The HTTP worker has neither the supervision channel nor the operator keys.

1. Read `Supervisor::checkpoint` on its private socket. Retain the head and
   incident separately after each change. `first` names one pending family
   by fingerprint. `Supervisor::incident_after` with that fingerprint names
   the next one, so that a family which cannot be reconciled now does not
   hide the others. Recheck after reconciling each one until `pending` is zero.
   Older entries without a family fingerprint require the supervisor's
   restricted incident records. An uncheckpointed append stops ordinary
   startup. Preserve the log and independently verify it before recovery.
   Never discard the suffix or reset the head to restore availability.
2. With a current lease, use `Control::recorded_end` to recover a signed
   receipt if an acknowledgement was lost. Otherwise request a fresh
   `Control::propose_end` for the family and a unique 16-byte proposal ID.
   The orderer signs the current code state and, if present, the refresh
   generation, last token fingerprint, consumption state, series and expiry.
   It releases its locks before collecting signatures.
3. Check `Draft::verified` against the independently pinned issuer. Verify
   tenant, account, client, family and complete prior state. Obtain the
   configured operators' signatures on `Change::bytes()`. Submit the result
   as `Question::EndFamily` on the vote network. There is no implicit vote.
   The old login's approvals prove its origin only.
4. Send the request and at least three current approvals to
   `Control::end_family`. The orderer verifies the proof, operators and
   votes again. A serializable transaction locks the original login,
   compares the live generation, consumes the ID, closes the family,
   revokes the refresh rows and stores the signed receipt together.
   If state changed or approval expired, retain the hold and start again
   with a fresh proposal. Refusing future releases works even before the
   first refresh record exists.
5. Verify the signed result, call `Supervisor::reconcile` and retain the
   new head. The journal checks the domain, signed login, operators,
   signatures and commit time itself. This only closes pending work.
   A receipt from an untrusted or retired domain cannot clear that work.
   Resolve outstanding incidents before retiring an epoch.

### Finish a hold with the JWT issuer offline

The ordering supervisor can launch the hidden Linux
`token-orderer --recovery-only --key <ordering-key> --pin <recovery-pin>`
after the online ordering process has stopped. It must have exclusive
custody of the same ordering key. Both launch modes take an exclusive
file lock. Do not copy the key to an application machine. Derive and
retain `Plan::recovery_pin` in the independent supervisor during trusted
provisioning, separately from the ordinary worker pin. Require a live
lease and an independently current startup checkpoint. Do not obtain a
replacement pin from a restored database.

Leave stdin and stdout closed to application traffic. Connect a private
Unix stream to stderr and use `Control::recover` to send the pinned public
plan and the restricted ordering password. The worker opens its single
loopback database session before confinement. It receives no JWT channel,
retry decryption key, factor key, credential writer login or application
errands. The plan contains the public JWT key and a digest of the retry
key. Use the same five steps above, including operator approval and three
votes. The worker cannot issue a token or release a stored response. Stop
it before restarting the online orderer. If any required service, vote or
checkpoint is missing, keep the refusal pending.

Run `--oidc --reconcile` to replay a refresh, stop the signer and worker,
restart the journal and attempt an authorized end. The fixture checks
stale publication and lease fences, two approvals, three approvals, a
concurrent duplicate and a lost acknowledgement. A second database
session in the test harness uses the same disposable ordering key to
exercise concurrency. This is a single-host test.

Run `--oidc --replay` for code reuse, refresh reuse through the split
relay and a lost caller. Each test restores all five voters and attempts
a legitimate refresh. It checks that nothing was released or committed
as a shared revocation, then reopens the exact checkpoint.

The test `--oidc --end` covers a local hold during code exchange and a
split worker with a live series and no local refusal. It changes the
generation expiry while votes are outstanding, tries two and three votes,
recovers the stored result, tests the one-way PostgreSQL guards and restarts
the journal. Public RFC 7009, logout and account-wide revocation endpoints
are outside this operator action.

### Separate PostgreSQL privileges

The test owner provisions three temporary, non-inheriting logins. The
orderer can append a release and update its reservation, completion and
encrypted result. It can record an end and set the corresponding termination
and revocation flags. It cannot insert a code or refresh token, mark a decision
applied or change membership. The storage login can inspect the public
decision columns, append code and token rows, advance the family counter
and mark an exact release applied. It cannot authorize a release, change
its votes, read the encrypted JWT result, delete tokens or edit accounts.
Neither login may alter a user or client. Their only update permission on
those records covers a constant `guard` column for PostgreSQL row locks.

The services check the schema owner, all three logins, memberships, grants,
table ownership and column access inside their transactions. Additional
direct privileges stop all three workers. Protected refresh insertion does not prune
other records. Retention needs its own authorization. Ordinary deployments
keep their existing insertion and pruning transaction.

The evidence login can read the client and account, maintain pending state
and consume an existing code or refresh token. A successful lookup with no
row yields an OAuth `invalid_grant` for an unknown code or token. A database
failure, malformed record or scope mismatch still fails closed. For an
unrecognized refresh token in IAMS format the reader checks the series
before reporting a miss. The evidence login needs `SELECT(mark, family_id)`
on `refresh_families`. The other family columns remain unavailable. A known
series triggers a durable local hold without returning the matching token.
The factor verifier can check a well-formed refresh token against its decoys.
The evidence login cannot insert credentials
or read or change the decision register. The owner installs the invoker
[trigger body](../crates/iams-server/src/operators/quorum/order/rights/evidence.sql)
in the isolated schema. It guards consumption and revocation against
rollback, freezes the ended login row and compares
the complete user row except explicit authentication bookkeeping. Each login
checks trigger ownership, code, flags, target and search path. Disabling a
trigger stops all three. A trusted database administrator can still undo
these controls. Never install the guards on an existing general IAMS schema.

## Limits and recovery

A failed request can still burn a factor, code or refresh token. The existing
one-use checks run before final release. Never reset them to retry. Start a
fresh sign-in. A durable selection with no result cannot be repurposed. After
its deadline it cannot release credentials. Restoring or losing the issuer,
orderer, run, client policy or signed account revision can invalidate the
remaining family. Old credentials from another epoch require a new sign-in.
The fixture has no production signer restore or result-retention service.

Only the tested credential effects have quorum checks. Evidence reads,
lockout bookkeeping, pending state and TOTP replay updates stay on the
narrow authentication channel. Setup and factor enrollment precede the
first epoch. No arbitrary account change can use that channel.
The fixture's test supervisor provisions disposable identities, a synthetic
realm and a trusted owner database connection. It can administer all of them.
This demonstrates process and protocol behavior on one host. Independence
of administrative domains, checkpoints, operator custody, time sources,
availability and prevention of all alternative writes require deployment
controls. Production activation remains unavailable.

## Reproduction

Set `IAMS_TEST_DATABASE_URL` to a disposable PostgreSQL 16 database with schema
creation privileges. The general grant suite also needs permission to create
temporary restricted roles. Run the OIDC branch alone with the following command.

```sh
cargo test -p iams-server --locked --test quorum -- --oidc
```

The test checks withheld outputs at two votes, winning triples excluding K1,
a family ended between votes and release, a different nonce or series, a
tampered signature or JWT body, changed vote counts, a fenced epoch, identical
authorized retries, an untrusted collector and ordinary JWT verification. A successful run prints
`PostgreSQL OIDC`. Both screened local and back-relay paths are exercised.
