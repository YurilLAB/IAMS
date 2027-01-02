# ADR 1 · Per-action keeper approval

> For everyday use, there is a simpler way that is ready: [three of five people say who is an
> administrator](ADMINISTRATION.md#three-of-five-people-say-who-is-an-administrator), with keys on their own computers. This page is about
> machines that vote on single actions.

Experimental. The isolated grant service and [OIDC fixture](QUORUM-OIDC.md)
use separate installations. Service-wide activation is unavailable. The baseline
is b5279d9. The existing operator-approved
keeper list authenticates peer messages. It cannot authorize an action. Keep that
admission check and the existing run marks, alarms, MFA, tenant RBAC, device and
operator checks. Unknown effects are denied in the proposed mode.

## Decision

Use five independently generated Ed25519 identities, including the original one.
Pin a sorted set, cluster, epoch and policy at every voter and executor. Each
non-transferable vote covers one short-lived exact effect. A coordinator collects
three distinct affirmative signatures. It has no vote. Voters verify evidence
independently. DPoP alone leaves the body uncovered (RFC 9449 §11.7). Require
iams_change where supported and an authenticated statement of factor verification
from a trusted authority. Never forward bearer credentials or factor secrets.

Prepare → verify evidence → persist vote → collect → revalidate → consume and
compare revision in one transaction → release. Expiry or conflicting current state
ends the attempt. No locks during collection. On restart reload decisions and
holds before serving. Abstain on uncertain time, rollback, stale membership or
unavailable state. A minority can deny locally and must retain a durable emergency
hold pending authoritative reconciliation. It cannot execute protected work.

Use independently administered PostgreSQL 16 for ordering, with unique proposal
and resource-version constraints. Retry the entire transaction on SQLSTATE 40001.
The two triples 123 and 345 can conflict even with valid signatures. Only one
revision may commit. This assumes trusted database administration and fencing of
all other writers. Byzantine ordering needs separate evaluation. Require the
same checks outside the backend at final key use. A generic signing agent and a
JWT claim cannot enforce them. External work requires an atomic outbox, expiry
and policy revalidation, and receiver deduplication. Record delivery separately.

## Enforcement inventory

Every row below is blocked for production distributed use. The test column names
required observations, including outstanding tests. Existing mode remains unchanged.

| Operation and entry | Authenticated evidence | Effect and last check | Test |
|---|---|---|---|
| Authority local sign-in, pending/code, browser session | factor verifier, device, client, PKCE, subject, session | grant release and Porter put_code | no usable code or cookie with two |
| Code redemption, refresh, client credentials | grant, family revision, scopes, audience, expiry, proof | consume once and independent JWT signer | two cannot mint or rotate |
| Admin role assignment or extension | administrator intent, human approvals, target and role revisions | records signature and Porter update_user | competing grants at one revision |
| Account, SCIM, seed, CLI, take-back, recovery | actor, tenant, exact diff including password, MFA, email, status and roles | records and Store create/update/delete including change requests | no alternate writer |
| Tenant, role permissions, clients, keys and policy | before/after records and operator approvals where required | signing, config and persistence | stale policy and file rollback |
| Membership, disable, restore | operator threshold and old/new triples | independent epoch fence | stale node cannot vote |
| List, search, export, backup, userinfo, introspection | scope, recipient, purpose and exact snapshot | Porter and response release | no sensitive bytes |
| Sign-out, revocation, expiry, unused accounts and purge | current family/account and reason | immediate local denial, quorum for durable shared mutation | restart with hold |
| Mail, alerts, logout callbacks, replication and workers | authorized record, destination and payload | outbox enqueue and delivery | expired item and duplicate retry |
| Discovery, JWKS, liveness | fixed public projection | public response only | no account fields |
| Audit append, alarm, login throttling, internal evidence, peer control | narrow authenticated type, bounded replay window | append or restrict locally only | no application dispatch or recursive vote |

Porter calls enter via errands::Client locally and link/back::for_porter remotely.
The direct keeper channel, CLI, workers and recovery can act outside that path.
Change::opens_a_door covers only some account changes. Scanner acceptance conveys
no authority. Keep keeper reporting and audit descriptors separate.

## Operation index

The supervised grant service accepts only the specified `update_user` action.
No other route or authority command can be dispatched through it. The
general server refuses distributed activation. Each row inherits the evidence,
effect, enforcement point and acceptance test above. Where several effects occur,
all corresponding checks are mandatory. An internal lookup becomes a protected
read at any release boundary. A local counter cannot confer a grant. The CI
inventory check requires explicit review when a dispatch name changes.

| Source | Operations | Required check |
|---|---|---|
| Authority | Request SessionOf CanGoOn ShowHere Challenge TypingKey Password Leaked Stranger NetworkMark ClientSecret ClientAssertion MailCodeTyped IsKnownBrowser Totp RecoveryCode Passkey WhoWaits | Only internal evidence within the exact flow. Protect any secret or session release and shared mutation |
| Authority | GoOn BindSession KnowBrowser Finish Redeem Statement NoStatement ConfirmBrowser Refresh | Sign-in, sessions and redemption at the authority and signer |
| Authority | NewPassword Invitation OpenInvitation FirstPassword NewTotp ChangeUser AskForChange Saved Unsaved NewRole ChangeClient SealTotp AlertLink OpenAlertLink | Account, invitation, factor, change approval, client and role writes or capability release |
| Authority | Decoy Bait DecoyClient DecoyAccount TokenOrigin AddSource AddPolicy NameOrganisation WatchKey OpenAlarm NothingToSign WasCreated NoteCreated Open | Operator policy, initialization, alarms and key use. Only immediate local refusals are exempt |
| Authority | SourceOf Certificate Notices ListStore LookAt OutsideLog Instances CountedSince SwitchedOffAt WhichChanged AsItIs | Privileged read, or strictly internal evidence with no release |
| Authority | Exchange Tally CanRecord AuditEnd CheckAuditEnds TellKeepers HearKeepers HearOrders | Authenticated bounded control, receipts or evidence only |
| Authority | Parcel ParcelAnswered SayGoodbye LogoutToken MailCode | Outbound delivery, logout signing and protected messaging |
| Store | create_tenant create_user update_user create_role update_role create_client update_client create_change_request delete_change_request | Tenant and account changes including CLI, bootstrap, SCIM and admin |
| Store | tenant tenant_by_slug list_tenants user user_by_username list_users find_users idle_users role_by_name list_roles client list_clients change_request list_change_requests list_records | Privileged reads including backup, reports and provisioning |
| Store | create_pending pending update_pending take_pending put_code redeem_code put_refresh refresh consume_refresh family_marked | Pending flow, code and refresh state including one-use consumption |
| Store | revoke_family revoke_user_tokens purge_expired | Immediate local block, protected shared mutation |
| Store | reserve_login_attempt fail_login_attempt release_login_attempt count_for_nobody hold_back record_login_success first_time spend | Local restrictions immediately. Shared writes and any release require exact authorization |
| Store | tell_instances told_instances keep_audit_end audit_ends tell_keepers told_keepers show_keeper keepers give_order orders ping | Typed control only. Only minimal health is public |
| Porter | ready open show near edition | Startup, evidence and private checks only |
| Porter | unused swap_counts deliver drain | Worker and outbound policy, destination and payload check |
| Command | Serve Console Front Cable Keeper Scanner Voter VoteRelay QuorumSigner GrantOrderer TokenOrderer CredentialPorter EvidencePorter IssuerVerifier FamilyHolds Porter Enter | Startup fence and all downstream checks |
| Command | KeeperKey QuorumKey LinkKey HashPassword NewClientSecret NewClientKey NewProvisioningToken | Offline generation alone creates no enrollment. Protect key usage, export and admission |
| Command | QuorumJournal | Offline, and only while the voter is stopped. Its own key signs the new beginning, every vote that can still count stays, and whoever starts it has to keep the new checkpoint |
| Command | DownloadBreachedPasswords ImportBreachedPasswords TestEmail Collector | Outbound actions, policy inputs and audit destinations |
| Command | PrepareDatabase SignRecords EnableAccount LetIn TakeBack Administrators ReplaceMasterKey | Privileged writes and recovery, including changes accepted from the audit log |
| Command | QuorumStatus CheckConfig CheckIsolation CheckHardware Attempt FindSecrets | Only fixed public status is exempt. Protect diagnostics that reveal configuration or records |
| Command | Keys Decoy Audit Backup Operator Instance | Subcommands below |
| OperatorCommand | NewKey Approve List Change | Human authorization, roster replacement and policy |
| InstanceCommand | Key List Add Remove | Human authorization and roster replacement. The first two only read |
| BackupCommand | NewKey Create Check Restore | Protected exports and offline recovery |
| KeysCommand | Rotate | Trusted signing key change |
| DecoyCommand | Secret Accounts | Protected secret release and seeded records |
| AuditCommand | Verify | Protected audit read. An independent checkpoint remains mandatory |

The HTTP surfaces in `routes/` include OIDC authorize/login/token/revoke/logout,
userinfo and session binding, account self-service, invitation and recovery,
administrator users, roles, clients and approvals, SCIM Users, security and
decoy handlers. Apply the row for the *effect*, including code issued from a
previous browser session. Public discovery, JWKS and static SCIM schemas are
fixed projections only. Background paths include Porter remind/look_around/
take_stock, notices, mail, logout delivery, audit shipping, peer exchange,
purge and unused-account handling. Restrictive local behavior stays available
even when the shared mutation or notification must wait.

### HTTP handler index

CI compares the registered method, full path and handler with this table.
It checks shared and separate mounts, including the current discovery,
SCIM and collector paths. Axum also supports HEAD for GET registrations.
Health and fallback handlers in `app::finish` apply to every router that
uses it. Independent tests compare the mounted HTTP methods with the table.
Each row describes the final effect even if an earlier step is a lookup. An
endpoint that performs several actions must satisfy every applicable row. The
only grant endpoint in the role experiment is `routes/admin/grant`. A separate
[OIDC experiment](QUORUM-OIDC.md) exercises code release, redemption and
refresh under one restricted policy. Its private supervisor can hold a
family offline and [reconcile an approved termination](QUORUM-OIDC.md#reconcile-a-family-after-quorum-loss).
A supervised loopback listener serves a synthetic realm, with ordinary
enrollment before the experiment. Only its separate private verifier may
submit an approved factor result. Existing installations still use the
normal routers.

| Module | Method, path and handler | Evidence, enforcement and regression |
|---|---|---|
| app | `GET /authorize` → `oidc::authorize`<br>`POST /login` → `oidc::login`<br>`POST /login/mfa` → `oidc::login_second_factor`<br>`POST /login/code` → `oidc::login_email_code`<br>`POST /login/again` → `oidc::login_again`<br>`POST /login/continue` → `session::go_on`<br>`POST /login/passkey` → `oidc::login_passkey`<br>`POST /login/passkey/continue` → `oidc::continue_after_passkey`<br>`POST /login/notice/continue` → `oidc::continue_after_notice` | Request, audience, PKCE and factors at every usable code, cookie or grant. Test sign-in with two approvals |
| app | `GET /saml/{client_id}/sso` → `saml::sso`<br>`POST /saml/{client_id}/sso` → `saml::sso_form`<br>`GET /saml/{client_id}/answer` → `saml::answer` | Registered application and address, browser, factors and policies at the one signature for a statement. The quorum has no key for that, and its issuer refuses these questions |
| app | `GET /saml/{client_id}/metadata` → `saml::metadata` | Public metadata and the certificate of one registered application. Test that it is for nobody else |
| app | `POST /login/passkey/register` → `oidc::register_passkey`<br>`GET /invitation` → `invitation::open`<br>`POST /invitation/again` → `invitation::again`<br>`POST /invitation/accept` → `invitation::accept` | Account, purpose and authenticator evidence at release or registration. Test changed invite and device |
| app | `GET /logout` → `session::logout`<br>`POST /logout/confirm` → `session::confirm_logout`<br>`POST /logout` → `session::post_logout`<br>`POST /revoke` → `oidc::revoke`<br>`GET /security/alert` → `security::alert`<br>`POST /security/alert/sign-out` → `security::sign_out`<br>`POST /security/alert/secure` → `security::secure` | Show only a fixed page without sensitive data. Apply a local hold immediately. Require family, client and exact intent at shared revocation or callback. Test restart and stale links |
| app | `POST /session/bind` → `session::bind`<br>`POST /session/refresh` → `session::refresh`<br>`POST /token` → `oidc::token` | Exact subject, grant, client, scopes, session and proof at consumption, rotation and signing. Test two-vote refusal at each output |
| app | `POST /introspect` → `oidc::introspect`<br>`GET /userinfo` → `oidc::userinfo`<br>`POST /userinfo` → `oidc::userinfo` | Authenticated reader, purpose, scope and fields at release. Test no protected fields with two |
| app | `GET /.well-known/openid-configuration` → `oidc::discovery`<br>`GET /jwks.json` → `oidc::jwks`<br>`GET /healthz` → `liveness`<br>`GET /readyz` → `oidc::readyz` | Only fixed public metadata and minimal health. Test no private fields |
| app | `GET /.env` → `decoys::bait`<br>`GET /.env.local` → `decoys::bait`<br>`GET /.env.production` → `decoys::bait`<br>`GET /.env.backup` → `decoys::bait`<br>`FALLBACK *` → `decoys::nowhere` | Local refusal and audit only. Check privileged responses and outbound alerts separately |
| routes/account | `GET /account/v1/me` → `me`<br>`GET /account/v1/password` → `password_key`<br>`GET /account/v1/mfa/passkeys` → `list_passkeys` | Owner, session and response projection before release. Test expired proof |
| routes/account | `POST /account/v1/password` → `change_password`<br>`POST /account/v1/mfa/totp/enroll` → `totp_enroll`<br>`POST /account/v1/mfa/totp/confirm` → `totp_confirm`<br>`POST /account/v1/mfa/totp/disable` → `totp_disable`<br>`POST /account/v1/mfa/recovery-codes` → `regenerate_recovery_codes`<br>`POST /account/v1/mfa/passkeys` → `request_passkey`<br>`DELETE /account/v1/mfa/passkeys/{id}` → `remove_passkey` | Factor evidence and exact account revision before mutation or secret release. Test unchanged factors on denial |
| routes/account | `POST /account/v1/sessions/revoke` → `sign_out_everywhere` | Immediate local hold and authenticated account-wide change. Test restart and minority |
| routes/admin | `GET /admin/v1/users` → `list_users`<br>`GET /admin/v1/users/{id}` → `get_user`<br>`GET /admin/v1/clients` → `list_clients`<br>`GET /admin/v1/clients/{id}/saml` → `show_saml`<br>`GET /admin/v1/roles` → `list_roles`<br>`GET /admin/v1/policies` → `list_policies` | Tenant, administrator, query and field projection before release. Test cross-tenant and denied reads |
| routes/admin | `POST /admin/v1/users` → `create_user`<br>`POST /admin/v1/users/{id}/enable` → `enable_user`<br>`PUT /admin/v1/users/{id}/for-emergencies` → `keep_for_emergencies`<br>`PUT /admin/v1/users/{id}/provisioned-by` → `hand_over`<br>`DELETE /admin/v1/users/{id}/provisioned-by` → `take_back`<br>`POST /admin/v1/users/{id}/unlock` → `unlock_user`<br>`PUT /admin/v1/users/{id}/email` → `set_email`<br>`POST /admin/v1/users/{id}/invite` → `invite_user`<br>`POST /admin/v1/users/{id}/mfa/reset` → `reset_mfa` | Admin intent, human approval and exact user revision before signing, recovery or persistence. Test unchanged account and no mail |
| routes/admin | `POST /admin/v1/users/{id}/disable` → `disable_user`<br>`DELETE /admin/v1/users/{id}/roles/{role}` → `remove_role` | Block locally immediately. Check actor, revision and authorization before shared mutation. Test pending holds |
| routes/admin | `POST /admin/v1/users/{id}/roles` → `assign_role`<br>`POST /admin/v1/roles` → `create_role` | Administrator, delegation limits, approval and role revision before signing and storage. Test no second-admin bypass |
| operators/quorum/issuer/entry/http | `GET /authorize` → `oidc::authorize`<br>`POST /login` → `oidc::login`<br>`POST /login/mfa` → `oidc::login_second_factor`<br>`POST /token` → `oidc::token` | Personal policy, exact grant, PKCE, DPoP and independent voter evidence at the verifier, writer and signer. Exercise the supervised listener |
| operators/quorum/issuer/entry/http | `GET /.well-known/openid-configuration` → `discovery`<br>`GET /jwks.json` → `oidc::jwks` | Scoped public metadata and the single public token key. Test discovery against the mounted routes |
| routes/admin/grant | `POST /admin/v1/users/{id}/roles` → `assign` | Signed snapshot, operator threshold, MFA, device proof and exact votes at grant-only Porter, signer and PostgreSQL. Covered by the quorum fixture |
| routes/admin | `POST /admin/v1/clients` → `create_client`<br>`POST /admin/v1/clients/{id}/rotate-secret` → `rotate_client_secret`<br>`PUT /admin/v1/clients/{id}/jwks` → `change_client_keys`<br>`PUT /admin/v1/clients/{id}/backchannel-logout-uri` → `change_logout_uri`<br>`PUT /admin/v1/clients/{id}/networks` → `change_networks`<br>`PUT /admin/v1/clients/{id}/post-logout-redirect-uris` → `change_ways_back`<br>`PUT /admin/v1/clients/{id}/own-sign-in` → `change_own_sign_in`<br>`PUT /admin/v1/clients/{id}/saml` → `change_saml` | Administrator, client, keys and destinations before signing, storing or returning a secret. Test altered destinations |
| routes/approvals | `GET /admin/v1/approvals` → `list`<br>`POST /admin/v1/approvals/{id}/approve` → `approve`<br>`POST /admin/v1/approvals/{id}/refuse` → `refuse` | Enforce reads and each human decision separately from the resulting mutation. Test conflicting approvers |
| routes/scim | `GET /scim/v2/Users` → `find`<br>`GET /scim/v2/Users/{id}` → `show` | Provisioner, tenant, filters and permitted response fields at release. Test scoped disclosure |
| routes/scim | `POST /scim/v2/Users` → `create`<br>`PUT /scim/v2/Users/{id}` → `replace`<br>`PATCH /scim/v2/Users/{id}` → `change`<br>`DELETE /scim/v2/Users/{id}` → `remove` | Source token verified only at the trusted boundary. Check exact ownership and diff at storage. Test alternate writers and retries |
| routes/scim | `GET /scim/v2/ServiceProviderConfig` → `config`<br>`GET /scim/v2/ResourceTypes` → `resource_types`<br>`GET /scim/v2/ResourceTypes/User` → `resource_type`<br>`GET /scim/v2/Schemas` → `schemas`<br>`GET /scim/v2/Schemas/{id}` → `schema` | Only public protocol metadata, subject to existing restrictions. Test no tenant data |
| console | `GET /` → `start`<br>`GET /{tenant}` → `page`<br>`FALLBACK *` → `nowhere` | Only static content. Protect tenant, user and application data before any release |
| metrics | `GET /metrics` → `answer` | Keep metrics credentials and access controls. Do not expose privileged diagnostics as public health |
| collector/server | `POST /v1/parcels` → `take`<br>`GET /v1/checkpoint` → `checkpoint`<br>`GET /v1/consistency` → `consistency` | Authenticated audit ingestion and narrowly scoped proofs. Test replay, failed append and stale history |

## Runbook

### What can run today

Only the [supervised grant profile](#supervised-grant-only-porter) can enable
the three-vote gate for one preauthorized action. A deployment must have an
independently trusted initial roster, the recorded operator threshold, all
five readiness proofs and separate ordering and signing services. The
independent launcher starts the profile. An HTTP operator or a file edit
alone cannot authorize it. Ordinary server validation rejects
`server.keeper_quorum = true`. A five-key list still performs the existing
operator-approved peer admission only. The scanner doesn't depend on approvals and is no
experiment any more: see [A filter in front of the porter](DEPLOYMENT.md#a-filter-in-front-of-the-porter).
Add these keys to the existing server section on the local service or the back machine.

```toml
[server]
issuer = "http://localhost:8080"
isolation = "require"
scan_errands = true
keeper_quorum = false
```

1. Run `iams check-config -c iams.toml`, then `iams quorum-status -c iams.toml`.
   This command reports local configuration, not a running cluster. Expect
   `scanner_configured=true`, `quorum_enforced=false`, `active_epoch=none` and
   zero eligible voters. It never counts configured keys as active approvals.
   On the metrics listener, `iams_keeper_quorum_enforced` is always 0. A process
   with a local screened connection also reports `iams_scanner_pending`,
   `iams_scanner_peak` and `iams_scanner_busy_total`. Count fatal scan failures
   from the bounded service diagnostics across restarts. The experimental
   collector reports only aggregate latency, completions, denials, stale
   replies, deadlines, in-flight calls, peak and overload. Its in-process
   counters do not describe a live deployment.
2. Run `iams serve -c iams.toml` in the test environment. Check the process
   tree for `iams-scanner` and the existing keeper and Porter. Verify sign-in
   through the intended entry point. A live process proves neither operator
   authorization nor a successful decision. On scanner loss the service stops.
   Investigate the cause and alarms before restarting. Never connect around it.
   During normal shutdown, signal the service. Its private processes ignore
   TERM, INT and HUP so the server can finish pending work and hang up. The
   scanner's per-request deadline still applies.
3. The scanner accepts the local v1 encoder only. Different field order, unusual
   escaping, depth above 24, more than 32,768 structural tokens, strings above
   384 KiB or out-of-bounds frames terminate a connection. The server applies
   the same check first, so something that the filter would refuse fails that
   one request and not the service. A front machine that sends such a frame
   loses its connection and raises an alarm. Test large accounts and
   provisioning jobs before evaluating compatibility. In the ordinary service,
   requests pass one after the other and answers in any order. There are up to
   256 pending client requests and 128 concurrent split relay tasks. The supervised
   grant and OIDC services keep one request in flight at a time, 32 pending
   ones and 16 relay tasks. Further requests wait up to 10 seconds for
   a place and are then refused. Alerts and mail have 256 places of their own.
   There are 30 seconds for a request to arrive in full at the filter, for the
   answer to begin and for the answer to arrive in full. Time in which the filter
   passes on another answer doesn't count. The store check at startup and the
   deletion of expired records have no deadline, and draining mail at shutdown
   has its own time in addition. Waiting in the client queue adds latency.
   Socket buffers and the existing response limits still matter. The scanner checks redirect
   and logout URI syntax, alert addresses and alert link shape. The Porter
   still checks account ownership, exact issuer and signed records. The scanner
   can only report a fixed code (`invalid`, `transport`, `deadline`, or that
   the Porter has ended) and the
   expected request number over a separate diagnostic socket. On connection
   loss without a report the parent records a disconnect. A server that ends
   while a request is under way is an ordinary end without an alarm. A rejected frame
   triggers the existing impossible-length alarm signal. No payload is logged.
   Do not rely on this process to enforce authorization.
4. Run `cargo test --locked -p iams-server --test quorum` with a disposable
   `IAMS_TEST_DATABASE_URL`. Require the `PostgreSQL online grant` and
   `PostgreSQL OIDC` success lines as well as the conflict, outbox,
   revocation and replacement checks. Without that
   variable the fixture reports a skip. Never point tests at a live store.
   The fixture launches five copies of the internal Linux `iams voter` command.
   Each loads its own 0600 keeper key and locks an existing 0600 journal. A key that
   systemd passes on as a credential, which it can keep encrypted with a TPM chip, is
   accepted as well, although its mode is 0440.
   The supervisor supplies a fresh challenge and a pinned, length-limited
   provision over a Unix socket on stdin. After confinement and journal
   verification the voter signs a readiness response on that same socket.
   Its purpose is separate from the approval protocol. The inherited
   bidirectional socket on stdout carries only voting traffic.
   The command loads no server TOML, deployment master key, token key or database
   credential. The launch supervisor must independently authenticate the pin.
   Each child verifies the bootstrap operator approval and signatures from all
   five identities before accepting decisions. A separate state attestation
   signs the exact grant, its before and after digests and the authorization
   facts for at most 60 seconds. In this test the orderer is also the trusted
   state service. The policy digest covers the recorded operator rules.
   Grant voters check operation-specific operator signatures, device
   intent, policy and expiry. The grant proposal has a fixed-width big-endian
   encoding. The OIDC proposal uses its own versioned canonical struct JSON.
   Each voter signs a purpose-specific ballot and exclusively locks an
   existing journal, syncs before answering, and refuses corrupted records.
   A request can last at most 30 seconds. A negative decision stays negative
   on retry. Expiry releases its resource for a new ID. Journals stop at 8 MiB.
   A voter without room for another entry repeats decisions that it has already
   made, but makes no new one and no longer answers a survey. The service
   goes on with the others. Watch `responding_voters` and
   [shorten the journal](#shorten-or-repair-a-journal) in time.
   Signed journal checkpoints chain each vote to the previous entry. Restart
   requires the exact trusted head. A missing head permits only an empty journal.
   A clock earlier than the last persisted decision causes abstention. The test
   observer retains a checkpoint outside the child. Independent custody of
   checkpoints still needs an operational implementation.

### Shorten or repair a journal

A journal takes some thousands of decisions. While the voter is stopped, this command
begins a new one with what is still needed, and prints its checkpoint. `last.json` is the
checkpoint that somebody has kept elsewhere.

```sh
iams quorum-journal voter.journal --key voter.key --checkpoint last.json >next.json
```

- **What has expired goes.** A vote counts for 30 seconds at the most. Until then, the voter has to
  remember it, or it could give a different one, so it stays in the journal. The IDs of the
  others stay for an hour, and the register of the orderer knows them for ever. The last epoch stays, too.
- **The chain goes on.** The voter signs the new beginning together with the last checkpoint of the
  old journal. If there is a crash before you have kept the new checkpoint, the old one still
  works until the next decision.
- **Only the journal that you expect** is shortened. If it ends somewhere else than at your
  checkpoint, or was changed, it stays as it is.

After a crash, a journal can be ahead of the checkpoint, and end in the middle of an entry. The voter
refuses it then. With `--after-a-crash`, the command takes it if it was at your checkpoint once and has only
grown since, and leaves out an unfinished entry: nobody has got that vote. But somebody could also have put
back a journal that lacks the latest votes. So it waits for 32 seconds, with the journal locked. After that,
no vote counts any more that the voter could have given and forgotten. A journal that has never been
at your checkpoint, or is damaged somewhere else than at its end, is refused: find out what has
happened, or replace the voter.

The journal of local refusals has no votes in it and is repaired without `--key`:

```sh
iams quorum-journal family.holds --checkpoint last.json --after-a-crash >next.json
```

It says how many entries have come since your checkpoint. More of them only means more refusals. If there are
fewer than the database has incidents, somebody has put back an old one. It can't be shortened, because
refusals are for ever; it has room for 129,000 entries.

### Current membership in the test register

The supervisor independently retains the first operator configuration and
certificate fingerprint, the current deployment domain and each journal head.
It sends a fresh random 32-byte challenge to the trusted ordering service.
The first serializable publication checks fresh readiness proofs from all
five distinct voters over the same challenge and canonical provision.
It stores the five signatures, lease and provision digest in the `startup`
table with the unique transition ID and epoch fence in the same transaction.
No account snapshot or credential goes in the readiness row. Recheck with
the retained pins and `LaunchRecord::verifies` at publication time, then
compare the digest with the separately retained provision. This is historical
startup evidence. It cannot authorize an action or prove current availability.

A signed lease covers this challenge, the full installation history, issuance
time and an exclusive end at most 60 seconds later. The voter verifies the
history at the recorded installation times, including all five signatures
at bootstrap and both triples and operator approval at every subsequent
installation. The current deployment must match the independently provisioned
domain and operator configuration. The launch input is limited to 65,535
bytes and eight installations. Refuse work on either limit. There is no
automatic history truncation or reset.

To check a lease offline, supply the already trusted bootstrap pin
(`Installed::pin`), expected domain pin (`Lease::domain_pin`) and the
challenge used for renewal as unpadded base64url. Never extract the expected
values from the file being verified. Read one canonical JSON lease on stdin.
No configuration, journal or private key is required.

```sh
iams quorum-status --root "$BOOTSTRAP_PIN" --domain "$DOMAIN_PIN" \
  --challenge "$FRESH_NONCE" < current-lease.json
```

A successful result reports `membership_verified=true`, `confirmed_epoch`,
`enrolled=5` and `lease_until` in Unix seconds. It cannot establish
reachability or service readiness. The same result still reports
`quorum_enforced=false`. A mismatched pin or challenge, malformed history
or expired proof exits with an error and no status.

Renewal locks the current fence, checks the history and advances the latest
lease end in one serializable transaction. It cannot issue a lease for a
retired or earlier installation. The voter abstains outside its window,
including a response that crosses expiry. Stop issuing leases before a
planned replacement or retirement. Wait until the register permits the
transition, including the two-second relative clock margin, then obtain
fresh short-lived approvals. Every executor must still check the current
fence. A lease can never authorize an action. The experimental voter must
be relaunched with the new lease and latest checkpoint. If the clocks
cannot be monitored within the margin or a checkpoint is unavailable, keep
the node stopped. An isolated database restored from an old backup cannot
certify its own currency. Never reset the independent pins from it.

### Independent signing processes

The Linux fixture invokes the same `iams quorum-signer` binary for record
and JWT signing with separate keys, pins and messages. On the independent
signing host a custodian can create a **new experimental key** in an empty
private directory. Each command prints just the unpadded base64url public key.

```sh
iams quorum-key --purpose records /private/grants.key
iams quorum-key --purpose tokens /private/issuer.key
iams quorum-key --purpose ordering /private/ordering.key
```

Never use the server master key, keeper identities or an existing JWT
secret. Creation refuses an existing file. Keep each 0600 file outside
backend access and under a separate service owner. The service only opens
an existing, exclusively locked, single-link file. The format includes its
purpose. Creating a key enrolls nothing. The executor fingerprint must be
bound into the initial certified domain by the operators and keepers.

The ordering key is held only by the independent state service. Its
public key is pinned separately in the same domain. Do not use any of
these three keys for another purpose.

A trusted signing supervisor supplies the bootstrap and current domain pins,
a private bidirectional control socket on stdin and a distinct inherited
orderer socket on stdout. After confinement the signer generates a fresh
challenge. The supervisor uses `signing::Launch` to verify the expected
public key, obtain a current signed lease for that challenge, and install
either a bounded set of signed account snapshots or one issuer policy.
The signer verifies the chain, pins, purpose and lease. It closes the
control channel before accepting work. Use `signing::Channel` for one
orderer exchange at a time. The absolute four-second deadline covers
framing and the challenge round trip, with a 65,535-byte maximum frame.
A transport failure consumes the channel. There is no generic signing
operation. Restart needs a fresh lease and current state. A record retry
uses a deterministic serial derived from the approved time and prior card.

These processes test key custody within an honest host. On this machine
the fixture controls both the supervisor and disposable key directory.
Anyone able to read a signing key can still use it outside this protocol.
Independent administration and protected provisioning remain necessary.

### Supervised grant-only Porter

Use a separate [grant profile](../config/iams.grants.example.toml) for
an isolated test installation. Fill in the three public pins from
independent records. The same versioned file must be available to the
supervisor and the child. Protect the copy used for status verification
independently of the service host. A file restored to an old epoch must
not be used as the source of the current pin.

```toml
[server]
keeper_quorum = true
scan_errands = true
isolation = "require"

[quorum_grants]
version = 1
enrollment = "<Installed::pin>"
domain = "<Lease::domain_pin>"
startup = "<LaunchRecord::anchor>"
```

Run `iams check-config -c grants.toml` to validate the profile. The command
`iams quorum-status -c grants.toml` reports only configuration and
`live_proof=false`. The usual `iams serve -c grants.toml` refuses this file.
The explicit `serve --quorum-grants=PLAN_PIN -c grants.toml` path is a
single-purpose backend started by a supervisor. It opens no HTTP listener
and cannot bootstrap itself from disk.

The experimental Linux entry point is
`porter::grant::process::Supervisor::launch`. Use the same trusted IAMS
binary on both sides. The supervisor pins a `Plan` containing the independent
root, startup checkpoint, current lease, authenticated snapshot and exact signed request. Only
a digest is passed with `iams serve --quorum-grants`. The child
rechecks the entire chain, operator threshold, device intent and grant
before accepting a single application descriptor. The CLI has no flag to
turn off the scanner or change the threshold.

1. Give the child two private stream sockets to the untrusted collector on
   stdin and the independent writer on stdout. The separate launch and
   status stream is on stderr. The collector uses `Network::collect_grant`.
   The Porter can send only the installed digest and receive up to five
   untrusted signatures. It opens no files or network connections after
   confinement. No raw record crosses the voting channel.
2. The Porter launches a scanner with a fresh socket pair, waits for its
   post-confinement byte, then passes the scanner's front socket and its
   separate diagnostic receiver to the trusted supervisor. The supervisor
   releases the front socket only after the Porter confirms its own
   confinement and both services answer a fresh challenge. Pass only that
   socket to the local server or split back relay. Neither can acquire the scanner's private side by configuration.
3. The restricted loop checks frame numbers again and allows one exchange
   at a time, 15 seconds per operation and 1 KiB per acknowledgement.
   Any method outside this profile closes the channel. No application
   work is retried over a direct socket. The frontend must treat a lost
   reply as uncertain and check the recorded outcome before resubmission.
4. Use `Supervisor::status` for the epoch, validity of the provisioned
   grant, eligible count, submission count and alarms. Use
   `Supervisor::scan_failure` for a bounded failure code and correlation
   number. Valid enrollment does not measure network reachability.
   Closing the control socket ends this instance. Expiry, rejection or
   failure requires a fresh supervised launch for further work.

On startup and on `Supervisor::observe`, the record signer verifies its
active lease and the exact installed proposal. It signs a purpose-specific
health statement for the supplied challenge. The orderer verifies that
signature, checks the current epoch, schema privileges, startup anchor,
lease and local hold, then signs both the statement and the signer's proof.
The Porter and supervisor independently verify the launch reply. The proof
expires within five seconds, or sooner at the end of the proposal or lease.
It neither attests to voter availability nor releases an effect. Store the
proof only on the management channel. It includes a stable action digest.
Use a new random challenge for every check. Ask the trusted supervisor to
call `observe` with the 32-byte nonce, then immediately verify the compact
JSON response with the same nonce encoded as unpadded base64url.

```sh
iams quorum-status -c grants.toml --challenge="$CHALLENGE" <proof.json
```

Expect `scope=role_grant`, `signer_and_orderer_verified=true`, the expected
active epoch, five eligible identities, a threshold of three and
`reachability=unknown` for the two-worker proof alone.

#### Observe the voters

For either supervised service, the management client can pass the fresh
worker proof to `Network::survey(&proof).await` on its pinned voting network.
Send the canonical JSON of the returned survey to the same status command
with the same challenge and trusted profile. Use the result immediately.
The client allows one outstanding survey and waits up to two seconds for
five parallel responses. It uses the dedicated `iams-keeper-status/1` TLS
protocol. Only a digest of the signed proof goes to the private processes.
Each checks its provision, clock, journal health, room for another entry and
lease before responding under a distinct Ed25519 signing purpose. Its clock
may be up to two seconds behind the one that made the proof. This path cannot
request a vote.

The command verifies both worker signatures, the exact roster digest,
strict key order and every included response. It reports `responding_voters`
and `threshold_observed`. For example, two responses produce
`responding_voters=2 threshold_observed=false`. The caller must check these
values. A successful command means the observation verified. The earliest
proof or voter lease expiry bounds the result. A relay can withhold replies.
Silence includes delay, an expired lease, refusal or a disconnected host.
Even five responses attest only to the challenged round. A factor verifier,
database, orderer, signer or other service dependency can still be down.

#### Monitor a supervised service

The management client can request Prometheus text instead of the one-line
report. Use the same proof procedure with a fresh challenge for each check.

```sh
iams quorum-status -c grants.toml --metrics --challenge="$CHALLENGE" <survey.json
```

A valid response has the label `scope="role_grant"` or `scope="oidc_issuer"`
and the following gauges. All numbers use independently checked public
evidence. The separate `iams_keeper_quorum_enforced` gauge remains zero
because neither service enforces quorum for all IAMS operations.

| Gauge under `iams_quorum_` | Meaning |
|---|---|
| `active_epoch` | Verified epoch for the pinned service |
| `eligible_voters` and `required_approvals` | Five enrolled voters and the fixed threshold of three |
| `observation_expires_seconds` | Unix time of the earliest proof expiry |
| `voters_surveyed` | One when a voter survey was supplied, zero for a worker proof alone |
| `responding_voters` and `threshold_observed` | Verified responses and whether at least three answered. Both samples are absent for a worker proof alone |

Reject empty output or a nonzero exit status. Discard previous observations
on any failure or expiry. Alert on a missing or expired observation before
interpreting voter counts. A valid survey with zero responses still yields
a successful status check. Never attach proof bytes, identities or a nonce
to a metric, log or URL. Keep the exporter on a private management channel.
This command creates no listener and makes no decision.

Verify actual enforcement on disposable accounts by observing
a two-voter refusal, an empty outbox and unchanged target, followed by one
signed completion and a matching target revision with three voters.
The executable example is the `--online` scenario in
[`tests/quorum`](../crates/iams-server/tests/quorum/fixture/ordering/live.rs).
No production supervisor, live credential provisioner or cross-host
checkpoint service is supplied.

The supervisor is responsible for retaining the authenticated pins and
keeping the three control endpoints separate. The fixture runs this API
with a single disposable action on each entry path. It does not install a
general authentication service or a new production writer.

### Independent grant worker

The online grant fixture uses `iams grant-orderer`. Its supervisor pins
one `order::process::Plan` including the exact proposal, snapshot, signer,
domain, lease, database role and address, startup checkpoint and hold
journal head. The grant worker locks an existing ordering key and hold file.
Every grant transaction and recorded retry checks the externally pinned
publication and minimum lease fence under the live epoch lock. Restoring
a different startup record or shortening this lease stops even a running
worker. This check depends on a trusted database and the supervisor's
independent checkpoint.
The control socket supplies a disposable restricted database password
separately from the public pin. This profile requires a trusted loopback
PostgreSQL service on the ordering host. It opens one connection before
confinement and permits no reconnect or remote database address. Protect
the local network namespace and the database listener. The protocol does
not authenticate a remote database host.

The record signing socket is on stdin. The submission socket on stdout
accepts a proposal digest with at most five votes or a fixed-size health
challenge. The supervisor
socket on stderr has only two commands after startup. It can query the
epoch, lease window, local block and aggregate results, or durably deny
the installed session. Retain the returned journal head independently.
Losing a control or submission channel requires fresh provisioning.
A hold always blocks retry, including a previously authorized result.
Version 2 completion receipts bind the signed card and the entire saved
record. A retry requires both the original and the submitted approvals,
the same current role definition, the committed version and matching
record bytes. A stale completion can remain valid history without being
accepted as a current result.
Neither the password, user row nor key material is returned by the worker.

The grant worker cannot renew membership or create the database schema.
Only the independent installation authority may do that. The test owner
supplies the startup checkpoint to the supervisor. Operators must retain it
outside the database before enabling any real writer. The concurrent
conflict tests use the same ordering code within a trusted fixture to
control the schedule. The timed revision predates these process changes.

### Requirements before a future activation

Only the recorded operator threshold may request bootstrap. Require a pinned
initial configuration and fresh proof of possession from **all five**. Check
the issuer, cluster, policy and executor independently. Deploy voters on five
independently administered hosts, for example in zones of two, two and one.
Use per-host protected provisioning, a bounded mutually authenticated pinned
relay and no network on the private process. Keep the master key, signing keys,
raw factors and database credentials off voting-only hosts. The fixture uses
five loopback TLS 1.3 relay processes and five private Unix sockets.
The supervisor launches `iams vote-relay` with a dedicated existing
`iams link-key` file, its expected public identity and the coordinator pin.
The relay refuses unexpected or missing keys. It inherits a private voter
connection on stdin, a listening socket on stdout and a separate supervisor
socket on stderr. After Linux server confinement it writes one liveness byte
on the supervisor socket. Closing the supervisor socket stops the relay.
There is no client connect capability or general filesystem access after
startup. Each relay accepts one typed request per connection under the
`iams-keeper-vote/1` protocol. Both sides pin separate transport keys
using the existing link implementation.
The limit is eight connections with the pinned key, four queued calls and one
private exchange per relay. Up to 64 connections that have not completed the
handshake are counted apart. When there are more, the oldest one of the address
with the most is dropped, so idle connections cannot keep the coordinator out.
Questions are capped at 16 KiB, answers at 1 KiB. A four-second deadline
covers the network exchange. Private framing also uses an absolute
four-second deadline from the first byte. An incomplete exchange on the private socket
stops that relay. Disconnecting the caller cannot reassign its reply.
The test parent generates disposable voter, orderer and operator keys and
acts as the launch supervisor. It is trusted for the MFA, session, role and
delegation snapshot. The state signature authenticates that
source. It cannot prove the source reported true or current facts. Each voter checks
the projected tenant, scope and permissions, and verifies a separate device
proof with an exact `iams_change` and a proposal digest as its identifier.
This test convention is not a new requirement for OIDC clients. Production
still needs authenticated current snapshot and revocation sources. The role fixture exercises an isolated Axum router in process, with
a normal password, TOTP, PKCE and DPoP login in a disposable realm. That login
uses existing mode. Only the subsequent grant exercises voting. The router
shares the usual administrator checks, including the change budget and
delegation limits. It additionally checks the exact token identifier, MFA
time, device key and body-bound proof. It refuses a configuration requiring
a second administrator. The regular admin listener never installs this route.

A dedicated Porter implementation accepts just the expected update. It
checks the full candidate before asking five pinned peers in parallel.
No vote follows from admission, the HTTP status or the scanner. The online
test cuts three loopback connections and observes HTTP 403, an unchanged
account and no receipt or outbox item. It restores K3 alongside K4 and K5
and observes one signed update, then retries with all five. Both local and
split paths run this sequence. A separate test deliberately supplies two
conflicting, valid bundles. The Porter repeats approval verification before asking the orderer,
then checks the signed completion before returning HTTP 204. The scanner runs
as a child. The split case uses the pinned TLS back relay after admission.
The launch fixture copies signed test data into a separate ordering schema.
It does not replicate subsequent changes to the source realm. A real service
would need a single trusted source of current facts and independent custody of
the keys. There is no generic writer fallback in the grant endpoint.

The PostgreSQL test requires a disposable owner connection with permission to
create a temporary NOLOGIN role. In a new schema it revokes an old writer's
table privileges before publishing the first epoch, then confirms SQLSTATE
42501 for attempted legacy writes. The two online grant scenarios then use
a separate temporary LOGIN with no inherited or administrative privileges.
The grant writer checks its identity, the trusted schema owner, nine permanent
tables, and exact schema, relation and column privileges. This check runs
again in the reservation, dispatch and commit transactions. Another direct
grant, including through PUBLIC, an unrecognized writer or the ability to
advance the fence blocks work. PostgreSQL requires an update privilege to
lock a row for reading. The service gets that privilege on a constant column
of the role, session and fence tables. It cannot change those values.
The service can insert identifiers, receipts and outbox entries, update
specified receipt fields, and update user data and version. Its credentials
are sensitive. The owner, superusers, role administration, extensions,
triggers and any security-definer functions remain trusted and require
independent operational control. The checker cannot protect against them.

One row points to an immutable history of certified epochs. A serializable
transaction first commits a unique reservation. A second transaction records
that dispatch may begin. Each phase takes a shared lock on the epoch pointer
and checks the user, role, evidence and votes. The transaction locks the
administrator session, both accounts and the assigned roles, rejects a revoked
or changed session, then repeats the IAMS RBAC and delegation checks. While
holding the current epoch
and revision locks, the test orderer returns a signed reservation bound to a
fresh, one-use challenge from the signer. A previous reservation cannot be
used to obtain another signature. The confined record signer verifies that
reservation, independently repeats the checks against its pinned snapshot
and signs only the derived record. Its verification key is
public. A separate signed completion receipt binds the resulting card and is
committed with the conditional update. Replaying that receipt as a reservation
fails. An expired reservation that was never dispatched can be cancelled
without deleting its identifier. An uncertain external result blocks reuse.

The same transaction creates a notice for the target’s tenant-local security
inbox. The proposal covers that inbox, purpose and message digest. Before
delivery, the worker rechecks current membership, evidence, votes, expiry,
the resulting account and the signed receipt. In this test the receiver is
another disposable table with its own transaction. It remembers the ID and
exact message across a lost acknowledgment. A committed request can still
be pending delivery. Other receivers must provide their own deduplication.
No production mail or other outbound path is connected.

The experimental session projection supports immediate local holds. Write
and sync a fingerprint in an exclusively locked file. Retain the new journal
head separately. The affected instance refuses that session while disconnected.
An unreadable or rolled-back journal blocks startup, and write failure blocks
all grants. After reconnect, a separate operator-authorized statement signed by
three keepers can change exactly one session from active to revoked. A signed
commit receipt ends pending reconciliation, leaving the local refusal intact.
Held sessions stay in the journal for ever. After a crash, it can be
[repaired](#shorten-or-repair-a-journal). This only revokes
the test projection. It cannot invalidate a previously issued JWT elsewhere.

The replacement test takes the exclusive lock on the same pointer after
collecting the operator and both keeper approvals. It rejects pending work
and records only one of two competing transitions. An independently signed
retirement creates a terminal, disabled epoch. Legacy access stays closed.
The fixture has no production migration, crash-safe signer restoration,
reconciliation for uncertain outcomes or independently operated checkpoint
service. The test harness controls the disposable ordering host.

Before enabling, enforce a single authority for the current epoch and deny
old binaries and direct database writers. Require the external signer to check
the complete certificate at use, including ordinary JWT issuance. Confirm
enforcement with an independently verified three-signature receipt, an observed
conditional commit, and a rejected two-vote probe with no signed output or
queued delivery. Never infer readiness from the process count or a local file.
Activation, disabling, policy changes and key rotation need recorded operator
approval plus quorum. There is no implemented production transition command.

### Recovery rules for the intended deployment

- For replacement, drain proposals and verify one statement binding both sets,
  the next consecutive epoch, cluster and unchanged policy, orderer and executor. Require
  the recorded operator threshold plus three old and three new signatures.
  Commit the new epoch atomically and fence previous signers, writers and stale
  proposals before resuming. The certificate checker alone cannot do this.
- On unexplained clock movement or a stale snapshot, isolate the node. Restore
  the journal, audit chain, receipts, outstanding holds and outbox together.
  Compare with an independent current checkpoint. Rejoin only after verifying
  membership and revocation state. Never restore a retired key to regain votes.
- With three lost, stop protected effects. Continue local denial and preserve
  pending holds. Recover the original quorum under verified custody or perform
  a separately authorized offline rebuild using a new cluster and new trust
  roots. Retire the old issuer credentials, writers, sessions and signing trust.
  No emergency threshold change is safe.
- Two unavailable voters leave a possible majority. Service may still depend
  on K1, the issuer, network, provisioning, PostgreSQL, time and external signing.
  Failover and malicious-host resistance have not been established.

### Design references

[OWASP input validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
and [Envoy external authorization](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_authz_filter)
inform the fail-stop filter. [OWASP transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)
and [RFC 9449 §11.7](https://www.rfc-editor.org/rfc/rfc9449#section-11.7)
inform exact action binding. Compare [Fabric endorsement](https://hyperledger-fabric.readthedocs.io/en/latest/txflow.html)
and [ordering](https://hyperledger-fabric.readthedocs.io/en/latest/orderer/ordering_service.html).
See [PostgreSQL serialization retries](https://www.postgresql.org/docs/16/mvcc-serialization-failure-handling.html)
and [transactional outbox](https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/transactional-outbox.html).
CloudHSM quorum controls are a design reference only. No provider or key-use
operation is certified for IAMS here.

## Local timing sample

The [PostgreSQL 16 comparison](QUORUM-TIMINGS.md) includes 2,400
operations across eight conditions with scanner-only, five, four, three,
slow and recovering voters. The separate file-store control follows.

It was measured when the scanner still let one request through at a time.

Revision `60af8c1ab71e8b691812f881395466c3c21e877a`, Rust 1.101.0 test
profile with debug symbols disabled, x86-64 Linux 6.18.64, 4 CPU cores and
16 GiB available. Run alone with the file store, loopback HTTP and disposable
accounts. Each mode ran 24 sequential cycles. Each cycle performed PKCE sign-in,
one refresh, one administrator grant and an untimed removal. The scanner was
measured second. The test uses fast synthetic password hashes. Rates are counts
divided by time in the named operation. No timeout was observed.

| Mode | Operation | Operations/s | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|
| Existing | Sign-in | 3.72 | 204.8 | 520.6 | 777.5 |
| Screened | Sign-in | 4.86 | 189.3 | 290.2 | 325.2 |
| Existing | Refresh | 14.89 | 54.1 | 131.8 | 219.6 |
| Screened | Refresh | 18.24 | 52.5 | 71.0 | 80.4 |
| Existing | Role grant | 4.64 | 195.6 | 334.4 | 396.9 |
| Screened | Role grant | 4.90 | 195.2 | 268.5 | 361.0 |

Summed CPU time for all service processes over the cycles was 17.89 s and
15.25 s respectively. Highest sampled summed resident memory was 133,236 and
161,140 KiB, including shared pages. This small sample cannot establish a
speedup. p99 is the largest observed latency. The single client does not
measure saturation, concurrent queue depth or tail behavior under load.
Production quorum throughput and failover are unmeasured.

```sh
CARGO_PROFILE_TEST_DEBUG=0 cargo test --locked -p iams-server --test isolation \
  measure_scanned_errands -- --ignored --test-threads=1 --nocapture
```
