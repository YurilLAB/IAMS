# ADR 1 · Per-action keeper approval

Experimental, activation blocked. Baseline b5279d9. The existing operator-approved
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
