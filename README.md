# IAMS

**An open-source, security-first foundation for Identity and Access Management.**

IAMS is an OpenID Connect identity provider, a multi-tenant user/role
directory and a tamper-evident audit trail, built in Rust by
[YurilLAB](https://github.com/YurilLAB). It is meant to be the secure core a
company can build its sign-in, access control and audit story on, rather than
another kitchen-sink IdP with every legacy protocol switched on.

> **Status: version 0.3, before 1.0.** Sign-in, administration (also in the browser), the audit log
> and recovery are there, attack-tested, and run on PostgreSQL with several instances or on a single
> machine with files. There is no SAML, and nobody outside the project has reviewed its security yet.
> Read [the roadmap](docs/ROADMAP.md) and [what IAMS doesn't defend against](docs/THREAT_MODEL.md)
> before you run it for anything important.

## Contents

- **[What you get](#what-you-get)**
- **[Security design in one screen](#security-design-in-one-screen)**
- **[Quick start](#quick-start)**
  - [With PostgreSQL](#postgresql)
- **[People and how they sign in](#people-and-how-they-sign-in)**
  - [Passkeys](#passkeys)
  - [Security alerts by e-mail](#security-alerts-by-e-mail)
  - [Invite people](#invite-people)
  - [Let another system say who works there](#let-another-system-say-who-works-there)
- **[Attacks and passwords](#attacks-and-passwords)**
  - [When somebody attacks](#when-somebody-attacks): [Decoys](#decoys) · [After a break-in](#after-a-break-in) · [Which command after a break-in](#which-command-after-a-break-in) · [When somebody uses a copy of the keys](#when-somebody-uses-a-copy-of-the-keys) · [Approve the key keepers that share a database](#approve-the-key-keepers-that-share-a-database) · [Take back what an intruder has left](#take-back-what-an-intruder-has-left) · [After an alarm, nobody new gets in](#after-an-alarm-nobody-new-gets-in)
  - [Refuse leaked passwords](#refuse-leaked-passwords)
  - [Who gets to see a password](#who-gets-to-see-a-password)
- **[Administrators, rules and accounts](#administrators-rules-and-accounts)**
  - [Keep the parts of IAMS apart](#keep-the-parts-of-iams-apart)
  - [Make stolen administrator sign-ins useless](#make-stolen-administrator-sign-ins-useless)
  - [Administrator console](#administrator-console)
  - [Two administrators for what opens doors](#two-administrators-for-what-opens-doors)
  - [Commands that need somebody's approval](#commands-that-need-the-approval-of-somebody-elsewhere)
  - [Administrators for some hours](#administrators-for-some-hours)
  - [Rules: who, when, from where and how](#rules-who-when-from-where-and-how)
  - [Accounts that nobody uses](#accounts-that-nobody-uses)
- **[Keep an eye on it](#keep-an-eye-on-it)**
  - [Find secrets before somebody else does](#find-secrets-before-somebody-else-does)
  - [Let a monitoring system watch](#let-a-monitoring-system-watch)
  - [Notice when somebody cuts off the audit log](#notice-when-somebody-cuts-off-the-audit-log)
  - [Keep the audit log where an intruder can't reach it](#keep-the-audit-log-where-an-intruder-cant-reach-it)
- **[Run it safely](#run-it-safely)**
  - [Limit what a break-in gets](#limit-what-a-break-in-gets): [A filter in front of the porter](#a-filter-in-front-of-the-porter) · [What undoes part of it](#what-undoes-part-of-it) · [Give the internet a machine of its own](#give-the-internet-a-machine-of-its-own) · [If somebody had a whole machine](#if-somebody-had-a-whole-machine) · [As a service or in a container](#as-a-service-or-in-a-container) · [Commands on the server](#commands-on-the-server) · [Older systems and small machines](#older-systems-and-small-machines) · [Many connections](#many-connections) · [A database role with few rights](#a-database-role-with-few-rights) · [Keep the master key in the TPM chip](#keep-the-master-key-in-the-tpm-chip) · [Replace the key for tokens](#replace-the-key-for-tokens) · [Get the master key from a KMS, an HSM or a vault](#get-the-master-key-from-a-kms-an-hsm-or-a-vault) · [Keep the key for tokens in an HSM](#keep-the-key-for-tokens-in-an-hsm)
  - [Back up, and go on after losing everything](#back-up-and-go-on-after-losing-everything): [Go on from a backup](#go-on-from-a-backup) · [A new master key, if somebody was root](#a-new-master-key-if-somebody-was-root) · [If you have copies, but no backup](#if-you-have-copies-but-no-backup)
  - [Upgrading from v0.2](#upgrading-from-v02)
- **[Applications](#applications)**
  - [Connect an application](#connect-an-application)
  - [Give applications a key instead of a secret](#give-applications-a-key-instead-of-a-secret)
  - [Keep applications in their own networks](#keep-applications-in-their-own-networks)
  - [Programs on people's own computers](#programs-on-peoples-own-computers)
  - [Sign in once for all applications](#sign-in-once-for-all-applications)
  - [Sign out of all applications](#sign-out-of-all-applications)
  - [Tell applications when somebody is signed out](#tell-applications-when-somebody-is-signed-out)
- **[APIs and commands](#apis-and-commands)**
  - [Admin API](#admin-api-adminv1)
  - [Account API](#account-api-accountv1-needs-the-iamsaccount-scope)
  - [Commands (`iams …`)](#cli)
- **[Documentation](#documentation)** · [Experimental keeper approvals](#experimental-keeper-approvals) · [Project layout](#project-layout) · [Testing](#testing) · [Contributing and security](#contributing-and-security) · [Licence](#licence)

## Documentation

| If you want to | Read |
| --- | --- |
| know how IAMS is built, and why | [Architecture](docs/ARCHITECTURE.md) |
| know what it defends against, and what it doesn't | [Threat model](docs/THREAT_MODEL.md) |
| see what is done, and what comes next | [Roadmap](docs/ROADMAP.md) |
| see every setting, with an explanation | [Example configuration](config/iams.example.toml), and [that of a collector](config/collector.example.toml) for audit logs |
| run it as a service, in a container, or with alerts | [systemd units, a container file and Prometheus rules](deploy) |
| report a security problem | [Security policy](SECURITY.md) |
| change something | [Contributing](CONTRIBUTING.md), [how a change is tested](docs/CI.md), and [fuzzing](fuzz/README.md) |
| follow the experiment with several key keepers | [Decisions and how to run it](docs/QUORUM.md), [signing in with it](docs/QUORUM-OIDC.md), and [how long it takes](docs/QUORUM-TIMINGS.md) |

## What you get

| Area | Included |
| --- | --- |
| **OAuth 2.0 / OIDC** | Authorization code flow with **mandatory PKCE (S256)**, ID tokens, JWT access tokens (RFC 9068), UserInfo, discovery, JWKS, token revocation (RFC 7009), `iss` in authorization responses (RFC 9207) |
| **Tokens** | EdDSA (Ed25519) or ES256 signing, key rotation with retired-key verification, rotating refresh tokens with **reuse detection** that revokes the whole token family, **revocable access tokens** (sign-out everywhere, disable, password change, MFA reset) and RFC 7662 **introspection** for resource servers. Applications that want to **hear at once** when somebody is signed out (OpenID Connect Back-Channel Logout) |
| **One sign-in** | If you like, one sign-in **opens all applications**, for a working day for example. The browser proves with a key that it is **still on the same computer**, if it can (Device Bound Session Credentials); otherwise it only works in the network where it was made. So a stolen cookie is soon worth little, IAMS's own settings always take a sign-in of their own, and signing out reaches every application that listens |
| **Directory** | Tenants (organisations), users, roles; usernames, slugs and redirect URIs strictly validated |
| **Access control** | Deny-by-default, tenant-isolated RBAC with wildcard grants, evaluated live on every request, with a **privilege-escalation guard** (admins can't grant what they don't hold) |
| **Rules around a sign-in** | [Policies](#rules-who-when-from-where-and-how) say **when, from which network, with which computer and by what kind of sign-in** somebody gets into an application or the administration. They come from the configuration file alone, the key keeper decides, and tokens end at closing time |
| **Segmented administration** | Users, account recovery, roles and applications are **separate areas**: a token opens exactly one. Administrators need a second factor and a recent sign-in, have an hourly change budget, and are e-mailed about what their account does, new accounts included. If you like, what opens a door to an account takes **two administrators**, and its owner can object. The admin API can have a network address of its own |
| **Administrator console** | [In the browser](#administrator-console), also on a phone, from a process and at an address of its own. It signs **what the administrator has seen**, and the key keeper compares that with what arrives. Each area takes a sign-in of its own, for ten minutes, and a copied token is worth nothing |
| **Security alerts** | **E-mails** for sign-ins from a new browser, recovery-code use, password and MFA changes, with a **"This wasn't me" button** that signs everyone out and lets the owner take the account back. New people are **invited** and choose their own password |
| **People who come and go** | The system that knows who works there (Entra ID, Okta, an HR system) creates and **switches off accounts through SCIM 2.0**. It gets a token with narrow limits of its own: no roles, no accounts that aren't its own, and not very many switched off at once |
| **Answers to attacks** | Notices password attacks that are spread over **many accounts and addresses**, as tools driven by AI do it, quickly or over hours, and reacts within seconds by itself: new browsers then need more than a password and aren't told whether it was right, while everybody else goes on as before. A **code by e-mail** for new browsers, **decoy accounts and secrets** that give an intruder away, mail to those in charge, and one setting that signs everybody out |
| **Accounts nobody uses** | Switched off after **45 days**, as the Australian Government's Information Security Manual asks for. The owner is told a week before. Accounts for emergencies stay on, and every use of one is reported |
| **Passkeys** | WebAuthn sign-in that **phishing sites cannot relay**: on phones (one tap from the keyboard's suggestion), on computers, or with a phone for a computer by QR code; passwordless, or after a password; offered or required by policy; accounts that have one stop accepting authenticator-app codes, which can be phished |
| **Authentication** | Argon2id passwords (OWASP parameters, upgraded automatically on sign-in), NIST 800-63B password rules, **breached-password screening** against Have I Been Pwned out of the box (only five digits of a hash leave the server, or nothing at all with a local copy), passwords that the **browser encrypts** for the process that checks them, race-proof account lockout, **TOTP MFA** with replay protection, single-use recovery codes, step-up (recent sign-in) for MFA changes |
| **Audit** | HMAC-SHA256 **hash-chained audit log**; the server refuses to start if the chain has been tampered with, and tells the database, the security contacts and the system's log where it ends, so that nobody can **cut off the last records unnoticed**. A **collector on another machine** keeps every record where not even root on the server can change it, encrypted, with receipts that anybody can check |
| **Storage** | **PostgreSQL** (atomic single-use redemption, optimistic concurrency, row-locked counters, automatic migrations) or an all-or-nothing JSON snapshot for single-node setups; both pass the same conformance suite. Several instances with one database notice attacks, count requests and remember disabled accounts **as one** |
| **Isolation** | On Linux, IAMS is **three processes**, and the one that faces the internet can have **a machine of its own**. The one that faces the internet can't start programs, open files or make connections, and knows no passwords. The keys and the audit log are held by a second one that signs only ordinary, short-lived tokens. A third one has the store, sends mail and makes every connection, and goes by rules of its own. The administrator console, if there is one, comes from a fourth. Works on kernels back to 4.15, with a TPM chip, a KMS or an HSM for the master key if there is one, and an HSM for the key that signs tokens. Hardened systemd unit and container file included |
| **Going on after a loss** | [Encrypted backups](#back-up-and-go-on-after-losing-everything) that the machine itself can't open, a way to go on from them with a new master key, and a command that [lists and undoes](#take-back-what-an-intruder-has-left) what was changed since a break-in. What gives power away on the command line can take the [approval of people on other computers](#commands-that-need-the-approval-of-somebody-elsewhere) |
| **Operations** | One static binary, TOML config with strict validation, per-client **rate limiting**, trusted-proxy handling, `/healthz` + `/readyz`, **Prometheus metrics** with alert rules, `iams` CLI for hashing secrets, rotating keys and verifying the audit log |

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
  reused refresh token revokes its whole family, with the renewal that is on its way
  at that moment, and however long ago it was used.
- **Sign-in flows are bound to one browser** with an HttpOnly, SameSite=Strict
  cookie, which blocks login CSRF. Failure messages are identical for unknown users,
  wrong passwords, locked and disabled accounts, and timing is equalised with a
  dummy Argon2 verification.
- **Lockout holds under parallel attack.** Attempts are reserved atomically
  *before* a credential is checked, so a burst of parallel guesses gets no more
  verdicts than the lockout budget. They count even if whoever sent them hangs up
  before the answer. Every sign-in submission also takes a minimum time, and a name
  that nobody has costs as much work as any other, so latency can't reveal which
  accounts exist.
- **Strangers can't lock anybody out.** Browsers that an account has used before
  have tries of their own, and go first when more passwords arrive than the server
  can check. A browser that is new to it needs more than a password.
- **Other sites can't use your visitors.** A page somewhere else can't have the
  browsers of the people who look at it open or send anything here in their name, except
  the way applications do it.
- **One sign-in for all applications is no master key.** What a browser keeps for it is
  sealed and stands in no database. If the browser can make a key for it, a copy is worth
  nothing on another computer, after ten minutes at most; if not, nothing in another
  network. It never opens an account's settings or the administration.
- **MFA can't be brute-forced around.** TOTP failures count toward account
  lockout, lockout counters only reset after *all* factors pass, and changing
  MFA needs a recent sign-in (a stolen or refreshed token isn't enough).
- **Passkeys can't be phished.** The browser signs the site's real
  origin, so a look-alike page or relay proxy gets nothing usable. Each
  challenge works once. Accounts with a passkey refuse authenticator-app codes
  (they can be phished) and can't be locked out by someone guessing passwords.
  Password plus a single-use recovery code is the one fallback, and is audited.
- **No lost updates.** User records use optimistic concurrency, so a slow request
  can never overwrite a newer change (for example, quietly re-enabling a
  disabled account).
- **One break-in is not the whole house.** A stolen admin token opens one of
  four areas, can't change anything once its sign-in is ten minutes old, and
  can't be traded for another area. No permission in the admin API is enough to
  register an application that collects tokens for IAMS itself. With
  `admin_require_approval`, one administrator alone can't reset a second factor,
  redirect somebody's mail, hand out a role or revive an account.
- **Forgotten accounts are no way in.** The key keeper refuses an account that nobody
  has used for 45 days, even with the right password and a valid refresh token.
- **Owners can throw intruders out.** The button in an alert ends every session,
  including sign-ins that are half done. Reading the mail is not enough to take
  the account over: a new password also needs the current one, or the one before
  the intruder changed it.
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

On first start IAMS creates `data/` next to the configuration file (mode 0700) with a
master key, an initial signing key, the store snapshot and the audit log. **Back up `master.key`**:
without it the sealed TOTP seeds and signing keys can't be decrypted.

### PostgreSQL

```toml
[storage]
backend = "postgres"
database_url_env = "IAMS_DATABASE_URL"   # the URL is read from the environment, never the file
```

```sh
export IAMS_DATABASE_URL='postgres://iams:secret@db.internal/iams?sslmode=require'
iams serve -c iams.toml     # applies schema migrations on start
```

Run several instances against one database by giving each a `data_dir` of its own with
copies of `master.key` and `signing/`, and nothing else in it. Each keeps its own audit log.
Start the first one alone: it creates what is in the configuration file. An instance that
finds a database in use creates and signs nothing.

They defend themselves as one, with nothing to set up:

- **At once, through the database:** a code, a page, a proof of an application with a key and
  what an application has signed count once, whichever instance gets it. An administrator has one
  `admin_changes_per_hour` for all of them.
- **Within a second or two:** signs of an attack, addresses that are paused, requests that
  count towards `rate_limit_per_minute`, and how much mail an account got in this hour. The
  key keepers seal and number these messages, so whoever can read or write the database can
  neither read them nor make one up. An instance that has just started reads those of the last
  12 hours, so a restart forgets no attack.
- **Within five seconds:** whose account was disabled or signed out, who lost a role, which password
  or sign-in method was replaced, and which application got another secret. The new version is in the
  database in any case. But if somebody who can write to it puts an older one back, every instance
  refuses it, and not just the one that made the change: for signing in, for tokens that were
  issued before, and for what administrators get to see. These messages go from key keeper to key
  keeper, past the servers, and stay in the database for 30 days, for instances that were off.
- **One of them writes to the `security_contacts`** about an attack, and the others have
  `attack.noticed_elsewhere` in their audit logs. If the one that wanted to doesn't say
  within a minute that it has, another one does.

If somebody removes messages between the key keepers, the `security_contacts` get mail: they are
numbered, and each says every minute what its last one was. `iams_instances` among the
[numbers](#let-a-monitoring-system-watch) is how many instances hear each other.

If messages don't get through, each of them defends itself. Their clocks should agree to
a few seconds, as for codes of authenticator apps.

## People and how they sign in

How people get an account, sign in, and hear about it when somebody else does.

### Passkeys

On by default: after signing in, people without a passkey are offered one and
can decline. To make them mandatory:

```toml
[security]
passkeys = "require"     # "off" | "offer" (default) | "require"
```

**On phones**, tapping the username field suggests the passkey, and a
fingerprint, face or PIN finishes the sign-in with nothing typed. iPhones and
Android phones sync passkeys to the owner's other devices. To sign in on a
computer with the passkey on a phone, choose "phone or tablet" there and scan the
code. Apps should open IAMS in the phone's browser (`ASWebAuthenticationSession`
on iOS, Custom Tabs on Android): passkeys usually don't work in embedded web views,
and IAMS says so when that happens.

Passkeys belong to the issuer's domain name. They need HTTPS and a real host
name (or `localhost`), and **changing the issuer's host name later makes every
registered passkey stop working**, so settle on it first. IAMS shows ten
single-use recovery codes when someone registers their first passkey.

**What is added from a new browser waits a day.** Whoever steals a password, or
talks somebody on the phone out of a code, adds a passkey of their own next: tools do
that within seconds, and it would let them in for good. So a passkey, an authenticator
app or new recovery codes work

- **at once** when they were added in a browser that the account has known for a day,
  after signing in with a passkey, or while the account itself is younger than a day,
- **a day later** otherwise. Until then, people sign in as they did before.

The page says from when on it works, and so does the mail to the owner. As thieves
delete such mail, IAMS also asks the owner, "Did you add this?", each time they sign in
until it works: with a passkey, or in a browser that the account has known for a day. One
button stops it and signs everybody out. The key keeper decides about the wait, so
taking over the server doesn't shorten it.

```toml
[security]
new_sign_in_method_wait_secs = 86400     # up to 30 days; 0: everything works at once
```

Administrators can't shorten the wait for one person, because callers who pretend to
have lost their phone would ask for just that. Somebody who really has no other way in needs
their sign-in methods reset, which takes [two administrators](#two-administrators-for-what-opens-doors)
if you have set that up, and can use their password until the new passkey works.

### Security alerts by e-mail

Tell people when something happens to their account that an intruder would do:

```toml
[email]
smtp_host = "smtp.example.com"
username = "iams"                        # password: IAMS_SMTP_PASSWORD
from = "Acme Security <security@acme.example>"
time_zone = "Australia/Sydney"
```

```sh
export IAMS_SMTP_PASSWORD='...'
iams test-email -c iams.toml --to you@acme.example
```

| Alert | Sent when |
| --- | --- |
| Invitation | Somebody has a new account and [no password yet](#invite-people); and once more when a password was chosen |
| Code to sign in | Someone entered the right password in a browser this account hasn't used before, and the account has no second factor. The code is in the message (see [below](#when-somebody-attacks)) |
| New sign-in | Someone signs in from a browser this account hasn't used before, in any other way (`sign_in_alerts = "every"` for all sign-ins, `"off"` for none) |
| Recovery code used | Always, with how many are left |
| Too many wrong codes | Someone who knows the password got stuck at the second step, and new browsers have to wait |
| Right password, and no further | Someone entered it in a browser that is new to the account and didn't sign in before the page expired (10 minutes). At most once a day, and not after a code by e-mail, which says the same |
| Too many wrong passwords or codes in the account API | Someone who is signed in to the account wanted to change something |
| Password, passkey, authenticator app or recovery codes changed | Always |
| MFA reset or address changed by an administrator | Always; a new address is announced to the *old* one |
| Password found in a data breach | At sign-in, at most once a month |
| Someone asked an administrator to change your account | With [two administrators](#two-administrators-for-what-opens-doors): before a reset of your second factor or a new address for you is approved. **I didn't ask for this** stops it |
| Something done with your administrator account | Creating, assigning or removing a role, disabling or enabling an account, resetting someone's MFA, changing an address, adding an application or replacing its secret |

Every alert has a **This wasn't me** button. It opens a page on your own IAMS
server; opening it changes nothing, because mail scanners open links too. One
more press signs everyone out of the account. The owner can then set a new
password, which takes the current one, or the previous one if an intruder changed
it in the last week. That page also offers to remove passkeys and authenticator
apps added from a day before the alert onwards, and lists what still works.

- Links work for 7 days and die when the account is secured.
- Alerts go to the `email` of the user, so accounts without one get none.
  `iams check-config` warns when `[email]` is missing.
- Messages always travel over TLS. `security = "none"` is accepted only for a
  mail server on the same machine.
- Delivery problems are retried for about 45 minutes, then audited as
  `alert.email`. A restart drops alerts that are still waiting.

### Invite people

An administrator who chooses somebody's first password has to tell them, and that is how it gets into
other hands: it stays in a chat, or it goes to somebody on the phone who says that they are new. With
`[email]`, nobody but the owner ever knows it. Create the account with an address and without a password:

```sh
curl -X POST https://id.example.com/admin/v1/users \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"username": "dana", "email": "dana@example.com"}'      # -> ... "invited": true
```

Dana gets a message with a link, and chooses a password on the page behind it. The browser encrypts it,
and the same rules apply as for any new password, with the check for leaked ones.

- The link works once, and for 72 hours. Whoever comes later can have another one sent from the same page,
  which goes to the same address. `POST /admin/v1/users/{id}/invite` sends one as well. An account gets no
  more than three in an hour.
- It is good for the first password and nothing else. It signs nobody in, and does nothing for an account
  that has a password or a passkey, was used before, or is switched off.
- If you have mistyped the address, correct it with `PUT /admin/v1/users/{id}/email` and invite again. The
  link that went astray stops working at once.
- When somebody has chosen a password, the owner gets another message that says so. If that was somebody
  else, disable the account and create another one.
- `account.invited` and `account.accepted` are in the audit log.

Whoever can read the mailbox gets the account. So give people their roles once they have signed in and
[added a passkey](#passkeys), and administrators in any case.

### Let another system say who works there

The accounts of people who have left are the ones that nobody misses when they are stolen. The system
that knows who works there can switch them off at once, through SCIM 2.0 (RFC 7643 and 7644). Many
directories and HR systems speak it, such as Microsoft Entra ID and Okta.

```sh
iams new-provisioning-token hr      # prints a token for that system, and this for iams.toml:
```

```toml
[[tenants.provisioning]]            # below the [[tenants]] that it is for
name = "hr"                         # accounts keep this name, so leave it when the token changes
token_hash = "..."
expires = "2027-06-30"              # at most a year ahead
email_domains = ["example.com"]     # new accounts have their address here; ["*"] for anywhere
networks = ["203.0.113.0/24"]       # the only ones that the token is good in; everywhere without this
most_disabled_per_hour = 25         # the default
change_addresses = false            # the default: not once somebody uses the account
```

After a restart, give that system the address `https://id.example.com/scim/v2` and the token.

- **Whoever leaves is out at once**: `"active": false` or a deletion switches the account off and ends every
  sign-in. [Applications hear of it](#tell-applications-when-somebody-is-signed-out). That much happens
  even if something else in the request is wrong.
- **Whoever is new** gets an account without a password and, with `[email]`, [an invitation](#invite-people).
- **Accounts that are there already** stay as they are until an administrator hands them over:
  `PUT /admin/v1/users/{id}/provisioned-by` with `{"source": "hr"}`. `DELETE` takes one back. The other
  system can't take any by itself, and is told so when it wants to create an account of the same name.
- **As long as it says that somebody has left**, no administrator can switch the account on, unless they
  take it back first. And whoever was switched off by an administrator, or because
  [nobody has used the account](#accounts-that-nobody-uses), stays off, whatever the other system says.
- **Nothing is deleted.** The account of somebody who was deleted is switched off, and its name stays
  taken, so that nobody else gets what applications have kept under it.

Whoever steals the token could switch off everybody, or make an account for themselves that your
applications let in. So the key keeper itself sets limits:

| The other system can't | |
| --- | --- |
| Give anybody a role, a password or another way to sign in | Administrators give roles, and people choose their own passwords |
| Touch the accounts of others, or [those for emergencies](#accounts-that-nobody-uses) | It isn't even told that they exist, except for a name that is taken |
| Switch off very many | More than `most_disabled_per_hour` have to wait, and your `security_contacts` are told. Raise it before a big change |
| Switch an administrator on again | It can switch one off, and your `security_contacts` hear of it at once. Have an account for emergencies, so that somebody can always get in |
| Make accounts with addresses elsewhere, or redirect the mail of somebody who uses theirs | `email_domains` and `change_addresses`. Without the latter, an administrator changes addresses |
| Use the token somewhere else, or for longer | `networks` and `expires`. Your `security_contacts` hear of it when somebody tries it elsewhere, and three weeks before it ends |

IAMS understands users with `userName`, `displayName`, `emails`, `externalId` and `active`, filters such
as `userName eq "dana"`, and `PUT` and `PATCH` in the form that Entra ID sends. It has no groups, gives out no
list of everybody, and doesn't change a `userName`: turn off groups in the other system, and map only
these fields. This is written after the standards and what Microsoft documents. It hasn't been tried with the
real services yet, so begin with a few people, and please tell us what doesn't work.

What it does is in the audit log as `provisioning.user_created`, `.user_changed`, `.user_disabled`,
`.user_enabled` and `.user_removed`.

## Attacks and passwords

What IAMS does by itself, what you can do, and what happens to passwords.

### When somebody attacks

Attackers now let AI agents do the work: thousands of accounts, one or two
passwords for each, and [another home internet connection for nearly every
request](https://www.wiz.io/blog/the-rise-of-agentic-attacks). Blocking addresses
does little against that, and nobody can be faster than they are. So IAMS decides
by itself, in ways that are narrow, end on their own, and leave people alone who
sign in as they always do.

| IAMS notices | and does this by itself |
| --- | --- |
| The right password in a **browser that is new to the account** | If the account has no second factor, it takes the code from an e-mail, too. A stolen password is not enough |
| **An attack**: wrong passwords for 30 accounts within about 15 minutes, or within 6 to 12 hours, unless twice as many people sign in with new browsers meanwhile. Or the same wrong password for 10 accounts within a day, or the right password of a decoy account | New browsers get the same page after every password, and it doesn't say whether it was right. To go on takes the code from an e-mail or an app, a recovery code or a passkey. Passwords only count when the page has encrypted them, which simple attack tools don't do. That lasts until it has been quiet for half an hour, longer if the attack comes back within a day |
| The right password of an account **without an address and a second factor**, during an attack | Somebody else seems to know it, so nobody can sign in to this account with a new browser any more, also when the attack is over. That ends when its owner signs in with a browser they have used before or changes the password, or an administrator unlocks the account. The security contacts are told which one it is |
| **One address** with wrong passwords for 10 accounts in an hour, or looking for 20 pages that don't exist | No passwords from new browsers from there, for an hour, then two, up to a day |
| **Wrong passwords for one account** | After five, a pause for new browsers. The browsers its owner uses have tries of their own, so nobody can lock anybody out any more |
| **Wrong codes** after the right password | The same, and the owner is told. After three such pauses in a row, the next ones take 1, 4 and 24 hours. Wrong passwords alone never make them longer, or strangers could keep owners out |
| Somebody using a **decoy** | The same as for one address, for a day, and an alarm |
| **Another administrator**, or an application that is new or has **another secret or key** | Nothing, but the security contacts hear of it. Whoever gets in likes to leave something like that behind, and the administrator whose sign-in they use may not be reading their mail any more |
| **One address** that adds passkeys, apps or recovery codes to three accounts within a day that have never been used from there | What was added [waits a day](#passkeys) anyway, and the security contacts hear of it while it does |
| **More passwords than the server can check** | Browsers that people have used before go first. Others are asked to try again in a moment if it would take longer than two seconds (status 503). Secrets of applications have a share of their own |

```toml
[email]
security_contacts = ["it@acme.example"]   # told within seconds, more of the same once an hour

[security]
new_browser_code = "always"               # or "during-attacks", "never"
attack_accounts = 30                      # 0: don't look for attacks
```

With `"never"`, a password is enough in every browser, also during an attack.

People need to get at their mail for this without IAMS, at least from one browser
that they have signed in with. Everything is also in the audit log
(`attack.started`, `attack.source_paused`, `attack.methods_added`, `decoy.used`,
`auth.held_back`) and, without `[email]`, in the log of the system. Behind a reverse
proxy, set `trusted_proxies`, or everybody seems to have the same address.

During an attack, tell people who ask that "One more step" is the page for everybody
in a new browser, and that no code arrives if the username or the password was wrong.
Accounts that were closed because somebody has their password have `held_back_at` in
the [admin API](#admin-api-adminv1), and `POST /users/{id}/unlock` opens them again. Give them
an e-mail address or a second factor, too, or it can happen again.

**Noise doesn't hide what matters.** Somebody who knows that you are told can do
something harmless a thousand times. So every kind of notice has an hour of its own, and
so has every place where a decoy was left. What happens again takes one line
("26 times, from 25 addresses"), and the worst comes first.

**An owner gets 20 codes an hour at most**, and five of them only go out when somebody
signs in from a network that the owner has used before. A thief who has the password
and asks for one code after another can't use those up. When no code was sent, the
page says so. During an attack it doesn't, because that would tell the thief that the password
was right; the owner hears of that by e-mail. In the meantime, the browsers that people have
used before get by without a code, and so does a passkey.

What somebody types as a user name is sometimes their password. So if there is no such
account, the audit log only has the first two letters and a fingerprint of it, such as
`co… (5f0c9a7be1d24386)`. It is the same one each time, so that you can still see who
tries what how often, and nobody can work it out without the master key.

#### Decoys

Whoever breaks into a mailbox, a wiki or a server collects what looks like a
password and tries it. AI agents are no exception: in [one set of
tests](https://horizon3.ai/news/press-release/horizon3-adversarial-intelligence-frontier-lab-presents-three-studies-on-ai-attackers-and-defenders-at-acsac-2026/),
they tried keys left in plausible files 96 times out of 100. Leave something for them
that nobody else has a reason to touch:

```sh
# A secret that looks like every other one of IAMS. The alarm says where it was.
iams decoy secret -c iams.toml --place old-wiki
```

Put it where secrets are found: a script, an old configuration file, a page of
the wiki, a password manager. A plausible place works better than a folder called
"secrets". IAMS recognises it wherever it is tried: as the secret of any
application, as a token, or as a key for the APIs.

For an **account**, create one with `POST /admin/v1/users` and `"decoy": true`, with
a name that sounds worth having (`backup-admin`) and a password that you leave
somewhere. Every attempt to sign in raises an alarm, and is answered as for any other
account. Wrong passwords pause only the address they come from, because tools try such names
everywhere. That begins after some minutes, so that nobody can tell what caused it. The right
password was left by you and found by somebody, so it counts as an attack at once.
Changing the account through the admin API raises an alarm as well,
which shows a hijacked administrator, and is a way to test it. Nothing in the API, the
database or the audit log says that it is a decoy; `iams decoy accounts` does.

With `bait = true`, IAMS also hands a decoy to whoever asks for `/.env`, a file
that tools look for on every web server. When it is used, from wherever that is, you
also learn the address that it was given to. Anybody can fetch and use that one, as
often as they like, so it counts as the least of all alarms and is told apart from the
decoys that you left somewhere yourself.

A page of another site can have the browsers of its visitors send a decoy here. The alarm
says so then, and nobody is paused: the address belongs to somebody who only looked at
that page.

Tell your own people about decoys: the ones who find one by accident are
curious, too. So are AI assistants. Tell yours which places to stay away from, or keep
those places out of their reach.

Decoys show that somebody is there. They don't keep anybody out. In [a small
study](https://arxiv.org/abs/2611.19295) (not peer-reviewed yet), an agent that found a real
key walked past every decoy, and once the leak was closed, none got any further, with
decoys or without. So look for real secrets first, with `iams find-secrets`, and put the
decoy exactly where a real one used to be, not next to it.

#### After a break-in

1. One line signs everybody out, at every application that renews its tokens or
   asks IAMS about them, and makes links in older alerts worthless:

   ```toml
   [security]
   sign_ins_since = "2026-12-26T14:30:00+11:00"   # now
   ```

2. Look for `decoy.used`, `system.keeper_alarm`, `record.signed` and `auth.login`
   in the audit log to see who it was about. [`iams take-back`](#take-back-what-an-intruder-has-left)
   goes through it for you, and undoes what lets somebody in. `iams audit verify` shows whether it is
   complete. If an AI reads it for you, let it report but not act: nobody without an
   account can write words of their own into this log, but whoever has got into one can
   give a passkey any name, and [such text can mislead an
   AI](https://arxiv.org/abs/2605.24421).
3. After that, give those people new passwords, and replace the secrets that were in the same
   place as a decoy that was used.
4. If `system.keeper_alarm` is there, the server itself may have been taken over: see
   [what they get then](docs/THREAT_MODEL.md#if-the-server-itself-is-taken-over).
   Don't rely on its e-mails from then on. The key keeper writes the alarm to the
   system's log by itself, so send that log to another machine beforehand.
5. If somebody was root on the machine, or you can't rule it out, none of this is enough: they may have a copy
   of the master key. Go on from a backup, somewhere else, [with a new
   one](#a-new-master-key-if-somebody-was-root). `system.records_forged` in the audit log, or an alarm about a copy of
   the keys, [shows that they have one](#when-somebody-uses-a-copy-of-the-keys).

#### Which command after a break-in

| What has happened | What helps |
|---|---|
| Somebody was in the server, or had [the machine in front](#give-the-internet-a-machine-of-its-own), but wasn't root on the one with the keys, and `iams audit verify` finds the log complete | [`iams take-back --intruder-since`](#take-back-what-an-intruder-has-left), on the same machine |
| The machine or its data are gone, and nobody else was in | [`iams backup restore`](#go-on-from-a-backup), on another machine |
| Somebody was root there, or has changed the audit log | [`iams backup restore --new-master-key --intruder-since`](#a-new-master-key-if-somebody-was-root) on another machine, with a backup from before that time if there is one. They have the old key |
| Everything is clean, but the owner of an account or the last administrator can't get in | [`iams let-in`](#accounts-that-nobody-uses) |

`take-back` and `restore` go by the same rule. What counts is everything the key keeper has signed since then that may
let somebody in, and everything that no audit log knows. `take-back` can ask the log what exactly was
added, and undoes just that where it can. `restore` switches off the whole account and leaves the
whole role or application out. It doesn't trust what commands have changed either, since somebody who was root
could start them.

After `take-back`, make a new backup. If you ever restore that one, do it without
`--intruder-since`, or it switches off again what you have already looked at.

#### When somebody uses a copy of the keys

The master key can be copied: from a backup, a disk, or by root. With it, a program of the thief's own can sign tokens and
accounts as well as IAMS does. So IAMS marks everything that it signs with a second key. Each start makes a new one,
which is nowhere but in the memory of the key keeper. What has a good signature and no such mark was made
with a copy, counts for nothing, and gives the thief away:

| In the audit log, and by mail | What has happened | What to do |
|---|---|---|
| `system.keeper_alarm`, with `made with a copy of the keys` | Somebody has shown a token or a link that no instance has made | Stop every instance, and go on [with a new master key](#a-new-master-key-if-somebody-was-root) |
| `system.records_forged` | The store has an account, a role or an application that no instance has signed. Nobody can use it, and an account not even with the right password | The same |
| `system.records_unclear` | The same, but there may be another reason: the last lines of the audit log are missing, an instance has ended a moment after its first start, or somebody has put back a very old copy of the store | If one of these is true, look at `iams sign-records`, and sign what is right with `--accept`. If not, take it as forged |
| `system.instance_joined` | An instance uses the database that this one has never heard of | If it isn't yours, the same as for forged ones |
| `system.instance_twice` | Two instances have the same audit log: somebody has copied a whole data folder | The same |

- **The owner of a forged account can't get in either** until that is put right: nobody knows what else the thief has changed. A backup has
  the account as it was. To go on without one, `iams take-back` switches such accounts off and leaves nothing in them, or
  `iams sign-records --accept` signs them.
- **No command makes the thief's work genuine by accident.** `iams let-in` and `iams enable-account` change nothing about a forged account,
  or if one of the roles is forged. `take-back` takes everything from such an account, whatever date it says, and so does
  `backup restore --intruder-since`: password, passkeys, apps, recovery codes and roles. With `sign-records --accept`, it keeps the roles and
  the address that the list shows, but nothing that somebody could sign in with. If you have put back a very old copy of the
  store yourself and people should keep their passwords, add `--with-sign-in-methods`. The [operators](#commands-that-need-the-approval-of-somebody-elsewhere)
  see that in the request.
- **Accounts that nobody uses** are looked at as well, every five minutes, or up to every hour if the store is so large that
  this takes long.
- **If there is only one instance, say so.** With PostgreSQL, others may use the same database, so a thief who can write
  there could say that they are one of them. You would get the mail about `system.instance_joined`, but what they sign would count. This
  makes it count for nothing:

  ```toml
  [storage]
  only_instance = true
  ```

  If there were others before, stop them an hour earlier, so that this one has seen everything that they have signed. With
  the file store, there is only one anyway.
- **After an update from a version without marks**, IAMS believes for a day that others may not have been updated yet, and for a week
  in those that it has seen by then. Update all of them within a day.
- **Whoever is root while IAMS runs** can read the memory of the key keeper, and the key for the marks with it. Against
  that, only [another machine](#if-somebody-had-a-whole-machine) helps.

#### Approve the key keepers that share a database

For several PostgreSQL backends, give each keeper a private identity independent of the shared
master key. The operators decide which public identities can introduce keeper runs and send
messages. With one backend use `storage.only_instance = true` instead.

1. Upgrade every backend, front and operator tool first. Plan a coordinated stop and restart.
   Keepers using the list and those without it cannot exchange their messages. Drain traffic,
   allow outstanding changes to reach the other instances, and take a verified backup first.
2. As the service user on **each backend**, run `iams keeper-key /var/lib/iams/keeper.key`.
   The parent directory must already exist. The command creates a new private file, refuses to
   overwrite one and prints only the public key. Keep it in the data folder or another one that
   only the service user can read: IAMS warns if its other processes could open it. Compare those public keys with the owners of
   the machines over a separate trusted channel. Never clone the private file, put it on the
   front machine or include it in a shared backup.
3. Merge these settings into the existing sections. Use the same list of 1 to 32 public keys
   on every backend. Use the local absolute path to the private file on each one, or
   [leave it to the TPM chip](#keep-the-master-key-in-the-tpm-chip).

```toml
[server]
keeper_key = "/var/lib/iams/keeper.key"

[operators]
keys = ["iams_operator_...", "iams_operator_..."]
needed = 2
keepers = ["iams_keeper_...", "iams_keeper_..."]
```

4. Run `iams check-config` on each backend. The first set of operators and keys is trusted at
   initial setup. If operators are already on record, run `iams operator change` on each stopped
   backend and follow the [approval process](#commands-that-need-the-approval-of-somebody-elsewhere).
   Check every public key before approving. Use a file or a pipe for long requests. Compare
   `iams operator list` with the intended list on every backend before starting them together.
5. Expect users to sign in again when enabling membership. Run keys without an approved identity
   are no longer recognised. Sessions and links from before the approval are refused without the
   alarm about a copy of the keys, because nobody can tell any more who made them. What is made
   afterwards without an approved identity still raises it. Check that new sign-ins and sign-outs
   work across backends before
   returning them to service. Old messages in the database may cause warnings during the transition.

**Adding or removing a keeper** takes the same procedure. A changed or deleted list in the file
alone stops startup. To disable membership, remove both settings and obtain operator approval.
For a lost identity, create a new key and replace the old public key on all remaining backends.
Restart fronts as well as backends. Do not return a removed host to service.

**Limits.** Each backend enforces its own recorded list. Membership does not revoke database
access, replace the master key, undo earlier changes or end sessions held by other applications.
If an approved backend was compromised, isolate it from the database and network and follow
[whole-machine recovery](#if-somebody-had-a-whole-machine). A restored backend needs a separately
provisioned identity. Review the roster on the restored audit log before reconnecting it.

#### Take back what an intruder has left

Somebody in the server can use the sign-ins of the administrators who are at work, and people's own.
The key keeper has signed whatever they changed that way, and has written it down. So stop
IAMS at every instance, replace the program, and say since when they may have been there:

```bash
iams take-back -c iams.toml --intruder-since "2026-12-26T09:00:00+11:00"
```

That only lists what was done since then. If something was in order, name it with `--keep`, or name an
administrator or a system that says who works there with `--keep-by`. With `--accept` as well,
IAMS undoes the rest:

| What | What becomes of it |
|---|---|
| Roles that somebody was given | Taken away again |
| Passkeys, authenticator apps and recovery codes that are new | Removed |
| Accounts that are new, or were changed in another way: enabled, with another password or address, or without a second factor that they had | Switched off |
| Roles that are new | Allow nothing any more |
| Applications with another secret, key or network | Get a secret that nobody knows, until you give them a new one |
| Applications with other pages or addresses for signing out | Have none any more |
| Applications that are new | Have no address and no secret any more |
| Accounts, roles and applications that were signed since then, and no log says for whom | The same as if they were new |
| Accounts, roles and applications that [no instance has signed](#when-somebody-uses-a-copy-of-the-keys), whenever that was | The same, and the accounts lose their roles and everything that somebody could sign in with |
| Requests for an approval | Withdrawn |
| Everybody who has used IAMS | Signed out, and a stranger in every browser |

People who have changed their own password since then are in the list, too: nobody can tell them from
an intruder. Ask them, and name them with `--keep`. So run this before you ask everybody to choose a new
one. Nothing is deleted, so you can also enable an account
again later (`iams enable-account`). If there are [operators](#commands-that-need-the-approval-of-somebody-elsewhere), one of
them has to approve the list. The list also says who should choose a new password because it was typed
in that time, which applications need a new secret because the server has seen it, and what this doesn't
undo because it lets nobody in: an account that was disabled, a role that was taken away, or another display
name, which may be there to look like somebody else. What you have changed with commands is
not in it. At the end, it gives you two lines for the configuration file.

- With several instances, give it copies of the audit logs of the others with `--log`. It says so if the
  store knows of one that is missing.
- If you run it a second time, it leaves out what it has already undone.
- It refuses while another instance is using the same database: that one could put everything back. If the
  command is wrong about that, use `--while-others-run`.

#### After an alarm, nobody new gets in

Whoever takes over the server gets the sign-ins of the administrators who are at work, and would
like to leave something behind that lasts longer: another administrator, an application with
a secret that they know, an account without its second factor. So once the key keeper has
recorded `system.keeper_alarm`, it signs none of that for 4 hours, for no administrator, not even for two of them
together, and at every instance that uses the same database. The API answers `on_hold` and says
until when, and the audit log has `authz.on_hold`. The next alarm begins the 4 hours anew.

- **Held up**: new accounts, roles and applications, everything that changes an application, giving
  a role, enabling an account, resetting a second factor, changing an address, and leaving
  an account to another system. Passkeys, authenticator apps and recovery codes that people add
  themselves wait for a day in every browser, also in those that the account knows.
- **Not held up**: signing in, disabling an account, signing somebody out, taking a role away, asking
  another administrator for an approval, what people change about their own accounts, what
  another system says by SCIM, and, unless there are
  [operators](#commands-that-need-the-approval-of-somebody-elsewhere), what the configuration file creates at the next
  start and `iams enable-account`.

Once you know what it was and the server is clean, end it with the time from which alarms count again, and
restart IAMS at every instance. Those that come later count:

```toml
[security]
alarms_since = "2026-12-28T09:00:00+11:00"   # now
```

Until then, the `security_contacts` get another mail once a day, seven in all (`system.keeper_alarm_open`),
and `iams_alarm_open` is 1 among the [numbers for a monitoring system](#let-a-monitoring-system-watch). So set it also if
it was a false alarm. Each instance that knows of the alarm sends its own.

The hold doesn't stop somebody who never sets off an alarm, so look at `record.signed`
from before it as well.

If you have several instances, or would rather have no IAMS for a while than one that belongs to
somebody else, let an instance end after an alarm:

```toml
[security]
stop_after_alarm = true
```

Then the key keeper records the alarm, gives the server no more answers and ends it, so
the intruder has nobody to ask. The security contacts still get their mail, and other instances
still hear of it and carry on, with the hold above. This instance doesn't start again, whatever the service
manager does, until you have set `alarms_since`. Commands work. In a container, start IAMS with
`--init` for this: the system lets nobody kill the first process there. If the server has [a machine of its
own](#give-the-internet-a-machine-of-its-own), nobody can end it from here. It ends by itself, but whoever has taken that
machine over can still show people a page that looks like yours, so take it off the network. Leave this setting off if there is only one
instance and nobody is there at night: without it, nobody can sign in anywhere until somebody has
come.

### Refuse leaked passwords

Most account takeovers use passwords that have already leaked elsewhere. IAMS
refuses them for new passwords, and when somebody signs in with one it writes
`auth.breached_password` to the audit log and tells them. It uses the free
[Have I Been Pwned](https://haveibeenpwned.com/Passwords) list, in one of three ways:

| Setting | What leaves your server |
| --- | --- |
| `breached_passwords = "online"` (default) | The first five of the 40 digits of the password's SHA-1 hash, which about two thousand leaked passwords share. Asked when a password is chosen, and at sign-in about once a day per account. Never the password, its hash or who it belongs to. If the service can't be reached, sign-in carries on without the check |
| `breached_passwords_file = "..."` | Nothing: lookups happen in a local copy |
| `breached_passwords = "off"` | Nothing: only a small built-in list applies |

```sh
# A local copy of the full list: 2 billion passwords in about 12 GB (as text
# it would be 90 GB). If it is interrupted, run it again to carry on.
iams download-breached-passwords /var/lib/iams/lists/pwned.list
# Only those seen at least 100 times, which attackers try first: about 450 MB.
iams download-breached-passwords --min-count 100 /var/lib/iams/lists/pwned.list
# ...or convert a list you have: plain passwords, one per line, or the text file
# of Have I Been Pwned's own downloader.
iams import-breached-passwords leaked.txt /var/lib/iams/lists/pwned.list
```

```toml
[security]
breached_passwords_file = "/var/lib/iams/lists/pwned.list"
```

**Lookups are fast and never write anything.** IAMS keeps a small index (8 MB) in
memory that says where in the file a password would be, so each lookup is one read
of a few kilobytes, however long the list is. The answer is then remembered for a
day, in memory only: signing in again with the same password reads nothing at all.

**Everybody is checked again and again.** New leaks appear all the time, and a
password can only be compared with them while it is being typed, because IAMS
stores nothing that could be used for it.

- At sign-in, a password is looked up again when the last answer is a day old, and
  straight away when the list or the password has changed.
- Nobody can put that off by staying signed in: after 14 days
  (`password_recheck_secs`), people who used a password have to type it again.
  Signing in with only a passkey is not affected, since nothing was typed that
  could have leaked.

**Replace a local list now and then**, or there is nothing new to find. Download it
under a new name and move it over the old one; IAMS notices without a restart, and
warns when a list is more than 90 days old.

To save space, the file keeps 68 of the 160 bits of each hash. Every leaked password
is still found. The price is that about one in 140 billion others would be refused
as well.

### Who gets to see a password

Usually everything between the browser and the password check does: the reverse
proxy or load balancer that ends TLS, its log if somebody switches on too much of
it, and the web server itself. Facebook and Twitter have both found passwords in
their own logs, and holes in proxies have let strangers read pieces of their memory
(Cloudbleed in 2017, CitrixBleed 2 in 2025).

So the sign-in page encrypts the password in the browser, for the [key
keeper](#limit-what-a-break-in-gets) alone. So does the page behind an alert e-mail, where
people change it. A copy of a sign-in is worth nothing: each page can be
sent once, and all messages have the same length for ordinary passwords. This needs
no set-up. Instances behind one load balancer need the same master key, as before.

- Browsers without JavaScript, and scripts that fill in the form, still send the
  password as it is, inside TLS. The audit log has the difference: `auth.password`
  says `"sent": "encrypted"` or `"sent": "readable"`, as do `account.secured` and
  `account.password_change`. If all your people use ordinary browsers, look into
  readable ones.
- It is no replacement for HTTPS. Whoever can change the page on its way can also
  make it send the password to them. Passkeys are safe from that, too.
- Applications of yours that change passwords through the
  [account API](#account-api-accountv1-needs-the-iamsaccount-scope) should do the
  same. It still takes readable ones.
- A password that an administrator chooses for somebody passes through the server readable.
  [Invite people](#invite-people) instead, and they choose their own.

#### In memory

A password has to be in memory while it is checked. IAMS makes sure that it doesn't
stay there or get anywhere else:

- All memory is wiped as soon as it is given back, and connections are closed after
  a form has been submitted, so that nothing is left in their buffers.
- Passwords, codes and application secrets can't be written to the log by mistake.
- On Linux, a crash leaves no memory dump on disk, and other programs of the same
  user can't look into the process.
- On Linux, memory is kept out of swap space if IAMS is allowed to lock it:
  `LimitMEMLOCK=infinity` in a systemd unit, `--ulimit memlock=-1` for a container
  (or the capability `IPC_LOCK`).
  It warns if it can't and the machine has swap.
- The keys of IAMS are in the memory of the key keeper all the time, but covered: each is combined
  with the hash of 16 KiB of random data, and uncovered only for the moment in which it is used. The
  ways to read another process's memory through the processor or the memory chips (Spectre, RAMBleed)
  are slow and make mistakes. One wrong bit of those 16 KiB is enough to learn nothing, and
  they are replaced every ten minutes while the key is in use. OpenSSH does the same. It costs about a hundredth of
  a millisecond for each use. Root can still get at them.

## Administrators, rules and accounts

What administrators can do, what takes two of them, and who gets in when.

### Keep the parts of IAMS apart

Whoever takes over an account should get as little as possible with it.

- **Give people narrow roles.** The example configuration has one for each job.
  Only a role with `iams:*` reaches everywhere; `iams check-config` counts how
  many accounts have one. Keep it to one or two, with passkeys.
- **Give each admin tool one area.** An application with only
  `iams:admin:users` in its `scopes` can never obtain a token that touches roles,
  even when a full administrator signs in to it.
- **Put the admin API behind your firewall or VPN:**

  ```toml
  [server]
  bind = "0.0.0.0:8080"          # sign-in, tokens, account API
  admin_bind = "10.0.0.5:8081"   # admin API, and nothing else
  ```

These limits apply to everybody, including full administrators:

| Setting in `[security]` | Default | Meaning |
| --- | --- | --- |
| `admin_require_mfa` | `true` | The admin API refuses sign-ins with only a password |
| `admin_session_max_age_secs` | 8 hours | Then sign in again, even to look |
| `step_up_max_age_secs` | 10 minutes | Changes need a sign-in this recent |
| `admin_changes_per_hour` | 60 | Per administrator; raise it for bulk imports |
| `admin_same_network` | `true` | An administrator's tokens only work in the network they were issued to |
| `admin_idle_max_secs` | 15 minutes | Then an admin tool can't get another token without a new sign-in |
| `admin_require_passkey` | `false` | The admin API only accepts sign-ins with a passkey |
| `admin_require_dpop` | `false` | Admin tokens only go to applications with a key of their own |
| `admin_require_approval` | `false` | What opens a door takes [two administrators](#two-administrators-for-what-opens-doors) |
| `stop_after_alarm` | `false` | After an [alarm of the key keeper](#after-an-alarm-nobody-new-gets-in), this instance ends, and doesn't start again until you have set `alarms_since`. Needs isolation |
| `alarm_hold_secs` | 4 hours | For so long after an [alarm of the key keeper](#after-an-alarm-nobody-new-gets-in), no administrator can let anybody in or create anything. 0 for not waiting, at most 7 days |
| `admin_role_max_hours` | 0 (no limit) | For how long the admin API can make somebody [an administrator](#administrators-for-some-hours) |

### Make stolen administrator sign-ins useless

Attackers often don't break in, they sign in, with a password from a fake page or
a token copied from a browser, a log or a support file. IAMS assumes that this
will happen to an administrator:

- **Turn on `admin_require_passkey`** once every administrator has a passkey,
  better two. A passkey can't be typed into a fake page. The Australian
  Information Security Manual asks for this kind of sign-in for privileged users.
- **A copied token doesn't work somewhere else.** Tokens for the admin API are
  tied to the network that the administrator signed in from (the first three
  numbers of an IPv4 address, the first 48 bits of an IPv6 address). Whoever
  tries gets nothing, and the administrator gets an e-mail with a button to end
  the sign-in. Administrators who change networks sign in again. If yours do so all
  the time, for example because their connection switches between IPv4 and IPv6,
  set `admin_same_network = false`. With `admin_bind`, which people reach over
  another network than the sign-in page, only the renewal of tokens is tied.
- **A copied token doesn't work without the application's key**, if the application
  has one. This is called DPoP (RFC 9449), and many OpenID Connect libraries can
  do it. IAMS supports it for every application, and `admin_require_dpop` makes
  it a condition for the admin API. Such an application signs each request, so
  not even an intruder inside the server can turn a request about one account
  into a change to another. If administrators reach the admin API at an address
  of its own, set `admin_url` to it.
- **The [console](#administrator-console) does all of that**, and also signs which name,
  role and address the administrator has seen. Your own tools can do that, too: see
  [below](#sign-what-somebody-has-seen).
- **Let administrators confirm their browser.** With the console, a sign-in can be made
  worthless even to an intruder inside the server: see `device = "confirmed"` in the
  [rules](#rules-who-when-from-where-and-how).

### Administrator console

For organisations that don't write their own tools. It is off until it has an address:

```toml
[console]
bind = "127.0.0.1:8484"                  # where the console listens
url = "https://console.acme.example"     # how administrators reach it
```

It answers at `https://console.acme.example/acme`, where `acme` is the short name (`slug`) of your
organisation. Point a name of its own at it in your reverse proxy, with TLS, and let
only your office or VPN reach that. It can look people up, create accounts and switch them off, help
people who have lost their phone, give roles for some hours or for good, register applications,
and approve what [another administrator](#two-administrators-for-what-opens-doors) has asked for.
It registers itself as an application; you don't have to.

Whatever an administrator does begins on this page, so it is built for the case that something
else breaks:

- **It has a process of its own** on Linux, which hands out one page, the same to everybody. It
  doesn't have your settings, can't open files or connections, and nobody signs in to it.
- **It has an address of its own**, because pages of one address share everything in a browser. The admin
  API answers scripts from that address and no other.
- **A copied token is worth nothing.** Tokens belong to a key that the browser keeps and
  doesn't give away, not even to the page. There is no token that renews others: each area closes
  after ten minutes and takes a sign-in of its own. (Malicious software on the administrator's
  computer can still use all of that while they work. Keep that computer for administration, if you can.)
- **It signs what you see.** Whose name, which role, which address: that goes along with each
  change, signed with that key. The key keeper compares it with what the server asks for. If the two
  differ, nothing happens, the audit log says `request.not_as_shown`, and your `security_contacts` hear of it.
- **What people write stays text.** The browser refuses to make anything else of a name, to
  run any other script, and to talk to any other address.

It has the rights of whoever has signed in, and no others. All limits [above](#keep-the-parts-of-iams-apart)
apply. Administrators whose network changes all the time sign in again.

### Two administrators for what opens doors

The shortest way into an organisation is often a call to its help desk: "I lost my
phone, can you reset my second factor?" Software can imitate the voice of a colleague
now. Another way is the account of a single administrator. If you have two or more of
them, turn this on:

```toml
[security]
admin_require_approval = true
```

From then on, these take one administrator who asks and another one who approves:
**resetting a second factor, changing an e-mail address, giving somebody a role,
enabling a disabled account**. Whatever closes a door, such as disabling an account or
taking a role away, still takes one, so that nobody has to wait when it matters.

1. The first administrator does what they always do. The answer is `202`, with a
   request, and nothing changes.
2. **The owner of the account gets an e-mail** ("Did you ask for help signing in?").
   One button ends the request and signs everybody out of the account.
3. Administrators who could make this change get one, too, with the advice to ask the
   person on a number they already had. One of them approves or refuses:
   `POST /admin/v1/approvals/{id}/approve` or `/refuse`.
4. A request ends after 24 hours, and as soon as anything changes about the account or
   that of the administrator who asked.

It takes the same permissions to approve something as to do it. The key keeper checks
all this by itself: not even an intruder in the server gets around it with the sign-in
of one administrator.

Don't lock yourself out: if the second administrator is gone, switch the setting off in
the configuration file and restart IAMS. That takes access to the server, and so
can't be done over the phone.

### Commands that need the approval of somebody elsewhere

Some commands give power away: `iams let-in` hands out an account, `take-back --accept` undoes what others have
done, `sign-records --accept` makes everything count that is in the store, `enable-account` lets somebody back in.
They are for the day on which nothing else helps, so they work for whoever can start programs as IAMS on its machine.
Name some people on other computers, and that isn't enough any more:

```sh
# Each operator, on their own computer. It asks for a passphrase.
iams operator new-key operator.key
```

The passphrase is for whoever gets a copy of the file: each guess costs them a second and 256 MiB of memory. If the key goes
into a password manager, `--no-passphrase` leaves it out.

```toml
# iams.toml, with the public halves
[operators]
keys = ["iams_operator_...", "iams_operator_..."]
needed = 1        # how many of them have to approve something
```

From the next start on, each of these commands changes nothing at first. It prints a request, which you send to an operator.
Tell them on the phone why. They see in plain words what it is about, and approve it:

```sh
iams operator approve --key operator.key       # paste the request, read it, type yes and the passphrase
```

Run the same command again with `--approval` and what they send back.

- **An approval is good for exactly that**: this command with these options, about this account, on this
  installation, once, for a day. If anything has changed since, the command says what, and asks again.
- **Who the operators are is in the audit log**, and not up to the configuration file. If somebody changes the file, those
  before count until they approve the others with `iams operator change`. So name them while you are sure that nobody
  else is on the machine. `iams operator list` shows both.
- **The same goes for the [recovery keys](#back-up-and-go-on-after-losing-everything).** Whoever could add one to the
  configuration file would be able to open every backup from then on, with the master key in it. So `iams backup create`
  makes none for a key that the operators haven't approved.
- **What is new in the configuration file waits for them, too**: accounts, roles, applications, organisations, systems
  that say who works there, and the address of the console. IAMS names them at the start and goes on without them, until
  you run `iams sign-records --accept` with an approval. The rest of the file counts at once: limits, policies, who gets
  mail. If it isn't the file of the last start, the `security_contacts` hear of it, with its SHA-256.
- **If somebody gets around the commands**, with the master key and a program of their own, they can't make a signature. IAMS
  notices that at its next start: `system.not_approved` in the audit log, a mail, and [nobody new gets
  in](#after-an-alarm-nobody-new-gets-in). `iams audit verify` names each of these for good. If they don't write to the
  audit log at all, or have one of their own, what they have signed [counts for
  nothing](#when-somebody-uses-a-copy-of-the-keys).
- **With several instances**, each has an audit log of its own. So change the operators at each of them, and use the other
  commands where the request came from. The commands change nothing at an instance without operators if another one with the
  same database has some: put the same `[operators]` into every configuration file. Whoever has the keys and the password of
  the database can still set up an instance with operators of their own. To restrict who can
  introduce keeper runs, [approve the keepers](#approve-the-key-keepers-that-share-a-database).
- **Has everybody lost their key?** Whoever has a recovery key can restore a backup and name others there, with
  `--operators-anew`. There is no way back to having none.

Two operators with `needed = 1` are a good beginning, so that you aren't stuck if one is on holiday. With
`needed = 2`, a stolen key alone approves nothing. The commands only work while IAMS is stopped. For `let-in` and
`enable-account`, it can run again until the approval is there. For `take-back` and `sign-records`, leave it off:
whatever changes in the meantime takes another approval.

### Administrators for some hours

Rights that somebody has all year round are there for a thief all year round, too, and AI agents try
every account that they get hold of within minutes. Most people need them for a day: to stand in for
the help desk, or to set something up. So a role can have an end:

```sh
curl -X POST https://id.example.com/admin/v1/users/$ID/roles \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"role": "helpdesk", "hours": 8}'
```

- **When the time is up, the role is worth nothing**, within the same second and also for somebody who
  is signed in. Nobody has to remember to take it away. The key keeper goes by its own clock, so an
  intruder in the server can't put off the end.
- **It leaves nothing behind.** Whoever is an administrator until tonight can't make anybody one for
  longer, and can't get into the account of an administrator who stays: no new address for it, no reset
  of its second factor. What they have asked a second administrator for ends as well.
- **To make that the rule**, set the limit below. From then on, the admin API gives roles that make an
  administrator only with an end. Those in the configuration file stay as they are: keep them few, and
  use `admin_require_approval` with it, so that it takes two people and ends by itself.

```toml
[security]
admin_role_max_hours = 24     # 0 (default): also for good
```

It can't be changed how long somebody has a role: take it away, and give it anew.

### Rules: who, when, from where and how

A role says what somebody may do. A policy looks at everything around a sign-in: which application it
is for, the time, the network, the computer, and how they have shown who they are. A stolen password or
session is worth much less if it only works from the office, by day, and with a passkey.

```toml
[[tenants.policies]]
name = "Payroll"
for.applications = ["payroll"]
require.roles = ["finance"]
require.networks = ["203.0.113.0/24", "2001:db8:7::/48"]
require.hours = ["Mon-Fri 07:00-19:00", "Sat 09:00-13:00"]
require.time_zone = "Australia/Sydney"
require.sign_in = "passkey"

[[tenants.policies]]
name = "Administrators"
for.administration = true
for.except = ["glass"]                   # your account for emergencies
require.device = "confirmed"
```

`for` says what a policy is about: `applications` (client IDs), `administration` (whatever
administrates IAMS), both, or everything if neither is there. `roles` limits it to people with one of these
roles, and `except` leaves out accounts. `require` says what it takes:

| `require.` | It takes |
| --- | --- |
| `roles` | one of these roles. If it ends, so does the access |
| `networks` | an address in one of these networks. Name those with IPv6 as well, if you have it |
| `hours`, `time_zone` | to come within these hours, such as `Mon-Fri 07:00-19:00` or `Sat,Sun 09:00-12:30`. `Fri 22:00-06:00` ends on Saturday. Summer time is taken care of |
| `device = "known"` | a browser that the account has known for as long as a [new way to sign in](#passkeys) has to wait (`new_sign_in_method_wait_secs`, a day). In a new one, people sign in once and get in tomorrow |
| `device = "managed"` | a computer of your organisation, by its certificate; see below |
| `device = "confirmed"` | the [console](#administrator-console), in a browser that the administrator has confirmed by e-mail; see below. Only with `for.administration` |
| `sign_in = "second_factor"` | something besides the password, or a passkey |
| `sign_in = "passkey"` | a passkey |

- **They only ever take something away.** Whatever no policy is about goes on as before. If several are
  about the same sign-in, all of them have to be met.
- **Nobody can change them from inside.** They come from the configuration file, so neither an administrator
  nor somebody with an administrator's sign-in can. The key keeper has them, and decides for each code and
  each token. `GET /admin/v1/policies` shows them, and `iams check-config` says them in words.
- **They hold for as long as somebody is in, not only at the door.** At closing time, tokens end, and nobody
  gets another one. Whoever loses the role or goes somewhere else gets no more either. IAMS can only speak
  for its own tokens: an application that has a session of its own, which most websites do, has to end that
  itself. Let it ask IAMS for a new token every few minutes, or end its session when the ID token does (`exp`).
- **People hear why.** After signing in, they read the name of the policy and what it takes. The
  audit log says `policy.refused`, with `missing`.
- **Leave yourself a way in.** If a policy for administrators can't be met one day, only this file
  helps. `iams check-config` warns if there is no exception.

For a website, the network is the one where its user has signed in. For an app on somebody's own
computer or phone, which asks for tokens itself, it is the one that it asks from.

**Computers of your organisation.** Give them a certificate, and let the reverse proxy check it. IAMS
goes by what the proxy says about that. In nginx:

```nginx
ssl_client_certificate /etc/nginx/acme-computers.pem;   # who signs these certificates
ssl_verify_client      optional;                         # the others still reach the sign-in page
proxy_set_header       X-Client-Verify $ssl_client_verify;
```

```toml
[server]
trusted_proxies = ["10.0.0.5/32"]
managed_device_header = "X-Client-Verify: SUCCESS"
```

The proxy has to set this header on **every** request, as above, also if there is no certificate: what
it doesn't set, a stranger can send. IAMS only believes the addresses in `trusted_proxies`.

**Browsers that administrators have confirmed.** The console has a key that stays in the browser, and
IAMS doesn't let anything be done in an administrator's name without it. But the first time, somebody has to
say whose key it is. With `device = "confirmed"`, that is the administrator, and not the server: they get an
e-mail with a link, open it in the browser that they have just signed in with, and are in. That is once for each
browser. A server that somebody has taken over can still see their sign-in come by, but it can't use it with
a key of its own: it can't read that e-mail, which the key keeper encrypts for the porter, and what the
browser makes of the link is only good for the browser's own key. If somebody tries, your
`security_contacts` hear of it (`account.browser_swapped`). It takes `[console]` and `[email]`, and an address
for each administrator. Other applications for administrators are locked out by it. When somebody presses
"This wasn't me" and signs everyone out, their browsers have to be confirmed again.

What this can't do: the key keeper has to believe the server about the address and the certificate. So
policies about those keep out a thief with a password or a token, but not somebody who has taken over the
server. Time, roles, the kind of sign-in, and known and confirmed browsers hold against that, too.

### Accounts that nobody uses

Somebody has left, and nobody told IT. Their password still works, and nobody would
notice if a stranger used it. Attackers look for exactly these accounts. The
[Information Security Manual](https://github.com/AustralianCyberSecurityCentre/ism-oscal)
of the Australian Signals Directorate therefore has access disabled after 45 days of
inactivity (ISM-1404 and ISM-1648), and so does IAMS, by itself:

```toml
[security]
unused_accounts_days = 45     # 14 to 3650; 0: never
```

- **What counts as use** is getting in: signing in completely, or an application that
  renews its tokens. Trying a password doesn't.
- **A week before**, the owner gets an e-mail. Signing in once is enough to keep the
  account.
- **After that**, nobody can sign in, applications can't renew their tokens, and the
  owner and the `security_contacts` are told. Nothing is deleted. The sign-in page says
  the same as for a wrong password. If somebody enters the right one, the owner is
  told that, too: either they are back, or their password was stolen.
- **To switch it on again**, an administrator uses `POST /admin/v1/users/{id}/enable`.
  With `admin_require_approval`, that takes two.

**Keep one or two accounts for emergencies**, for the day when the other administrators
can't get in. Give each of them a long random password and a security key, keep
both in a safe, try them every few months, and tell IAMS to leave them on: with
`for_emergencies = true` for a user in the configuration file (before the first start), or
`PUT /admin/v1/users/{id}/for-emergencies` with `{"for_emergencies": true}`. Every
sign-in to one of them is reported to the `security_contacts` within seconds, and is
`emergency.used` in the audit log.

If nobody is left who could help, somebody with access to the server can:

```sh
systemctl stop iams
iams enable-account -c iams.toml alice        # --tenant acme, if there are several
systemctl start iams
```

The `security_contacts` hear of that as soon as IAMS runs again, in case it was somebody else.

**If the owner can't get in at all any more**, because the password or the only passkey is lost, or because somebody
else may have both, this takes everything from the account that anybody could sign in with, whoever has put it there,
and prints a link for one new password:

```sh
systemctl stop iams
iams let-in -c iams.toml alice --email alice@example.com    # or --no-email
systemctl start iams
```

- **Whoever has the link first gets the account.** It is good once, for an hour. Hand it over in person or by phone.
- The account keeps its name and roles, is enabled if it was off, and all its sign-ins end. Mail about it goes to the
  address that you give from then on. If it has one already, you have to say which it should be: the one that is there
  may be the intruder's.
- An app or a passkey that the owner adds within two hours counts at once and not only after a day, because
  administrators need one. After [an alarm](#after-an-alarm-nobody-new-gets-in), that isn't so, and the command says until when.
- `--role admin` makes them an administrator as well. **`--nobody-else`** takes every role from all others in that
  organisation with which they could change something in IAMS. Together they are for the day on which you can't tell any more which of the
  administrators are yours.
- If [somebody else than IAMS has signed the account](#when-somebody-uses-a-copy-of-the-keys), it changes nothing and says so.
- It is in the audit log (`system.let_in`), and the `security_contacts` get mail. It takes access to the master key.
  If that shouldn't be enough, name [operators](#commands-that-need-the-approval-of-somebody-elsewhere).

Good to know:

- **This is a net, not a procedure.** Disable the account of somebody who leaves on the
  same day. Until then, they can sign in, and each time counts as use.
- **Do you have customers who come back once a year?** Then use a larger number, or 0.
- **Counting starts afresh for everybody** when you change the number, when IAMS didn't
  run for more than a week, and when the clock has jumped. Nobody is switched off
  because the server was.
- [Decoys](#decoys) are switched off like every other account, or they would stand
  out, and go on raising the alarm. To have one look alive, create it with
  `"for_emergencies": true`.

## Keep an eye on it

Notice what goes wrong, also when somebody would rather that you don't.

### Find secrets before somebody else does

Those who get into a network look for API keys, tokens and passwords in scripts,
logs, backups and source code. Look first:

```sh
iams find-secrets /etc /srv /var/log /home     # files and folders
journalctl -u my-app | iams find-secrets -     # or anything else
```

Git keeps what you delete, and attackers look there first: AI agents have got into
companies with a key from a history that had been cleaned up. In each repository:

```sh
git cat-file --batch-all-objects --batch | iams find-secrets -
```

It finds client secrets, refresh tokens and provisioning tokens of IAMS, tokens that are still valid,
keys of AWS, GitHub, GitLab, Slack, Google, Stripe and others, private keys, and
addresses with a password in them. It says where, never what, and fails if there is anything, so that
it can run every night or before each release. It doesn't look into compressed
files, or for passwords that look like any other word.

Client secrets start with `iams_cs_`, refresh tokens with `iams_rt_` and tokens of
[systems that say who works there](#let-another-system-say-who-works-there) with `iams_pt_`,
followed by a checksum. Other scanners can find them with
`iams_(cs|rt|pt)_[0-9A-Za-z]{49}`. Replace a secret that turned up somewhere with
`POST /clients/{id}/rotate-secret`: deleting the file is not enough.

### Let a monitoring system watch

IAMS writes to the `security_contacts` when something happens. A monitoring system also
notices when nothing comes any more: because the server is down, can't send mail or has lost
its audit log. For Prometheus, or anything else that reads its format:

```toml
[metrics]
bind = "10.0.0.5:9464"      # /metrics, and nothing else
```

If other machines can reach this address, IAMS needs a token of at least 24 characters in
`$IAMS_METRICS_TOKEN`, for example from `openssl rand -hex 32`, which Prometheus then has to
send. The numbers would tell attackers whether they have been noticed. On `127.0.0.1` it works without one.
The token is sent as it is, so keep this address inside your own network.

[deploy/prometheus-rules.yml](deploy/prometheus-rules.yml) has alarms for the server or its store not
answering, an attack, somebody using a decoy or a stolen token, an alarm that nobody has looked
into, a new administrator, mail that doesn't go out, an instance that the others don't hear any more, an audit log that doesn't get to its
collector, and **an audit log with fewer records than before**. To use it, call the job
`iams`.

| Number | What it says |
| --- | --- |
| `iams_events_total{action,outcome}` | What went into the audit log since the start: `auth.login`, `attack.started`, `decoy.used` and so on |
| `iams_audit_log_records` | Records in the audit log. Nothing ever removes one |
| `iams_audit_log_waiting`, `iams_audit_log_outside_timestamp_seconds` | How many records the [collector](#keep-the-audit-log-where-an-intruder-cant-reach-it) hasn't confirmed, and when it last had all of them. Only there if you have one |
| `iams_under_attack`, `iams_paused_networks` | What IAMS [does by itself](#when-somebody-attacks) right now |
| `iams_alarm_open` | 1 if there was an [alarm of the key keeper](#after-an-alarm-nobody-new-gets-in), here or at another instance, that nobody has looked into |
| `iams_store_up` | Whether the store answers |
| `iams_keeper_quorum_enforced` | Whether this running service enforces keeper approvals. Always 0 in this build |
| `iams_scanner_pending`, `iams_scanner_peak`, `iams_scanner_busy_total` | Current and maximum outstanding requests and overload refusals on a local screened connection. Absent on a remote front |
| `iams_instances` | How many instances with the same database this one hears of, with itself |
| `iams_connections`, `iams_connections_max` | Open connections, by listener |
| `iams_http_requests_total{route,status}`, `iams_http_request_duration_seconds` | Requests, and how long they took |

There are no names, addresses or organisations among them.

### Notice when somebody cuts off the audit log

Nobody can change, add or remove a record in the middle of the audit log without the master key: IAMS
doesn't start then. But whoever takes over the machine could remove the last ones, which are about
themselves. What is left looks fine. So IAMS tells others where its log ends, and they can't
take that back:

- **The database** gets it every five seconds, sealed. At each start, IAMS compares. If records are
  missing, or there is a new log although the database knows of others, the `security_contacts` get
  mail. Its [own role](#a-database-role-with-few-rights) can't remove what is there. With the file store there is no such
  place: there, IAMS only notices if the whole log is gone.
- **Mail to the `security_contacts`** has it at the end. If there has been nothing to tell
  for a week, there is mail with just that, which also shows that IAMS can still reach you.
- **The log of the system** has it once an hour. If you collect logs in one place, it is there as well.
- [**Prometheus**](#let-a-monitoring-system-watch) knows how many records there were, and has an alarm for
  fewer.

Somebody who changes the file while IAMS runs is noticed within five seconds.

To check a log by hand, take the text from a message or the system's log:

```sh
iams audit verify -c iams.toml --end 1f0c22d0a1b2c3d4:10532:3f2a9c0d11e2f3a43f2a9c0d11e2f3a4
```

It says how many records are missing, or that they have been replaced, which is what it looks like if
somebody has the master key as well. What the removed records said, only a copy elsewhere can
tell: see [the next section](#keep-the-audit-log-where-an-intruder-cant-reach-it).

```toml
[email]
audit_log_mail_days = 7     # 0: only with other messages
```

IAMS can't tell why records are missing. Restoring a backup of the data folder looks the same, and so does
a power failure with `audit_fsync = false`. If you move the log aside to begin a new one, the
`security_contacts` hear of that, too.

### Keep the audit log where an intruder can't reach it

Whoever takes over the whole machine, with root and every key on it, can write another audit log, in
which they never were. So have IAMS send every record to a **collector** at once: the same program,
on a machine that other people look after, with other passwords and another backup.

- **What it has, nobody on the machine with IAMS can change or remove.** An instance can add records,
  and that is all. If it sends others than before, both are kept, and the
  `security_contacts` of the collector hear of it. So do those of IAMS, at its next start.
- **An alarm goes first.** When the key keeper raises one (`system.keeper_alarm`), it is on its way before
  whoever has caused it gets an answer, and the collector sends mail as well. So somebody hears of it even if
  nothing gets out of the machine with IAMS after that.
- **Silence is noticed.** Every instance says something every ten seconds. If nothing comes for a
  minute, the collector sends mail. If nothing gets there, IAMS sends mail as well.
- **Nobody has to trust the collector.** It keeps a Merkle tree, as Certificate Transparency does (RFC 9162),
  and signs its state. IAMS checks every receipt, and anybody can check with the published key that nothing was
  changed or removed.
- **It can't read the records.** They are encrypted for a key that is on neither machine (HPKE, RFC 9180).
  It sees which instance sends how many records, how long they are and when, and their SHA-256 hashes.

```sh
# At your desk, or wherever audit logs are read. Keep a copy of reader.key.
iams collector new-reader-key reader.key       # prints reader_key

# On the other machine: fill in config/collector.example.toml, then
iams collector key   -c collector.toml         # prints key
iams collector serve -c collector.toml         # or deploy/iams-collector.service

# On each machine with IAMS: prints what goes into collector.toml
iams collector instance -c iams.toml
```

```toml
# iams.toml
[audit_collector]
url = "https://audit.example.net:8447"
key = "audit.example.net+1b2c3d4e+..."      # from `iams collector key`
reader_key = "..."                          # from `iams collector new-reader-key`
certificate = "/etc/iams/collector.pem"     # only if nobody well known has issued it
# instance = "berlin-1"                     # what it is called there
# alarm_after_secs = 60
# needed_for_new_powers = false
```

Restart both. IAMS sends what is in its audit log already, and from then on everything within about a
second, an alarm in a tenth of one.

**While the collector can't be reached, IAMS goes on.** What is waiting stays in the audit log and is
sent later, however long that takes. Somebody who takes over the machine in that time can remove what hasn't been
sent, but not without a trace: each record has a second MAC, with a key that is replaced after it and that the
collector had before (forward integrity). With `needed_for_new_powers = true`, nobody becomes an administrator
as long as the collector hasn't had everything for 30 seconds, nobody gets at another
administrator's account, and no application gets access. People can still sign in, and accounts, roles
and sessions can be taken away. It is off by default, because it lets whoever can cut that connection keep
you from making changes, too.

To read the log, or to find out what is true after a break-in, copy the folder `log` from the collector to
where `reader.key` is:

```sh
iams collector read --files log --key "$KEY" --reader-key reader.key --instance berlin-1 > audit.jsonl
```

It prints the records as they were sent, and says what somebody has changed, removed or invented later: also
a record that came more than an hour after its own time, though nothing was in its way, and what could not be
checked because something is missing. If there is any of that, it ends with an error. Records from before
there was a collector are no error, but it says how many those are: nobody can tell whether they were
changed until then. The rest is for whoever wants to be
sure of the collector itself:

```sh
iams collector verify --files log --key "$KEY" > state          # is this what was signed?
iams collector verify --files log --key "$KEY" --since state    # is everything from then still there?
iams collector witness --url https://audit.example.net:8447 --key "$KEY" state
iams collector prove --files log --key "$KEY" --instance berlin-1 4711 > proof.json
iams collector check-proof --key "$KEY" proof.json record.json
```

Run `witness` every hour or so on a third machine: it fails if the collector has removed or changed
anything since the last time, or doesn't answer. `prove` is for showing one record to somebody, an auditor or a
court, without showing them the others.

Good to know:

- **The two machines must have nothing in common** that an intruder could use: not the administrators'
  passwords, not the backup, not the automation that installs both. Let only the machines with IAMS connect to
  the port of the collector: strangers can't add anything, but they could keep it busy.
- **It keeps what was, and can't tell whether a machine is still itself.** Whoever has root on a machine with IAMS
  has the key that it signs with, and can go on in its name: with signs of life, and with records that say nothing
  about them. What it has from before stays as it is.
- **After a break-in**, remove the `[[instances]]` entry of that machine, and restart the collector. Whoever
  has been there could have copied its key. The new one gets another name and key.
- **It never deletes anything.** While IAMS has nothing to record, nothing is added. If it records
  something every second, that takes about 130 MB a day, and some 100 bytes of memory for each entry. If it
  gets too much, begin with another collector: a new name, folder and key. The old folder can still be read
  and checked, and can go to storage that nobody can change (object lock, WORM) as it is.
- **Update the collector first**, then the instances. A collector that is older than an instance says that it has
  to be updated, and until then the records wait. Nothing is lost.
- **If you [restore a backup](#back-up-and-go-on-after-losing-everything)**, IAMS has another key for the
  collector, which isn't in any backup. So the collector takes nothing from it, and both send mail, until somebody
  replaces the `[[instances]]` entry with what `iams collector instance` prints now, and restarts the collector.
  Best give it another `instance` name: then its log begins again there, and the one from before stays as it is.
  With the old name, the collector says that the log was changed if records are missing in it. The same goes for a copy of
  the data folder, except that it still has the old key.
- Every instance sends its own audit log, and a collector takes those of several installations.

## Run it safely

Processes and machines of their own, keys, backups and updates.

### Limit what a break-in gets

Every program can have a hole that nobody has found yet, in its own code or in a
library. On Linux, IAMS gives up in advance what an intruder would want to use:

- **Another process decides who somebody is.** `iams serve` starts the key
  keeper, a process which holds the master key, the signing keys and the
  audit log. It has no network and can't open files. It checks passwords, codes
  and passkeys itself, and makes tokens only for people who have passed. So
  whoever takes over the server can't sign in as somebody who isn't signing in
  at that time. Browsers encrypt passwords for this process, so reading along in
  the server doesn't show them either. A question that IAMS itself never asks is recorded as
  `system.keeper_alarm`: treat it as a break-in.
- **Writing to the store gives nobody any rights.** Accounts, roles and
  applications are signed by the key keeper. It signs changes only for their
  owner or an administrator who may make them. Anything else in the store is
  ignored and recorded as `system.record_refused`, and so is a genuine record in the
  place of another one. Accounts that were disabled don't come back with an old copy, and
  those that were taken out of the store don't come back with their first password. Nor
  does the store say what the code in an e-mail is, or which browsers an account knows.
- **Restarting IAMS gets nobody anywhere.** Whoever can make it end could otherwise do so
  again and again, for fresh tries. Wrong passwords go on counting, and codes and
  sign-ins from before don't count again. Somebody who is signing in at that moment
  types the password once more.
- **A stolen store or backup is no use for guessing passwords.** The hashes in it
  are encrypted with a key that is kept elsewhere, in `data/master.key`. Never
  keep the two in the same backup.
- **The process that faces the internet has no way out.** It can't start programs
  or run code it brought along, open files or further ports, or connect to
  anything: it can only answer those who connect to it. So there are no tools to fetch,
  nothing to look around in the network behind it, and nowhere to send what an intruder finds
  except back through the front door. It has never seen the passwords of the database and
  the mail server, either.
- **A third process does the errands.** The porter has the store and makes every
  connection: to the database, the mail server and Have I Been Pwned. It can't see what is
  typed, holds no keys, and does only what is on its list. It saves nothing
  that the key keeper hasn't signed, reads out whole lists only for administrators, and
  sends mail in IAMS's own words, only to an address that the account has. Mail about
  attacks to your `security_contacts` doesn't depend on the server at all.
- **An intruder doesn't go unnoticed by leaving.** If the server crashes or is killed, the
  audit log says so (`system.stop` with the outcome `failure`). What the server writes to the
  system's log goes through the key keeper and begins with `[server]`, and what the porter
  writes with `[porter]`. Lines without that are from the key keeper itself, so an intruder
  can't make them up.

This is on by default and needs no set-up. See what holds on your machine, as
the same user as the server:

```sh
iams check-isolation -c iams.toml    # tries 11 attacks in each process
```

| Setting in `[server]` | Meaning |
| --- | --- |
| `isolation = "on"` (default) | Use everything this system has, and warn about what is missing |
| `isolation = "require"` | Refuse to start if anything is missing, or as root. Recommended once `check-isolation` is clean |
| `isolation = "off"` | One process with all the rights of its user |
| `isolation_read = ["/path"]` | More files or folders the porter may read, for example certificates in an unusual place |

Complete isolation needs Linux 6.7 or later with Landlock switched on. Older
systems, which many companies run for years to come, get everything but one
thing: the porter could connect to any TCP port, not only to those your settings call for.
There, a firewall or `IPAddressAllow` in the systemd unit has to do that. The server, which
faces the internet, can't connect to anything on those systems, either. Files are out of
reach as well: without Landlock (before Linux 5.13, or where it is switched off, as
on RHEL 8), each process gets a file system of its own with nothing in it but what
it needs. `isolation = "require"` insists on all of it, so it refuses to start on
those systems.

If IAMS reaches its **database through a socket file**
(`postgres://iams:secret@localhost/iams?host=/run/postgresql`), the porter gets a file system
of its own in any case, so that it sees no other socket. That takes permission
to use user namespaces, which containers usually don't have, and Linux 6.12. Otherwise
IAMS warns that the porter could get to other services, and with `isolation = "require"` it
doesn't start. A database on a TCP port needs none of this. If the folder of the socket is
removed and created again, restart IAMS.

#### A filter in front of the porter

Whoever takes over the server can say whatever they like to the porter, which has the store and
sends mail. It checks everything itself. If you like, a fourth process looks at every request before
that, so that a mistake in the porter is harder to reach:

```toml
[server]
scan_errands = true      # needs Linux and process isolation
```

- **It lets only what IAMS itself would say get through**, letter by letter: known requests, every field
  in its place, nothing twice, nothing extra, numbered one after the other. An answer gets through
  only for a request that is waiting for it.
- **It has no keys, no settings and no way out**, and the same tight limits as the key keeper.
- **If anything else comes, the service ends**, with an alarm in the audit log, and systemd starts it again.
  Only somebody who has taken over the server can cause that: what strangers type is checked before it
  is sent, and at most fails their own request.
- **It takes little time.** On a small machine with PostgreSQL, a sign-in took 35 milliseconds instead of 33,
  and a refresh 4.3 instead of 4.0. Somebody who waits for something slow doesn't hold up anybody else.
- With a [machine of its own](#give-the-internet-a-machine-of-its-own) for the internet, set it on the back
  machine.

`iams_scanner_pending`, `iams_scanner_peak` and `iams_scanner_busy_total` in the
[metrics](#let-a-monitoring-system-watch) say how busy it is.

#### What undoes part of it

Two things undo part of the isolation, and IAMS warns about both: running as
root, and a list of leaked passwords in the same folder as `data_dir`. Give the
list a folder of its own.

What a break-in still gets is in the [threat
model](docs/THREAT_MODEL.md#if-the-server-itself-is-taken-over).

#### Give the internet a machine of its own

The three processes share one kernel. Whoever gets through that has all of them, with the master
key, and that is worth [as much as every instance together](#if-somebody-had-a-whole-machine). So the one that
answers the internet can have a machine to itself, where there is nothing to be had: no master key, no
password for the database, no audit log.

```text
front machine                            back machine
iams front    ── TLS, one key each ──►   iams serve: key keeper, porter
```

```sh
# On the front machine, as the user that IAMS runs as there
iams link-key /etc/iams/link.key          # makes the key, prints the public part

# On the back machine
iams link-key /var/lib/iams/data/link.key # the same for this one
```

```toml
# iams.toml on the back machine: all the settings, as before, and
[back]
listen = "10.0.0.5:8443"
front = "iams-link:..."                   # the public key of the front machine
```

```toml
# /etc/iams/front.toml on the front machine: this is all
back = "10.0.0.5:8443"
back_key = "iams-link:..."                # the public key of the back machine
```

Start `iams serve -c iams.toml` on the back machine, as always, and
`iams front -c /etc/iams/front.toml` in front of it (`deploy/iams-front.service`). `bind`, `admin_bind`,
`[metrics]` and `[console]` in `iams.toml` are for the front machine then, and the file is still only on the back
machine: the front gets those settings from there that a server needs, and no others.

- **Somebody with root on the front machine has what an intruder in the server has**, see
  [what that is](docs/THREAT_MODEL.md#if-the-server-itself-is-taken-over): they can use what people send
  while they are there, but can't sign in as anybody else, make tokens or give rights, and the audit log is out of
  reach. It isn't a potential loss of everything. Install that machine anew, give it
  a new key and enter that in `[back]`.
- **The two know each other by their keys alone.** No authority can vouch for anybody else. The back
  machine writes down who comes and goes (`front.connected`, `front.gone`), and tells your
  `security_contacts` if anybody else tries (`front.refused`), or if two machines have the same key.
- **Let only the front machine connect to that port**, and don't let the front machine connect to the database.
- The back machine makes no exception for the front when it starts: it creates accounts from the configuration file
  and signs them itself, before it lets anybody in.
- If the connection breaks, the front ends, and starts again if systemd looks after it. The back
  machine goes on, and what it knows about attacks stays. Without the back machine, nobody can sign in.
- Both need the same version of IAMS, Linux, and clocks that agree within a minute. Update the back machine
  first, then the front.
- Each back machine has one front. Several pairs work like [several
  instances](#postgresql): the back machines share a master key, and the front machines have none.

#### If somebody had a whole machine

Processes on one machine keep an intruder in the server away from the keys. They don't against somebody
who has **root on the machine with the key keeper**, or got through its kernel. Take that as a loss of the *whole*
installation, not of one instance: every instance has the same master key, and with that anybody can read the
sealed secrets, sign accounts and write an audit log. No program can be sure to notice that on the machine
itself, because everything it asks can lie. So prepare for it elsewhere:

1. **[Keep the audit log on another machine](#keep-the-audit-log-where-an-intruder-cant-reach-it).** It hears of an
   alarm before an intruder gets an answer, of silence within a minute, and of a changed audit log. It is also what
   tells you afterwards since when things weren't true.
2. **Put the internet in front of it** as described above, so that a hole in the server is not yet a hole in that machine.
3. **Keep the keys for tokens [in an HSM](#keep-the-key-for-tokens-in-an-hsm)**, which nobody can copy.
4. **Have [backups](#back-up-and-go-on-after-losing-everything) that only a recovery key opens**, somewhere this machine
   can't delete them.

When it has happened, stop *all* instances, not only that one. Read the audit log at the collector to find out
since when. Then go on from a backup, on machines that were installed anew, with new passwords for the database and the
mail server and [with a new master key](#a-new-master-key-if-somebody-was-root): whatever was made with the old one
counts for nothing then. An instance that still has the old one doesn't start with the new store.

#### As a service or in a container

[`deploy/iams.service`](deploy/iams.service) (systemd) and
[`deploy/Containerfile`](deploy/Containerfile) run IAMS as a user of its own,
with a read-only system, no capabilities, and no shell in the container. The
commands to install them are at the top of each file.

#### Commands on the server

- **You can start them as root.** They go on as the user whom `data_dir` belongs to, and
  leave no files behind that the service can't open.
- **Only `iams serve` creates keys.** Every other command says so if there is no data at the
  place it looks at, and changes nothing.
- **A relative `data_dir` belongs to the folder of the configuration file**, wherever you
  start IAMS. With an absolute one, there is nothing to think about.
- **`iams check-config`** says which settings switch a defence off, or as good as.

#### Older systems and small machines

A program built on a new distribution usually doesn't start on an older one,
because of its C library. A static build has none and runs on all of them:

```sh
rustup target add x86_64-unknown-linux-musl    # and the package musl-tools
cargo build --release --target x86_64-unknown-linux-musl -p iams-server
```

The same file was tried on RHEL 8 and 9 (as AlmaLinux and Rocky Linux), Ubuntu
18.04, Debian 11 and Amazon Linux 2, and on kernels 4.15, 4.18 (RHEL 8), 5.4 and
5.15. It needs no special instructions of the processor; without those for AES and
SHA-256 it is slower. For ARM64, use the target `aarch64-unknown-linux-musl`.

See what a machine can do, and which settings fit it:

```sh
iams check-hardware
```

Checking a password takes memory on purpose, 19 MiB with the settings that come
with IAMS. IAMS checks only as many at once as there are processor cores and as
fit in a quarter of the memory; the others wait for their turn. So a flood of
sign-ins makes a small machine slow, but doesn't bring it down.

IAMS remembers 50,000 sign-ins that nobody has finished, which takes 200 MB at the very
most with the file store. If there are more, the oldest of those go that are as far as most
of them are: when somebody opens the page a million times, that is pages where nothing
was entered, and not the people who are looking for their phone.

#### Many connections

Nobody can keep others out by opening connections and leaving them open. A request has a
minute to arrive and be answered, which is plenty for a slow phone, and a connection without
one is closed after two and a half minutes. When there are too many, those are closed that
have kept IAMS waiting longest, and whoever comes next gets in. One address can have a
quarter of them. For proxies in `trusted_proxies`, that limit doesn't apply, and they decide
themselves how long to keep a connection.

How many there can be depends on the machine: up to 10,000, with 64 KiB of memory for each
and an eighth of the memory at most, and three quarters of the files that IAMS may open. A
request with its headers can have 16 KiB, and more in one of 16 connections. It
asks the system for as many as it is allowed to have (`LimitNOFILE` in the systemd unit,
`--ulimit nofile` for a container). With the 1,024 that some systems allow, that is about
750 connections. An `admin_bind` has an eighth of them to itself.

#### A database role with few rights

By default IAMS creates and updates its own tables, so its database role may
also drop them. To rule that out, use two roles: the owner of the tables for
upgrades, and one that can only do the daily work.

```sh
psql -c "CREATE ROLE iams_app LOGIN PASSWORD '...'"
# With the owner's URL, once and after every upgrade of IAMS:
IAMS_DATABASE_URL='postgres://owner:...@db.internal/iams' \
  iams prepare-database -c iams.toml --role iams_app
# From then on:
IAMS_DATABASE_URL='postgres://iams_app:...@db.internal/iams' iams serve -c iams.toml
```

`iams_app` can't delete users, roles, applications or tenants, or touch the
tables themselves. It can write to them, but IAMS ignores accounts and roles
that it hasn't signed. Never use a PostgreSQL superuser: it can run programs on
the database server. IAMS warns about that, and refuses with
`isolation = "require"`.

#### Keep the master key in the TPM chip

Most PCs since 2016 and many servers have a TPM 2.0 chip, and virtual machines
can be given one. With systemd 250 or later (RHEL 9, Debian 12, Ubuntu 24.04), it
can encrypt the master key, so that a stolen disk or a backup of the whole system
is no use without this one machine:

```toml
[server]
master_key = "credential"   # only from the service manager, never from a file
```

[`deploy/iams.service`](deploy/iams.service) has the commands. Without such a
chip, `--with-key=host` in the same place still keeps the key out of the data
folder and its backups. Somebody who is root on the running machine gets at the
key either way.

The identity of a [key keeper](#approve-the-key-keepers-that-share-a-database) can go the same way, as the
credential `iams.keeper-key`:

```toml
[server]
keeper_key = "credential"
```

#### Replace the key for tokens

`iams keys rotate` makes a new one, and the next start uses it. From then on, nobody needs the
secret half of the old one, so IAMS deletes it. The public half stays trusted for a week, for what was
signed before and for other instances that you restart later, and then it is forgotten, too.

If somebody may have a copy of the old key, don't wait: `iams keys rotate --forget-older` and a restart.
Everything that was signed with it is refused from then on, and applications get new tokens by
themselves. They look up the public keys at `/jwks.json`; some keep them for some hours. With several instances, do
it at one of them, put a copy of its folder `signing` in place of that of the others, and restart them right
after one another: until then, they don't know the new key, and still trust the old one. Backups from before have
the old key, so make a new one now, and if you ever restore an older one, run the command again after that. If somebody may
have the **master key**, that isn't enough: see [what to do then](#a-new-master-key-if-somebody-was-root).

#### Get the master key from a KMS, an HSM or a vault

IAMS can also run a command at each start that prints the master key. The disk then has it only in a form
that nobody can use without asking the KMS, which can refuse, and has a record of who asked:

```sh
# Once. Keep a copy of data/master.key offline, then delete it here.
aws kms encrypt --key-id alias/iams --plaintext fileb://data/master.key \
  --query CiphertextBlob --output text | base64 -d > /etc/iams/master.key.kms
```

```toml
[server]
master_key_command = ["/usr/local/bin/aws", "kms", "decrypt", "--key-id", "alias/iams",
  "--ciphertext-blob", "fileb:///etc/iams/master.key.kms", "--query", "Plaintext", "--output", "text"]
```

- **Any program will do** that prints the key: 32 bytes, as they are or in base64, or what is in
  `data/master.key`. `gcloud kms decrypt`, `vault write -field=plaintext transit/decrypt/iams` and
  `pkcs11-tool --decrypt` are others. What it says on its error output is in IAMS's log.
- **It gets no environment** except a `PATH`: IAMS's own may have passwords in it. Let the machine sign in to
  the KMS by its own identity, such as an instance role. If the program needs a variable, begin the
  command with `"/usr/bin/env", "AWS_PROFILE=iams"`. A secret there would be in a file next to the one
  that it protects.
- **The key keeper runs it**, before it locks itself in and before anybody can reach IAMS. The other
  two processes never have the key, and nothing of it is written anywhere.
- **The limits of the systemd unit** are also there for the command: no home folders, no devices, and no
  memory that is both writable and executable, which some programs need.
- **If the KMS doesn't answer**, IAMS doesn't start. Once it is running, it doesn't need the KMS any more.
- Whoever is root on the running machine gets at the key either way, by asking as IAMS does. But you can
  see it in the log of the KMS, and end it there.

Tried with OpenSSL, with `pkcs11-tool` and SoftHSM, and with the AWS program against a stand-in for
the KMS. The others follow their documentation.

#### Keep the key for tokens in an HSM

Whoever has the key that signs tokens is anybody they like, in every application, and nobody notices.
Attackers go for it: in 2026 they [took such keys from Apereo CAS
servers](https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/).
In an HSM, it can be used, but not copied. IAMS asks for each signature in the language of SSH agents
(RFC 9987). OpenSSH's agent speaks it, and passes the question on to any HSM with a PKCS#11 library:

```toml
[server]
signing_agent = "/run/iams-agent/agent.sock"   # in a folder of its own
signing_key = "SHA256:bAQd+15yMk/iAQPHXq1Y..."  # as `ssh-add -l` shows it
```

Where `$LIB` is the PKCS#11 library of the HSM:

```sh
pkcs11-tool --module $LIB --login --token-label iams --keypairgen \
  --key-type EC:prime256v1 --id 01 --label tokens
ssh-agent -D -a /run/iams-agent/agent.sock &     # as the user of IAMS, or it refuses to talk to IAMS
SSH_AUTH_SOCK=/run/iams-agent/agent.sock ssh-add -s $LIB     # asks for the PIN
```

- **The key** is for ECDSA with P-256 or Ed25519. Make a new one for IAMS alone, and have it sign without
  a touch or a question. All instances with one database need the same one.
- **Only the key keeper** talks to the agent. The process that faces the internet can't reach it, and
  neither can the porter, if the socket has a folder of its own. IAMS checks each signature before it
  gives out a token.
- **Moving there**: set both lines and restart. IAMS then deletes the secret half of the old key and
  trusts the public half for a week, so tokens that were signed before stay good. If somebody may have
  copied that key before, don't wait: delete its file in `data/signing`, the one with `replaced_at`, and
  restart again. To go back, remove the lines, and IAMS makes a new key of its own.
- **Another key**: put it into the HSM, change `signing_key`, and restart. The one before stays trusted
  for a week from then on. You can also go back to it.
- **If the agent ends**, IAMS ends, too, because the key keeper can't open a new connection once it is
  locked in. The audit log then says `system.signing_agent_lost`. The systemd unit starts IAMS again
  every five seconds until the agent has the key again.
- Whoever takes over the key keeper or the whole machine can have tokens signed while they are in
  there, but not afterwards.

Accounts, roles and the audit log are signed and sealed with keys that come from the master key, not
from the HSM. Tried with OpenSSH 9.6 and SoftHSM, not with an HSM that you can touch.

### Back up, and go on after losing everything

A backup is one file with everything that IAMS needs to go on somewhere else: accounts, roles,
applications, the master key, the keys for tokens, the audit log and the configuration file. It is
encrypted for *recovery keys*. The machine needs only their public halves to make backups. So whoever takes
it over can't open any of them, neither those of today nor those of last year.

1. Make a recovery key, best on another computer. Make a second one and keep it somewhere else: each of
   them opens every backup alone, and without any, nobody does. They are short enough to be printed and
   put into a safe.

   ```sh
   iams backup new-key recovery-1.key
   ```

   With `--passphrase`, it takes one to use the key, so that finding it isn't enough. Do that if it isn't in a safe, and
   only if the passphrase is certain to be there on the worst day: without it, the key is worth nothing.

2. It prints the public half, for the configuration file. That one is no secret.

   ```toml
   [backup]
   recovery_keys = ["iams_backup_to_...", "iams_backup_to_..."]
   ```

3. Have this run every night, for example from cron. IAMS can go on in the meantime. The folder has to
   belong to the user of the service, also if root starts the command. It fails if something is
   wrong, such as an audit log that somebody has changed.

   ```sh
   iams backup create -c /etc/iams/iams.toml /var/backups/iams
   ```

4. **Take the file away from the machine**, to where the machine can't delete it: let another machine fetch
   it, or use storage that keeps everything for some weeks, whoever says otherwise. Intruders who want to be paid
   look for backups first. Do the same with `data/audit.jsonl`, more often if you can. A later log says
   what has changed since the backup.

5. Look into one now and then. This needs neither the server nor its configuration, and changes nothing:

   ```sh
   iams backup check iams-20261228-020000.backup --key recovery-1.key
   ```

If there was no backup for 8 days, the `security_contacts` get mail: one that has stopped weeks ago is usually
noticed on the day that somebody needs it. Change that with `remind_after_days`, or switch it off with 0. If
one of several instances makes the backups for all, the others don't complain.

Not in it: passwords in environment variables (for the database, for the mail server), keys that are
in an HSM, the list of leaked passwords, and who is signed in.

A master key [from a KMS or a vault](#get-the-master-key-from-a-kms-an-hsm-or-a-vault) is in it as well, so
that you can go on without that service. It makes the recovery keys worth as much as the key in the KMS.

#### Go on from a backup

This takes a machine with IAMS, an empty data folder that belongs to the user of the service, and an
empty database if you use PostgreSQL (with a [role with few rights](#a-database-role-with-few-rights), run
`iams prepare-database` first). It never writes over anything. If you need the configuration file, add
`--settings-to iams.toml` to the check above.

```sh
iams backup restore iams-20261228-020000.backup --key recovery-1.key \
  --digest 5f1c... --log audit-copy.jsonl -c /etc/iams/iams.toml
```

- **`--digest` says that it is the real one.** Anybody who knows the public half of a recovery key can make a file that
  looks like a backup of yours, with an account of their own in it. So compare it with what
  `iams backup create` printed that day; the mail with the [end of the audit
  log](#notice-when-somebody-cuts-off-the-audit-log) has it as well. A later log that knows of the backup is good enough,
  too. If you have neither, and know where the file was all the time, say `--not-on-record`.
- **It takes only what is exactly as it was made.** It says how old the backup is, who can administrate, and which
  accounts, roles and applications IAMS hasn't written: those are left out.
- **`--log` takes a later copy of the audit log**, if there is one anywhere, and that of each other
  instance. What was taken away since the backup is taken away again: disabled accounts, roles, sign-ins,
  used recovery codes, old secrets of applications. The command lists what was made since and has to be made
  again, and whose password or passkey was changed since: those have the old one back.
- **`--intruder-since 2026-12-26T14:30:00+11:00`** is for when somebody else may have been in before the backup
  was made. Accounts that were made or changed since then are switched off until you have looked at them
  (`iams enable-account`), and such roles and applications are left out. What counts is when the
  key keeper has signed something. Better still, take a backup from before that time. If the machine is
  still there and nobody was root on it, [`iams take-back`](#which-command-after-a-break-in) loses less.
- **It names what the audit log can't explain.** Whoever has copied the master key can sign an account of their own,
  with any date they like. IAMS can't tell that it isn't genuine, but the log doesn't have it. With
  `--intruder-since`, those are switched off or left out as well, also if the store had them long before that. If
  you have several instances, pass the logs of all of them, or the changes that were made at the others look the
  same. In accounts that are switched off for this, no password, passkey or role is left. `restore` doesn't bring back anything like that unless you say so: it names them, and ends with an error. If
  you know where all of them come from, add `--keep-unexplained`.
- **Everybody has to sign in again.**
- **If there are several instances**, stop all of them first, restore at one of them, and start the others again. What
  is restored is newer to them than anything they remember, so nobody is turned away.
- **If there was an alarm** in the last hours before the end, [nobody new gets in](#after-an-alarm-nobody-new-gets-in)
  at the new place either, and the command says until when. `iams enable-account` works all the same.
- **If it is interrupted**, run the same command again. IAMS doesn't start with half of a backup.
- **It says whose recovery keys open the backups from now on**, and which of them are new. Somebody may have added
  one of their own to the configuration file.
- **If there were [operators](#commands-that-need-the-approval-of-somebody-elsewhere)**, the configuration file has to name
  the same ones, with the same recovery keys. If others are right from now on, add `--operators-anew`.
- It is on record as `system.backup_restored`, and the `security_contacts` get mail: whoever has the machine could
  otherwise go back to a day on which they still knew a password.

**How to know that it is a real one.** Nobody can change a backup. But whoever has taken over the machine can
make a false one, and say that it is from last week. Each backup is in the audit log
(`system.backup_made`) with its SHA-256 digest, so a copy of the log that has left the machine in time
tells them apart. If you give one to `restore` that goes on after the backup and doesn't have it, it refuses. If somebody
may have the master key, they can write such a log, too. So with `--intruder-since` or `--new-master-key`, only the
digest counts, from a mail or a note that is older than the break-in.

#### A new master key, if somebody was root

Whoever was root on the old machine may have a copy of the master key, and the backup has the same one. With
that they can sign an account of their own and open what is sealed, wherever IAMS runs by now. So go on
from the backup with a new one:

```sh
iams backup restore iams-20261228-020000.backup --key recovery-1.key --digest 5f1c... --log audit-copy.jsonl \
  --intruder-since 2026-12-26T14:30:00+11:00 --new-master-key -c /etc/iams/iams.toml
```

It takes the digest, and a time: a new key alone would give everything that the intruder has added a new
signature. If nobody was on the machine and the key was only seen by somebody, say `--nobody-was-in` instead.

Everything above applies here, too. The old keys only say what is genuine and what was taken away.
Then IAMS seals and signs everything with the new key, and what comes from the old one counts for nothing any
more: accounts, tokens, sign-ins, known browsers, links in e-mails, decoys. People keep their accounts, roles
and passkeys. What else happens:

- **Passwords that were typed since `--intruder-since`** don't count any more, nor do the authenticator apps and
  recovery codes of those accounts: whoever was on the machine may have read along. Invite their owners. This goes by
  the audit log, and root can take lines out of that, so a copy that has left the machine in time is worth more.
- **`--forget-passwords`** does that with all of them. Whoever has a copy of the store and the old key can try out
  guesses at home, as fast as their computers can. Good passwords last, others don't. With this, only passkeys
  are left, so make sure that at least one administrator has one: `iams backup check` says who they are.
- **Authenticator apps** of all others still work, but their seeds were sealed with the old key. The command
  lists who has one. Ask them to set it up again, or better, a passkey. It lists applications with a secret as well:
  give them new ones.
- **An application that has got another secret or key after the backup**, going by the logs, doesn't get in before it has
  a new one: the one in the backup may have been replaced because somebody else had it.
- **What nobody can open doesn't hold up the others.** An account whose password or app can't be opened with the old key
  loses both and needs an invitation, and an application like that needs a new secret.
- **There is a new audit log.** It begins with `system.master_key_replaced`, with the digest of the old one, which is
  next to it (`data/audit-until-20261228.jsonl`). `iams backup check` with that old backup and
  `--log` tells whether it is whole. Keep them together.
- **If the master key comes from a TPM, a KMS or an HSM**, add `--new-key-to new.key`. The new one
  goes into that file and not into the data folder. Put it where the settings get it from, and delete the file.
- **Everything else that comes from the master key is new, too.** Whoever has written down a certificate or a public
  key of IAMS needs the new one. Applications that use OpenID Connect fetch it by themselves.
- **If there are several instances**, set the others up anew with the new `master.key` and the folder `signing`. One that
  still has the old key doesn't start with this store, and says why.
- **No browser is known any more**, so [policies](#rules-who-when-from-where-and-how) with `device = "known"` keep people
  out for a day, and those with `device = "confirmed"` until the browser is confirmed again. The command names them.
  Make an exception for whoever has to get in before that.
- **If the server has [a machine of its own](#give-the-internet-a-machine-of-its-own)**, the connection to it has a new key as
  well, because that isn't in the backup. `iams link-key data/link.key` shows it; it goes into `front.toml`. Install the front
  machine anew as well if you can't rule it out there.
- **Do it on another machine**, or on one that was installed anew. The old one stays as it is, and somebody can look
  into it. Change what else it knew: the passwords of the database and the mail server, the key of its
  certificate, tokens of systems that say who works there. A key for tokens in an HSM stays the same;
  make a new one there if somebody could use it.
- **Make a new backup afterwards.** The old ones have the old key in them.

There is no command that replaces the key in a running IAMS. If somebody was root, nothing on that machine can be
relied on, including the program that would do it.

#### If you have copies, but no backup

Everything that is sealed or signed depends on the master key,
`data/master.key`. Without it, nobody can sign in with a password or an authenticator app any
more, and IAMS doesn't start: it never makes up a new key while something needs
the old one. What remains are the accounts and their passkeys: move
`data/signing` and `data/audit.jsonl` away, and start IAMS once. It makes a new key, says that
the store belongs to another one, and ends. Then have it sign the accounts again with
`iams sign-records --accept`. How long nobody has [used them](#accounts-that-nobody-uses)
is counted from that moment.

IAMS doesn't start with a store that belongs to another master key, and says so. In one
from before version 0.3, it ignores what is there. In both cases `iams sign-records` lists the
accounts, roles and applications; with `--accept` it signs them. Stop IAMS first: only one
process at a time writes to the audit log.

It also lists what IAMS has created from the configuration file and can't find any more
(`missing`). That is never created again by itself, because somebody who can write to the
store could get an account back that way, with the password from the file. IAMS warns at
every start (`system.record_missing`). If you have started over with an empty database,
`--accept` creates everything again. If you have removed something for good, take it out of
the configuration file, too.

**If something is missing in the store, or it is an old one,** IAMS says so, in its log and by mail to the
`security_contacts`. It compares the store with the audit log at every start, and looks every five minutes whether
anything has been taken out, or less often if that takes long:

| Event | What it means |
|---|---|
| `system.records_gone` | Accounts, roles or applications were there and aren't any more. Nothing in IAMS deletes them |
| `system.store_older` | The store has none of the last changes that the audit log knows of: somebody has put back an older copy, or it couldn't be written to. Or it has older versions of several accounts again while IAMS is running (`counts: after a restart`) |
| `system.record_outdated` | The same for one account |
| `system.long_silence` | The last line of the audit log is more than a day old. If the machine was switched off, that is all. If it goes on from an old snapshot, everything since then is undone, and nothing else in it says so |

If there is [something in it that no instance has signed](#when-somebody-uses-a-copy-of-the-keys), it says that as well.

Each is said once. If you have done it yourself, there is nothing to do; `iams sign-records --accept` before
the start says so in advance, for example if you had to delete somebody's data from the database.

**While IAMS is running, older versions don't count:** nobody can use an account of which the store has
had a newer version. After a restart of all instances they do, because then IAMS can't tell a store that you have restored
from one that somebody else has put back. Passwords that were replaced work again, whether or not you say
`--accept`. So stop IAMS before you put back an older store. If the mail comes and it wasn't
you, don't restart IAMS until the newer versions are back.

**What a restored store doesn't bring back:** accounts that were disabled since the
copy was made, sign-ins that were ended, and roles that were taken away. IAMS finds them in
`data/audit.jsonl` and brings the store up to date within seconds. Passwords, passkeys and
authenticator apps are as they were at that time. If you replaced the secret of
an application since then, replace it once more: the old one is refused.

If you restore a store that is more than a few weeks old, also delete
`data/unused.since` before you start IAMS. Otherwise it goes by the old dates, and switches
off people who were there only yesterday.

### Upgrading from v0.2

1. **Stop every v0.2 instance before starting the new version, and back up the
   store and `data/master.key`.** An older one doesn't know about signatures,
   passkeys and alerts and would drop them from any user record it saves, which
   makes the record worthless. With PostgreSQL and a role of few rights, run
   `iams prepare-database` before the first start.
2. **The first start signs every account, role and application as it finds
   them** and encrypts the password hashes. Have a look at who is in there
   first: it can't tell an account that an intruder made last month from a real
   one. Going back to v0.2 afterwards takes the backup. It does this only if the audit
   log of v0.2 is still in `data_dir`. Without it, for example after moving to
   another machine or in a container without a volume, IAMS says that it ignores what is
   in the store: use `iams sign-records --accept` once. With several instances, only the
   first one that you start signs something. `system.records_signed` in the audit log, and in
   the mail to the `security_contacts`, should come once.
3. **Everybody signs in again once.** Sessions from before can't be checked by the
   new rules.
4. **Administrators need a passkey or an authenticator app** to use the admin
   API. They can add one at the next sign-in.
5. **Admin tools ask for one area at a time**: `iams:admin:users`,
   `iams:admin:recovery`, `iams:admin:roles` or `iams:admin:clients` in place of
   `iams:admin`, and not together with `iams:account`. In a client's `scopes`,
   `iams:admin` still works and allows all four.
6. **Roles are assigned after creating a user**, with
   `POST /users/{id}/roles`; `roles` in `POST /users` is refused.
7. **Applications that may use IAMS's own APIs** (any `iams:` scope) are added in
   the configuration file, no longer through the admin API.
8. IAMS now contacts `api.pwnedpasswords.com`, unless you use a local list or
   turn it off.
9. **Signing in with a password now lasts 14 days** instead of the 30 of the
   refresh token, unless leaked passwords aren't checked at all. See
   `password_recheck_secs`.
10. **The file store moves** from `data/store.json` to `data/store/store.json` at
    the first start. Backups that name the file need the new path.
11. **One IAMS per `data_dir`.** A second one on the same folder now waits 15
    seconds and gives up. Several instances need a folder each, as before, with
    copies of the keys.
12. IAMS now closes private files in `data_dir` that other users of the machine
    could read, and says which.
13. **Administrators sign in again when they change networks**, or when their tool
    hasn't asked for a new token for 15 minutes. See `admin_same_network` and
    `admin_idle_max_secs`. Behind a reverse proxy, set `trusted_proxies`, or
    everybody seems to come from the same network.
14. New client secrets and refresh tokens are 57 characters long. Old client
    secrets go on working.
15. **Password settings below what OWASP recommends are refused**
    (`argon2_memory_kib` and `argon2_iterations`), for example 16384 with 2.
    `iams check-hardware` lists the ones that are allowed. Hashes that were made
    with weaker ones go on working and are replaced at the next sign-in.
16. **Replace the installed `iams.service`** with the one from this version if you
    took it from an earlier build. With systemd before 254, that one kept IAMS
    from isolating itself. The log said so: `not completely isolated`.
17. **With `[email]`, people without a second factor get a code by e-mail** when they
    sign in with a browser for the first time, which after the upgrade is once for
    every browser that IAMS doesn't know from an earlier alert. Check that mail arrives
    (`iams test-email`), or set `new_browser_code = "during-attacks"`.
18. IAMS now sets the cookie `iams_device` in any case, not only with `[email]`.
19. There are new tables and columns for PostgreSQL. With a role of few rights, run
    `iams prepare-database` again, also if you come from an earlier build of v0.3.
20. **Accounts that nobody uses for 45 days are switched off** from now on. Counting starts
    with the first start of this version, so nobody is switched off earlier than 45 days
    after it, and with `[email]` everybody concerned is told a week before. Is there an account
    that has to work without ever being used? See
    [Accounts that nobody uses](#accounts-that-nobody-uses).
21. **Everything from the configuration file is created once.** What is there at the first start
    of this version counts as created. If you remove an account, a role or an application from
    the store later and want it back, use `iams sign-records --accept`.
22. **A container needs its volume for `data_dir`.** If it only gets the keys from elsewhere,
    it goes on working with a database that is in use, but creates nothing that you add to the
    configuration file, and doesn't know who was disabled before it started.
23. Lines of the server in the system's log now begin with `[server]`. If something of yours
    looks for lines of IAMS at the beginning, adapt it. A server that has lost its key keeper
    ends with the exit status 3.
24. **During an attack, everybody in a new browser sees another page after the password**, "One
    more step", whether it was right or not. Tell those who help people with signing in. An
    account without an e-mail address and a second factor can end up closed to new browsers, until
    its owner signs in with one they have used before, or an administrator unlocks it: see
    [When somebody attacks](#when-somebody-attacks).
25. **A busy server says so**: `/login` and `/token` can answer with the status 503 and
    `Retry-After` instead of taking a minute. Applications should try again after that time.
    `rate_limit_per_minute` now also limits how many passwords from new browsers, and how many
    wrong secrets of applications, may come from a larger IPv6 network: twice as many from a /56,
    eight times as many from a /48.
26. **Pages of other sites can't use IAMS in the name of their visitors.** The sign-in page doesn't
    open in a frame and isn't loaded in advance, forms of other sites are refused (other
    subdomains of yours are other sites, too), and `/introspect` only answers servers.
    Applications can still look in a hidden frame whether somebody is signed in (`prompt=none`),
    and use `/token` from a script. What other sites send in these two ways has a limit of its
    own, `rate_limit_per_minute` once more.
27. **Wrong codes lead to longer pauses** for new browsers from the fourth lockout on: 1, 4, then 24
    hours. The browsers that people have used before and passkeys go on working, and
    `POST /users/{id}/unlock` ends a pause.
28. **Going back to an earlier version** takes the backup of the store, also with an earlier
    build of v0.3: that one doesn't know about sign-ins that have ended and tokens that were
    used, and would take a stolen token for one that never existed.
29. **Administrators get an e-mail when an account is created in their name**: at once for the
    first, and together for the ones that follow within ten minutes. If a tool of
    yours creates accounts, the administrator whose sign-in it uses gets them.
30. **User names that don't exist look different in the audit log**: `co… (5f0c9a7be1d24386)`
    in place of what was typed, in `auth.password`. If something of yours evaluates those,
    adapt it. What is in the log already stays as it is.
31. The mail to the `security_contacts` can come more often than once an hour now, if
    different things happen: once an hour is for each kind.
32. **Browsers that accounts know stay known.** The first start signs what the store says about
    them, once (`system.browsers_signed`). After that, only those count that somebody has
    signed in with. An instance with a new data folder signs nothing, so if that is where you
    begin, people get a code by e-mail once more.
33. **A restart makes people begin again who are signing in at that moment**, and nobody else.
    Wrong passwords of the last minutes and the last code of each authenticator app are in a
    new file, `data/guesses`. It needs no backup.
34. **A relative `data_dir` now belongs to the folder of the configuration file**, no longer to
    the one that IAMS is started in. If your data is in the latter, IAMS goes on with it, and
    says at every start which line to write into the configuration file.
35. **`iams audit verify` fails if there is no log**, and only `iams serve` creates keys. If you
    have used a command like `iams decoy secret` before the first start, start IAMS first.
36. **Commands that you start as root go on as the user whom `data_dir` belongs to.** If an
    earlier version has left files of root there, IAMS says so and how to change it.
37. **`trusted_proxies` can't be everybody any more** (`0.0.0.0/0` or `::/0`): anybody could
    then pretend to have any address. List the proxies themselves. The same goes for every
    network larger than a `/8`, or a `/7` with IPv6.
38. **The server no longer gets to other services on this machine through socket files**, except
    for its database. If that is one of them, `isolation = "require"` now needs Linux 6.12 and
    permission to use user namespaces. A cache for names (`nscd`) isn't asked any more. Names
    that end in `.local` still work with Avahi if one of them is in the settings.
39. **Connections have limits** (see [Many connections](#many-connections)). If you have taken the
    systemd unit from here, add `LimitNOFILE=16384`.
40. **A refresh token counts once for the key keeper, too.** Nothing changes for applications, which
    have never been able to use one twice.
41. **A passkey, an authenticator app or recovery codes from a new browser work a day later**, see
    [Passkeys](#passkeys). For the first day after the upgrade, every browser counts as new,
    unless people sign in with a passkey. The mail and the page say when it begins to work. Is
    everybody about to add a passkey on one day? Then set `new_sign_in_method_wait_secs = 0`
    until that is done. What people already have goes on working.
42. **IAMS is three processes now**, no longer two (Linux). `ps` shows them as `iams`, `iams-keeper`
    and `iams-porter`. The last one makes the connections, so a firewall rule or a security module
    that goes by the process has to allow it. Lines in the system's log that come from it begin with
    `[porter]`. Nothing changes in the settings and in the systemd unit.
43. **IAMS can connect to port 443**, to [tell applications](#tell-applications-when-somebody-is-signed-out)
    who was signed out, also if it looks up leaked passwords in a list of its own. It only does if you
    register an address. With `app_ports = []`, it can't.
44. **Applications can have [a key instead of a secret](#give-applications-a-key-instead-of-a-secret).**
    Nothing changes for those that you have. Once one has a key, you can't go back to an earlier
    version of IAMS, which wouldn't understand it.
45. **Codes for [programs on people's own computers](#programs-on-peoples-own-computers)** that are used
    in another network cause an e-mail to the owner of the account. For the admin API, they don't work
    any more. If you administrate IAMS with a program on another machine that you reach over SSH, sign
    in with a browser there, or set `admin_same_network = false`.
46. The `security_contacts` get mail when there is another administrator or application, and when an
    application gets another secret or key. If a script of yours replaces keys regularly, expect one each time.
47. Applications can be [kept in their own networks](#keep-applications-in-their-own-networks). Nothing
    changes for those that you have. Once one has networks, you can't go back to an earlier version of
    IAMS, which wouldn't understand it.
48. Roles can be [given for some hours](#administrators-for-some-hours). Nothing changes for those that
    people have. An earlier version of IAMS doesn't let anybody in who has been given one with an end.
49. **Several instances with one database [defend themselves as one](#postgresql).** The new tables
    come with the first start of the new version, or with `iams prepare-database` if the role
    of IAMS can't make any. Limits that used to count for each instance now count for all of
    them: `rate_limit_per_minute`, `admin_changes_per_hour` and the mail that an account can get
    in an hour. Raise the first two if you had divided them by the number of instances. An
    instance that hasn't been updated yet neither hears of attacks nor tells.
50. IAMS has [numbers for a monitoring system](#let-a-monitoring-system-watch). They are off
    unless you add `[metrics]`.
51. The `security_contacts` get mail once a week, even if nothing has happened, with
    [where the audit log ends](#notice-when-somebody-cuts-off-the-audit-log). `audit_log_mail_days = 0`
    turns that off. `iams audit verify` prints the end in another form than before. If the role of IAMS
    can't create tables, run `iams prepare-database` before the first start.
52. Instances with one database tell each other [whose account was disabled, signed out or relieved of
    a role](#postgresql). There are two more tables for that. Instances of an earlier version don't take part, so
    update all of them.
53. With `[email]`, whoever gets an account without a password from `POST /admin/v1/users` is
    [invited by e-mail](#invite-people) to choose one. The answer has `invited`, which says whether a
    message is on its way. Accounts that have been waiting for a password since before get one with
    `POST /admin/v1/users/{id}/invite`.
54. [Another system can say who works there](#let-another-system-say-who-works-there). Nothing changes
    without `[[tenants.provisioning]]`. Update all instances before you add one. Once the other system
    looks after an account, you can't go back to an earlier version of IAMS without the backup: it
    doesn't let those people in, and with the file store it also damages their accounts for later.
55. The master key can come [from a KMS, an HSM or a vault](#get-the-master-key-from-a-kms-an-hsm-or-a-vault),
    and the key for tokens can stay [in an HSM](#keep-the-key-for-tokens-in-an-hsm). Nothing changes without
    the settings for that. An earlier version doesn't start with a `data/signing` folder that has a key of an
    HSM in it: to go back to one, delete that file first.
56. **With several instances, look once whether everybody who should be disabled still is**
    (`GET /admin/v1/users`). If somebody changed their password at one instance in the very moment in which
    an administrator disabled their account at another one, it could be active again a few seconds later.
    Likewise, a sign-out could get lost, or a new password give way to the old one. Now both changes
    count. A single instance never had this.
57. [One sign-in can open all applications](#sign-in-once-for-all-applications). It is off until you set
    `session_max_secs`. Two things are new without it: ID tokens of people who have used a passkey say so
    (`acr` is `phr`), and there is an address where applications can send people who
    [sign out](#sign-out-of-all-applications). Update all instances before you switch it on. Once
    somebody has signed out of one browser, an earlier version doesn't let that person in any more, nor does it
    know an application that has got `post_logout_redirect_uris` or `own_sign_in`, so going back to one
    takes the backup of the store.
58. There is an [administrator console](#administrator-console) in the browser. It is off until there
    is a `[console]` section, and needs an address of its own. If your firewall or your log
    collector goes by processes, there is a fourth one then, `iams-console`. Applications that sign their requests
    can also [sign what somebody has seen](#sign-what-somebody-has-seen). `GET /admin/v1/users` can look for people
    now. Without parameters, it answers as before, with two more fields: `role_names` and `administrator`.
59. **An access token that was taken away could count again** at `/introspect`, UserInfo and for reading in
    the APIs, if somebody who can write to the database put back the account as it was before. Until the
    token ended, that is, 10 minutes by default. Now these go by what the key keeper knows as well.
    There is a new record, `system.record_outdated`, for an older version of an account in the
    database. After restoring a backup of the database, restart all instances, as before: until then,
    accounts that have changed since the backup can't be used, and the `security_contacts` get mail.
60. **`system.keeper_alarm` now means a break-in**, with
    [two rare exceptions](docs/THREAT_MODEL.md#known-gaps). Until now, people who had done nothing wrong could
    cause one, and got an error page. These were the ways: adding an authenticator app
    while signing in with a code from the mail somewhere else; signing in, or removing an app that somebody else
    had added, in the second in which the app began to count; pressing the button for a new password twice; taking an
    account back several times in 15 minutes while strangers were locking it; using an old copy of one's own cookie
    more than 100 times in an hour; and for administrators, saving a setting of an application again as it was, writing
    an address with `%2D` for `-`, making many changes to applications that use IAMS's own APIs, asking for a list with a
    token in its last seconds, and working on in the second in which a role that they have for a while ends. If you find
    such an alarm in an older log, look at what that person was doing before you treat it as a break-in.
61. `iams backup` makes [backups](#back-up-and-go-on-after-losing-everything) that only a recovery key opens,
    and goes on from one. Nothing changes without `[backup]`. If you copy the data folder and the
    database yourself, that still works, but such copies are worth as much to a thief as the machine.
62. **After an alarm of the key keeper, [nobody new gets in for 4 hours](#after-an-alarm-nobody-new-gets-in)**: no
    administrator can create an account, give a role or change an application until then (`alarm_hold_secs`).
    That goes for alarms from before the update as well, if they are less than 4 hours old. Those about guessed
    passwords and about copies of a session are left out. For any other one that you have looked into, set
    `alarms_since`. While instances of an earlier version are still running, those hold nothing up.
63. **How long an answer took could tell strangers which accounts exist**, if the database is far away or
    the server very busy: with 40 ms to the database and back, a wrong password took 1 second for a name
    that somebody has, and 0.6 seconds for one that nobody has. Now both take the same. If your database is
    that far away, it may be worth moving it closer all the same: people wait that long whenever they sign in.
64. [Policies](#rules-who-when-from-where-and-how) can say when, from where, with which computer and how somebody
    gets into an application. Without `[[tenants.policies]]`, nothing changes. With them, sign-ins from before count
    only as far as the policies allow, so some people sign in again. Earlier versions don't know these
    settings and refuse to start with them. If you go back to one, take them out, and remember that nothing of
    this holds then. If you restore a database in which the organisation has another number, IAMS doesn't
    start until you say with `iams sign-records --accept` that it is the right one.
65. **IAMS says if accounts have been taken out of the database**, or if it is older than the audit log. If you have
    deleted some there yourself, there is one mail about it after the update. The first start writes into
    the audit log which version of every account, role and application there is (`system.records_found`, one
    line for each hundred): about 1 MB for 10,000 accounts, and 95 MB for a million. The key keeper then
    takes 250 MB more memory for a million, and 3 MB for 10,000. **What the store has at that moment counts as
    known**, also if somebody had copied your master key before and made an account of their own. If you aren't sure
    about that, look at the accounts and roles before the update (`GET /admin/v1/users` and
    `GET /admin/v1/roles`): is there anybody you don't know, or an administrator who shouldn't be one? If you know
    that somebody had it, go on [with a new one](#a-new-master-key-if-somebody-was-root).
    The `security_contacts` hear of `iams enable-account` from now on.
66. A new audit log has a random `log_id` in its first record. Until now, two instances that were started for the first
    time in the same second could have logs that begin alike. Then one of them reported that its log had been cut off
    (`system.audit_log_cut`) although nobody had touched it, and it wasn't noticed if the other one's really was. Logs
    that there are already stay as they are. If two of yours have the same first line, stop one of the two instances,
    move its log away and start it again.
67. [A collector on another machine](#keep-the-audit-log-where-an-intruder-cant-reach-it) can keep the
    audit log where nobody can change it who has taken over the one with IAMS. Nothing changes until there is
    an `[audit_collector]` section. An earlier version doesn't know that section, so take it out before you
    go back to one.
68. [The server can have a machine of its own](#give-the-internet-a-machine-of-its-own), without any keys. Nothing changes
    until there is a `[back]` section, which earlier versions don't know. Unlike before, a server can't write
    `system.stop` into the audit log itself: only the key keeper does, which knows when that is true.
69. `iams backup restore` can go on [with a new master key](#a-new-master-key-if-somebody-was-root), and `iams let-in` lets
    the owner of an account in who [can't get in any more](#accounts-that-nobody-uses). IAMS doesn't start any more if
    everything in the store is signed with another master key. Before, it started, and nobody could sign in.
70. [`iams take-back`](#take-back-what-an-intruder-has-left) undoes what was changed since a break-in. The audit log
    also has `record.signed` now for what `iams enable-account` does.
71. [`stop_after_alarm`](#after-an-alarm-nobody-new-gets-in) takes an instance with an alarm out of service. If you switch
    it on, IAMS also refuses to start if there was one in the past that you haven't looked into, with `alarms_since`.
72. **An alarm of the key keeper that nobody has looked into comes back as a mail once a day**, seven times. That goes for
    an old one from before the update, too. Look into it, and set `alarms_since`.
73. **`iams backup restore` wants to know that a backup is real**: with `--digest`, a later log that knows of it, or
    `--not-on-record`. With `--intruder-since` or `--new-master-key`, the log isn't enough. A new master key also takes
    `--intruder-since` or `--nobody-was-in`. If you have written these commands down for an emergency, add that, and keep the
    digest that `iams backup create` prints. The mail with the end of the audit log has it from now on.
74. [Operators](#commands-that-need-the-approval-of-somebody-elsewhere) can approve the commands that give power away.
    Nothing changes until there is an `[operators]` section, which earlier versions don't know.
75. `iams take-back --accept` and `iams sign-records --accept` refuse while another instance is using the same database.
    They go by the name that each connection has (`iams/...` as `application_name`), so update all instances first.
76. If somebody has removed `data/records.signed` or changed it, IAMS doesn't sign what is in the store any more: the audit
    log says that it was done. If you want that, use `iams sign-records --accept`.
77. **Update all instances within a day.** Each one marks what it signs from now on, and [believes in nothing without a
    mark](#when-somebody-uses-a-copy-of-the-keys). For a day after its own update, it takes others for instances of an earlier version,
    and for a week those that it has seen by then. After that, their tokens and changes count for nothing, and that is an alarm.
78. **Don't go back to an earlier version.** What it makes has no mark. So other instances refuse what it signs, and after the
    next update, a link from one of its mails would be an alarm.
79. The `security_contacts` get one mail for each other instance that starts for the first time, `system.instance_joined`.
80. `iams let-in` and `iams enable-account` change nothing about an account that IAMS hasn't signed as it is, and
    `iams sign-records --accept` takes the passwords and keys from it, unless you add `--with-sign-in-methods`.
81. `iams backup restore --new-master-key` of an earlier version brought back a secret or key of an application that had been
    replaced after the backup. If you have done that, give new ones to all applications that had got another one in that time.
82. With PostgreSQL and one instance, set [`only_instance = true`](#when-somebody-uses-a-copy-of-the-keys) under `[storage]`.
83. [Keeper membership](#approve-the-key-keepers-that-share-a-database) is optional. Existing deployments
    keep their current behaviour until configured. Never mix enrolled and unenrolled backends.
84. **Former keys for tokens end.** The first start deletes the secret half of each, and trusts the public half for another
    week. After that, nothing counts that was signed with one of them. See [how to replace the key](#replace-the-key-for-tokens).

## Applications

How applications sign people in, and out again.

### Connect an application

Point any standard OIDC client library at the issuer. It discovers everything
from `/.well-known/openid-configuration`.

| Endpoint | Path |
| --- | --- |
| Discovery | `GET /.well-known/openid-configuration` |
| Authorization | `GET /authorize` (`response_type=code`, PKCE S256 required) |
| Token | `POST /token` (`private_key_jwt`, `client_secret_basic`, `client_secret_post` or `none` for public clients; with a `DPoP` header, the tokens go with that key) |
| UserInfo | `GET` / `POST /userinfo` |
| JWKS | `GET /jwks.json` |
| Revocation | `POST /revoke` |
| Introspection | `POST /introspect` (confidential clients; same-tenant tokens only) |
| Accounts from another system | `/scim/v2/Users`, with a token of [its own](#let-another-system-say-who-works-there) |
| Signing out | `GET` / `POST /logout`, see [below](#sign-out-of-all-applications) |
| Sign-outs | IAMS calls the application, see [below](#tell-applications-when-somebody-is-signed-out) |
| Health / readiness | `GET /healthz`, `GET /readyz` |

Scopes: `openid`, `profile`, `email`, `offline_access` (refresh token),
`iams:account` (self-service API), and one for each area of the admin API:
`iams:admin:users`, `iams:admin:recovery`, `iams:admin:roles` and
`iams:admin:clients`. A request can include only one `iams:` scope.

### Give applications a key instead of a secret

A secret is in two places, travels with every request, and is what tools of attackers look for first
in repositories, backups and logs. An application that has a key keeps it to itself, and IAMS only
gets the public part (`private_key_jwt`). What the application sends is signed for one request, and
good for minutes.

```sh
# Where the application runs. The private part stays there.
iams new-client-key portal.pem
```

It prints the public part, for the configuration file, in place of `secret_hash`:

```toml
keys = [{ kty = "EC", crv = "P-256", x = "...", y = "...", alg = "ES256", kid = "..." }]
```

or for an application that exists already, whose secret then ends:

```sh
curl -X PUT https://id.example.com/admin/v1/clients/acme-portal/jwks \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"keys": [{"kty": "EC", "crv": "P-256", "x": "...", "y": "...", "alg": "ES256"}]}'
```

- **Any library** for OpenID Connect that knows `private_key_jwt` will do. `aud` has to be the issuer,
  and nothing else, as RFC 10070 asks for. Older libraries put the address of `/token` there and have
  to be told. `jti` and `exp` are needed, `exp` no more than ten minutes ahead, and send `iat`.
- **Keys** can be P-256 (`ES256`), Ed25519 (`EdDSA`), or RSA with 2048 bits or more and
  `"alg": "PS256"` or `"RS256"`. One that your cloud or a security module holds is even better, if
  you can get its public part as a JWK.
- **A new key**: register both, let the application change over, then register only the new one.
- **There is no way back** to a secret for that application. Register it again if you need one.

### Keep applications in their own networks

The servers of an application are usually in one place. Say where, and a stolen secret is no good
anywhere else. The same goes for a stolen key:

```toml
# In [[tenants.clients]], for a new application
networks = ["203.0.113.0/28", "2001:db8:5::/48"]
```

```sh
# For one that exists. [] means everywhere again.
curl -X PUT https://id.example.com/admin/v1/clients/acme-portal/networks \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"networks": ["203.0.113.0/28"]}'
```

- **If somebody uses the right secret or key elsewhere**, they are turned away as if it were wrong, and
  the `security_contacts` hear of it within seconds. It isn't a guess that went wrong: somebody has it.
- **What counts** is the address that the application's servers have when they call `/token`,
  `/introspect` and `/revoke`, not that of the people who sign in. In the audit log, it is the
  `source_ip`. Behind a proxy, IAMS needs `trusted_proxies` to know it.
- **If the servers move**, add the new network first. Until then nobody can sign in to the application.
- **Not for public clients**, such as pages that run in the browser: people use them from everywhere.

### Programs on people's own computers

Command-line tools and desktop programs have the browser come back to an address that begins with
`http://localhost`. There is a trick with that: a fake page starts such a sign-in, the browser ends up
at an address that nobody answers, with a code in it, and the page asks to copy that address "to
prove that you are human". Whoever gets it signs in as that person. A passkey doesn't help, because
the sign-in itself is genuine.

Program and browser are on the same computer, so IAMS notices when the code comes from another
network. What happens then is up to you:

| `localhost_codes` in `[security]` | |
| --- | --- |
| `"notice"` (default) | It works, and the owner of the account gets an e-mail with the button "This wasn't me", once a month for each network that they have never signed in from |
| `"same-network"` | It doesn't work, and they get the e-mail. Best if nobody uses such programs over SSH, or with a VPN that only one of the two goes through |
| `"anywhere"` | Nothing. The audit log doesn't have it, either |

Codes for the admin API never work in another network, unless `admin_same_network` is `false`.
IAMS doesn't offer sign-ins with a code to type in on another device (device flow), which is used for
the same trick.

### Sign in once for all applications

Without this, every application sends people to the sign-in page. That is safe, but it teaches them to type
their password wherever a page asks for it, and that is what fake pages live on. With this, they
sign in once, and the next application opens without a page:

```toml
[security]
session_max_secs = 28800    # 8 hours, then sign in again. 0 (default): every application asks
session_idle_secs = 3600    # or after an hour without opening an application
```

The price is a cookie that is worth something. Programs that steal cookies from browsers are an
industry, and a stolen one needs neither password nor passkey. So

| If | then |
| --- | --- |
| the browser can make a key that doesn't leave the computer ([Device Bound Session Credentials](https://www.w3.org/TR/dbsc/), at the end of 2026 mainly Chrome on Windows) | it has to prove every ten minutes that it still has it. That happens by itself, and people can take their laptop anywhere. What somebody copies is worth nothing on another computer, after those ten minutes at most |
| it can't | the session only works in the network where it was made. With `session_same_network = false` it works everywhere, for a thief as well |

The first one was tried with Chrome 159 on Linux, with a key in software, on a desktop and in the sizes
of phones, and not yet with a security chip (TPM). Browsers that don't know about it use the second one by
themselves.

These always take a sign-in of their own:

- **IAMS itself**: everything with an `iams:` scope, so the settings of an account and all of the
  administration.
- **Applications where you want that**, for example the payroll: `own_sign_in = true` in the
  configuration file, or `PUT /admin/v1/clients/{id}/own-sign-in` with `{"required": true}`.
- **Whatever an application asks for**: `prompt=login`, `max_age` if the sign-in is longer ago, and
  `acr_values=phr` if it was without a passkey. The ID token says when people signed in
  (`auth_time`), how (`amr`, and `acr` is `phr` for a passkey), and in which session (`sid`).
- **[Programs on people's own computers](#programs-on-peoples-own-computers)** show a page with
  "Continue as", because any program can open a browser and wait for the answer. So does
  `prompt=select_account`.
- Accounts for emergencies, everybody whose password has to be
  [compared with leaked ones](#refuse-leaked-passwords) again, and an application that sends the same
  browser here more than 30 times in an hour.

A new password, disabling an account, "This wasn't me" and everything else that signs somebody out ends their
sessions in all browsers at once, at every instance. The audit log has `auth.continued` for each application that was
opened this way, and `session.refused` when a cookie came from another computer or network.
Nobody gets into more than 100 applications in an hour with copies of the same cookie. Whoever tries has to sign in,
and `session.overused` is recorded once and mailed to the `security_contacts`: ask that person, because
somebody else may have their cookie, or the server.
`prompt=none` works with a redirect, and in a hidden frame if the application is under the same domain as
IAMS, like `portal.example.com` for `id.example.com`. In the frame of any other site, browsers send no
cookies, and the answer is `login_required`.

### Sign out of all applications

An application that has a button "Sign out" ends its own session and sends the browser to `/logout`
([OpenID Connect RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)):

```
https://id.example.com/logout?id_token_hint=ID_TOKEN&post_logout_redirect_uri=https://portal.example.com/bye&state=...
```

- **With an ID token of this session**, it ends at once. Without one, IAMS asks first, because any
  page can send people there.
- **Afterwards, the browser goes to** `post_logout_redirect_uri`, if you have registered exactly that
  address: `post_logout_redirect_uris = ["https://portal.example.com/bye"]` in the configuration file,
  or `PUT /admin/v1/clients/{id}/post-logout-redirect-uris` with `{"uris": [...]}`. Otherwise
  IAMS shows a page of its own.
- **The other applications** hear of it if they have a `backchannel_logout_uri` (next section). The message has a
  `sid`, and only the session with that number is over: the phone stays signed in. Whatever doesn't
  listen has to be signed out of by hand, and the page says so.
- **Refresh tokens** (`offline_access`) go on after that, as OpenID Connect wants it. To end those as well,
  use "sign out everywhere" (`POST /account/v1/sessions/revoke`).

### Tell applications when somebody is signed out

Disabling an account ends all of its tokens. But most applications make a session of their
own when somebody signs in, with a cookie of their own, and don't ask again for hours.
Whoever has stolen that cookie stays in. So IAMS can tell applications, in the way that
[OpenID Connect Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)
describes and many libraries understand.

It does so within seconds, whenever an account is signed out everywhere: by a new password, by
an administrator who disables it or resets its second factor, by its owner, with the button in
an alert, or because nobody has used it for a long time. Give IAMS the address where the
application wants to hear of it, in the configuration file for a new application, or with the
admin API for one that exists:

```sh
curl -X PUT https://id.example.com/admin/v1/clients/acme-portal/backchannel-logout-uri \
  -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
  -d '{"uri": "https://portal.example.com/signed-out"}'
```

- **The address** has to be on the same server as one of the application's `redirect_uris`, with
  HTTPS. If it has a port other than 443, add that to `server.app_ports` and restart IAMS.
- **The application** gets a `POST` with a `logout_token`, a token signed by IAMS. It has to check
  the signature, `iss`, `aud`, `exp` and `events` (the library does that), end every session of the
  person in `sub`, and answer `200`. If there is a `sid`, it only has to end the session that began
  with an ID token with the same `sid`. Messages come for everybody in the organisation, also for people
  who have never used the application.
- **If it doesn't answer**, IAMS tries again four times within about nine minutes, and then
  records `logout.failed` and tells your `security_contacts`: end the session there yourself.
- **Not told** are applications when you sign everybody out with `sign_ins_since`. Then end the
  sessions of each application yourself, too.

## APIs and commands

For programs of your own, and for the command line.

### Admin API (`/admin/v1`)

Every call needs the area's scope in the token **and** the permission.

| Method & path | Scope | Permission |
| --- | --- | --- |
| `GET /users` · `GET /users/{id}` | `iams:admin:users` | `iams:users:read`; [some at a time](#look-for-people) with `?search=`, `?after=` and `?limit=` |
| `POST /users` · `PUT /users/{id}/email` | `iams:admin:users` | `iams:users:write`; with `"decoy": true`, the new account is a [decoy](#decoys) |
| `POST /users/{id}/invite` | `iams:admin:users` | `iams:users:write`; sends another [invitation](#invite-people) to somebody who hasn't chosen a password yet |
| `PUT /users/{id}/provisioned-by` · `DELETE /users/{id}/provisioned-by` | `iams:admin:users` | `iams:users:write`; [another system](#let-another-system-say-who-works-there) looks after the account, or doesn't any more |
| `PUT /users/{id}/for-emergencies` | `iams:admin:users` | `iams:users:write`; the account [stays on when nobody uses it](#accounts-that-nobody-uses). Also `"for_emergencies": true` in `POST /users` |
| `POST /users/{id}/disable` · `/enable` · `/unlock` | `iams:admin:users` | `iams:users:write` (disabling revokes every token) |
| `POST /users/{id}/mfa/reset` | `iams:admin:recovery` | `iams:users:mfa-reset`; never on yourself |
| `POST /users/{id}/roles` · `DELETE /users/{id}/roles/{role}` | `iams:admin:roles` | `iams:roles:assign`; with `"hours": 8`, the role [ends by itself](#administrators-for-some-hours) |
| `GET /approvals` · `POST /approvals/{id}/approve` · `POST /approvals/{id}/refuse` | that of the change | that of the change |
| `GET /roles` · `POST /roles` | `iams:admin:roles` | `iams:roles:read` · `iams:roles:write` |
| `GET /clients` | `iams:admin:clients` | `iams:clients:read` |
| `GET /policies` | `iams:admin:clients` | `iams:clients:read`; the [rules](#rules-who-when-from-where-and-how), which only the configuration file can change |
| `POST /clients` · `POST /clients/{id}/rotate-secret` · `PUT /clients/{id}/jwks` · `PUT /clients/{id}/networks` · `PUT /clients/{id}/backchannel-logout-uri` · `PUT /clients/{id}/post-logout-redirect-uris` · `PUT /clients/{id}/own-sign-in` | `iams:admin:clients` | `iams:clients:write` (secrets are returned once); for an application with `iams:` scopes also `iams:trusted-clients:write` |

`role_ends` of a user has the Unix time for each role that ends by itself; one that has ended isn't
in `roles` any more.
The `status` of a user is `active`, `disabled` (by an administrator) or `unused`
(switched off by IAMS). `last_used_at` is exact to the day. `held_back_at` is there if somebody
has entered the right password [during an attack](#when-somebody-attacks) and could not be told
from the owner; `/unlock` ends that, along with every pause after wrong passwords and codes.
`provisioned_by` says which other system looks after the account, and whether that says the person has
left. `role_names` has the name of each role, and `administrator` says whether one of them opens
anything in IAMS itself.

With `admin_require_approval`, resetting MFA, changing an address, giving a role and
enabling an account answer `202` with `{"approval_required": true, "request": {"id",
"description", "expires_at", ...}, "approvers": 2}`. `approvers` is how many others
could approve it.

Refusals say what to do: `mfa_required`, `passkey_required` and `login_required`
mean sign in again, `too_many_changes` means wait, `on_hold` that there was
[an alarm](#after-an-alarm-nobody-new-gets-in), and `invalid_dpop_proof` that
the application has to sign its requests. `not_as_shown` means that something else has
arrived than the application says that it [has shown](#sign-what-somebody-has-seen).

Every action *on* another account also requires the caller to hold all of that
account's permissions, and nobody can grant a permission they don't hold.

#### Look for people

`GET /users` alone lists everybody. With `?search=`, `?after=` or `?limit=` (1 to 500, otherwise 50),
the answer is `{"users": [...], "more_after": "matilda"}`: those with the text somewhere in their
username, name or address, by username. If `more_after` isn't `null`, ask again with it as `after`.

#### Sign what somebody has seen

An application that signs its requests (DPoP) signs the address. That says which account it
is about, by a number that no administrator has read, and not what is in the request. It
can add that to the same proof, as the claim `iams_change`:

```json
{"htm": "POST", "htu": "https://id.acme.example/admin/v1/users/0f…/roles", "ath": "…", "jti": "…", "iat": 1798434250,
 "iams_change": {"user": "matilda", "role": "helpdesk", "hours": 8}}
```

Say what was on the screen, not what the API has answered. The key keeper refuses the change if it comes down to anything
else. Without the claim, everything is as before.

| To | `iams_change` has |
| --- | --- |
| change an account | `user` (its username), and what is new: `email`, `role`, `for_emergencies` if it is `true`, `source` for another system. A role for some hours also has `hours`, as in the request, or `until` |
| create one | `user`, `email`, `name` (what people read), and whichever is `true` of `for_emergencies`, `decoy`, `password` (there is one already) |
| approve a request | the same as for the change, and `change`: `mfa_reset`, `email`, `role` (with `until` if it ends) or `enable` |
| create a role | `role`, `permissions` |
| register an application | `name`, `redirect_uris`, `scopes`, and `public`, `own_sign_in`, `networks`, `backchannel_logout_uri`, `post_logout_redirect_uris` if they are in the request |
| change one | `name`, and what is new: `networks`, `backchannel_logout_uri`, `post_logout_redirect_uris`, `own_sign_in`. A new secret has only the name |

The order in lists doesn't matter. A change that brings public keys along (`jwks`) can't have this claim.

### Account API (`/account/v1`, needs the `iams:account` scope)

`GET /me` · `GET /password` · `POST /password` · `POST /mfa/totp/enroll` ·
`POST /mfa/totp/confirm` (returns 10 recovery codes) · `POST /mfa/totp/disable` ·
`POST /mfa/recovery-codes` · `POST /sessions/revoke` (sign out everywhere) ·
`GET /mfa/passkeys` · `POST /mfa/passkeys` (offers to add one at the next
sign-in) · `DELETE /mfa/passkeys/{id}`.
MFA changes need a sign-in within the last 10 minutes.

`POST /password` takes `{"current_password", "new_password"}`, or both encrypted so
that nothing between the application and the key keeper can read them: `GET
/password` returns a `public_key` and a `challenge`, good for one change. Encrypt
`{"password", "new_password"}`, filled up with spaces to a multiple of 256 bytes, with
HPKE (RFC 9180, the `suite` and `info` are in the answer; the challenge as it is
goes in as `aad`), and send `{"challenge", "sealed"}` with the encapsulated key and
the ciphertext, one after the other in base64url.
[`password.js`](crates/iams-server/src/password.js) shows how to do that with what
browsers have built in.

### CLI

```text
iams serve            -c iams.toml   run the server
iams front            -c front.toml  only the server, on a machine without keys
iams link-key         FILE           generate the key for the connection between the two, or show its public part
iams check-config     -c iams.toml   validate configuration, and point out what weakens it
iams hash-password                   Argon2id hash a password from stdin
iams new-client-secret               generate a client secret + hash
iams new-client-key   FILE           generate a key for an application, which stays there
iams new-provisioning-token NAME     generate a token for a system that says who works there
iams test-email       -c iams.toml --to ADDRESS   check the [email] settings
iams download-breached-passwords OUT    fetch the Have I Been Pwned list
iams import-breached-passwords IN OUT   make a fast list from a plain or HIBP text file
iams keys rotate      -c iams.toml   new key for tokens (the old one is trusted for a week; --forget-older: no more)
iams audit verify     -c iams.toml   verify the audit hash chain
iams collector serve  -c collector.toml   keep the audit logs of other machines
iams collector key | new-reader-key | instance   what to fill in, on each side
iams collector read | verify | prove | check-proof | witness   read and check what it has
iams decoy secret     -c iams.toml --place NAME   a secret that raises an alarm when somebody tries it
iams decoy accounts   -c iams.toml   which accounts are decoys
iams enable-account   -c iams.toml USERNAME   enable an account when no administrator can (IAMS must be stopped)
iams let-in           -c iams.toml USERNAME   a link for a new password, when the owner can't get in (IAMS must be stopped)
iams backup new-key   FILE           generate a recovery key, which opens backups (--passphrase: and takes one)
iams backup create    -c iams.toml TO   make a backup: a new file, or in a folder (IAMS can go on)
iams backup check     FILE --key KEY    open a backup, and say what is in it and what isn't
iams backup restore   -c iams.toml FILE --key KEY --digest SHA256   go on from a backup, on an empty machine
                      --new-master-key          and nothing that comes from the old key counts any more
iams operator new-key FILE           a key for somebody who approves commands, on their own computer
iams operator approve --key KEY      read what somebody wants to do on the server, and approve it
iams operator list | change          -c iams.toml   who approves commands, and go by others from now on
iams take-back        -c iams.toml --intruder-since TIME   after a break-in: list what was changed since, and undo it with --accept (IAMS must be stopped)
iams check-isolation  -c iams.toml   try what an intruder in the server would try
iams check-hardware                  what this machine can do, and the password settings that fit
iams find-secrets     PATH...        look for API keys, tokens and passwords in files
iams prepare-database -c iams.toml --role ROLE   update the tables, give ROLE only the rights it needs
iams sign-records     -c iams.toml   show what is in the store without a signature, and what is missing (--accept: sign and create it)
iams keeper-key       FILE           an identity for the key keeper of this instance, if several share a database
```

Only for the [experiment with several key keepers](#experimental-keeper-approvals):

```text
iams quorum-status    -c iams.toml   what this machine could do for it
iams quorum-key       FILE --purpose PURPOSE   a key for the service that puts things in order, or one that signs
iams quorum-journal   JOURNAL        shorten the journal of a stopped voter, or repair one after a crash
```

## Experimental keeper approvals

**Three-of-five approval is experimental.** The separate [Linux grant
profile](config/iams.grants.example.toml) requires a trusted launcher and
independent ordering and signing. It enforces one exact role assignment.
It cannot run the ordinary server. General server configurations still
reject `server.keeper_quorum = true`. Check the local configuration with
`iams quorum-status -c iams.toml`. See the [matrix and runbook](docs/QUORUM.md)
for the supervised service and the isolated PostgreSQL tests of session
revocation and [OIDC login, refresh and family termination](docs/QUORUM-OIDC.md).
The [issuer profile](config/iams.issuer.example.toml) covers a separate
supervised loopback listener with one pre-enrolled TOTP account and one
confidential client. It needs a live orderer and signer, two screened
Porters and a private credential verifier. [Test with disposable keys](docs/QUORUM-OIDC.md#supervised-http-listener).
A configuration check alone cannot establish that the workers are online.
A trusted monitor can [verify fresh status and export redacted Prometheus
samples](docs/QUORUM.md#monitor-a-supervised-service) for either profile.

## Project layout

```text
crates/
  iams-crypto   JWT sign/verify, key rings + JWKS, sealing, HKDF, constant-time helpers
  iams-mfa      RFC 6238 TOTP, recovery codes
  iams-webauthn passkey (WebAuthn) verification
  iams-audit    HMAC hash-chained audit log + verifier
  iams-core     tenants, users, roles, RBAC, Argon2id, policies, storage trait + backend
  iams-oidc     OAuth 2.0 / OIDC provider logic (framework-independent)
  iams-server   HTTP server (axum), sign-in pages, admin/account APIs, rate limits, `iams` CLI
  iams-store-postgres  PostgreSQL storage backend with migrations
docs/           architecture, threat model, roadmap
config/         example configuration, also for a collector of audit logs
deploy/         systemd units with tests for several distributions, container file
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how they fit together.

## Testing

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

See [CI and coverage](docs/CI.md) for the measured test scope, required
Linux and PostgreSQL checks and the exact revisions reported by CI.

The suite has four layers:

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
- **Fuzzing** of [whatever strangers can send](fuzz/README.md): whole requests, tokens,
  passkeys and fields, by a program that learns from the code which input leads further.
- **A storage conformance suite** that both backends must pass, including
  concurrency (one winner per code, exactly the lockout budget in flight).

## Contributing and security

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md). Please
report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
