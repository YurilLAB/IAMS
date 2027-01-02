# What IAMS can do, and how it protects

Everything in one place. The [README](../README.md) has the short version.

## What you get

| Area | Included |
| --- | --- |
| **OAuth 2.0 / OIDC** | Authorization code flow with **mandatory PKCE (S256)**, ID tokens, JWT access tokens (RFC 9068), UserInfo, discovery, JWKS, token revocation (RFC 7009), `iss` in authorization responses (RFC 9207) |
| **Tokens** | EdDSA (Ed25519) or ES256 signing, key rotation with retired-key verification, rotating refresh tokens with **reuse detection** that revokes the whole token family, **revocable access tokens** (sign-out everywhere, disable, password change, MFA reset) and RFC 7662 **introspection** for resource servers. Applications that want to **hear at once** when somebody is signed out (OpenID Connect Back-Channel Logout) |
| **SAML 2.0** | For [applications that know nothing newer](APPLICATIONS.md#applications-that-only-know-saml): signed statements about who somebody is, with a key and certificate for each application. IAMS never goes by a signature of others in XML, which is where most holes in SAML were |
| **One sign-in** | If you like, one sign-in **opens all applications**, for a working day for example. The browser proves with a key that it is **still on the same computer**, if it can (Device Bound Session Credentials); otherwise it only works in the network where it was made. So a stolen cookie is soon worth little, IAMS's own settings always take a sign-in of their own, and signing out reaches every application that listens |
| **Directory** | Tenants (organisations), users, roles; usernames, slugs and redirect URIs strictly validated |
| **Access control** | Deny-by-default, tenant-isolated RBAC with wildcard grants, evaluated live on every request, with a **privilege-escalation guard** (admins can't grant what they don't hold) |
| **Rules around a sign-in** | [Policies](ADMINISTRATION.md#rules-who-when-from-where-and-how) say **when, from which network, with which computer and by what kind of sign-in** somebody gets into an application or the administration. They come from the configuration file alone, the key keeper decides, and tokens end at closing time |
| **Segmented administration** | Users, account recovery, roles and applications are **separate areas**: a token opens exactly one. Administrators need a second factor and a recent sign-in, have an hourly change budget, and are e-mailed about what their account does, new accounts included. If you like, what opens a door to an account takes **two administrators**, and its owner can object. The admin API can have a network address of its own |
| **Administrator console** | [In the browser](ADMINISTRATION.md#administrator-console), also on a phone, from a process and at an address of its own. It signs **what the administrator has seen**, and the key keeper compares that with what arrives. Each area takes a sign-in of its own, for ten minutes, and a copied token is worth nothing |
| **Security alerts** | **E-mails** for sign-ins from a new browser, recovery-code use, password and MFA changes, with a **"This wasn't me" button** that signs everyone out and lets the owner take the account back. New people are **invited** and choose their own password |
| **People who come and go** | The system that knows who works there (Entra ID, Okta, an HR system) creates and **switches off accounts through SCIM 2.0**. It gets a token with narrow limits of its own: no roles, no accounts that aren't its own, and not very many switched off at once |
| **Answers to attacks** | Notices password attacks that are spread over **many accounts and addresses**, as tools driven by AI do it, quickly or over hours, and reacts within seconds by itself: new browsers then need more than a password and aren't told whether it was right, while everybody else goes on as before. A **code by e-mail** for new browsers, **decoy accounts and secrets** that give an intruder away, mail to those in charge, and one setting that signs everybody out |
| **Accounts nobody uses** | Switched off after **45 days**, as the Australian Government's Information Security Manual asks for. The owner is told a week before. Accounts for emergencies stay on, and every use of one is reported |
| **Passkeys** | WebAuthn sign-in that **phishing sites cannot relay**: on phones (one tap from the keyboard's suggestion), on computers, or with a phone for a computer by QR code; passwordless, or after a password; offered or required by policy; accounts that have one stop accepting authenticator-app codes, which can be phished |
| **Authentication** | Argon2id passwords (OWASP parameters, upgraded automatically on sign-in), NIST 800-63B password rules, **breached-password screening** against Have I Been Pwned out of the box (only five digits of a hash leave the server, or nothing at all with a local copy), passwords that the **browser encrypts** for the process that checks them, race-proof account lockout, **TOTP MFA** with replay protection, single-use recovery codes, step-up (recent sign-in) for MFA changes |
| **Audit** | HMAC-SHA256 **hash-chained audit log**; the server refuses to start if the chain has been tampered with, and tells the database, the security contacts and the system's log where it ends, so that nobody can **cut off the last records unnoticed**. A **collector on another machine** keeps every record where not even root on the server can change it, encrypted, with receipts that anybody can check |
| **Storage** | **PostgreSQL** (atomic single-use redemption, optimistic concurrency, row-locked counters, automatic migrations) or an all-or-nothing JSON snapshot for single-node setups; both pass the same conformance suite. Several instances with one database notice attacks, count requests and remember disabled accounts **as one**, and people on other computers can [say which ones count](DEPLOYMENT.md#approve-each-new-instance) |
| **Isolation** | On Linux, IAMS is **three processes**, and the one that faces the internet can have **a machine of its own**, or [several behind a load balancer](DEPLOYMENT.md#several-machines-behind-a-load-balancer) that share one set of keys. The one that faces the internet can't start programs, open files or make connections, and knows no passwords. The keys and the audit log are held by a second one that signs only ordinary, short-lived tokens. A third one has the store, sends mail and makes every connection, and goes by rules of its own. The administrator console, if there is one, comes from a fourth. Works on kernels back to 4.15, with a TPM chip, a KMS or an HSM for the master key if there is one, and an HSM for the key that signs tokens. Hardened systemd unit and container file included |
| **Going on after a loss** | [Encrypted backups](RECOVERY.md#back-up-and-go-on-after-losing-everything) that the machine itself can't open, a way to go on from them with a new master key, [one command](RECOVERY.md#a-stolen-master-key) that makes a stolen one worthless at every instance, and another that [lists and undoes](RECOVERY.md#take-back-what-an-intruder-has-left) what was changed since a break-in. What gives power away on the command line can take the [approval of people on other computers](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere) |
| **When something fails** | IAMS [comes back by itself](OUTAGES.md): it waits for the database, follows it to **another host** and never back to an outdated one, notices when one of its own processes **stands still**, loses **no more than one answer** to a request that it can't cope with, and tells the security contacts after a crash. **Floods** of one kind of request hold up nobody else, open sign-in pages take up nothing, and `/readyz` keeps people away from an instance that has a full disk or is about to stop. During an outage, everybody hears at once that it is worth trying again, and nobody gets in |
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
- **Being an administrator can take several people.** If you like, a role in IAMS itself only counts with
  the signatures of, say, three of five people, each with a key on their own computer. Not even
  somebody with the master key and the database can make [another
  administrator](ADMINISTRATION.md#three-of-five-people-say-who-is-an-administrator) then.
- **Forgotten accounts are no way in.** The key keeper refuses an account that nobody
  has used for 45 days, even with the right password and a valid refresh token.
- **Owners can throw intruders out.** The button in an alert ends every session,
  including sign-ins that are half done. Reading the mail is not enough to take
  the account over: a new password also needs the current one, or the one before
  the intruder changed it.
- **Fail closed.** If the audit log can't be written, the action is refused.

The full analysis is in [docs/THREAT_MODEL.md](THREAT_MODEL.md).
