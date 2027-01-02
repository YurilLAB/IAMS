# Roadmap

Each step keeps the rule that every security
property ships with a test proving it.

## Done

- **v0.1**: OIDC provider (code + PKCE), RBAC, TOTP MFA, hash-chained audit log.
- **v0.2**: adversarial review with 11 fixes, property-based tests, PostgreSQL
  backend + storage conformance suite, revocable access tokens, RFC 7662
  introspection, per-client rate limiting, trusted proxies, readiness probe,
  admin unlock / MFA reset / role removal / client-secret rotation, recovery
  code regeneration, sign out everywhere, automatic Argon2 upgrades.
- **v0.3, server isolation**: keys and audit log in a process of their own,
  Landlock and seccomp limits on both processes, `iams check-isolation`, a
  database role without the right to delete accounts or change tables, a systemd
  unit and a container file.
- **v0.3, an authority of its own**: the key keeper checks passwords, codes and
  passkeys itself and makes tokens only for people who have passed; password
  hashes are encrypted; accounts, roles and applications are signed, so that
  writing to the store gives nobody any rights.
- **v0.3, stolen tokens and keys**: tokens that take the application's key (DPoP),
  administrator tokens tied to their network, an idle limit, passkeys as a
  condition for administrators, secrets that scanners recognise, and
  `iams find-secrets`.
- **v0.3, older and small machines**: a file system of its own where there is no
  Landlock, a static build that runs on every distribution, password checks that
  can't use up the memory, `iams check-hardware`, and a master key that a TPM
  chip can keep.
- **v0.3, passwords nobody on the way can read**: the browser encrypts what is typed
  into the sign-in page for the key keeper, which also runs Argon2id. The server sees
  neither the password nor its hash.
- **v0.3, new passwords**: encrypted for the key keeper as well, which applies the
  rules for them and is the only one that can make a hash for somebody's account.
- **v0.3, passkeys and alerts**: passkeys (passwordless and as a second factor; offered or
  required; no downgrade to TOTP; one-tap sign-in on phones and by QR code),
  breached-password screening online or from a local copy, security alerts by
  e-mail with a "This wasn't me" page, and a segmented admin API (one area per
  token, mandatory MFA, change budget, optional listener of its own).

- **v0.3, answers to attacks**: notices password attacks across many accounts and
  addresses and reacts by itself, codes by e-mail for new browsers, separate tries for
  known browsers instead of a lockout that strangers can trigger, decoy accounts and
  secrets, mail to security contacts, and a setting that signs everybody out. Also: slow
  attacks, one page for right and wrong passwords while an attack goes on, owners first when
  more passwords arrive than can be checked, and nothing that pages of other sites could use.
- **v0.3, two administrators** for what opens a door to an account, with a say for its
  owner, enforced by the key keeper.
- **v0.3, a day's wait** for passkeys, authenticator apps and recovery codes that are added
  from a new browser, so that a thief with a password and a code can't stay.
- **v0.3, a third process**, the porter: it has the store and makes every connection. The one
  that faces the internet has no files, no way out and no passwords, and what security contacts
  should hear goes past it.
- **v0.3, codes that were copied** out of the address bar, for programs on people's own
  computers, are noticed in another network.
- **v0.3, applications with a key** instead of a secret (`private_key_jwt`), so that there is no
  secret to find.
- **v0.3, administrators for some hours**: roles that end by themselves, on request or as a rule.
- **v0.3, applications in their own networks**: a stolen secret or key is no good elsewhere, and
  whoever tries it there gives themselves away.
- **v0.3, several instances as one**: they share what they notice about an attack, pauses, request
  limits, the change budget, mail limits and everything that counts once, through PostgreSQL and
  sealed by the key keepers.
- **v0.3, fuzzing** of requests, tokens, passkeys and fields, which looks for wrong answers as
  well as for crashes.
- **v0.3, accounts nobody uses** are switched off after 45 days, except for those kept for
  emergencies, whose every use is reported.
- **v0.3, Prometheus metrics** with alert rules, on an address of their own, counted by the key
  keeper.
- **v0.3, an anchor for the audit log**: whoever takes over the machine can't cut off what they did
  without somebody noticing.
- **v0.3, key keepers tell each other** who was disabled, signed out or relieved of a role, so that an older
  version of an account is refused at every instance. They confirm what they have heard, and people get mail if one
  that is running doesn't.
- **v0.3, invitations**: new people choose their own first password, by a link that they get by e-mail, so
  that no administrator has to know it and pass it on.
- **v0.3, SCIM 2.0**: the system that knows who works there switches off the accounts of people who have
  left, and creates new ones, within limits that the key keeper sets. Users only, no groups.
- **v0.3, keys in a KMS or HSM**: a command gets the master key from there at each start, and the
  key for tokens can stay in an HSM for good, so that a copy of the machine or its backup is worth
  nothing.
- **v0.3, backups that can be trusted**: one encrypted file that the machine itself can't open, and a way to go
  on from it that takes away again what was taken away since, with a new master key if somebody was root.
- **v0.3, one sign-in for all applications**, with a cookie that is bound to the computer or to the
  network, never for IAMS itself, and signing out that reaches the applications.
- **v0.3, an administrator console** in the browser, from a process and an address of its own. It signs
  what the administrator has seen, and the key keeper compares that with what arrives.
- **v0.3, an alarm has consequences**: people who use IAMS can't set one off by accident any more, and
  after one, no administrator can let anybody in for some hours, at any instance.
- **v0.3, policies** about time, network, computer and kind of sign-in, from the configuration file
  alone. With browsers that administrators confirm by e-mail, a server that somebody has taken over can't
  use their sign-in with a key of its own.
- **v0.3, an audit log outside**: a collector on another machine keeps every record where not even root on
  the server can change it, encrypted, in a Merkle tree with signed states, and notices silence.
- **v0.3, a machine for the internet**: the server can run where there is no key and no password at all,
  connected to the rest by one key at each end.
- **v0.3, after a break-in**: a command lists what was changed since then, and undoes it. An
  instance that has had an alarm can take itself out of service.
- **v0.3, operators**: commands that give power away take the signature of people on other computers, and so do new
  recovery keys and whatever the configuration file adds. If somebody gets around that, it shows.
- **v0.3, three of five people say who is an administrator**, if you like: with keys on computers of their own, so
  that somebody who has every key on the servers can't make one.
- **v0.3, a stolen master key gives itself away**: whatever IAMS makes has a mark that takes a key from the memory of a running
  instance. Accounts, tokens and links that were made with a copy of the keys count for nothing, and are an alarm.
- **v0.3, a filter in front of the porter**, if you like: a process without keys and settings that lets only
  what IAMS itself would say get to the store and to mail.
- **v0.3, keys that are harder to copy**: covered in memory while nobody uses them, former keys for tokens
  that end after a week, and an identity of the key keeper that a TPM chip can encrypt.
- **v0.3, keeper identities and operator approval** for shared PostgreSQL deployments. Each keeper can
  sign messages independently. Operators approve changes to the list on each instance.
- **v0.3, operators approve each new instance**, once for all of them and while they go on. Copies of the keys and
  the password of the database aren't enough any more to add one, and one that is removed counts for nothing within seconds.
- **v0.3, several machines for the internet** in front of one that has the keys, so that a load balancer takes no
  copies of them. They hear from each other about attacks and share the same limits.
- **v0.3, outages**: IAMS waits for its database and follows it to another host, starts again by itself when a process
  stands still, and keeps working for the others while somebody floods it.
- **v0.3, programs to download** for x86-64 and ARM64, with GitHub's signature for what they were built from.
- **v0.3, one command makes a stolen master key worthless.** Every instance stops trusting it and ends, and IAMS goes on
  with a new one. New instances get the key once they are approved, and nobody has to copy it from machine to machine.
- **v0.3, SAML 2.0 for applications that know nothing newer**: IAMS signs statements for them, with a key
  for each. It reads requests, but believes nothing in them.

## Next, in this order

What protects the most people for the least risk comes first.

1. **Keys that no single machine has.** The [five-keeper
   experiment](QUORUM.md) includes a supervised Linux grant service,
   session holds, signed revocation receipts, joint epoch changes and
   [a restricted OIDC listener with family holds and approved termination](QUORUM-OIDC.md).
   The loopback tests exercise the private factor verifier and both screened
   entry paths. The PostgreSQL fixture tests a legacy writer fence and an
   idempotent outbox.
   Production still needs trusted current evidence for each flow, independent
   key enforcement and checkpoint custody, complete writer exclusion,
   deployment tooling, recovery drills and multi-host failover tests.
2. **Identity providers of others**, over OpenID Connect: people sign in with the account of their own
   organisation. Not over SAML: forged signatures in XML have opened many products to anybody, and
   IAMS doesn't go by any.

## Later

- Password reset by e-mail with single-use, short-lived tokens.
- Tell browsers when a passkey was removed (WebAuthn Signal API), so that phones
  stop offering it.
- Groups through SCIM, once it is clear how they can lead to roles without opening a way to
  administrator rights.
- Published container images for x86-64 and ARM64.
- Tell applications also when `sign_ins_since` signs everybody out.
- A list of the browsers that somebody is signed in with, and a button to end one of them from another.
- Resource indicators (RFC 8707) so access tokens can target other APIs.
- Access reviews.
- Audit log streaming (syslog / OTLP / SIEM) for whoever wants to search it. The collector is for proving
  what was there.
- A second back machine that takes over by itself when the first one fails.
- Several collectors at once, and one that sends its state to witnesses by itself (C2SP `tlog-cosignature`).
- Post-quantum encryption for what goes to the collector.
- The admin API as a process of its own. The process that faces the internet can
  no longer make somebody an administrator, but it still sees the tokens of
  administrators at work.

## Ongoing

- Longer fuzzing than a minute per target, on machines of its own.
- OpenID Foundation conformance-suite runs in CI.
- Third-party security review before 1.0.
