# Architecture

## Request screening and experimental keeper decisions

![Separate service screening and five-voter test paths](quorum.svg)

The server finishes the existing keeper and Porter introduction before handing
its sole application socket to the scanner. The split relay uses the same
connection. The scanner receives no operator settings, credentials or audit
descriptors. The independent keeper channel remains unchanged. Both sides
check the typed request. The isolated grant router uses the existing admin
checks. Only a trusted launcher can start the separate grant profile.
It requires three public pins and fresh signatures from the ordering
and signing services. Its grant-only Porter creates a private scanner socket pair.
Only the scanner's front socket leaves that process pair. A separate
collector sees a proposal digest, the confined orderer has a restricted
PostgreSQL login, and the record signer has a separate key. Its only
shared revocation applies to the test session projection.

The [supervised OIDC listener](QUORUM-OIDC.md#supervised-http-listener)
runs separately from its credential verifier. The listener has a public
JWT key and distinct sockets for login questions, audit observations
and screened storage. The verifier has no network or database connection.
The OIDC workers check the complete bundle at code
release, external JWT signing and credential insertion. Its confined token
orderer connects to the signer and a PostgreSQL decision register. A private
evidence Porter handles internal reads, attempts and one-way consumption.
Credential writes cross a second scanner into the credential Porter. Each
of the three workers has a different PostgreSQL login. The orderer and
credential writer independently consult the same confined local family
journal through read-only channels. The evidence Porter reports replays
through a separate refusal-only connection before returning a response.
Loss of that connection stops releases. A separate supervision channel carries
operator requests for a specific family. Three fresh votes authorize the
orderer to close that family in PostgreSQL. Its signed receipt reconciles
the local hold without removing the refusal. When the JWT signer is offline,
a separately pinned, confined recovery launch can use the ordering key
and the same supervisory protocol to complete an end. It accepts no
issuance requests. Both fixtures use real
confined processes on one host. Production HTTP routes remain disconnected from the experiment.
See the [decision record](QUORUM.md) and [diagram source](quorum.dot).

## Crates

```mermaid
flowchart TD
    server["iams-server<br/>axum HTTP, sign-in pages,<br/>admin/account APIs, CLI"]
    oidc["iams-oidc<br/>OAuth 2.0 / OIDC protocol logic"]
    core["iams-core<br/>model, RBAC, Argon2id,<br/>policies, Store trait"]
    mfa["iams-mfa<br/>TOTP, recovery codes"]
    saml["iams-saml<br/>requests and statements in XML"]
    webauthn["iams-webauthn<br/>passkey verification"]
    audit["iams-audit<br/>hash-chained audit log"]
    crypto["iams-crypto<br/>JWT, keys, JWKS, sealing"]
    fault["iams-fault<br/>what a mistake costs, locks"]

    server --> oidc
    server --> core
    server --> audit
    oidc --> core
    oidc --> mfa
    oidc --> saml
    oidc --> webauthn
    oidc --> audit
    oidc --> crypto
    mfa --> crypto
    webauthn --> crypto
    audit --> crypto
    core --> fault
    audit --> fault
```

Two rules shape the layout:

1. **Protocol logic has no HTTP in it.** `iams-oidc` takes plain structs and
   returns outcomes such as "show the login form", "redirect here" or "OAuth
   error X". The server is a thin adapter, so the security-relevant decisions
   can be unit-tested without sockets and reused by other front-ends.
2. **Crypto is centralised.** Only `iams-crypto` touches signature, AEAD and
   KDF primitives. Everything else calls small, opinionated functions.

## Processes

`iams serve` is three processes on Linux, and a [fourth](#the-console) if there is a console:

```text
             ┌──────────────────────┐  is this password ok? ┌──────────────────────┐
internet ──► │ server               │  tokens for this code │ key keeper           │
             │ HTTP, sign-in, admin │ ────────────────────► │ authority, keys,     │
             │ API                  │   record this event   │ audit log            │
             └──────────┬───────────┘                       └──────────▲───────────┘
              no files, │ find this account,                 no files, │ sent, failed,
              no way    │ save that, send mail             no network  │ any notices?
              out       ▼                                              │
             ┌──────────────────────┐                                  │
             │ porter               │ ─────────────────────────────────┘
             │ store, mail, leaked  │ ──► database, mail server,
             │ passwords            │     Have I Been Pwned
             └──────────────────────┘
```

They talk over socket pairs that nobody else can reach. Between server and keeper, there is
one for questions, one for the audit log, and one for each password that can be checked at the
same time, because that takes long and nothing else should wait for it. The porter has one to
each of the others. `iams-oidc` doesn't know about any of this. It uses the traits
`Authority`, `Recorder`, `Store`, `PasswordScreen` and `AlertSink`, which are implemented by
these connections or, with `isolation = "off"`, by the real thing in the same process.

The keeper (`iams-server/src/keeper.rs`) doesn't trust the server:

- [The authority](#who-decides-who-somebody-is) in it decides who somebody is,
  makes every token and signs every account.
- It stamps audit records with the time itself. The file is open for appending,
  and the system calls that could change what is already there are not
  available.
- After an alarm, it signs no change that opens a door (`authority/alarms.rs`, `is_not_held`) until
  `alarm_hold_secs` have passed. It checks everything else first, so nobody hears of the hold
  who couldn't make the change anyway. When it starts, it takes the last alarm from the audit log. With several instances,
  alarms go along with the messages between the keepers, one a minute at most.
- Whoever asks for notices, every five seconds, also has the keeper look whether the last alarm is more
  than a day old and nobody has set `alarms_since`. Then it records `system.keeper_alarm_open`, which goes out
  like every notice. How often it has done so since that alarm is in the audit log, so a restart changes nothing.
- With `stop_after_alarm`, the keeper shuts its lines to the server before it answers the question that
  set off the alarm, records `system.stop`, and kills the server: it opened a handle (pidfd) for that before
  it was confined, and may send nothing but this signal, to nobody else. The porter notices that the server is gone,
  and has some seconds for the last mail and the message to other instances. With `[back]`, the "server" here is the
  process at the end of the line to the other machine, whose server ends when it hears nothing more (exit code 3). At the next start, `open_keys` finds the
  alarm in the audit log and refuses, except for commands.
- What no honest server asks for is an alarm (`Refusal::Forbidden`). An honest one is a moment
  behind, though: it looks at an account, and when the keeper does, a role has ended, an
  authenticator app begins to count, or somebody else has changed the same thing. The keeper then
  says that this is over (`Expired`) or out of date (`Outdated`), and the person tries again.
  `iams-oidc/tests/honest.rs` and `iams-server/tests/honest.rs` go through such moments second by second.
- When the server says goodbye, the keeper records `system.stop` and answers no
  more questions. If the server disappears without that, the record says so.
- It records first and writes to the system's log afterwards. For a service, stdout
  and stderr of both processes would be the same connection to that log, which either
  of them can shut down for both. So the server gets a pipe instead, and a thread
  of the keeper passes on what comes out of it (`iams-server/src/output.rs`): line by
  line, with `[server]` in front, and not more than 1000 lines in 10 seconds. The porter has
  one of its own.

The porter (`iams-server/src/porter.rs`) doesn't trust the server, either. What it is asked
for are errands with a name (`iams-server/src/errands.rs`): each method of `Store`, a look at
the list of leaked passwords, and mail. `iams-server/src/checks.rs` says which of them make
sense:

- It saves accounts, roles and applications only with a signature of the keeper. Nobody can
  delete them.
- A list of all accounts, roles or applications takes the access token of an administrator who
  may see it, and for no more than a minute after that token has expired. There is no list of all
  organisations.
- It goes by its own clock, so nobody can have everything thrown away that expires later.
- Mail goes to the address in the signed record of the account, or for an hour to the one it
  had before. The words are IAMS's own, the name is the one in the record, the link leads to
  IAMS, and a code has to be one that the keeper has made: the keeper encrypts it for the
  porter, so the server can't read it.
- It asks the keeper itself what security contacts should hear of, every 5 seconds and once
  more when the server has ended. A server that asks for that sets off an alarm.

- It tells applications who was signed out, as soon as it has saved the account. See
  [Token revocation](#token-revocation).

It has no key of the keeper, and may add only two kinds of entries to the audit log: whether mail
was sent, and whether an application was told. So whoever takes over the porter, for example with an
answer from the mail server, can't sign in as anybody.

If one of the processes ends, so do the others. The service manager then starts them again. A
server that has lost its keeper has nowhere left to say so, and ends with the exit
status 3. The porter gets 5 seconds for the mail and the messages to applications that are still
on their way.

At start-up the order matters (`iams-server/src/isolation.rs`). `iams serve` begins as a
program that has the passwords of the database and the mail server in its environment. It
starts the porter, which inherits them, and then replaces itself with a new copy of the same
program that gets neither. That one binds the ports, starts the keeper, and then, while there
is still only one thread, gives up the rest, as the other two do
(`iams-server/src/confine/`):

| Means | What it does here |
| --- | --- |
| Capabilities | All dropped, except the one for locking memory if there is a limit on that, and the one for using files of other users if root runs IAMS on such a data folder |
| Landlock | Server and keeper: nothing. Porter: read system folders (`/etc`, `/usr`, name service, certificates) and the folder of the leaked-password list; replace files in `data_dir/store/`, without reading them back; connect to the TCP ports the settings call for |
| Own root | Without Landlock, and for the porter if the database is reached through a socket file, which Landlock doesn't know (`confine/own_root.rs`): the process moves into an empty file system of its own, made with user and mount namespaces like that of a container. What it may read appears there read-only; what it may replace can't be run |
| seccomp | A list of allowed system calls per process. Everything else looks as if the kernel didn't have it, so libraries fall back. About 45 that only an intruder would use, such as `execve` and `ptrace`, end the process. No memory can become executable, and no signal reaches another process. Server and keeper can make no sockets, connect none and open no files. Without a database behind a socket file, the porter has no sockets for services of this machine, either |

`iams check-isolation` makes eleven attempts from inside each process on the
machine it runs on. When a library starts to need another system call, the tests
in `tests/isolation.rs` fail, and `strace -f` shows which call returned
`ENOSYS`.

### On two machines

```text
front machine                          │  back machine
                                       │
           ┌────────┐      ┌───────┐  TLS  ┌──────┐ ──► key keeper
internet ► │ server │ ───► │ cable │ ══╪══►│ back │
           └────────┘      └───────┘   │   └──────┘ ──► porter
```

With `[back]`, `iams serve` starts key keeper and porter as always, but the third process has no HTTP: it does
what a server does at its start (`runtime::set_up`), and then waits for the front (`link/back.rs`). `iams front` is
the server alone. Its ends of the socket pairs lead to another small process, the cable (`link/front.rs`), which
has the key and passes on bytes.

- **One connection for each line**, so that nothing has to be sorted out: `control`, one for questions, one for the audit
  log, one for each password at a time, and one for the porter. The first says hello, with version and clock. The
  others show the number they got for that, and each can be had once.
- **What crosses is what crossed before**: the questions of `keeper.rs` and `errands.rs`. The back process checks that each one
  is whole, and for the porter also that it is a question, because that ends when it can't read something. For
  the key keeper that isn't necessary: with a front, it raises an alarm and goes on.
- **The front gets a part of the settings** (`link/view.rs`): a list says of each one whether it may be seen
  there, and a test fails if a new one is on neither side of it.
- **Signs of life** go both ways every two seconds. After ten without one, the front ends, and the back is ready for
  the next.
- The key keeper takes `front.*` records only from the back process, over a line of its own, which can do nothing else.
- **With several fronts**, each has a session and lines of its own, and the back process puts a byte in front of
  every question that says which one has asked. No question can begin with such a byte by itself, so nobody can ask in the name of
  another one. Key keeper and porter use it to say in an alarm which machine it was. The key keeper also keeps
  apart what each server has [heard from the others](#several-instances), who are instances to it in every other way,
  only that they have one audit log and one mail queue between them.

### The console

With a `[console]` section, there is a fourth process (`iams-server/src/console.rs`):

```text
             ┌──────────────────────┐
browser ───► │ console: one page    │   has nothing to do with the other three
             └──────────────────────┘
   │ the page signs in like any application, and calls the admin API
   └───────► server ───► key keeper: is this what the page has signed?
```

It starts first, before the porter, gets its port and a line with addresses and the names of the
organisations, and is confined like the server. Afterwards, it can't even write to the
system's log. When the server ends, so does it. It has to look for that by itself, twice a
second: the kernel's signal for it doesn't arrive, because a server that is confined can send
none, not even with its end. Without isolation, and outside Linux, the server hands out the page
on the same address.

The page (`console/page.js`) is one script without libraries. The browser is told what it is by its
hash, that it may ask `/token` and `/admin/v1/`, and that no text ever becomes markup (Trusted Types).
Its application is `iams-console.<slug>`, a public one that takes a sign-in of its own; if the address changes,
so does its `redirect_uri`, and without a console it has none. The key for its proofs is in the
IndexedDB of its address and can't be exported. Tokens are in the memory of the tab, one for each
area, without refresh tokens.

`iams_oidc::authority::said` compares the claim `iams_change` with the change that the authority
has worked out from the records before and after, and not with the words of the server. A
difference is no alarm: it takes no break-in, only a mistake in an application or a proxy that
changes something. It is recorded as `request.not_as_shown`.

**Whose key is it?** The keeper sees a key for the first time when a code is redeemed, in a request that the
server passes on. If a policy takes `device = "confirmed"`, it goes by the owner of the account instead
(`or_to_confirm` and `confirm_browser` in `authority/local.rs`):

```text
page ── code, proof with key K ──► server ──► keeper: K is not confirmed
page ◄─ W: the sign-in, K and a secret s, all sealed by the keeper for itself
mail ◄─ porter ◄─ s, sealed for the porter      https://<console>/<slug>#confirm=s
page ── W, HMAC(s, name of its key), proof with its key ──► keeper: the same key, the right s?
```

`s` never leaves the browser, so what goes back is good for one key only. If the server has put its own key
in the place of K, it is that key in W, and the page's answer is for another one: nobody gets tokens, and
`account.browser_swapped` is recorded. A confirmed key is kept with the account in the store, signed like a
known browser but for another purpose, and forgotten together with those.

## Policies

`[[tenants.policies]]` say who gets into what, and when, from where and how (`authority/policies.rs`). The keeper
is told of them before it lets the server open for business (`Ask::AddPolicy`), and never after that. It checks
them where it makes a code (`finish`, `go_on`), and where it makes tokens (`redeem_code`, `refresh`), so
that they hold for old sign-ins too. The answer is a time: until when all of them are met, going by the hours.
No token lasts longer.

What it goes by, and where that is from:

| | |
| --- | --- |
| time | its own clock, and the time zones that are part of the program |
| roles | the account, which it has signed |
| kind of sign-in | what it has checked itself (`amr`) |
| known, confirmed browser | its own signature |
| address, managed computer | the server, which has it from the proxy |

A policy names an organisation by its number, and the server is what says which number belongs to `acme`. So
the keeper writes down which one it was (`authority/configured.rs`) and refuses another one: whoever can write to
the store could otherwise put a new organisation in the place of the old one, and leave the policies
behind with it.

## Who decides who somebody is

OpenSSH has worked this way since 2002: the process that talks to the network
asks a small one next to it whether the password was right, and that one draws
its own conclusions. Here it is the authority (`iams-oidc/src/authority/`), in
the key keeper. The server asks, and gets sealed notes that only the authority
can read or write:

```text
server asks                         authority answers
/authorize   what is asked for  ──► request: application, address, scopes, browser
/login       is this password ok ─► ticket: this account, this browser, password
/login/mfa   and this code? + ticket ► ticket: ..., second factor, complete
  or         a code for the mail ────► code, and a ticket that waits for it
/login/code  is it this one? + ticket ► ticket: ..., complete
             finish: request + ticket ► grant for one code, if both fit together
/token       code + grant       ──► tokens, and the next refresh token with its grant
```

- **Nothing can be asked for in somebody's name.** A ticket is for a factor that
  the authority has checked, a grant is bound to the code or refresh token that
  only the application has, and tokens are made nowhere else.
- **The server doesn't see passwords** that are typed into the sign-in page, nor
  new ones. See [below](#passwords-on-their-way).
- **Hashes are of no use elsewhere.** The authority runs Argon2id itself. What is
  stored is the result, encrypted for this one account (`$iams$32$argon2id$...`).
  NIST SP 800-63B-4 (section 3.1.1.2) recommends such a step with a key kept
  elsewhere.
- **Nor does it tell more than it has to.** To look a password up in a list of
  leaked ones, the server gets the first 20 bits of its SHA-1 hash, fetches
  everything on the list that starts with them, and hands it over. The answer is yes
  or no, once, and only for something that looks like part of a real list. With the
  whole hash, or by asking for it bit by bit, an intruder could guess the password at
  home.
- **Accounts, roles and applications are signed** (`records.rs`). The signature
  covers everything that decides who somebody is and what they may do, and not
  counters or times of use, which change all the time. `GuardedStore` hides
  records without a valid one from the rest of IAMS, and those that aren't the one
  that was asked for.
- **Changes need a proof**: a ticket, an access token for one of IAMS's APIs, or
  an alert link with a password. `may_change` lists which proof is good for
  what, by the same rules as the APIs. Those check first, and give better
  answers. For a new password it also takes a hash that the authority has made
  from what the owner has typed, so a server that sees somebody sign in can't
  choose one for them.
- **What is new begins with the authority**: it chooses the ID and the time, and the
  server goes on with the record that comes back. Otherwise a new role could
  have the ID of one that people have already.
- **A ticket belongs to what it was made for**: the browser (fingerprint of the flow
  cookie), the access token or the alert link. Whoever uses it says which one that is
  (`Proof::Ticket`).
- **What was taken away stays away** (`newest.rs`): the authority remembers the newest
  version of an account from the moment it signs it, not when the server says that it
  was saved. If the server shows an older one, a change is made to the newest one
  instead. Saving can fail, so the server asks every five seconds which accounts it should
  have saved (`Provider::catch_up`), and nobody is locked out by a database that was out
  of reach.
- **What it remembers** is little: wrong guesses, used sign-ins, codes, challenges and refresh
  tokens, and those versions. At the start, it reads in the audit log who was disabled,
  signed out or relieved of a role since the store was in the state that it shows, whose
  browsers were forgotten, which applications have a new secret or new keys, and which recovery
  codes were used.
- **A restart brings nothing back** (`restart.rs`), or whoever can end the server could have
  that whenever they like. Tickets, challenges and grants for codes say in which run of the
  authority they were made. Those from before the start don't count: nobody knows any more
  whether they were used. Other instances make such things as well, so one of another run
  counts if it is younger than this one. The page that somebody has open is shown again. Wrong
  guesses, those that were refused after too many, and the last code of an authenticator app
  that was right are in `data_dir/guesses`, by account and without what was typed. So the
  answers are the same as without a restart, and so is the moment of the alarm. The file is
  written anew before it gets long.
- **Which browsers an account knows** is signed one by one (`browsers.rs`), and not as a part of
  the account, because it changes with every new browser. A signature takes a ticket for a
  complete sign-in. It is for one value of `browsers_since`, which is part of the account and
  changes when the owner has their browsers forgotten. The one that they do it with is signed
  again, if it was known or they have shown the link from an alert and the password.
- **Until the server listens, `Proof::Setup` is enough.** That is how accounts
  from the configuration get in, and those of versions before 0.3, once. See
  [the first start](#the-first-start-and-later-ones).

A refusal that an honest server never causes (`Refusal::Forbidden`) is an alarm.
One caused by time passing (`Expired`) or by two changes at once (`Outdated`)
isn't.

## The first start, and later ones

What the authority signs at the start, it signs without a proof, so it has to know
whether there is a reason. The store can't tell: somebody may have prepared it for this
moment. The folder can, because only the key keeper writes to it:

| In `data_dir` | The store | What happens |
| --- | --- | --- |
| no audit log | is empty | First start of all. What is in the configuration file is created |
| no audit log | is in use | Another instance, a new machine, or a container without a volume. Nothing is signed or created |
| an audit log, but no `records.signed` | has no signatures | Update from a version before 0.3. Everything is signed as it is, once |
| an audit log, but no `records.signed` | has some | Another instance has done the update. Nothing is signed |
| an audit log that says it was done, whatever `records.signed` says | | Somebody has removed or changed the file. Nothing is signed |
| `records.signed` says that it was done | | Nothing is signed any more |
| `records.signed` says so, but nothing about browsers | has browsers without signatures | Update from an earlier build. Those that genuine accounts know are signed, once |

- **`config.created`** lists what the configuration file has created: organisations, roles,
  accounts and applications, by name. If one of them is missing in the store later, it isn't
  created again, because it would come back with the password that it began with. An instance
  that finds a store in use puts everything on the list that the file has.
- **`iams sign-records --accept`** is for people who know better. It signs what is there and
  creates what is missing.
- **Operators** (`operators.rs`) approve the commands that give power away, with an Ed25519 key that isn't on the
  machine (`iams-crypto/src/operator.rs`). A command describes what it is about to do (`Act`) and asks `Gate::pass`. Without
  approvals, the answer is a request: the act, the issuer, the first line of the audit log, the time and a
  random number. An approval has the request and a signature over all of it. `Gate::pass` compares the act in there
  with what the command is about to do now, so nothing has to be stored in between. The `Pass` goes on record as
  `system.approved`, with the request and the signatures, *before* anything is done, and what is done names it.
  Everybody who can check the audit log can check them again: `Standing::of` goes through it from the start, and says
  who the operators are and what had no approval. The key keeper does that at every start, `iams audit verify` whenever
  somebody likes. It holds as well for records that a program with the master key has written.
- **A key with a passphrase** (`passphrase.rs`) is sealed with what Argon2id makes of that. The file says how that was done,
  so later versions can take more memory for new ones.
- **Who the operators are** is in the last `system.operators_set` that counts: the first one, one that those before have
  approved, or one right after `system.backup_restored`. It has the digests of the recovery keys, too. The
  configuration file is only a proposal.
- **`iams take-back --intruder-since`** (`authority/aftermath.rs`) asks `History::signed_since`, as
  `iams backup restore` does, so there is one rule for what counts. For each change in the answer, it
  either knows how to undo just that, or switches the whole thing off. Who has signed a version comes from
  the log of that instance alone: others hear of it without a name. New passkeys and apps are told from
  old ones by the date in the record, which is the authority's own. It makes each change like any other, with the keys and without the server, so
  `record.signed` has it: at the next start, this keeper and the others know that an older version
  of the record is no good. `system.taken_back` says that what was signed about something until
  then has been dealt with; the server can't write that.
- Everything that is signed, created or missing at a start is recorded:
  `system.records_signed`, `system.browsers_signed`, `system.record_created`,
  `system.record_missing`.

## Passwords on their way

```text
page        key of the day, challenge of this page
browser     HPKE(key, info = "iams/typed-password/v1", aad = challenge,
                 {"password": "..."} filled up with spaces to 256 bytes) ──► sealed
server      passes `sealed` on, with the challenge from its own record of the flow
authority   uses up the challenge, opens, runs Argon2id, compares
```

- **HPKE** (RFC 9180) with P-256, HKDF-SHA256 and AES-256-GCM: what every browser
  can do with the built-in WebCrypto, so `password.js` brings no cryptography of its
  own. From what others have found out, Facebook and Instagram do something similar.
  The key keeper's side is tested with the vectors of the RFC, and `password.js`
  against the key keeper's side (`tests/password_js.rs`).
- **The challenge** is the one that a passkey would sign. It is bound to one flow and
  browser, replaced after every attempt, and counts once. So a copy can't be sent
  again, not even by an intruder who asks the authority directly.
- **The key** is derived from the master key and the day on which the challenge ends.
  All instances with the same master key have the same one, and there is nothing to
  store or to rotate.
- **What can't be read is not a wrong password.** The page is shown again and asks
  for the password once more, and it doesn't count towards the lockout. That happens
  to a page that has been open for too long.
- **A first password** arrives alone, `{"new_password": "..."}`, with the link from the
  [invitation](#the-first-password).
- **New passwords** (the page behind an alert e-mail, the account API) arrive in the
  same message as the one that proves who is asking:
  `{"password": "...", "new_password": "..."}`. So the rules for passwords are
  applied by the authority (`check_new_password`). It answers with a ticket for the
  first and the encrypted hash of the second, or with what is wrong with it, but
  that only if the first was right.
- **Without JavaScript**, or if encrypting fails, the form is sent as it is. The
  audit log says so (`sent`).

OPAQUE (RFC 9807) would go further: not even the key keeper would see the password.
But then nobody could look it up in the lists of leaked passwords, and those are what
attackers try every day. Browsers have nothing built in for it, either.

## Request flow: authorization code + PKCE

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Application
    participant I as IAMS
    A->>B: redirect to /authorize (client_id, redirect_uri, scope, state, nonce, S256 challenge)
    B->>I: GET /authorize
    I->>I: validate client + exact redirect_uri, scopes, PKCE
    I->>B: login page (with the request in it, sealed) + HttpOnly flow cookie
    B->>I: POST /login (the sealed request, username, encrypted password) + cookie
    I->>I: the first time: store it
    alt TOTP enrolled
        I->>B: second-factor page
        B->>I: POST /login/mfa (code) + cookie
    else code by e-mail, or an attack is going on
        I->>B: page for a code
        B->>I: POST /login/code (code) + cookie
    end
    I->>I: issue single-use code (stored as SHA-256 fingerprint)
    I->>B: 303 redirect_uri?code&state&iss
    B->>A: code
    A->>I: POST /token (code, redirect_uri, code_verifier, client auth)
    I->>I: atomic redeem, check client, expiry, redirect_uri, PKCE
    I->>A: access token (at+jwt), ID token, rotating refresh token
```

## Passkeys

```text
Password ──password ok──► SecondFactor ──passkey / recovery code──►┐
   │  └──password ok, no second factor────────────────────────────►├─► Notice? ─► PasskeySetup? ─► code
   └──passkey (nothing typed)─────────────────────────────────────►┘
```

A sign-in flow moves through these stages with version-checked updates.
`PasskeySetup` appears when a passkey should be offered or is required. It is
part of the same flow, bound to the same browser by the same cookie, so
registering a passkey always follows a complete sign-in and needs no other
session. The account is loaded again before a passkey or code is issued, so
disabling the user or revoking their sessions takes effect on an open page.

- Every page carries a fresh challenge, stored with the flow and replaced
  before a submission is checked. It can therefore never be answered twice.
- The user is looked up by the user handle (the random user ID) and the key by
  credential ID *within that user*; the signature then has to match that key.
- User verification is always required, so a passkey counts as two factors.
- `amr` is `hwk` for a device-bound key or `swk` for a synced one, plus `user`
  and `mfa` (and `pwd` when a password came first). Without attestation this
  is what the authenticator says about itself.
- **A new way to sign in waits** (`new_sign_in_method_wait_secs`). The keeper sets
  `counts_from` on each new passkey, authenticator app and set of recovery codes, whatever
  the server has written there, and signs it with the record, as it does with the time when
  it was added. It is now if the sign-in
  behind the change used a passkey, came from a browser whose signed `since` is old enough,
  or if the account is younger than the wait. Tokens for the account API carry the same
  answer (`settled`). Until then, the keeper refuses it, no page asks for it, and it doesn't
  count as a second factor. The first page after a wrong password says no more than before.
- `Notice` is a stage of its own, between signing in and the code for the application. It
  carries a link like the ones in alerts, so it is shown only after a passkey or in a browser
  known for as long as the wait: a thief must not get one.
- Browsers offer passkeys only to JavaScript. The one script
  (`iams-server/src/passkey.js`) is a constant allowed by hash; page data
  reaches it through an escaped attribute. Password, TOTP and recovery-code
  sign-in work without it.

## Security alerts

```text
sign-in / account change ─► Provider::alert ─► AlertSink ─► Mailer (queue, retries) ─► SMTP
                                 │ sealed link {user, what, when}
owner opens link ─► question ─POST► everyone signed out ─POST + password► account secured
```

- `iams-oidc` decides *what* is worth an alert and what the link may do;
  `AlertSink` is a trait, and `iams-server` implements it with e-mail. Delivery
  never blocks or fails a sign-in.
- Nothing is stored per link. It is sealed with a key derived from `master.key`
  under a purpose of its own, and `alert_links_after` on the user ends all
  earlier ones at once.
- A browser is recognised by a random cookie (`HttpOnly`, `SameSite=Lax`). The
  store keeps a hash of it per user, so it can't tell which accounts share a
  browser. The cookie signs nobody in. It decides whether a sign-in is worth a
  message, whether a password is enough, which tries a wrong one uses up, and who goes
  first when there are more passwords than can be checked.
- **A right password that leads nowhere** in a new browser is worth a message, too.
  `Watch` remembers the sign-in until its page has expired; if nobody has gone on by then,
  the owner is told, once a day at most, and it counts like a wrong password. That is in
  memory, so a restart forgets it.

## The first password

```text
administrator   POST /admin/v1/users, with an address and no password
authority       link {account, fingerprint of the address, time}, sealed; sealed again for the porter
server          passes that on and can't read it
porter          opens it, checks that this is the address of the account, sends the mail
owner           opens the page ─POST─► password, encrypted for the authority, with the link
authority       is it genuine, recent, for this address, and is the account still waiting? ─► hash
```

- **An account is waiting** if it is on, has no password and no other way to sign in, and nobody has
  ever used it (`User::is_waiting_for_owner`). Only then does the authority make a link or accept one.
  So a link ends by itself when it has been used, and nothing about it has to be stored.
- **It proves as little as possible.** `Proof::Invitation` allows one change, the password, and only with a
  hash that the authority has made. An address that changes ends all links to the old one, and
  `sign_ins_since` ends those from before.
- **An old link** is good for asking for another one. That one goes to the address that the account has now,
  whoever has asked.
- **Of two who come at the same moment**, one gets the account: the authority signs one first password.
- Invitations have a queue of their own in the porter, so that hundreds of them hold up no warning.

## Systems that say who works there

```text
HR system   PATCH /scim/v2/Users/{id}  active: false, with its token
server      scim.rs: what does it want? ─► provisioning.rs: what becomes of the account?
authority   sources.rs: whose token, good here and today? may it do this to this account? ─► signature
store       saved ─► porter tells applications ─► every token of the account has ended
```

- **The authority decides.** `Proof::Provisioning` has the token itself, so the server can't speak for a
  source that hasn't sent it. Which sources there are comes from the configuration file, and the authority
  takes them only before it opens (`add_source`): no administrator can add one.
- **`User::provisioned`** says whose account it is, and what that source says: that the person has left,
  that the source is what switched the account off, and that it doesn't want to hear of it any more. It is
  covered by the signature. So one side can't undo what the other has done: a source switches on only what it
  has switched off itself, and an administrator only those who haven't left.
- **The important part first.** `scim.rs` reads `false`, `"False"` and the like, wherever the common systems
  put it. If the request says that somebody has left, whatever else is wrong with it is left out.
- **Two counters** for how many are switched off: one in the store, which all instances share and which
  tells the other system when to go on, and one in the authority, which allows twice as many. That one is
  for a server that has been taken over.
- **At the same moment** as a sign-in or an administrator, a source is told that its version is outdated,
  and the server tries again with the new one. Its changes are never put on top of a version that it hasn't
  seen: that could switch on what an administrator has just switched off.

## Attacks on many accounts at once

```text
sign-in ─► known browser? ─ yes ─► password ─────────────────────────► as always
              │ no
              ├─ too many are waiting ─► try again in a moment, nothing is counted
              ├─ source paused, or readable during an attack ─► refused, unchecked
              ├─ password wrong ─► Watch: accounts, addresses ─► attack.started ...
              └─ password right ─► second factor, or code by e-mail, or held back

during an attack, in new browsers: right or wrong ─► the same page, "One more step"

decoy used ─► keeper: decoy.used ─► audit log ─► notices ─► security_contacts
                  └► Watch: source paused for a day
```

- `defence.rs` has the rules, `Watch` what they are applied to. It counts accounts
  and not requests, and compares them with the people who sign in with new browsers.
  Those who come with the browser they always use say nothing about what is usual, and
  there are always many of them. It looks at the last 10 to 20 minutes and at the last 6 to
  12 hours, with the same threshold. What it does is decided in advance, limited to
  browsers that are new to an account, and ends by itself, which is also what the
  Australian Cyber Security Centre [asks of automatic
  answers](https://www.cyber.gov.au/publication/defending-against-ai-enabled-cyber-attacks-guidance-for-government-critical-infrastructure-and-large-enterprises).
- **An attack is over** when it has been quiet for half an hour. Tries that are refused
  unchecked count as well, or an attack would end because it is being stopped. A third of
  the threshold is enough to go on, or to begin again within a day, and each time it comes
  back the quiet time doubles, up to 8 hours. One person who tries again and again doesn't
  make it go on. A name that doesn't exist is forgiven when somebody signs in with the
  same browser afterwards: it was a typing error.
- **Two signs are enough by themselves.** The right password of a decoy account is one. The
  same wrong password for 10 accounts within a day is the other: the key keeper sees
  every password, and keeps a keyed fingerprint of the wrong ones in its memory, 20,000 at
  most (`authority/repeated.rs`). The key is made at the start and exists only there, so the
  fingerprints are worth nothing to anybody else. They are never written anywhere.
- **One address that adds ways to sign in to several accounts** (`Watch::method_added`) is
  reported, and nothing else happens: what it has added waits a day anyway, and a hotel with
  a conference in it looks the same. Only what waits is counted, and only if the account
  hasn't known the network for a day. An office with new laptops doesn't stand out.
- **One page for every password** (`LoginStage::Undisclosed`). Without it, an attack would
  still find out which passwords are right, and use them later or elsewhere. Whatever
  differs behind it, a mail or the search in the list of leaked passwords, doesn't hold up
  the answer, and wrong codes get the same answers whether there is a right one or not, or
  whether the ticket behind it is from before a restart.
- **Held back.** If the password was right and the account has no way to go on, `held_back`
  is set on the user and stays when the attack is over: the attacker doesn't know that the
  password is right, but still has it. It is part of the counters and not signed, like
  they are.
- **Two budgets for wrong passwords**, as OWASP's [device
  cookies](https://owasp.org/www-community/Slow_Down_Online_Guessing_Attacks_with_Device_Cookies)
  have them: `attempts` for browsers that are new to the account, `known_attempts`
  for the others. Strangers use up only the first. The key keeper has two budgets as well,
  because the server may be the attacker: twice `lockout_max_failures`, at least 10, for each
  kind of browser in 15 minutes. It doesn't believe the server which kind it is, but wants to
  see something (`Shown`): the cookie, which the store doesn't have, or the access token or
  link of somebody who changes their own account. After that it calls every password wrong, and only
  when that doesn't stop the questions does it raise the alarm. An honest server never gets
  that far.
- **Longer pauses** follow wrong codes, not wrong passwords. Whoever gets to enter a code
  knows the password, so strangers can't use that to keep an owner out. The browsers that
  the owner has used before, and passkeys, never have to wait for it.
- **The code from an e-mail** is a stage of the sign-in flow (`LoginStage::EmailCode`).
  The authority makes the code and seals it into the ticket for the password, which isn't
  complete until somebody has typed that code. So the store neither knows the code nor can
  say that none is needed. It is a hurdle for people with a stolen password, not for an
  intruder in the server, who can read mail before it is sent.
- **More passwords than can be checked** (`queue.rs`). As many are checked at once as the
  machine can do. Whoever comes with a browser they have used before is next, five for each
  account at most. Strangers wait in a line of two seconds at most, and are told at once if
  it is longer; that happens before anything is reserved or counted. Secrets of
  applications have a line of their own, with a quarter of the machine. The hard part
  of checking one that was right is remembered in memory, so it isn't done again for each
  request; the key keeper still says each time whether it is the current one.
- **Decoys** (`authority/decoy.rs`) are recognised by the key keeper, without a list of
  them anywhere. A secret carries the name of the place where it was left, encrypted
  and authenticated under a key derived from `master.key`; the ID of an account has a
  mark that only this key can check. The keeper writes `decoy.used` itself, and a
  server that tries out which secrets are decoys sets off the alarm.
- **Notices.** The audit log sets aside records of the kinds in `NOTABLE`
  (`iams-audit/src/notable.rs`). The server fetches them every five seconds, and
  `notices.rs` turns them into messages. Neither may lose a real alarm among many
  that somebody sets off on purpose. So each kind has room of its own, 20 different things
  with 50 addresses each, and what only differs in time and address takes one place and
  a count. `defence::kind_of` says what a kind is: the action, and for decoys the
  place or account as well, whether the password was right, and whether another site has
  sent it, with all baits together. The hour between two messages is
  counted per kind, too, and a message starts with the worst.
- **Three lines for the mail server** (`mail.rs`): codes to sign in, messages to security
  contacts, and everything else. Each has connections of its own, so that a flood
  in one doesn't hold up the others. At most 1,000 codes and 1,000 others wait.
- **Codes for known networks.** `User.known_networks` has the last ten networks that the
  owner has signed in from with a browser that was remembered, as fingerprints under a key of the
  keeper, different ones for each account. Of the 20 codes an hour, five are only for them.
  They decide about nothing else, so the signature of the account doesn't cover them.
  "This wasn't me" forgets all of them but the one it comes from, for good: the fingerprints
  are for one value of `browsers_since`, like the signatures of browsers. A code
  that couldn't be sent is mentioned on the page, except on the one that everybody gets
  during an attack. Then, `StoppedAfterPassword` tells the owner once the page has expired.

## Several instances

```text
operators ─ sign the whole list, number 8 ─► iams instance add ─► orders ─► porter ─► keeper of each instance
                                              (any instance)     (store)             checks, records, goes by it
```

With `operators.instances`, each instance has an Ed25519 identity of its own (`data/keeper.key`), and the operators say
which of them count. What they sign is an *order* (`iams-oidc/src/authority/orders.rs`, `iams-server/src/orders.rs`): the complete list
from then on, the one before, a number, and a fingerprint of the public key that signs records, so that it is for this
installation only. It is sealed and put into a table of the store that nothing is deleted from.

- **Every porter looks there every five seconds** and passes on what has changed. The keeper follows the last order that has a
  higher number than the one it goes by, if enough of the operators on record have signed it. If it is the very next one, the
  list before has to be the one that this keeper has: whoever asks the operators could tell them something wrong about it.
- **First on record, then in force**: `system.approved` with the signatures and `system.operators_set` with the list. So
  the list doesn't depend on the store after that, and `iams audit verify` checks all of them again.
- **While it runs**, the keeper swaps the list, forgets the keys of runs of those that were removed, and takes
  what they have made for something from before, which is no alarm. One that isn't on the list ends with an error.
- **Each sign of life says which order its keeper goes by.** That is how the command knows who has heard it, and how a
  keeper notices that the store is keeping one from it (`system.orders_missing`, after a minute).
- **Before the start**, `iams serve` has a child process ask the store (`enroll.rs`): is this instance on the list, or is there an
  order with its key? If not, it asks again every five seconds. Nothing else runs until then. It leaves the order in
  a file for the keeper, which checks it like any other. If neither the store nor the audit log know of another instance, this
  one is the first, and records itself along with the operators.
- **After a restore**, the list is the machine where that was done, and the number is the time in seconds. So no order from before
  can come after it, whoever puts it back.
- **An instance without keys asks for them** (`letters.rs`) while it waits: it makes an HPKE key pair, signs the public half with its
  identity, and puts that into the table `letters`. `iams instance add` has the signatures of the operators for that identity, and
  answers with the master key and the keys for tokens, encrypted for that half. The new one takes an answer only if the operators
  have named it in an order for exactly the installation that these keys belong to. The server has nothing to do with letters, and
  its store refuses them.

**A new master key** (`backup/replace.rs`) is an order, too. It names the fingerprint that doesn't count any more, and counts whenever it
was given, whatever its number: a key that somebody else has can't become good again. A keeper that hears it writes `system.approved` and
`system.master_key_revoked`, and ends. No instance starts with such a log again; the child process before the start puts it away and begins
like a new one. The command itself does it all in a folder of its own (`data/next`), and leaves a mark after each step, so
that it can go on after an interruption:

```text
approved ─► old log says so, order in the store ─► others are gone ─► signed anew in data/next ─► store replaced (one transaction)
         ─► ready ─► old files to data/before-… ─► moving ─► new files to data ─► done
```

The start refuses while there is an `approved` and no end. Signing anew is the same code as for `iams backup restore
--new-master-key` (`backup/rekey.rs`), and the live system is read as if it were a backup, so the same rules say what still counts.

With `operators.keepers`, the list is in the configuration file instead. Each backend has a separate Ed25519 identity loaded in the keeper
before confinement. The configured public keys must match the set on the local operator record.
Each approval binds the proposed set and the digest of the previous set to the operation.
Only the key file path goes through startup IPC. The front settings omit it.

`authority/membership.rs` signs the sealed bytes of keeper messages, presence announcements
and instance exchanges, with a distinct context for each. The database sees the public identity,
signature and ciphertext. Verification precedes decryption, deduplication, alarm handling and
learning any run key. Existing sequence numbers and retention windows still apply. The local
audit records bind run keys to the verified sender. At restart the keeper reloads only run keys
from identities still approved. Authenticated token checks under membership go back to the
keeper on every use, adding an IPC call instead of caching a peer's key on the front.

Shared storage, audit anchors, previously accepted record fingerprints, application signing
keys and backup recovery retain their existing trust boundaries. Membership has no effect on
the existing message format when omitted.

```text
instance A                                 PostgreSQL                          instance B
server ─ signs, requests, mail ─► keeper ─► sealed ─► instance_messages ─► keeper ─► server
server ─ "is this the first time?" ─────────────────► used_once, budgets ◄───────── server
```

There are two ways to share something, and what is exact takes the first:

- **The database decides at that moment** (`Store::first_time`, `Store::spend`): one statement
  each, so only one of two that ask at the same time gets a yes. That is for what counts once
  (proofs, assertions, notices) and for the change budget. If there is no answer, a proof isn't
  accepted, and a notice is sent. The names of these things are hashed with a key, so
  whoever reads the table can't tell what was used, and nobody can use up something in advance.
  That is one small write for each request that carries a proof.
- **Instances tell each other every second** (`iams-server/src/instances.rs`): signs of an attack,
  requests that count towards a limit, and mail that was sent. Each `Watch` learns from these
  signs as from its own, so all come to the same conclusions. In them, accounts, browsers and
  paths are numbers from a keyed hash. Only what matters is told: nobody hears of an address
  that is far from its limit, or of the first page that somebody asked for in vain.

The key keeper seals each message, numbers it, and opens those of the others
(`iams-oidc/src/authority/instances.rs`). It passes each one on once, however often the store has
it, and nothing older than 12 hours. An instance that starts reads all of these: what is
older than a minute it only learns from, because somebody has said so already.

When several notice the same attack, one of them claims in the database that it will report it.
The others wait for up to a minute until they hear that it is in the audit log of that one. The
key keeper there says so, which has written it, and not the server. So nobody can keep it
from the security contacts: neither an instance that goes down at that moment, nor somebody who
writes such a claim into the database, nor an intruder in one of the servers.

### What was taken away stays away everywhere

```text
instance A                                 PostgreSQL                          instance B
keeper ─ "disabled, version 7" ─► porter ─► keeper_messages ─► porter ─► keeper: refuses version 6
server                                                                   server
```

An older version of an account has a signature as good as the newest one. The key keeper that signed the
newer one remembers it (`iams-oidc/src/authority/newest.rs`), and tells the others
(`iams-oidc/src/authority/keepers.rs`). They need two things:

- **What was taken away** (`disabled`, `signed out`, a role, known browsers, links in alerts, the secret of an
  application), as soon as it is signed, whether or not the store has it. Each keeper writes it to its own
  audit log as `record.signed_elsewhere`, so it still knows after a restart, and leaves it out of
  every older version that it is shown. If the store still has an older one after 30 seconds, the
  others save the right one: the server of the first may have been taken over.
- **That the store has got a version** that replaced a password or a way to sign in. The porter says that, which
  has saved it. From then on, no keeper takes an older one. That is only for those that are running: after a
  restart, the store may have been restored from a backup, and people have nothing but the old ones.

Messages arrive in any order, so each part of an account has the number of the version that changed it
last. `iams-server/src/others.rs` carries them, in the porter: a server that has been taken over
would keep them to itself, and an alarm goes off if it asks for them. A message comes again until the
store has got it, so the numbers of a keeper have no gaps. Each keeper says once a minute, sealed, which numbers the
store should still have. If another one doesn't find them within 15 seconds, that is
`system.messages_missing`, and the `security_contacts` hear of it.

Who has heard what (`iams-oidc/src/authority/confirmed.rs`): an instance whose porter keeps everything from
it doesn't know that there is something. So each sign of life also says, for each of the others, which of their messages that
keeper has heard: all after one number, up to another one. Whoever has written them compares.

```text
keeper A ─ message 7: "disabled" ─► store ─► keeper B
         ◄─ "of A, I have 1 to 7" ─────────  heard, nothing more to do
         ◄─ "of A, I have those after 7" ──  it got lost: say it again, up to three times
         ◄─ "of A, I have 1 to 6" ─────────  for two minutes: system.instance_behind
```

- The sign has the mark of the keeper that says it, or it counts as having heard nothing. So somebody with a copy of the keys
  can't keep people from hearing of it.
- Only instances that are there count: a sign within the last three minutes. Whoever starts later reads all
  that the store has.
- Builds from before 0.3.0 don't say what they have heard, and nobody waits for that. One that has said so once can't
  go back to not saying it.

A flood doesn't fill the database: 1,500 signs at once and 100 more a second from each instance, 500
addresses a second, those with the most requests first. What nobody would act on is left out.

## Leaked passwords

```text
password + its hash ─► answer from today? ─yes─► done, nothing read
                              │ no
                              ▼
              first 20 bits ─► index in memory ─► read one block ─► checksum, search
```

SHA-1 values are evenly spread, so the first bits of one say where it is in a
sorted list. A compact list (`iams-core/src/breached/compact.rs`) divides the hashes
into 2^20 blocks of about 2,000, stores 48 more bits of each, and ends with the
length of every block. The lengths are loaded at start-up; a lookup is one read of
about 12 KB. To be taken for a leaked password, another one would have to agree
with an entry of its block in all 48 bits: 2,000 in 2^48, or one in 140 billion.

- Each block has a checksum that covers its number, and the index has one too. A
  damaged or half-copied file is an error, not "not leaked".
- Blocks can be read back without the index, so a download that was cut off carries
  on after the last whole block.
- The path is checked (not read) on every use, so a new list can be moved into place
  while IAMS runs.
- Answers about current passwords are remembered in memory for a day, tied to the
  stored Argon2id hash and the list they came from, and then dropped. They are never
  written down.
- A sign-in with a password counts for `password_recheck` at most. This is applied
  when a refresh token is issued and again when it is used, so a shorter setting
  covers people who are signed in already.

## Secrets in memory

- `iams_crypto::Secret` holds passwords, codes and tokens from requests: wiped when
  dropped, hidden from `{:?}`, compared in constant time.
- That can't reach the copies made while a request is received and parsed. The `iams`
  program therefore uses an allocator that wipes every block it frees. Wiping what
  Argon2 worked with is most of its cost.
- The HTTP library keeps what a connection has received until it ends. `http.rs`
  therefore ends it after every request that isn't a plain read.
- `harden.rs` keeps memory out of crash dumps, swap space and other processes.
- `tests/memory.rs` signs in to the running program, changes a password, mistypes
  one, and then searches the memory of both processes. It also looks while a sign-in or
  a change is being worked on: an encrypted password is never in the server's memory. Searching
  takes root; as another user it checks that this is refused.

## Storage

`iams_core::Store` is an async trait. Its security-relevant guarantees are
pinned down by `iams_core::conformance`, a suite every backend must pass:

- `redeem_code` and `consume_refresh` are atomic: under any concurrency
  exactly one caller sees `Fresh`. Replay and reuse detection rely on this.
- `update_user` and `update_pending` are version-checked (optimistic
  concurrency): a stale writer gets `Conflict` and changes nothing.
- `take_pending` is an atomic remove: only one request completes a flow.
- **A family of refresh tokens that has ended has ended.** `revoke_family` leaves a note
  for a day, and `put_refresh` refuses a token of such a family with `Ended`. Otherwise a
  renewal that has used up the old token and not yet stored the new one would survive the
  end. In PostgreSQL, both lock the row of the family first. The same goes for the family of
  a code that was used twice.
- Of the used tokens of a family, the last 100 are kept, to notice when one comes back.
  Older ones are recognised by their beginning: the first 16 bytes are the same in
  all tokens of a family, the other 16 are random, and the family knows a hash of the
  beginning (`mark`). Somebody who has it can only end the sign-in, not use it.
- **A page that is only open is not in the store** (`iams-oidc/src/pages.rs`). Everybody can open one,
  a thousand times a second. So the first page carries its `PendingAuthorization` itself, sealed with a key that is
  derived from the master key, and any instance can open it. With what somebody enters, it comes
  back, and is stored if it does so for the first time (`first_time`). Whoever sends it again goes on with
  what is stored, and has no more tries for it.
- Unfinished sign-ins are limited (`MOST_PENDING`). There are four steps
  (`PendingAuthorization::progress`): nothing entered, something wrong entered, the page that
  follows any password during an attack, password right. If there are too many, 1 % go: the
  oldest of the step that has the most. So whoever fills one step pays with their own. That the
  third step makes no difference between right and wrong is on purpose, or filling the store
  would show it.
- `idle_users` skips what is no account, and always gets on.
- Lockout counters (`reserve_login_attempt` and friends) are atomic, and
  keep `failed + in_flight <= max_failures`.
- Writes are all-or-nothing.

Two backends ship today:

| Backend | Use | How the guarantees are met |
| --- | --- | --- |
| `MemoryStore` (`backend = "file"`) | single instance, home labs, tests | one lock; durable records written to `store/store.json` on a copy, fsynced (file + directory), then swapped in. A request that changes nothing writes nothing |
| `PostgresStore` (`backend = "postgres"`) | production, several instances | conditional `UPDATE ... RETURNING` for single use, `WHERE version = $n` for optimistic updates, `SELECT ... FOR UPDATE` for counters; schema migrations under an advisory lock; `INSERT ... ON CONFLICT` for [what instances share](#several-instances) |

The protocol, attack and HTTP test suites run against either backend
(`IAMS_TEST_STORE=postgres`).

## When something fails

[The guide](OUTAGES.md) says what people see. This is how it works.

**A mistake in the program** (`iams-fault`). A panic in a request, in a question to the key keeper or in an errand of the
porter costs that answer, and everything else goes on. Otherwise one request a second would be enough to
keep everybody out, for whoever has found one that IAMS can't cope with. But if a lock was held at that moment,
something may be half changed, and IAMS doesn't go on with that: the process ends, and all of it is started
again. So all locks come from `iams_fault`, which counts them for each thread. `Critical` does the same for
something that was taken out and has to come back, such as one of the few connections for passwords. Tasks that
nobody waits for end the process as well, because nobody would notice that they are missing. The text of a panic
is written nowhere: it can have parts of a request in it. The place is, as `system.mistake`, less and less often if
it goes on.

**A connection** (`connections::serve`) has the same rule around it, because the HTTP library can have
mistakes, too.

**A process that stands still** (`pulse.rs`). A thread that does nothing else counts the seconds in which there was no sign of
life: from the server and the porter over the connections that they have anyway, and from the async runtime of
its own process. The keeper can end the server, and nobody else, through a handle to that process
that it got at the start. Older systems, such as RHEL 8, have no such handles. There, it is by the server's number, and
only while that has not ended. The others end themselves when they miss somebody.

**The database** (`iams-store-postgres`, `patience.rs`).

- `reach.rs` keeps the connections. Before one is used again, it has to answer within two seconds, unless it did so in the
  last one. When all of them are of no use, they are replaced at once, and not one after the other.
- `hosts.rs` finds the server that takes changes, among those in the address: all are asked at the same time. It
  counts only if it belongs to the same database (`system_identifier`) and its timeline isn't earlier than the last one
  that was seen.
- `patience.rs` is around the store of the porter. A question has ten seconds. If it was in vain, one task looks once a second
  whether the store is back, and until then everybody else hears at once that it isn't. When it is back,
  the porter compares it with the audit log at once, because it may be a copy that lacks the last moments.
- With the file store, a file that can't be written is tried again by `ping`.
- `StoreError::{Unavailable, ReadOnly, Busy}` are the errors that pass. They become 503 with `Retry-After`,
  and `temporarily_unavailable` for applications.

**The audit log.** What can't be recorded doesn't happen, and `AuditLog` remembers since when that is so, and how
often. `can_record` then tries it with a record that says so (`system.unrecorded`).

**Too many requests** (`lanes.rs`). The server has as many places at the store as the store has connections, and whoever
asks something needs one. `lanes::keep` notes for each request what kind it is, and each kind has a queue. When a place is
free, it goes to the kind that has the fewest at that moment, and what IAMS does for itself goes before all of them. No kind gets more
than four fifths of the places, because some questions take long. In a queue, the oldest request goes first, with
every question that it has. So what has begun gets done, and what can't be done waits for three seconds with its first question, and ends
there. That is better than many who all wait for long, and give up before it is their turn.

**Readiness** (`ready.rs`). `/readyz` asks the store and the key keeper, and the answer is good for a second. Whoever comes
in the meantime waits for the same answer. The server asks itself every five seconds, so that it tries again
what didn't work, even if a load balancer sends nobody any more.

## Request handling

```text
client ─► connection ─► body limit / timeout ─► resolve client IP ─► from another site? ─► rate limit* ─► handler ─► security headers
           limits                                (X-Forwarded-For only    (Sec-Fetch-*)     (* sign-in, token,
                                                  from trusted proxies)                      revoke, introspect)
```

- **Connections** (`connections.rs`). A wrapper around each one notes when a connection began
  to wait: for a request, for the rest of one, or for somebody who reads the answer. Each of
  these has a time limit, and one byte now and then doesn't extend it. When there is no room,
  the thirty-second part of them that has waited longest is asked to leave (those of the same
  address, if that has reached its quarter), and the next one is let in as soon as one has
  gone. So there are never more than the limit, and nobody is turned away. The limit follows
  from the number of files that the process may open, which it raises as far as it is allowed
  to, and from the memory of the machine. What a request takes up until all of it is there
  counts for that: there is a small amount for each, and a few connections can have more. When
  the server ends, requests have ten seconds.
- **What has begun is finished.** A request that can change something runs in a task of its
  own (`finish_what_has_begun`), so it goes on when the client hangs up or the time is up.
  Otherwise somebody could have a password checked and leave before it is counted. The server
  waits up to ten seconds for these tasks when it ends, and says goodbye only when the key keeper
  has answered its last question.
- **Other sites** (`sites.rs`). Browsers say in `Sec-Fetch-*` where a request comes from and
  what for, and no page can change that. What the page of another site has a browser do here
  is refused before it uses up the rate limit of the person who looks at it, except what
  applications need: coming to the sign-in page, and a hidden frame with `prompt=none` or a
  script that uses `/token`. These two have a limit of their own. IAMS doesn't let scripts of
  other sites read the answer; a proxy in front of it can.

## Keys and secrets

```text
master.key  ──HKDF──►  seal key     (XChaCha20-Poly1305: password hashes, TOTP seeds,
             │                       signing keys, tickets, grants, alert links)
             ├─HKDF──►  records key  (Ed25519: accounts, roles, applications)
             ├─HKDF──►  typing seed  ──HKDF, day──► key that browsers encrypt for (P-256)
             ├─HKDF──►  decoy seed   (HMAC-SHA256: tells decoys from the real thing)
             └─HKDF──►  audit key    (HMAC-SHA256 audit chain)
```

The key keeper holds all of these (see [Processes](#processes)), each as an
`iams_crypto::Shielded` from the moment it is derived: XORed with the SHA-256 of 16 KiB of random
bytes, which are replaced every 10 minutes while the key is in use, and uncovered only for the operation
that needs it. Functions that have returned leave copies on the stack, so each process
overwrites half a megabyte of it when it has read its keys and confines itself. The master key comes from the
data folder, from systemd, or from a command that asks a KMS, an HSM or a vault
(`master_key_command`). The keeper runs that before it confines itself, with nothing but a `PATH` in its
environment, and gives it 60 seconds.

Signing keys live in `data/signing/*.json`, sealed. The newest is active; older
ones lose the half that signs when the next start uses a newer one. The other half
is published in JWKS and accepted for verification for 7 days from then on, counted while IAMS runs
(`replaced_at` in the file), and the next start after that deletes it. Key IDs are RFC 7638 thumbprints, so a `kid` is derived from the key
itself.

With `server.signing_agent`, the active key is in an SSH agent (RFC 9987), usually with an HSM behind
it, and its file has only the public half, sealed as well (`sealed_public`): somebody who can write
to the folder can't add a key. `iams-crypto::agent` is the client. The keeper connects and has
something signed for a trial before it confines itself, and can't connect again afterwards. If the settings
go back to a key that was replaced, `replaced_at` goes from its file, and the 7 days begin anew the next
time that another one replaces it. If the connection breaks, it
writes `system.signing_agent_lost` into the audit log and ends, and IAMS with it.

## Authorization model

- A **permission** is `segment:segment:...` (lower-case). A trailing `*` in a
  *grant* covers everything below it; checks are always for concrete permissions.
- A **role** is a named set of permissions inside one tenant.
- `rbac::authorize(user, roles, tenant, permission)` denies by default and
  ignores roles from other tenants or not assigned to the user.
- `rbac::first_uncovered` powers the escalation guard: to create or assign a
  role, the caller must already hold every permission in it.
- Admin calls also need a **scope** in the token, so a token issued to an
  ordinary app can't drive the admin API even for an admin user. There is one
  scope per area (`iams:admin:users`, `:recovery`, `:roles`, `:clients`), and
  `/authorize` refuses a request with more than one `iams:` scope, so no token
  opens two. `iams:admin` in a client's allowed scopes means "any one of them".
- `Admin::load` also requires a second factor or, if so configured, a passkey (from the token's
  `amr`) and a sign-in within the admin session limit. `Admin::require_change` adds a recent sign-in
  and the hourly budget; every handler that changes something calls it.
- With `server.admin_bind`, the admin API is served by a router and listener of
  its own and is absent from the public one.
- Actions on another account (disable, enable, unlock, MFA reset, role
  removal, a new e-mail address) also require the caller to hold every permission the target holds.

## Numbers for a monitoring system

`metrics.rs` serves `/metrics` on a listener of its own, which has nothing else.

- What went into the audit log is counted by the key keeper, where it is written. So the numbers are
  right for whatever the server and the porter have recorded, and there is no second list of what to
  count. A server that somebody has taken over could still tell the monitoring system something
  else, which is why notices go through the porter and don't depend on this.
- The first program that `iams serve` starts has the token. It leaves the server only a hash of it
  (`IAMS_METRICS_TOKEN_HASH`), and takes it away from the porter.
- Routes are counted by their pattern (`/admin/v1/users/{id}`), so nobody can make the list longer by
  asking for something else. For the same reason, there is a limit to how many different events
  are counted.
- Events that alert rules look for are there from the start with 0. Otherwise the first one
  would look as if it had always been there, and there would be no alarm.

## Where the audit log ends

A chain without its last records is still a chain. `iams_audit::End` is what others need to notice
that: which log it is (the start of the first MAC; the first record has a random `log_id`, or two instances that
start in the same second would have the same), how many records it has, and 128 bits of the last MAC.
It says nothing about what is in the log, so anybody may have it.

- The key keeper hands it out, to the porter only: the server could say something else. For the store it
  is sealed, so somebody who can write to the database can remove it or put an older one there, but not
  cause a false alarm. `anchor.rs` passes it on.
- At the start, the porter gives the keeper everything the store has, before it writes anything there. The keeper
  compares that with the log as it was when it opened it, once, and records what it finds
  (`system.audit_log_cut`, `system.audit_log_begun`). It goes on nevertheless: the records are gone, and an
  attacker who can stop IAMS that way would have won something. If there is no log at all, but `records.signed` says that
  the folder was in use, it needs no store to know that.
- Every five seconds it looks whether the file still has the length that it has written, and a name
  (`system.audit_log_touched`). It asks with `fstat`, which only works for a file that is open. The keeper may not
  use `statx`, which can look at any other.
- The weekly mail goes by when the audit log says that there was mail for the last time, so that
  restarts neither delay it nor add another one.

## Marks

Whoever has a copy of the keys can sign and seal whatever IAMS does. So each key keeper makes one more key pair when it starts
(`iams-oidc/src/authority/runs.rs`). The secret half is in its memory only, and ends with it.

- **What gets a mark**: access tokens and links in mails (inside of what is signed or sealed), messages to other key keepers, and
  every version of an account, a role or an application (`Card::mark`, next to the signature, over its fingerprint).
- **The public half** is in the audit log (`system.run_began`) before anything with a mark leaves the keeper, and in the sign that each
  keeper leaves in the store. Another one writes it to its own log (`system.run_elsewhere`), so it knows it after a restart. If the
  instance is new, that is `system.instance_joined`.
- **A token or a link** without a mark, or with a wrong one, sets off the alarm. With a mark that nobody knows, it is refused, and
  the alarm goes off a minute later if it is still unknown: a keeper that has just started is known by then. The server gets the
  public keys from the keeper, and checks tokens by itself.
- **A record** (`doubts.rs`) counts if its fingerprint is in the audit log, or if it has the mark of a known keeper. Otherwise nobody
  can use it, and the keeper signs nothing that was made from it: a new version would look genuine. If this is the only instance, it
  is settled at once. If not, the others have a minute to say that it is theirs, as their messages have the
  fingerprints as well. That is for the case that a server has left out the mark on the way.
- **Forged or unclear?** Both don't count, and `iams sign-records` lists them. It is unclear if the log may have lost its last lines and
  the version isn't older than that, if an instance has gone since the last complete list, or if it says that it is from before the log had
  fingerprints and the log knows another version of the same record. The difference is only what people are told.
- **Whatever is signed as a change of something is genuine**, with all that is in it. So before a start or a command does that, it asks
  `LocalAuthority::has_made`: does the log know this version, or has a known keeper marked it? It can't wait for other instances, so
  "nobody knows" is a no as well. What has to be signed all the same (`take-back`, `sign-records`) is signed as something new, after
  `aftermath::strip` or `take_ways_in`.
- **Commands** are keepers of their own for some seconds. Before one of them writes to the store, it tells the other instances about itself
  and what it has signed (`others.rs`, `Teller`).
- **An instance of an earlier version** says nothing about marks. It counts if it was there within a day after the first start of this
  version, for a week at most, and never if this is the first instance of all.

## What the store has lost

An empty place in the store looks like something that never was. The audit log knows better: every record that was
signed is in there with its ID and serial number, and nothing in IAMS deletes one.

- The porter lists IDs and serial numbers of everything in the store (`stock.rs`), at the start before
  anybody can change anything, and every five minutes, or up to every hour if it takes so long that this would be more than
  half a percent of the time. The keeper compares (`authority/losses.rs`). The server has no part
  in it. A list that isn't complete, because the database has stopped answering, counts for nothing.
- **Gone** (`system.records_gone`) is what is on no list now, if anything shows that it was there: an earlier
  list, a change, a sign-in. What was signed and never seen doesn't count, because the name may have been taken. The
  event has up to 100 IDs, and the next start knows from it that this was said.
- **Older** (`system.store_older`) is a store that has none of the last changes, two at least. One can be
  missing because it couldn't be saved. The last ten seconds before the end don't count either. This is asked once,
  with the first list. Later lists are compared with what the keeper has heard was saved. If the store has an
  older version of two accounts or more, that is the same event (`counts: after a restart`), and of a single one, it is
  `system.record_outdated`. When somebody uses such an account first, the porter doesn't wait for the
  next time, so that one mail says everything.
- **More than the log knows** is worth a look, too. `record.signed` has a fingerprint of each signature, so
  a second one under the same serial number, or one with an old date, isn't in the log. Only somebody with the
  master key can make those. The first list of all goes into the log (`system.records_found`, `first`, and
  then `everything`), as nobody knows how that came to be. Later, the keeper asks to see such a record. If it is
  genuine, and another instance has [marked it](#marks), there is a line that the store has it since then (`later`).
  If nobody has, it is somebody else's work.
- **An old copy of everything** fits together. Only the clock shows it: if the last line of the log is more than
  a day old, there is a `system.long_silence`.

## Backups

`iams backup create` reads the store first and then the audit log, so that whatever happens in between is
in the log. The server goes on. The file is locked by `iams-crypto::locked`:

```text
IAMS locked 1
{"purpose":"backup","keys":[{"of":"3f9c...","key":"..."}]}
<XChaCha20-Poly1305 with a new key; the two lines above are authenticated>
```

That new key is encrypted for each recovery key with HPKE (RFC 9180), which IAMS also uses for passwords on
their way. Inside is a line that says which parts there are, and then the parts: `master.key`, `signing/`,
`store` (as JSON, whichever store it comes from), `audit.jsonl`, `records.signed`, `config.created` and
`iams.toml`.

- **Reading one is reading something from a stranger.** Anybody who knows the public key can lock
  something, so the names of the parts come from a list, every length has to fit, the log has to be whole and
  to end where the first line says, and each key has to open. Only then is anything written.
- **The key keeper records it.** Only one process writes the audit log. The command adds a sealed line to
  `data/backups.made`, and the keeper, which has that file open from the start, looks there every five
  seconds.
- **`Backup::is_what`** decides whether it is the one that somebody means: by its digest, or by a later log that has it. If
  somebody was in, the log isn't enough. This comes before anything is written.
- **`iams backup restore`** writes a mark (`data/restoring`) first and removes it last, and nothing starts while
  that is there. It writes the files, opens the log like a start does, and passes every account through
  the authority (`LocalAuthority::restored`), which takes away what the log says was taken
  away, ends all sign-ins, and signs the account anew. If it switches one off that IAMS hasn't signed, nothing stays in it
  that somebody could sign in with. Then the store is filled in one transaction.
  Everything before that begins again if it is interrupted; after that, only the last record is missing.
- **With `--new-master-key`** (`backup/rekey.rs`), there are two authorities. The files of the backup go into
  a folder of their own (`data/before`), and the old authority does there what it does otherwise. Then each account and
  application is passed on to the new one (`LocalAuthority::hand_over`): the old one checks the signature and opens what
  is sealed, and the new one seals and signs that as if it had been there at its first start. An Argon2 result is only sealed
  again, so nobody needs to know the password. The new authority starts with an empty log. So the old one doesn't pass on
  what it knows to be worthless: a secret that an application has replaced since. What can't be opened isn't passed on either,
  instead of ending the command, or one forged record could keep everybody out. Decoy accounts get another ID, by which the new key
  knows them. The new audit log is on the disk before the store is filled, and that happens in one
  transaction. An attempt that was interrupted before begins again, with a new key; a store that is already filled
  is recognised by the new key. In the end the old log is put next to the new one, and the folder goes.
- **Logs of other instances** count as if those had told this one: what matters goes into the log as
  `record.signed_elsewhere`.
- **What a restored store lacks is on record** as `system.store_accepted`, with the IDs, so nobody is
  warned of it later.
- **`authority/compared.rs`** compares a store with a log. Each `record.signed` has a serial number, so the log
  knows which versions there were of every record, by whom, and what was different. The number is never
  smaller than the time of the authority at that moment, which is what `--intruder-since` goes by. Whoever has
  the master key can choose the number, but then the log doesn't have the fingerprint.
- **Whether others are using the store** (`Store::others_here`) is known for PostgreSQL only: each connection has the name
  `iams/<schema>/<random>`, and `pg_stat_activity` lists them. `take-back` and `sign-records` look there before they
  change anything.

## The audit log on another machine

`[audit_collector]` sends every record to a collector (`iams collector serve`), a program without anything
of IAMS: no store, no master key, not even the key to read what it has. The formats and rules are in
`iams_audit::outside`, so that both sides and every test use the same.

```text
key keeper                          porter                      collector
record ─► audit.jsonl               POST /v1/parcels            signature? number? fits?
       └► second MAC, next key                                    │
parcel (signed, contents sealed) ─► over TLS ─────────────────► entries.jsonl, sealed.jsonl
receipt: right key? goes on? ours? ◄─────────────────────────── tree, signed checkpoint
```

**Who does what.** The keeper makes the parcels and checks the receipts, the porter only carries them. A
porter that somebody has taken over can lose parcels, which shows after `alarm_after_secs`, and nothing
else. The server isn't asked and doesn't hear of it: if it asks for a parcel, that is an alarm.

**A parcel** has up to 500 records or 192 KiB, one at a time, about once a second, and every ten
seconds one without records. In the clear, it says which instance, which log (the start of its first MAC),
the number of the first record, and the SHA-256 of each line and of the one before. The lines themselves are sealed for
the reader's key with HPKE (X25519, RFC 9180), tied to instance, log and number. All of it is signed
with an Ed25519 key that is only for this. Each parcel has a larger number than the one before, so nobody
can use old ones to have an instance look alive.

**The audit log is the queue.** Nothing is kept twice, and nothing gets lost however long the collector is away.
`data_dir/outside/` has the rest: the key, what was confirmed last, and the second MACs.

**Alarms** (`authority::URGENT`) don't wait for their turn. The porter asks ten times a second whether there
is one, and then fetches the next parcel at once. Until it has, the keeper answers none of the server's questions, for
0.3 seconds at most. If that wasn't enough, because the porter is waiting for a slow collector, it doesn't
try again before something has got there: nobody can use alarms to hold up the keeper. The parcel says in the
clear that there is an alarm in it, but not which. The collector writes down `alarm` and sends mail, even if that instance
has sent too much already.

**Second MACs.** Whoever takes over the machine has the key of the audit log. So each record also gets a MAC with
a key that is replaced by its own HMAC afterwards, as described by Bellare and Yee. The first key goes to the collector,
sealed for the reader, in the first parcel. If the log is older than that, the key says with which record the
second MACs begin, so the reader knows from the beginning which ones can't have any. Later, nobody can say that any
more. Another collector, another reader or another name of the instance needs a new first key. Whoever comes later can't make the MACs of the records that are still waiting,
nor go on with the old key after removing some.

**The collector only adds.** `entries.jsonl` has one line for each parcel with records, and for
everything that it has noticed: another log, records that contradict those that are here (`forked`),
missing ones, silence, and that it wasn't there itself. It accepts records that contradict others, as a new branch: they may be all
that there is of what happens now. Each line is a leaf of a Merkle tree (RFC 9162, section 2.1), and the root
is signed as a checkpoint (C2SP `tlog-checkpoint`, a signed note). Both files are open for appending
only, and none of the processes has a system call that shortens a file or opens these again: Landlock
leaves it the folder `signed/` to write to, seccomp has no `ftruncate`. A line that couldn't be
written completely gets an ending that makes it no entry.

**A receipt** is the signed checkpoint, the last entry with records of this log, and two proofs: that this entry is in
the tree, and that the tree goes on from the last checkpoint that this instance has seen. The keeper compares the
hashes in it with its own records. So the collector can't confirm something else, and can't forget
something without two signed states that contradict each other.

**Whoever reads it** (`Books`) checks the state and the tree, and then every record: its hash, whether it goes on
from the one before, the second MAC, and its time. If something is missing that a check needs, that is a line of its own,
or leaving it out would be the way around the check. Only the first MAC isn't checked, whose key the reader doesn't
have. All times of the collector are by its own clock. Whoever has the keys of an instance can write today what is supposed to
have happened last week, but can't send it last week: a record that comes more than an hour late, not counting the
time in which the instance was silent, had sent too much or found no collector, or that is more than five minutes
ahead, is a line as well.

**Versions.** Both sides refuse fields and kinds of entries that they don't know, because whatever is overlooked
isn't checked. So the collector is updated first, and has to understand the instances of the version before. It
tells an instance that is ahead of it what to do. Others may sign a checkpoint as well (witnesses): signatures by keys that
nobody knows are skipped, as the format wants it, and a wrong one by the collector's own key makes it worthless.

**At the start**, the keeper compares the last confirmed record with the log as it finds it
(`system.audit_log_differs`), and the collector compares everything with what it had signed. It doesn't go on with
files that were changed.

**At the end**, the porter goes on until the keeper says that the end is on record and that this has got there, for
one and a half seconds at most. An orderly end says goodbye, so that the collector's mail can say which of the two
it was.

`Refusal::NotOnRecord` is the answer to new administrators, changes that open another administrator's account,
and access for applications, with `needed_for_new_powers` and if not everything was outside in the last 30
seconds. The keeper decides that, not the server.

## Changes that take two administrators

```text
first administrator ─► POST .../mfa/reset ─► authority: may they? ─► sealed request ─► store
                                                                        ├─► mail to the owner
                                                                        └─► mail to the others
second administrator ─► POST /approvals/{id}/approve ─► authority: request + token ─► signed account
```

With `admin_require_approval`, the authority signs none of the changes in
`Change::opens_a_door` for one administrator alone. `ask_for_change` checks the first
one by the usual rules and seals what they want (`Opening`), who they are, and the
serial numbers of both accounts. `Proof::Approval` is that together with the token of
somebody else, who has to pass the same rules. The account has to come out exactly as
asked for.

The serial numbers make a request worthless as soon as one of the accounts is signed
again: the owner has pressed the button in the e-mail, the administrator has been
signed out, disabled or relieved of a role, or it has been carried out. Nothing has to
be remembered for that.

In the store, a request is also there in the clear (`ChangeRequest`), for the list.
That part decides nothing.

## Administrators whom operators approve

```text
administrator ─► POST /users/{id}/roles ─► authority: sealed request, with a text for the operators ─► store
three operators, each on their own computer ─► read the text, sign it
administrator ─► POST /approvals/{id}/approve + signatures ─► authority: enough of them? ─► signed account, which keeps them
every use of the role ─► authority: signatures in the account ─► good for this account, role, power and end?
```

With `operators.administrators`, being an administrator isn't something that the master key can say. The text
(`Appointing`, in `authority/appointed.rs`) has the issuer, the organisation, the IDs and names of the account and the
role, its permissions in IAMS, the end, the time and a random number. The signatures are over the text, and both go into the
account together (`User::appointments`), under the signature of the record. `Appointers::who_approved` asks four
questions about them, with nothing but the public keys from the audit log:

- **Is it this account, with this role?** By ID, so another name or address doesn't matter.
- **Is it here?** The text has the `issuer`. A copy of the installation has the same IDs.
- **Is it no more than they have approved?** Every permission in IAMS that the role has *now* has to be covered by one of
  those in the text, and the role must not end later. A role that was made more powerful since then counts for nothing until they
  have approved it again; one with less still counts.
- **Is it newer than the last time that the role was taken away?** The key keeper knows that from the audit log, also of
  other instances. So an approval can't be put back.

`check_caller` takes every role away for which that isn't so (`with_what_counts`) before it looks at anything else, and the
server does the same with what it has, for better messages. `takes_operators` says which changes need them, and
`Proof::Token` alone is refused for those. The server never decides which text belongs to a change: the authority writes it
and seals it with the request, and looks it up there when the signatures arrive.

`Matter` keeps the two kinds of text apart, and neither can be read as a request of a command (`Request`), nor the other way
round: both refuse fields that they don't know. An approval for resetting a second factor says nothing about roles.

`iams administrators` puts approvals into accounts that have the role already (`LocalAuthority::appoint`). It works before a
server is there, and it can't give anybody a role. Each approval is in the audit log as `system.administrator_approved`,
with the text and the signatures, so that anybody can check them who has the public keys. The names of organisations aren't
signed, and people go by them. So the key keeper remembers which ID each name had
(`name_organisation`), as it does for their policies.

## Roles that end

`User::role_ends` says when some of the `roles` end. It is part of what the key keeper signs, and
nothing happens at that moment: every check of a permission (`rbac::authorize` and the others in that
module) takes the time that it is about, so that no process has to clean up in time.

- **Handing on.** `first_uncovered` is asked about the last second of what is to be given, not about
  now. `out_of_reach` does the same for changes that open a door to the account of an administrator.
- **No other end while it lasts.** An earlier version of the account is as genuine as the current one
  and would still say the other thing. So a role is taken first, which the key keeper remembers, and
  the audit log for it. After a restart, a role that was given with an end after that
  (`Change::RoleLent`) doesn't bring back one that was for good.
- **The configuration file** gives roles for good. `admin_role_max_hours` is for the admin API.

## Accounts that nobody uses

```text
sign-in or refresh ─► authority: passed ─► signed date of last use ─► store
every hour ─► server: who is idle? ─► authority: really? ─► status "unused", signed ─► store, audit, mail
```

The authority decides, not the server. An account is unused when `unused_accounts_days` have
passed since the latest of these: its last use, its creation, the last time it was enabled,
and the start of counting. From that moment on, `check_password`, `finish` and
`check_grant` refuse it, whether or not the server has got round to switching it off.

- **`LastUse`** is a date that the authority signs for one account, at most once a day,
  whenever it hands out tokens. The server keeps it with the account. It is not part of
  the account's own signature, because the server writes it down without a proof. Without a
  genuine one, the account counts as not used: a server that has been taken over can
  let accounts look older than they are, never younger.
- **`enabled_at`** and **`for_emergencies`** are part of the signature. While they are empty,
  they are left out of it, so that signatures from before they existed stay valid.
- **The start of counting** is in `data_dir/unused.since`, which only the key keeper can write.
  It moves to now when the file is missing, the number of days changes, or
  more than seven days lie between two signs of life, the last one before a start being
  the latest record in the audit log. That way neither a server that was off nor a
  clock that jumped switches everybody off.
- **`Change::Unused`** is the only change to somebody's account that takes no proof, and
  only passes when the authority agrees. It can't be used on an account that an
  administrator has disabled, and nothing else can go along with it.
- **`emergency.used`** is recorded by the key keeper itself. It refuses to take such a record
  from the server, like all others that only it can know about.

## Tokens that go with something

A bearer token works for whoever has it. Two things tie a token to its owner:

- **A key (DPoP, RFC 9449).** If the request to `/token` carries a proof, the
  fingerprint of its key goes into the grant and the access token (`cnf.jkt`).
  `Provider::belongs_to` then wants a proof for every call, signed with that key
  for the method, address and token (`iams_crypto::dpop`), and remembers it in
  `seen::Seen` for as long as it could be used again. For changes, the authority
  checks the proof once more by itself: the signed address has to name the record
  that is being changed, and one proof is good for one record. If the application has
  signed [what it has shown](#the-console), that has to be the change.
- **A network.** The authority writes the network of an administrator into the
  grant and the access token (`net`). The server compares it on every call, the
  authority whenever the token is renewed. A claim and not a session record,
  because access tokens aren't stored.

A code for a program on somebody's own computer, which is one whose `redirect_uri` leads to
`localhost`, `127.0.0.1` or `[::1]`, says in which network the browser was that got it. The key
keeper compares that with where the code comes from. PKCE is no help against somebody who began
the sign-in themselves and only wants the code from its address: the `code_verifier` is theirs.

When an administrator creates an account, `created.rs` tells them: the first one at once,
the others together after ten minutes, or when the server stops.

A refresh token that is used without its key or from another network ends its
family. Genuine tokens in the wrong hands are recorded as `oauth.token_refused`,
and administrators are told by e-mail, once per token.

## Token revocation

Access tokens are JWTs, but each user has a `tokens_valid_after` timestamp.
Disabling the user, changing their password, resetting their MFA or "sign out
everywhere" moves it forward. IAMS's own APIs and `/introspect` refuse any
token issued earlier, so resource servers that introspect see revocation
immediately; those that only verify signatures locally see it at `exp`.

The database may show an older version of the account, from before that date. So the server doesn't go
by what it reads there: it asks the key keeper whether there is anything newer (`which_changed`), which
is one short question, and if so, what the account is now (`as_it_is`). The same goes for the roles
that open the admin API, for the lists of accounts that administrators see, and for SCIM. Somebody else
may have saved the next version right after the server has read this one, so it reads up to three times
before it takes an account for one that was put back.

`security.sign_ins_since` does the same for everybody. The key keeper has the
setting, too, and issues and changes nothing for an earlier sign-in.

## Applications that sign in with a key

`iams-crypto/src/client_key.rs` reads the public keys and checks what is signed with the private
ones (`private_key_jwt`: OpenID Connect Core 1.0, section 9, RFC 7523 and RFC 10070).

- **The key decides the algorithm.** An RSA key fits two, so it has to say which. Keys that come
  with the message (`jwk`, `x5c`, `jku` in the header) are ignored, and IAMS fetches none from
  anywhere (`jwks_uri`): each would be a request that others can cause.
- **`aud` is the issuer and nobody else.** Otherwise a server that the application also trusts could
  name the address of IAMS as its own, and use here what it gets there. That is what RFC 10070
  is about.
- **Each counts once**, for ten minutes at most, by its `jti`. The store knows that for all
  instances, and the key keeper for itself, in case the server or the store isn't to be trusted.
  After a restart, that one doesn't know which ones were used, so none from before count. It checks the
  signature itself, against the application as it was signed, so no key gets there through the store.
- **From a secret to keys, and never back.** The number of the version in which that happened is in
  the audit log, so an earlier version of the application, with keys or a secret that no longer
  count, is refused after a restart as well.

An application can also have `networks` (`iams-core/src/network.rs`) that its secret or its keys are
good in. They are part of what the key keeper signs, and an earlier version of the application from
before they were changed is refused in the same way. The server compares the address, after it has
checked the secret, so that only somebody who has the right one causes `access.application_elsewhere`.
An intruder in the server can skip that. But they would still need the secret.

## One sign-in for several applications

There is no table of sessions. With `session_max_secs`, whoever has signed in gets a cookie that the
key keeper has sealed (`iams-oidc/src/authority/local/sessions.rs`): whose it is, when and how they signed
in, when it ends, when and how often it was used, and the network or the key that it is bound to. The store knows nothing of
it, so nobody can find one there, and instances have nothing to share but the key.

```text
browser ── GET /authorize, cookie ──► server ── request, cookie, account ──► keeper
                                                 is it over? for IAMS itself? asked for more?
                                                 the right browser or network?
        ◄── 303 to the application, code ─────── grant with the same auth_time, amr and sid
            and the cookie anew
```

- **What ends before its time** is in the signed account (`ended_sessions`), so it is as safe as a
  disabled account: key keepers tell each other, and an older version of the account doesn't help. After a restart, a keeper
  that sees an older version knows from its log that something has ended, but not what, and then lets nobody go on
  who signed in before. An account remembers up to 30. One more ends all sessions from before.
- **The server only asks for the end of a session.** The keeper makes the new version of the account itself, and
  whatever else the server has put into it is dropped. So two people who sign out at the same moment don't
  look like an attack.
- **The number of a session (`sid`)** stays the same when somebody signs in again in the same browser, because
  an application has asked for it. Applications know the session by it, and all have to hear when
  it ends. The key is another one, though, and so is what proves that the browser is still there.

### The key of the browser

Browsers with Device Bound Session Credentials make a key pair that can't be copied, and sign challenges with it
(`iams-crypto/src/dbsc.rs`, `iams-server/src/routes/session.rs`):

```text
sign-in        ◄── cookie, Secure-Session-Registration: challenge
browser        ── POST /session/bind, its new key, the challenge signed ──► the cookie with the key in it,
                                                 a second cookie for 10 minutes, and a name for the session
/authorize     the second cookie is missing? The browser waits, and by itself:
browser        ── POST /session/refresh, name ──► 403, challenge
browser        ── POST /session/refresh, name, signed ──► the second cookie
```

- **The name of the session is a sealed note** of whose it is and which key it has. When the page of an application
  has sent the browser here, it sends no cookies along with these requests, because they come from another site by the rules for
  `SameSite`. The name is all that there is, and it is good for nothing else.
- **The second cookie names the key**, not the session.
- The W3C's text is a draft. The form of the first one, with the key among the claims, is
  understood as well. Browsers without all this ignore the header.

## Applications that only know SAML

Only one direction exists: IAMS says who somebody is, and signs that. Most holes in SAML were where somebody checks
signatures: one part of a program looks at the element that is signed, and another one takes the name from an
element that isn't. IAMS has no code that could make this mistake.

1. The application sends the browser to `/saml/{client_id}/sso` with a request. `iams-saml` has a reader of its own for it,
   which knows only as much XML as it takes: no document types, no entities but the five of XML itself,
   no comments, at most 64 KB, not nested deeply. Nothing in a request is believed. It chooses among what an
   administrator has registered: the answer goes to one of `redirect_uris`, or nowhere.
2. The request then becomes an ordinary authorization request (`Provider::begin_saml`): the same pages, the same
   sessions, the same policies, and in the end a code. The browser is sent to `/saml/{client_id}/answer` with it, and
   not to the application. In place of PKCE, the verifier follows from the cookie that names the browser
   (HMAC), so a code is worth nothing in another one. What the application has asked for travels sealed by the key
   keeper, in the place of the `nonce`.
3. `/answer` gives the code to the key keeper (`Ask::Statement`). It checks everything that it checks for a token, and then writes
   and signs the statement itself. The server can't choose the words: neither the name, nor the
   application, nor the address. It gets a finished document, and puts it into a form that the browser sends.

A request that comes in a form (POST binding) is written again as an address and redirected, because
browsers send no cookies along with a form of another site.

- **Written in canonical form.** `statement.rs` writes documents so that they are their own canonical form (Exclusive
  XML Canonicalization). There is no step between what is signed and what is sent. Tests compare four documents byte
  by byte with some that xmlsec1 and signxml have accepted.
- **Keys** follow from the master key, the organisation, the client ID and the number of the certificate
  (`RsaKey::derive`). The key keeper finds the primes itself, by a method that never changes, because each instance has to
  come to the same key. That takes a moment the first time after a start. Then they wait in memory encrypted, as all others.
- **Older settings are worth nothing**, like an older secret: if they come back into the database, no instance makes a
  statement with them, as soon as it has heard of the newer ones. `iams take-back` and a new master key leave only the ID of
  the person, where nobody can be sure of the rest.
- **Tokens and statements don't mix.** `/token` refuses these applications, and `Ask::Statement` all others.

## Telling applications about sign-outs

An application that has made a session of its own doesn't notice when somebody is signed out. If it
has a `backchannel_logout_uri`, it is told (`iams-oidc/src/logout.rs`, `iams-server/src/logout.rs`):

```text
server     saves an account ──► porter: is it signed, and is tokens_valid_after new,
                                        or a session among ended_sessions?
porter     ── account + application ──► keeper: both genuine, signed out in the last
                                        10 minutes, same organisation? ► logout token
porter     ── POST logout_token ──► application
```

- **What sets it off is the date in the signed account**, not a request to do so. No way of signing
  somebody out can forget it, and a server that somebody has taken over can't leave it out: the
  account is only saved together with that. It can't ask for such a token, either. That sets off
  an alarm.
- **The token** is a `logout+jwt` for one application, good for two minutes and different each
  time. IAMS itself takes it for nothing, and it has no `nonce`, so that nobody takes it for an ID
  token.
- **The address** is part of the signed record of the application, and the keeper signs only
  one with the same origin as a `redirect_uri`. The porter looks at the IP address behind the name at
  the moment when it connects, so a name that leads somewhere else a second later is no use:
  it doesn't connect to the machine itself (unless the address says `localhost`), nor to
  link-local addresses, which is where clouds hand out the keys of a machine. It follows no
  redirects, reads nothing but the status, and can only reach the ports in `app_ports`.
  If there is a proxy for outgoing connections, that one looks up the names, and has to see to
  this itself.
- **Up to 8 at once, 5 seconds each**, so that a slow application doesn't hold up the others for
  long. When IAMS stops, each message that waits gets one more try.

## Audit

Every security-relevant event is recorded with actor, tenant, target, source
IP and outcome. Records chain through their MACs. On startup the server
verifies the whole log and refuses to run if it's broken. `iams audit verify`
does the same offline, and fails if there is nothing to verify. The file is locked while in
use, so two servers can't mix up one chain.

If the disk is full, the last line may be cut off. Nobody has relied on it, because
whatever can't be recorded doesn't happen. The next record begins on a line of its own and
continues the chain from the last complete one. When the log is read, a line that isn't a
record is counted and skipped. A record that somebody has damaged is missing in the
chain, so that is still an error.
