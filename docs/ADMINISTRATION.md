# Administrators, rules and accounts

What administrators can do, what limits them, and who gets in where.

- [Administrator console](#administrator-console)
- [Keep the parts of IAMS apart](#keep-the-parts-of-iams-apart)
- [Make stolen administrator sign-ins useless](#make-stolen-administrator-sign-ins-useless)
- [Two administrators for what opens doors](#two-administrators-for-what-opens-doors)
- [Commands that need the approval of somebody elsewhere](#commands-that-need-the-approval-of-somebody-elsewhere)
- [Three of five people say who is an administrator](#three-of-five-people-say-who-is-an-administrator)
- [Administrators for some hours](#administrators-for-some-hours)
- [Rules: who, when, from where and how](#rules-who-when-from-where-and-how)
- [Accounts that nobody uses](#accounts-that-nobody-uses)

## Administrator console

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

It has the rights of whoever has signed in, and no others. All [limits for administrators](#keep-the-parts-of-iams-apart)
apply. Administrators whose network changes all the time sign in again.

## Keep the parts of IAMS apart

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
| `stop_after_alarm` | `false` | After an [alarm of the key keeper](RECOVERY.md#after-an-alarm-nobody-new-gets-in), this instance ends, and doesn't start again until you have set `alarms_since`. Needs isolation |
| `alarm_hold_secs` | 4 hours | For so long after an [alarm of the key keeper](RECOVERY.md#after-an-alarm-nobody-new-gets-in), no administrator can let anybody in or create anything. 0 for not waiting, at most 7 days |
| `admin_role_max_hours` | 0 (no limit) | For how long the admin API can make somebody [an administrator](#administrators-for-some-hours) |

## Make stolen administrator sign-ins useless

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
  [Sign what somebody has seen](API.md#sign-what-somebody-has-seen).
- **Let administrators confirm their browser.** With the console, a sign-in can be made
  worthless even to an intruder inside the server: see `device = "confirmed"` in the
  [rules](#rules-who-when-from-where-and-how).

## Two administrators for what opens doors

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

Two sign-ins can be stolen, too, and somebody with the master key needs neither. If several
people can each keep a key of their own, [let them decide who is an
administrator](#three-of-five-people-say-who-is-an-administrator).

## Commands that need the approval of somebody elsewhere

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
- **The same goes for the [recovery keys](RECOVERY.md#back-up-and-go-on-after-losing-everything).** Whoever could add one to the
  configuration file would be able to open every backup from then on, with the master key in it. So `iams backup create`
  makes none for a key that the operators haven't approved.
- **What is new in the configuration file waits for them, too**: accounts, roles, applications, organisations, systems
  that say who works there, and the address of the console. IAMS names them at the start and goes on without them, until
  you run `iams sign-records --accept` with an approval. The rest of the file counts at once: limits, policies, who gets
  mail. If it isn't the file of the last start, the `security_contacts` hear of it, with its SHA-256.
- **If somebody gets around the commands**, with the master key and a program of their own, they can't make a signature. IAMS
  notices that at its next start: `system.not_approved` in the audit log, a mail, and [nobody new gets
  in](RECOVERY.md#after-an-alarm-nobody-new-gets-in). `iams audit verify` names each of these for good. If they don't write to the
  audit log at all, or have one of their own, what they have signed [counts for
  nothing](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys).
- **With several instances**, each has an audit log of its own. So change the operators at each of them, and use the other
  commands where the request came from. The commands change nothing at an instance without operators if another one with the
  same database has some: put the same `[operators]` into every configuration file. Whoever has the keys and the password of
  the database can still set up an instance with operators of their own. To restrict who can
  introduce keeper runs, [approve the keepers](DEPLOYMENT.md#approve-the-key-keepers-that-share-a-database).
- **Has everybody lost their key?** Whoever has a recovery key can restore a backup and name others there, with
  `--operators-anew`. There is no way back to having none.

Two operators with `needed = 1` are a good beginning, so that you aren't stuck if one is on holiday. With
`needed = 2`, a stolen key alone approves nothing. The commands only work while IAMS is stopped. For `let-in` and
`enable-account`, it can run again until the approval is there. For `take-back` and `sign-records`, leave it off:
whatever changes in the meantime takes another approval.

## Three of five people say who is an administrator

Whoever has the master key and gets to the database can sign any account, and so make anybody an administrator. If
the operators from the section before approve administrators as well, that is worth nothing:

```toml
[operators]
keys = ["iams_operator_...", "iams_operator_...", "iams_operator_...", "iams_operator_...", "iams_operator_..."]
needed = 3
administrators = true
```

From then on, **a role that opens anything in IAMS itself only counts with the signatures of three of these five people**.
They make them on computers of their own, for this person, this role and this end. The signatures stay with the account, and
the key keeper checks them each time somebody uses the role. It can't make them, and neither can anybody else who has
everything that is on your servers.

**To make somebody an administrator:**

1. An administrator gives them the role, as always. Nothing changes yet. The console shows a text that begins with
   `iams_request_`.
2. They send it to the operators, and tell them why. Each operator runs `iams operator approve --key operator.key`, reads
   who gets which role until when, and types yes.
3. Each sends back a line that begins with `iams_approval_`. Once there are three, the administrator pastes all of
   them into the console, under **Requests**.

A request ends after 24 hours, or as soon as anything else about the account changes.

- **These take the operators**: a role for administrators, more power or another end for one, and whatever opens the
  account of an administrator to somebody else, which is resetting the second factor, changing the address, and enabling it.
  Another administrator can't approve these any more, whether or not `admin_require_approval` is on.
- **These take nobody**: taking a role away, and disabling an account. If somebody gets the role back later, that takes a new
  approval. Roles that are only about your applications work as before.
- **People who have just been invited** can't become administrators before they have chosen a password. Until then, whoever
  gets hold of the invitation would be one.

**For the administrators that you have already**, including those from the configuration file, stop IAMS and run:

```sh
iams administrators              # who is one, until when, and which operators have approved it
iams administrators --accept     # prints what the operators have to approve
iams administrators --approval iams_approval_... --approval iams_approval_... --approval iams_approval_...
```

You can do this before you switch `administrators` on, so that nobody is locked out for a moment: put the five keys into the
file, start IAMS once, get the approvals, and add `administrators = true` after that. If there were operators before, a
change of this section takes `iams operator change`, with their approval.

- **Collect all five signatures if you can.** An approval counts for as long as enough of those who have signed it are still
  operators. With exactly three, everybody needs a new one as soon as one of the three is replaced.
- **With several instances**, put the same section into every configuration file. Each instance has a list of its own.
- **An approval is for one address.** What the operators have approved on a copy of IAMS for trying things out counts for nothing
  on the real one. If you change `issuer`, they have to approve everybody again.
- **Keep the keys apart.** Three keys in one password manager are one key. IAMS can't tell.
- **What it doesn't stop**: somebody who is root where the key keeper runs can have that machine do what they like for as
  long as they are there, and with the master key they can sign another password into the account of somebody who is an
  administrator already. The [marks](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys) of the key keeper are there for that. What they
  can't do is make another administrator, whom every other instance would believe, and who would still be there after they are gone.

## Administrators for some hours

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

## Rules: who, when, from where and how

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
| `device = "known"` | a browser that the account has known for as long as a [new way to sign in](SIGN_IN.md#passkeys) has to wait (`new_sign_in_method_wait_secs`, a day). In a new one, people sign in once and get in tomorrow |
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

## Accounts that nobody uses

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
  With `admin_require_approval`, that takes two, and for an administrator it can take
  [the operators](#three-of-five-people-say-who-is-an-administrator).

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
  administrators need one. After [an alarm](RECOVERY.md#after-an-alarm-nobody-new-gets-in), that isn't so, and the command says until when.
- `--role admin` makes them an administrator as well. **`--nobody-else`** takes every role from all others in that
  organisation with which they could change something in IAMS. Together they are for the day on which you can't tell any more which of the
  administrators are yours.
- If [somebody else than IAMS has signed the account](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys), it changes nothing and says so.
- It is in the audit log (`system.let_in`), and the `security_contacts` get mail. It takes access to the master key.
  If that shouldn't be enough, name [operators](#commands-that-need-the-approval-of-somebody-elsewhere).

Good to know:

- **This is a net, not a procedure.** Disable the account of somebody who leaves on the
  same day. Until then, they can sign in, and each time counts as use.
- **Do you have customers who come back once a year?** Then use a larger number, or 0.
- **Counting starts afresh for everybody** when you change the number, when IAMS didn't
  run for more than a week, and when the clock has jumped. Nobody is switched off
  because the server was.
- [Decoys](ATTACKS.md#decoys) are switched off like every other account, or they would stand
  out, and go on raising the alarm. To have one look alive, create it with
  `"for_emergencies": true`.
