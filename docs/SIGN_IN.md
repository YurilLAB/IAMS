# People and how they sign in

How people get an account, sign in, and hear about it when somebody else does. And what happens to
their passwords.

- [Passkeys](#passkeys)
- [Security alerts by e-mail](#security-alerts-by-e-mail)
- [Invite people](#invite-people)
- [Let another system say who works there](#let-another-system-say-who-works-there)
- [Refuse leaked passwords](#refuse-leaked-passwords)
- [Who gets to see a password](#who-gets-to-see-a-password)
  - [In memory](#in-memory)

## Passkeys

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
their sign-in methods reset, which takes [two administrators](ADMINISTRATION.md#two-administrators-for-what-opens-doors)
if you have set that up, and can use their password until the new passkey works.

## Security alerts by e-mail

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
| Code to sign in | Someone entered the right password in a browser this account hasn't used before, and the account has no second factor. The code is in the message ([more about it](ATTACKS.md#when-somebody-attacks)) |
| New sign-in | Someone signs in from a browser this account hasn't used before, in any other way (`sign_in_alerts = "every"` for all sign-ins, `"off"` for none) |
| Recovery code used | Always, with how many are left |
| Too many wrong codes | Someone who knows the password got stuck at the second step, and new browsers have to wait |
| Right password, and no further | Someone entered it in a browser that is new to the account and didn't sign in before the page expired (10 minutes). At most once a day, and not after a code by e-mail, which says the same |
| Too many wrong passwords or codes in the account API | Someone who is signed in to the account wanted to change something |
| Password, passkey, authenticator app or recovery codes changed | Always |
| MFA reset or address changed by an administrator | Always; a new address is announced to the *old* one |
| Password found in a data breach | At sign-in, at most once a month |
| Someone asked an administrator to change your account | With [two administrators](ADMINISTRATION.md#two-administrators-for-what-opens-doors): before a reset of your second factor or a new address for you is approved. **I didn't ask for this** stops it |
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

## Invite people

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

## Let another system say who works there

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
  sign-in. [Applications hear of it](APPLICATIONS.md#tell-applications-when-somebody-is-signed-out). That much happens
  even if something else in the request is wrong.
- **Whoever is new** gets an account without a password and, with `[email]`, [an invitation](#invite-people).
- **Accounts that are there already** stay as they are until an administrator hands them over:
  `PUT /admin/v1/users/{id}/provisioned-by` with `{"source": "hr"}`. `DELETE` takes one back. The other
  system can't take any by itself, and is told so when it wants to create an account of the same name.
- **As long as it says that somebody has left**, no administrator can switch the account on, unless they
  take it back first. And whoever was switched off by an administrator, or because
  [nobody has used the account](ADMINISTRATION.md#accounts-that-nobody-uses), stays off, whatever the other system says.
- **Nothing is deleted.** The account of somebody who was deleted is switched off, and its name stays
  taken, so that nobody else gets what applications have kept under it.

Whoever steals the token could switch off everybody, or make an account for themselves that your
applications let in. So the key keeper itself sets limits:

| The other system can't | |
| --- | --- |
| Give anybody a role, a password or another way to sign in | Administrators give roles, and people choose their own passwords |
| Touch the accounts of others, or [those for emergencies](ADMINISTRATION.md#accounts-that-nobody-uses) | It isn't even told that they exist, except for a name that is taken |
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

## Refuse leaked passwords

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

## Who gets to see a password

Usually everything between the browser and the password check does: the reverse
proxy or load balancer that ends TLS, its log if somebody switches on too much of
it, and the web server itself. Facebook and Twitter have both found passwords in
their own logs, and holes in proxies have let strangers read pieces of their memory
(Cloudbleed in 2017, CitrixBleed 2 in 2025).

So the sign-in page encrypts the password in the browser, for the [key
keeper](DEPLOYMENT.md#limit-what-a-break-in-gets) alone. So does the page behind an alert e-mail, where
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
  [account API](API.md#account-api-accountv1-needs-the-iamsaccount-scope) should do the
  same. It still takes readable ones.
- A password that an administrator chooses for somebody passes through the server readable.
  [Invite people](#invite-people) instead, and they choose their own.

### In memory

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
