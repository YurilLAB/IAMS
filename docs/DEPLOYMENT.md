# Run it safely

How IAMS is locked in on a server, and what you can put between it and an intruder.

- [Limit what a break-in gets](#limit-what-a-break-in-gets)
- [A filter in front of the porter](#a-filter-in-front-of-the-porter)
- [What undoes part of it](#what-undoes-part-of-it)
- [Give the internet a machine of its own](#give-the-internet-a-machine-of-its-own)
- [If somebody had a whole machine](#if-somebody-had-a-whole-machine)
- [As a service or in a container](#as-a-service-or-in-a-container)
- [Commands on the server](#commands-on-the-server)
- [Older systems and small machines](#older-systems-and-small-machines)
- [Many connections](#many-connections)
- [A database role with few rights](#a-database-role-with-few-rights)
- [Keep the master key in the TPM chip](#keep-the-master-key-in-the-tpm-chip)
- [Replace the key for tokens](#replace-the-key-for-tokens)
- [Get the master key from a KMS, an HSM or a vault](#get-the-master-key-from-a-kms-an-hsm-or-a-vault)
- [Keep the key for tokens in an HSM](#keep-the-key-for-tokens-in-an-hsm)
- [Approve each new instance](#approve-each-new-instance)
- [Approve the key keepers that share a database](#approve-the-key-keepers-that-share-a-database)

## Limit what a break-in gets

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
  types the password once more. The `security_contacts` [hear of it](OUTAGES.md#a-crash).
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

## A filter in front of the porter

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
[metrics](MONITORING.md#let-a-monitoring-system-watch) say how busy it is.

## What undoes part of it

Two things undo part of the isolation, and IAMS warns about both: running as
root, and a list of leaked passwords in the same folder as `data_dir`. Give the
list a folder of its own.

What a break-in still gets is in the [threat
model](THREAT_MODEL.md#if-the-server-itself-is-taken-over).

## Give the internet a machine of its own

The three processes share one kernel. Whoever gets through that has all of them, with the master
key, and that is worth [as much as every instance together](#if-somebody-had-a-whole-machine). So the one that
answers the internet can have a machine to itself, or [several](#several-machines-behind-a-load-balancer), where there
is nothing to be had: no master key, no password for the database, no audit log.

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
  [what that is](THREAT_MODEL.md#if-the-server-itself-is-taken-over): they can use what people send
  while they are there, but can't sign in as anybody else, make tokens or give rights, and the audit log is out of
  reach. It isn't a potential loss of everything. Install that machine anew, give it
  a new key and enter that in `[back]`.
- **The two know each other by their keys alone.** No authority can vouch for anybody else. The back
  machine writes down who comes and goes (`front.connected`, `front.gone`), and tells your
  `security_contacts` if anybody else tries (`front.refused`), or if two machines have the same key.
- **Let only front machines connect to that port**, and don't let them connect to the database.
- The back machine makes no exception for the front when it starts: it creates accounts from the configuration file
  and signs them itself, before it lets anybody in.
- If the connection breaks, the front ends, and starts again if systemd looks after it. The back
  machine goes on, and what it knows about attacks stays. Without the back machine, nobody can sign in.
- Both need the same version of IAMS, Linux, and clocks that agree within a minute. Update the back machine
  first, then the front.
- One back machine can have [several in front of it](#several-machines-behind-a-load-balancer).

### Several machines behind a load balancer

Up to eight front machines can share one back machine. Then one of them can fail, be updated or be taken off the network
while the others go on, and there is still only one machine with a master key. It works with the file store as well
as with PostgreSQL.

```text
                 ┌► front machine ──┐
load balancer ───┼► front machine ──┼──►  back machine: key keeper, porter
                 └► front machine ──┘
```

Each of them gets a key of its own, made there with `iams link-key`. The back machine has the list:

```toml
[back]
listen = "10.0.0.5:8443"
fronts = ["iams-link:...", "iams-link:...", "iams-link:..."]
```

All front machines get the same settings from it. If their addresses differ, each says in its own `front.toml` where it
listens, instead of what `iams.toml` has for all:

```toml
back = "10.0.0.5:8443"
back_key = "iams-link:..."
bind = "10.0.1.11:443"            # also: admin_bind, metrics_bind, console_bind
```

- **The load balancer** [asks each of them at `/readyz`](OUTAGES.md#several-instances), and can send every request to
  another one: a sign-in can begin at one and go on at the next. Put its address into `trusted_proxies`, or everybody
  seems to come from there.
- **They defend themselves as one.** Each hears within a second or two what the others have seen: signs of an attack, paused
  addresses, and requests that count towards the limits. One that has just started catches up on the last minutes. Everything that the
  key keeper counts, such as used codes and wrong passwords, is in one place anyway.
- **They take turns.** Passwords are checked on the back machine, in the order in which they come. Each front gets an
  equal part of `max_connections` under `[storage]`, so raise that if you have many of them.
- **An alarm says which one it was**, if that is known (`front` in `system.keeper_alarm`). Remove the key of that machine
  from `fronts` and restart the back machine: the others are back within seconds, and that one gets no answer any more.
  With `stop_after_alarm`, IAMS ends for all of them until you have looked into it.
- **The back machine is the only one of its kind.** If it fails, nobody can sign in, and when it is updated, all
  fronts wait for it and need the same version. To do without that, have two back machines with PostgreSQL, each with front machines of its
  own. They are [two instances](GETTING_STARTED.md#several-instances), and [operators approve each
  of them](#approve-each-new-instance).

## If somebody had a whole machine

Processes on one machine keep an intruder in the server away from the keys. They don't against somebody
who has **root on the machine with the key keeper**, or got through its kernel. Take that as a loss of the *whole*
installation, not of one instance: every instance has the same master key, and with that anybody can read the
sealed secrets, sign accounts and write an audit log. No program can be sure to notice that on the machine
itself, because everything it asks can lie. So prepare for it elsewhere:

1. **[Keep the audit log on another machine](MONITORING.md#keep-the-audit-log-where-an-intruder-cant-reach-it).** It hears of an
   alarm before an intruder gets an answer, of silence within a minute, and of a changed audit log. It is also what
   tells you afterwards since when things weren't true.
2. **Put the internet in front of it** as described above, so that a hole in the server is not yet a hole in that machine.
3. **Keep the keys for tokens [in an HSM](#keep-the-key-for-tokens-in-an-hsm)**, which nobody can copy.
4. **Have [backups](RECOVERY.md#back-up-and-go-on-after-losing-everything) that only a recovery key opens**, somewhere this machine
   can't delete them.

When it has happened, stop *all* instances, not only that one. Read the audit log at the collector to find out
since when. Then go on from a backup, on machines that were installed anew, with new passwords for the database and the
mail server and [with a new master key](RECOVERY.md#a-new-master-key-if-somebody-was-root): whatever was made with the old one
counts for nothing then. An instance that still has the old one doesn't start with the new store.

## As a service or in a container

[`deploy/iams.service`](../deploy/iams.service) (systemd) and
[`deploy/Containerfile`](../deploy/Containerfile) run IAMS as a user of its own,
with a read-only system, no capabilities, and no shell in the container. The
commands to install them are at the top of each file. In the [archive that you can
download](GETTING_STARTED.md#get-it), the units are in `deploy/` as well, with the commands
that fit there.

## Commands on the server

- **You can start them as root.** They go on as the user whom `data_dir` belongs to, and
  leave no files behind that the service can't open.
- **Only `iams serve` creates keys.** Every other command says so if there is no data at the
  place it looks at, and changes nothing.
- **A relative `data_dir` belongs to the folder of the configuration file**, wherever you
  start IAMS. With an absolute one, there is nothing to think about.
- **`iams check-config`** says which settings switch a defence off, or as good as.

## Older systems and small machines

The programs that you can [download](GETTING_STARTED.md#get-it) run on all of them. One that you have
built yourself on a new distribution usually doesn't start on an older one,
because of its C library. A static build needs none:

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

A sign-in page that is only open takes up nothing at all. Of those where somebody has entered something, IAMS
remembers 50,000 that nobody has finished, which takes 200 MB at the very most with the file store. If there are
more, the oldest of those go that are as far as most of them are: when somebody enters nonsense a million times,
that is pages where something wrong was entered, and not the people who are looking for their phone.

## Many connections

Nobody can keep others out by opening connections and leaving them open. A request has a
minute to arrive and be answered, which is plenty for a slow phone, and a connection without
one is closed after two and a half minutes. When there are too many, those are closed that
have kept IAMS waiting longest, and whoever comes next gets in. One address can have a
quarter of them. For proxies in `trusted_proxies`, that limit doesn't apply, and they decide
themselves how long to keep a connection.

The other limits are in [Too many requests](OUTAGES.md#too-many-requests).

How many there can be depends on the machine: up to 10,000, with 64 KiB of memory for each
and an eighth of the memory at most, and three quarters of the files that IAMS may open. A
request with its headers can have 16 KiB, and more in one of 16 connections. It
asks the system for as many as it is allowed to have (`LimitNOFILE` in the systemd unit,
`--ulimit nofile` for a container). With the 1,024 that some systems allow, that is about
750 connections. An `admin_bind` has an eighth of them to itself.

## A database role with few rights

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

## Keep the master key in the TPM chip

Most PCs since 2016 and many servers have a TPM 2.0 chip, and virtual machines
can be given one. With systemd 250 or later (RHEL 9, Debian 12, Ubuntu 24.04), it
can encrypt the master key, so that a stolen disk or a backup of the whole system
is no use without this one machine:

```toml
[server]
master_key = "credential"   # only from the service manager, never from a file
```

[`deploy/iams.service`](../deploy/iams.service) has the commands. Without such a
chip, `--with-key=host` in the same place still keeps the key out of the data
folder and its backups. Somebody who is root on the running machine gets at the
key either way.

The identity of an [instance](#approve-each-new-instance) can go the same way, as the
credential `iams.keeper-key`:

```toml
[server]
keeper_key = "credential"
```

## Replace the key for tokens

`iams keys rotate` makes a new one, and the next start uses it. From then on, nobody needs the
secret half of the old one, so IAMS deletes it. The public half stays trusted for a week, for what was
signed before and for other instances that you restart later, and then it is forgotten, too.

If somebody may have a copy of the old key, don't wait: `iams keys rotate --forget-older` and a restart.
Everything that was signed with it is refused from then on, and applications get new tokens by
themselves. They look up the public keys at `/jwks.json`; some keep them for some hours. With several instances, do
it at one of them, put a copy of its folder `signing` in place of that of the others, and restart them right
after one another: until then, they don't know the new key, and still trust the old one. Backups from before have
the old key, so make a new one now, and if you ever restore an older one, run the command again after that. If somebody may
have the **master key**, that isn't enough: see [what to do then](RECOVERY.md#a-stolen-master-key).

## Get the master key from a KMS, an HSM or a vault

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

## Keep the key for tokens in an HSM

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

## Approve each new instance

Several instances share a database, a `master.key` and the keys for tokens. Somebody who has copied all that from one of
them could start an instance of their own, and the others would believe what it signs. With this, that isn't enough:
each instance has a key of its own that never leaves its machine, and
[operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere) say, with keys on their own computers, which
of them count.

```toml
# iams.toml, the same at every instance
[operators]
keys = ["iams_operator_...", "iams_operator_..."]
needed = 1
instances = true
```

**The first instance** is the first on the list. It needs nobody's approval, and makes its key at the start
(`keeper.key` in the data folder). Everything else goes like this:

1. Set up the new machine [as always](GETTING_STARTED.md#several-instances), with the same settings and an empty data folder. Start IAMS
   there. It opens nothing and listens to nobody, and says in its log which key it has, and that it waits for an approval.
   `iams instance key` shows it, too.
2. At an instance that counts already, run `iams instance add iams_keeper_...`. IAMS can go on there. The command prints a
   request for the operators. Each of them runs `iams operator approve`, and compares the key with what the new machine says. Take
   that from the machine itself, and never from the database: whoever gets an approval gets the keys.
3. Run the same command again with `--approval` and what they have sent back.

That is all. Every instance hears it within seconds, and the new one goes on by itself. The command says who goes by it.

**The new machine gets its keys that way, too.** With step 3, the command leaves the master key and the keys for tokens in the
database, encrypted for this one machine: with a key that it has made while it waits, and signed with the one that the operators have
approved. So nobody has to copy them from machine to machine. Whoever reads the database can't open them, and after a week they are
deleted. A machine that has copies already goes on with those. If the [master key comes from a
KMS](#get-the-master-key-from-a-kms-an-hsm-or-a-vault) or [the TPM chip](#keep-the-master-key-in-the-tpm-chip), put the same one
there first.

```sh
iams instance list                          # which ones count, and which of them are there
iams instance add iams_keeper_...           # one more, or several at once
iams instance remove iams_keeper_...        # the others stop believing it within seconds, and it ends
```

- **Give up a machine, or has somebody been on it?** `iams instance remove` at any other one. Whatever it has made counts
  for nothing from then on, and people who signed in there sign in again. It still knows the password of the database, so
  change that. If somebody may have copied the `master.key`, too, have [all instances stop trusting
  it](RECOVERY.md#a-stolen-master-key): with the folder `signing`, they can make tokens that other applications
  believe, without asking IAMS.
- **IAMS is running with several instances already?** Put `instances = true` into every configuration file, and restart each.
  Nothing changes yet. Then run `iams instance add` at one of them with the keys of all others. The list counts from the next
  start of each instance on: restart all of them, soon after one another, because those with the list and those without it
  don't understand each other. Everybody has to sign in once more.
- **Is there only one so far?** If it has had operators before, approve it with its own key: `iams instance add` with what `iams
  instance key` says. The next start goes by it.
- **Has an instance lost its key, or has somebody copied it?** Remove the old one. Delete `keeper.key` there, and start it: it
  makes another one, and waits for its approval. A whole copy of a machine has the key of that machine. IAMS
  notices if both are there ([`system.instance_twice`](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys)).
- **With other operators** (`iams operator change`), do that at every instance. One that still has the old ones doesn't
  follow what the new ones say, and you get a mail about it (`system.orders_missing`).
- **After restoring a backup**, only the machine where you have done that is on the list. Add the others again. What the
  operators have said before counts for nothing then.

What the operators say is called an order, has a number, and stays in the database. Each instance checks the signatures by
itself and writes it into its audit log before it goes by it. So somebody who can write to the database can't make
one, and an old one doesn't count again. If they take one away, the others notice that one of them doesn't have it
(`system.orders_missing`). Whoever has the keys, isn't on the list and writes to the database anyway is a mail as well
(`system.instance_refused`), ten minutes after a start at the earliest, because others may be restarting at the same time.

## Approve the key keepers that share a database

The older way to do that has the list in the configuration file of each machine, and every change of it takes a stop of
all of them. It is still there. For anything new, take [the section before](#approve-each-new-instance): both together don't work.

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
   backend and follow the [approval process](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere).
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
