# Getting started

From nothing to a running IAMS: first on your own computer, then for real people.

- [Get it](#get-it)
- [Start it](#start-it)
- [Open the administrator console](#open-the-administrator-console)
- [Connect a first application](#connect-a-first-application)
- [Before real people use it](#before-real-people-use-it)
- [PostgreSQL](#postgresql)
- [Several instances](#several-instances)
- [Update IAMS](#update-iams)

## Get it

Linux is best: only there does IAMS [split itself up](DEPLOYMENT.md#limit-what-a-break-in-gets) to limit what a break-in
gets. There is a program for x86-64 and one for ARM64. Each runs on every
distribution and needs nothing else.

1. Download it from the [releases](https://github.com/YurilLAB/IAMS/releases), and see that it has arrived complete:

   ```sh
   name=iams-0.3.0-$(uname -m)-linux
   from=https://github.com/YurilLAB/IAMS/releases/download/v0.3.0
   curl -fL -O $from/$name.tar.gz -O $from/SHA256SUMS
   sha256sum --check --ignore-missing SHA256SUMS
   ```

2. See that it was built from the code in this repository, and that nobody has swapped it since. GitHub signs that, and its
   [command](https://cli.github.com) `gh` checks it:

   ```sh
   gh attestation verify $name.tar.gz --repo YurilLAB/IAMS
   ```

3. Unpack it. The program is there with these guides, with examples for its configuration and for systemd, and with the
   licences of everything that is in it.

   ```sh
   tar -xzf $name.tar.gz && cd $name
   export PATH="$PWD:$PATH"
   ```

**Or build it yourself**, with [Rust](https://rustup.rs) 1.89 or newer and a C compiler:

```sh
git clone https://github.com/YurilLAB/IAMS.git && cd IAMS
git checkout v0.3.0        # without this, you get what the next version will be
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## Start it

1. Take the example configuration, and make the two values that it asks for:

   ```sh
   cp config/iams.example.toml iams.toml
   iams hash-password             # asks for a password for the first administrator
   iams new-client-secret         # makes a secret for the example application
   ```

   In `iams.toml`, put the first hash into `password_hash` under `[[tenants.users]]`, and the `secret_hash` into
   the one under `[[tenants.clients]]`. The application needs the `client_secret` itself, and nobody else does.

2. Check the configuration, and start IAMS:

   ```sh
   iams check-config -c iams.toml
   iams serve -c iams.toml
   ```

   The first command changes nothing. If something is wrong with the file, such as a hash that wasn't copied
   completely, it says where.

IAMS now answers at `http://localhost:8080`. To see that, open
<http://localhost:8080/.well-known/openid-configuration>. There is no page at the address itself: people only
come here when an application sends them.

The first start creates a folder `data` next to the configuration file, which only its owner can read. It has the
accounts, the audit log and `master.key`. **Without that key, IAMS can't go on and nobody can sign in**, so
[make backups](RECOVERY.md#back-up-and-go-on-after-losing-everything) as soon as it matters.

The configuration file creates each account, role and application once. If you change one of them there later,
nothing happens: use the console or the [admin API](API.md).

## Open the administrator console

Add this to `iams.toml`, and restart IAMS:

```toml
[console]
bind = "127.0.0.1:8484"
url = "http://localhost:8484"      # for real people: https:// and a name of its own
```

Open <http://localhost:8484/acme>, where `acme` is the `slug` of the organisation in the configuration file, and sign in
as `admin` with your password. Administrators need more than a password, so IAMS offers to set up a passkey. Do
that, keep the recovery codes, and sign in once more. [More about the console](ADMINISTRATION.md#administrator-console).

## Connect a first application

Give any OpenID Connect library the address of IAMS (`http://localhost:8080`), the `client_id` (`acme-portal` in the
example) and the secret. The address where your application waits for the answer has to be among its
`redirect_uris`, letter by letter. The library finds everything else by itself.
[More about applications](APPLICATIONS.md).

## Before real people use it

1. **Give it its final name, with HTTPS.** Put a reverse proxy with a certificate in front of it, set
   `issuer = "https://id.example.com"`, and list the proxy in `trusted_proxies`. Choose the name with care: passkeys
   belong to it, and stop working if you change it.
2. **Run it as a user of its own**, with the [systemd unit or the container
   file](DEPLOYMENT.md#as-a-service-or-in-a-container). `iams check-isolation` tries what an intruder would, and says what
   holds on your machine.
3. **Let it send e-mail**, with [`[email]`](SIGN_IN.md#security-alerts-by-e-mail) and `security_contacts`. Without that, nobody
   hears of a break-in. `iams test-email` checks it.
4. **[Make backups](RECOVERY.md#back-up-and-go-on-after-losing-everything) every night**, take them off the machine, and
   try once whether you can go on from one.
5. **Have a second administrator**, and [an account for emergencies](ADMINISTRATION.md#accounts-that-nobody-uses) in a
   safe. Then a lost phone doesn't lock you out, and important changes can take [two
   people](ADMINISTRATION.md#two-administrators-for-what-opens-doors).
6. **Run `iams check-config` once more.** It says which settings weaken a defence, and what else you could switch on.

## PostgreSQL

For several instances, or if you want your data in a database that you already look after. In `iams.toml`:

```toml
[storage]
backend = "postgres"
database_url_env = "IAMS_DATABASE_URL"   # the URL is read from the environment, never the file
```

Then start it with the address of the database in the environment:

```sh
export IAMS_DATABASE_URL='postgres://iams:secret@db.internal/iams?sslmode=require'
iams serve -c iams.toml     # applies schema migrations on start
```

A [role with few rights](DEPLOYMENT.md#a-database-role-with-few-rights) is safer than the owner of the database. If there
are copies of it that can take over, [name all of them](OUTAGES.md#the-database).

## Several instances

Run several instances against one database by giving each a `data_dir` of its own with
copies of `master.key` and `signing/`, and nothing else in it. Each keeps its own audit log.
Start the first one alone: it creates what is in the configuration file. An instance that
finds a database in use creates and signs nothing.

Whoever gets hold of these copies and the password of the database could add an instance of their own. So
have [operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere) [approve each
one](DEPLOYMENT.md#approve-each-new-instance): a new one then starts with an empty data folder, waits until they have, and gets its
keys with that. Nobody has to copy any. One that you give up counts for nothing within seconds, and if the master key was stolen,
[one command](RECOVERY.md#a-stolen-master-key) makes it worthless everywhere.

A load balancer in front of them should [ask each at `/readyz`](OUTAGES.md#several-instances) whether it can work, so that nobody
notices when you update them one by one.

If it is only about more machines that answer the internet, they don't need copies of the keys at all: [several can share one
machine behind them](DEPLOYMENT.md#several-machines-behind-a-load-balancer) that has everything.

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

If somebody removes messages between the key keepers, the `security_contacts` get mail, and the messages are sent again: they are
numbered, and each key keeper says every minute what its last one was, and what it has heard of the others. So they
also get mail if an instance is running and doesn't hear which accounts were disabled (`system.instance_behind`). Stop that
one until you know why. `iams_instances` and `iams_instances_behind` among the
[numbers](MONITORING.md#let-a-monitoring-system-watch) say how many hear each other.

If messages don't get through, each of them defends itself. Their clocks should agree to
a few seconds, as for codes of authenticator apps.

## Update IAMS

Make a [backup](RECOVERY.md#back-up-and-go-on-after-losing-everything), stop IAMS, replace the program, run `iams check-config`,
and start it again. It adapts its data by itself. If its database role has few rights, run `iams prepare-database`
before you start it.

- **Update all instances** that share a database, soon after one another. If the server has [a machine of its
  own](DEPLOYMENT.md#give-the-internet-a-machine-of-its-own), both machines need the same version.
- **There is no way back to an older version**, except to the backup.
