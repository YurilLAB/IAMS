# Keep an eye on it

How you find out that something is wrong, and how the audit log stays true.

- [Let a monitoring system watch](#let-a-monitoring-system-watch)
- [Notice when somebody cuts off the audit log](#notice-when-somebody-cuts-off-the-audit-log)
- [Keep the audit log where an intruder can't reach it](#keep-the-audit-log-where-an-intruder-cant-reach-it)
- [Find secrets before somebody else does](#find-secrets-before-somebody-else-does)

## Let a monitoring system watch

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

[deploy/prometheus-rules.yml](../deploy/prometheus-rules.yml) has alarms for the server or its store not
answering, an audit log that can't be written, [a crash or a mistake in IAMS](OUTAGES.md), more requests than it can answer, an attack, somebody using a decoy or a stolen token, an alarm that nobody has looked
into, a new administrator, mail that doesn't go out, an instance that the others don't hear any more, an audit log that doesn't get to its
collector, and **an audit log with fewer records than before**. To use it, call the job
`iams`.

| Number | What it says |
| --- | --- |
| `iams_events_total{action,outcome}` | What went into the audit log since the start: `auth.login`, `attack.started`, `decoy.used` and so on |
| `iams_audit_log_records` | Records in the audit log. Nothing ever removes one |
| `iams_audit_log_waiting`, `iams_audit_log_outside_timestamp_seconds` | How many records the [collector](#keep-the-audit-log-where-an-intruder-cant-reach-it) hasn't confirmed, and when it last had all of them. Only there if you have one |
| `iams_under_attack`, `iams_paused_networks` | What IAMS [does by itself](ATTACKS.md#when-somebody-attacks) right now |
| `iams_alarm_open` | 1 if there was an [alarm of the key keeper](RECOVERY.md#after-an-alarm-nobody-new-gets-in), here or at another instance, that nobody has looked into |
| `iams_store_up`, `iams_audit_log_up` | Whether the store answers and takes changes, and whether events can be recorded. If either is 0, `/readyz` says `503` |
| `iams_store_waiting{kind}`, `iams_store_refused_total{kind}` | How many requests wait for the store, and how many were told to [come back later](OUTAGES.md#too-many-requests). The kinds are `opening`, `signing_in`, `applications` and `accounts` |
| `iams_started_timestamp_seconds` | When this server has started |
| `iams_keeper_quorum_enforced` | Whether this running service enforces keeper approvals. Always 0 in this build |
| `iams_scanner_pending`, `iams_scanner_peak`, `iams_scanner_busy_total` | Current and maximum outstanding requests and overload refusals on a local screened connection. Absent on a remote front |
| `iams_instances` | How many instances with the same database this one hears of, with itself |
| `iams_instances_behind` | How many of them are running and don't hear which accounts were disabled here. It should be 0 |
| `iams_connections`, `iams_connections_max` | Open connections, by listener |
| `iams_http_requests_total{route,status}`, `iams_http_request_duration_seconds` | Requests, and how long they took |

There are no names, addresses or organisations among them.

With [several front machines](DEPLOYMENT.md#several-machines-behind-a-load-balancer), each has these numbers. What is about
the audit log is the same at all of them, because they share it, so don't add that up.

## Notice when somebody cuts off the audit log

Nobody can change, add or remove a record in the middle of the audit log without the master key: IAMS
doesn't start then. But whoever takes over the machine could remove the last ones, which are about
themselves. What is left looks fine. So IAMS tells others where its log ends, and they can't
take that back:

- **The database** gets it every five seconds, sealed. At each start, IAMS compares. If records are
  missing, or there is a new log although the database knows of others, the `security_contacts` get
  mail. Its [own role](DEPLOYMENT.md#a-database-role-with-few-rights) can't remove what is there. With the file store there is no such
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

## Keep the audit log where an intruder can't reach it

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
- **If you [restore a backup](RECOVERY.md#back-up-and-go-on-after-losing-everything)**, IAMS has another key for the
  collector, which isn't in any backup. So the collector takes nothing from it, and both send mail, until somebody
  replaces the `[[instances]]` entry with what `iams collector instance` prints now, and restarts the collector.
  Best give it another `instance` name: then its log begins again there, and the one from before stays as it is.
  With the old name, the collector says that the log was changed if records are missing in it. The same goes for a copy of
  the data folder, except that it still has the old key.
- Every instance sends its own audit log, and a collector takes those of several installations.

## Find secrets before somebody else does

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
[systems that say who works there](SIGN_IN.md#let-another-system-say-who-works-there) with `iams_pt_`,
followed by a checksum. Other scanners can find them with
`iams_(cs|rt|pt)_[0-9A-Za-z]{49}`. Replace a secret that turned up somewhere with
`POST /clients/{id}/rotate-secret`: deleting the file is not enough.
