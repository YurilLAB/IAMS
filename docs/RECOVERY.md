# After a break-in, and after a loss

What to do when somebody has got in, and how to go on when a machine or its data are gone. **Read the
part about backups before you need it.**

- [After a break-in](#after-a-break-in)
- [Which command after a break-in](#which-command-after-a-break-in)
- [Take back what an intruder has left](#take-back-what-an-intruder-has-left)
- [After an alarm, nobody new gets in](#after-an-alarm-nobody-new-gets-in)
- [A stolen master key](#a-stolen-master-key)
- [Back up, and go on after losing everything](#back-up-and-go-on-after-losing-everything)
  - [Go on from a backup](#go-on-from-a-backup)
  - [A new master key, if somebody was root](#a-new-master-key-if-somebody-was-root)
  - [If you have copies, but no backup](#if-you-have-copies-but-no-backup)

## After a break-in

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
   [what they get then](THREAT_MODEL.md#if-the-server-itself-is-taken-over).
   Don't rely on its e-mails from then on. The key keeper writes the alarm to the
   system's log by itself, so send that log to another machine beforehand.
5. If somebody was root on the machine, or you can't rule it out, none of this is enough: they may have a copy
   of the master key. Is there an instance on another machine where nobody was? Then [one command
   there](#a-stolen-master-key) makes the copy worthless for all of them. Otherwise, go on from a backup, somewhere else, [with a new
   one](#a-new-master-key-if-somebody-was-root). `system.records_forged` in the audit log, or an alarm about a copy of
   the keys, [shows that they have one](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys).

## Which command after a break-in

| What has happened | What helps |
|---|---|
| Somebody was in the server, or had [the machine in front](DEPLOYMENT.md#give-the-internet-a-machine-of-its-own), but wasn't root on the one with the keys, and `iams audit verify` finds the log complete | [`iams take-back --intruder-since`](#take-back-what-an-intruder-has-left), on the same machine |
| The machine or its data are gone, and nobody else was in | [`iams backup restore`](#go-on-from-a-backup), on another machine |
| Somebody has a copy of the master key, and there is a machine with IAMS where nobody was root | [`iams replace-master-key`](#a-stolen-master-key) on that one. All others stop trusting the old key |
| Somebody was root there, or has changed the audit log, and there is no other machine | [`iams backup restore --new-master-key --intruder-since`](#a-new-master-key-if-somebody-was-root) on another machine, with a backup from before that time if there is one. They have the old key |
| Everything is clean, but the owner of an account or the last administrator can't get in | [`iams let-in`](ADMINISTRATION.md#accounts-that-nobody-uses) |

`take-back` and `restore` go by the same rule. What counts is everything the key keeper has signed since then that may
let somebody in, and everything that no audit log knows. `take-back` can ask the log what exactly was
added, and undoes just that where it can. `restore` switches off the whole account and leaves the
whole role or application out. It doesn't trust what commands have changed either, since somebody who was root
could start them.

After `take-back`, make a new backup. If you ever restore that one, do it without
`--intruder-since`, or it switches off again what you have already looked at.

## Take back what an intruder has left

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
| Applications that [only know SAML](APPLICATIONS.md#applications-that-only-know-saml) and were told other things about people | Hear only the ID of a person, until you set the rest again |
| Applications that are new | Have no address and no secret any more |
| Accounts, roles and applications that were signed since then, and no log says for whom | The same as if they were new |
| Accounts, roles and applications that [no instance has signed](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys), whenever that was | The same, and the accounts lose their roles and everything that somebody could sign in with |
| Requests for an approval | Withdrawn |
| Everybody who has used IAMS | Signed out, and a stranger in every browser |

People who have changed their own password since then are in the list, too: nobody can tell them from
an intruder. Ask them, and name them with `--keep`. So run this before you ask everybody to choose a new
one. Nothing is deleted, so you can also enable an account
again later (`iams enable-account`). If there are [operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere), one of
them has to approve the list. The list also says who should choose a new password because it was typed
in that time, which applications need a new secret because the server has seen it, where sessions go on that nobody can
end from here (applications that only know SAML), and what this doesn't
undo because it lets nobody in: an account that was disabled, a role that was taken away, or another display
name, which may be there to look like somebody else. What you have changed with commands is
not in it. At the end, it gives you two lines for the configuration file.

- With several instances, give it copies of the audit logs of the others with `--log`. It says so if the
  store knows of one that is missing.
- If you run it a second time, it leaves out what it has already undone.
- It refuses while another instance is using the same database: that one could put everything back. If the
  command is wrong about that, use `--while-others-run`.

## After an alarm, nobody new gets in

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
  [operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere), what the configuration file creates at the next
  start and `iams enable-account`.

Once you know what it was and the server is clean, end it with the time from which alarms count again, and
restart IAMS at every instance. Those that come later count:

```toml
[security]
alarms_since = "2026-12-28T09:00:00+11:00"   # now
```

Until then, the `security_contacts` get another mail once a day, seven in all (`system.keeper_alarm_open`),
and `iams_alarm_open` is 1 among the [numbers for a monitoring system](MONITORING.md#let-a-monitoring-system-watch). So set it also if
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
own](DEPLOYMENT.md#give-the-internet-a-machine-of-its-own), nobody can end it from here. It ends by itself, but whoever has taken that
machine over can still show people a page that looks like yours, so take it off the network. Leave this setting off if there is only one
instance and nobody is there at night: without it, nobody can sign in anywhere until somebody has
come.

## A stolen master key

Whoever has a copy of the master key and the password of the database can sign accounts of their own. IAMS
[finds out](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys), but the copy stays one. One command ends that, for every instance:

1. **Change the password of the database**, and put the new one into the settings of every machine. Whoever has the old one can
   still delete what is in there.
2. Choose **a machine where nobody was root**. If there is none, go on [from a backup on a new
   one](#a-new-master-key-if-somebody-was-root): on a machine that isn't yours any more, no command does what it says.
3. Stop IAMS there. If only the key was seen, the other instances may go on for now. If somebody was in, stop all of them: whoever
   types a password there may give it away, and the next step needs their audit logs to the end.
4. Run this, with the time since when somebody may have been in any of the machines. If nobody was, and only the key may
   have been seen by somebody, say `--nobody-was-in` instead:

   ```sh
   iams replace-master-key --intruder-since 2026-12-26T14:30:00+11:00 -c /etc/iams/iams.toml
   ```

   It shows what is in the store, what is suspicious, and what would happen. Nothing is changed yet. If there are
   [operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere), it prints a request for them.
5. Run the same command again with `--approval` and what they have sent back. Without operators, it is `--accept`.
6. Start IAMS there. Then approve the other instances again, one after another:
   [`iams instance add`](DEPLOYMENT.md#approve-each-new-instance) gives each of them the new key.

What happens at step 5:

- **The operators' order goes to every instance.** Each checks the signatures, writes it into its audit log, and ends within
  seconds. It never starts with the old key again, whoever asks it to. The command waits until all of them are gone.
- **Everything gets a new signature and a new seal**, as [after restoring a backup](#a-new-master-key-if-somebody-was-root) with
  `--new-master-key`. The rules are the same: what was made or changed since then is switched off or left out, and passwords that
  were typed since don't count any more. Add `--forget-passwords` if somebody may have a copy of the store as well. In the
  store, all of that changes at one moment.
- **The old key opens nothing any more**: no account, token, sign-in, link or decoy from before counts. Everybody signs in again.
- **The other instances put away what they had**, into `before-20261228` in their data folder, and make a new key of their
  own. Then they wait for their approval. Nobody has to copy anything from one machine to another. Here, the folder has the old
  keys, the old audit log and the store as it was. Copy it to where nobody else gets at it, and delete it once you know what has
  happened.

Good to know:

- **It may be interrupted at any point.** Run the same command again, and it goes on where it was. It doesn't ask for a second
  approval, and IAMS doesn't start before it is done.
- **The audit logs of the others** say whose passwords were typed there. With `--intruder-since`, the command asks for them: stop
  those instances, copy `audit.jsonl` of each of them, and add `--log` with each copy. What a [collector](MONITORING.md#keep-the-audit-log-where-an-intruder-cant-reach-it)
  prints with `iams collector read` is as good, and nobody at that machine could change it. Or say `--forget-passwords`: then it can go without them.
- **Something that no audit log explains** keeps it from going on, and it says what that is. If you know where all of it comes from,
  `--keep-unexplained` keeps it.
- **Is something still using the database** after a minute and a half? Then the command says from which address. If it is an instance of yours, stop
  it there. If it isn't, somebody has the password of the database.
- **Without `instances = true`** in `[operators]`, nobody can tell the others. Stop them yourself first. Afterwards, each of them needs
  copies of the new `master.key` and of the folder `signing`. With [a list in the configuration
  file](DEPLOYMENT.md#approve-the-key-keepers-that-share-a-database), it is the same.
- **If the master key comes from a TPM, a KMS or an HSM**, add `--new-key-to new.key`. The new one goes into that file. Put it where the
  settings get it from, on every machine, and delete the file.
- **Who else has to know a new key**: a [collector](MONITORING.md#keep-the-audit-log-where-an-intruder-cant-reach-it) of the audit log
  has to get the new one of every instance (`iams collector instance`), and until then the records wait. A machine [in
  front](DEPLOYMENT.md#give-the-internet-a-machine-of-its-own) needs the new one of the machine behind it (`iams link-key
  data/link.key`) in its `front.toml`. Each application that [only knows SAML](APPLICATIONS.md#applications-that-only-know-saml)
  needs its new certificate, and nobody gets in there before. Take the old one out there as well: whoever has the old key can
  sign for it. The command says so if you have any of these.
- **Make a new backup afterwards**, and take the old ones to where nobody gets at them: they have the old key in them. What
  else the machine knew, such as the password of the mail server, is for you to change.

## Back up, and go on after losing everything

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

A master key [from a KMS or a vault](DEPLOYMENT.md#get-the-master-key-from-a-kms-an-hsm-or-a-vault) is in it as well, so
that you can go on without that service. It makes the recovery keys worth as much as the key in the KMS.

### Go on from a backup

This takes a machine with IAMS, an empty data folder that belongs to the user of the service, and an
empty database if you use PostgreSQL (with a [role with few rights](DEPLOYMENT.md#a-database-role-with-few-rights), run
`iams prepare-database` first). It never writes over anything. If you need the configuration file, add
`--settings-to iams.toml` to the check above.

```sh
iams backup restore iams-20261228-020000.backup --key recovery-1.key \
  --digest 5f1c... --log audit-copy.jsonl -c /etc/iams/iams.toml
```

- **`--digest` says that it is the real one.** Anybody who knows the public half of a recovery key can make a file that
  looks like a backup of yours, with an account of their own in it. So compare it with what
  `iams backup create` printed that day; the mail with the [end of the audit
  log](MONITORING.md#notice-when-somebody-cuts-off-the-audit-log) has it as well. A later log that knows of the backup is good enough,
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
  is restored is newer to them than anything they remember, so nobody is turned away. If the operators [approve each
  instance](DEPLOYMENT.md#approve-each-new-instance), only the one where you have restored it is on the list from then on: add
  the others again.
- **If there was an alarm** in the last hours before the end, [nobody new gets in](#after-an-alarm-nobody-new-gets-in)
  at the new place either, and the command says until when. `iams enable-account` works all the same.
- **If it is interrupted**, run the same command again. IAMS doesn't start with half of a backup.
- **It says whose recovery keys open the backups from now on**, and which of them are new. Somebody may have added
  one of their own to the configuration file.
- **If there were [operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere)**, the configuration file has to name
  the same ones, with the same recovery keys. If others are right from now on, add `--operators-anew`. If they also [say who is an
  administrator](ADMINISTRATION.md#three-of-five-people-say-who-is-an-administrator), the new ones have to approve those that there
  are, with `iams administrators --accept`.
- It is on record as `system.backup_restored`, and the `security_contacts` get mail: whoever has the machine could
  otherwise go back to a day on which they still knew a password.

**How to know that it is a real one.** Nobody can change a backup. But whoever has taken over the machine can
make a false one, and say that it is from last week. Each backup is in the audit log
(`system.backup_made`) with its SHA-256 digest, so a copy of the log that has left the machine in time
tells them apart. If you give one to `restore` that goes on after the backup and doesn't have it, it refuses. If somebody
may have the master key, they can write such a log, too. So with `--intruder-since` or `--new-master-key`, only the
digest counts, from a mail or a note that is older than the break-in.

### A new master key, if somebody was root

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
- **If there are several instances**, and the operators [approve each of them](DEPLOYMENT.md#approve-each-new-instance), start the others
  with an empty data folder. Each waits for its approval, and gets the new key with it. Otherwise, set them up anew with the
  new `master.key` and the folder `signing`. One that still has the old key doesn't start with this store, and says why.
- **No browser is known any more**, so [policies](ADMINISTRATION.md#rules-who-when-from-where-and-how) with `device = "known"` keep people
  out for a day, and those with `device = "confirmed"` until the browser is confirmed again. The command names them.
  Make an exception for whoever has to get in before that.
- **If the server has [a machine of its own](DEPLOYMENT.md#give-the-internet-a-machine-of-its-own)**, the connection to it has a new key as
  well, because that isn't in the backup. `iams link-key data/link.key` shows it; it goes into `front.toml`. Install the front
  machine anew as well if you can't rule it out there.
- **Do it on another machine**, or on one that was installed anew. The old one stays as it is, and somebody can look
  into it. Change what else it knew: the passwords of the database and the mail server, the key of its
  certificate, tokens of systems that say who works there. A key for tokens in an HSM stays the same;
  make a new one there if somebody could use it.
- **Make a new backup afterwards.** The old ones have the old key in them.

If somebody was root, nothing on that machine can be relied on, including the program that would do it. That is why this takes
another one. If only the key was copied, or there is an instance on a machine where nobody was, [one command
there](#a-stolen-master-key) does it without a backup.

### If you have copies, but no backup

Everything that is sealed or signed depends on the master key,
`data/master.key`. Without it, nobody can sign in with a password or an authenticator app any
more, and IAMS doesn't start: it never makes up a new key while something needs
the old one. What remains are the accounts and their passkeys: move
`data/signing` and `data/audit.jsonl` away, and start IAMS once. It makes a new key, says that
the store belongs to another one, and ends. Then have it sign the accounts again with
`iams sign-records --accept`. How long nobody has [used them](ADMINISTRATION.md#accounts-that-nobody-uses)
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
| `system.mistake` | [A mistake in IAMS itself](OUTAGES.md#a-mistake-in-iams-itself) has cost somebody an answer |
| `system.restarted` | IAMS has ended [without being asked to](OUTAGES.md#a-crash), and has started again |
| `system.unrecorded` | For some time, the audit log [couldn't be written](OUTAGES.md#a-full-disk), and so many things were refused |
| `system.long_silence` | The last line of the audit log is more than a day old. If the machine was switched off, that is all. If it goes on from an old snapshot, everything since then is undone, and nothing else in it says so |

If there is [something in it that no instance has signed](ATTACKS.md#when-somebody-uses-a-copy-of-the-keys), it says that as well.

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
