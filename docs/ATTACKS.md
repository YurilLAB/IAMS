# Attacks

What IAMS notices, what it does about it by itself, and what you can add. If somebody has already got in,
go to [After a break-in](RECOVERY.md#after-a-break-in).

- [When somebody attacks](#when-somebody-attacks)
- [Decoys](#decoys)
- [When somebody uses a copy of the keys](#when-somebody-uses-a-copy-of-the-keys)

## When somebody attacks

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
| **One address** that adds passkeys, apps or recovery codes to three accounts within a day that have never been used from there | What was added [waits a day](SIGN_IN.md#passkeys) anyway, and the security contacts hear of it while it does |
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
the [admin API](API.md#admin-api-adminv1), and `POST /users/{id}/unlock` opens them again. Give them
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

## Decoys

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

## When somebody uses a copy of the keys

The master key can be copied: from a backup, a disk, or by root. With it, a program of the thief's own can sign tokens and
accounts as well as IAMS does. So IAMS marks everything that it signs with a second key. Each start makes a new one,
which is nowhere but in the memory of the key keeper. What has a good signature and no such mark was made
with a copy, counts for nothing, and gives the thief away:

| In the audit log, and by mail | What has happened | What to do |
|---|---|---|
| `system.keeper_alarm`, with `made with a copy of the keys` | Somebody has shown a token or a link that no instance has made | Go on [with a new master key](RECOVERY.md#a-stolen-master-key): one command, and no instance trusts the old one any more |
| `system.records_forged` | The store has an account, a role or an application that no instance has signed. Nobody can use it, and an account not even with the right password | The same |
| `system.records_unclear` | The same, but there may be another reason: the last lines of the audit log are missing, an instance has ended a moment after its first start, or somebody has put back a very old copy of the store | If one of these is true, look at `iams sign-records`, and sign what is right with `--accept`. If not, take it as forged |
| `system.instance_joined` | An instance uses the database that this one has never heard of | If it isn't yours, the same as for forged ones |
| `system.instance_refused` | Somebody has the keys and the password of the database, and isn't on the [list of instances](DEPLOYMENT.md#approve-each-new-instance). Nobody believes them | If it isn't an instance of yours that still has to be approved or stopped, the same as for forged ones |
| `system.instance_behind` | An instance is running and doesn't say that it has heard which accounts were disabled or signed out. Such an account may still be good there | Stop that instance. See whether it has the same database as the others, and not a copy of it. If it has, somebody may have taken over the machine: go on as [after a break-in](RECOVERY.md#after-a-break-in) |
| `system.orders_missing` | The operators have said something about the instances, and this one hasn't got it | Run `iams instance list` at each. If the operators are the same everywhere, somebody has taken it out of the database: run the last `iams instance add` or `remove` again, and change the password of the database |
| `system.instance_twice` | Two instances have the same audit log: somebody has copied a whole data folder | The same |
| `system.master_key_replaced` | Somebody at the machine has replaced the master key, and everybody has to sign in again. The new audit log begins with it. In the old ones, it is `system.master_key_revoked` | If it wasn't one of you, somebody is root there |

- **The owner of a forged account can't get in either** until that is put right: nobody knows what else the thief has changed. A backup has
  the account as it was. To go on without one, `iams take-back` switches such accounts off and leaves nothing in them, or
  `iams sign-records --accept` signs them.
- **No command makes the thief's work genuine by accident.** `iams let-in` and `iams enable-account` change nothing about a forged account,
  or if one of the roles is forged. `take-back` takes everything from such an account, whatever date it says, and so does
  `backup restore --intruder-since`: password, passkeys, apps, recovery codes and roles. With `sign-records --accept`, it keeps the roles and
  the address that the list shows, but nothing that somebody could sign in with. If you have put back a very old copy of the
  store yourself and people should keep their passwords, add `--with-sign-in-methods`. The [operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere)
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
  that, only [another machine](DEPLOYMENT.md#if-somebody-had-a-whole-machine) helps.
