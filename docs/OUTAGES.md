# When something fails

What IAMS does by itself when the database is gone, a process stands still, a machine is lost or somebody floods it
with requests, and what you have to prepare for it.

- [What happens by itself](#what-happens-by-itself)
- [The database](#the-database)
- [A process that stands still](#a-process-that-stands-still)
- [A crash](#a-crash)
- [A mistake in IAMS itself](#a-mistake-in-iams-itself)
- [A full disk](#a-full-disk)
- [Too many requests](#too-many-requests)
- [Several instances](#several-instances)
- [Look into it](#look-into-it)

IAMS never lets anybody in because something is broken. Whoever can keep it from its database would otherwise
have a key to every account. So during an outage nobody can sign in, and everything below is about noticing
it, telling people the truth, holding up nobody for longer than necessary, and coming back without anybody's help.

## What happens by itself

| What fails | What people see | How it ends |
| --- | --- | --- |
| The database refuses connections, or starts anew | "Try again in a few seconds" (503), at once | Within about a second after the database is back |
| The database, or something on the way to it, doesn't answer any more | The first ones wait for ten seconds, everybody else hears it at once | The same |
| The database moves to another host | The same, until the copy is in charge | IAMS follows within seconds, if [it knows the others](#the-database) |
| The database isn't there when IAMS starts | Nothing answers yet | IAMS waits, and says so in its log once a minute |
| A request makes IAMS stumble, because of a mistake in its program | Whoever sent it gets an error (500) | At once: nobody else notices |
| A process of IAMS crashes | Requests in progress fail | The service manager starts IAMS again within a second or two |
| A process of IAMS stands still | Whoever asks waits | The others notice within half a minute, and the service manager starts IAMS again |
| The disk is full | "Try again in a few seconds" (503) | Within about five seconds after there is room again |
| Somebody sends more requests than IAMS can answer | Whoever does something else hardly notices. The others wait up to three seconds, and then hear that they should try again (503) | When the flood is over |

Applications with tokens that they check by themselves (with the keys at `/jwks.json`) don't notice any of this until
the tokens end. Those that ask IAMS about every token do.

## The database

**With one database server,** there is nothing to set up. While it is gone, one question a second finds out whether it is
back, and nobody else asks it anything: a database that has just started isn't run over by everybody who was
waiting. Applications get `503`, the header `Retry-After` and the error `temporarily_unavailable`, by which OAuth
libraries know that it is worth trying again.

**With copies that can take over** (streaming replication with Patroni or repmgr, for example), name all of them:

```sh
export IAMS_DATABASE_URL='postgres://iams:secret@db1.internal,db2.internal:5432/iams?sslmode=verify-full'
```

All have to be reachable, and to have the same user and password. IAMS uses the one that takes changes. It looks for it
again when that one stops, and also every 20 seconds, because a server that was cut off from the others doesn't
notice by itself that it isn't in charge any more. With an address that moves, or a proxy in
between, that isn't necessary, but does no harm.

- **It never goes back to an old one.** If the lost server comes back and still thinks that it is in
  charge, everything since then is missing there: who was disabled, which codes were used. PostgreSQL
  counts how often a copy has taken over, and IAMS takes the one with the highest number. If only an
  older one can be reached, nobody gets in. If two claim to be in charge, the log says so every 20 seconds.
  For the number, the role of IAMS has to be allowed to call `pg_control_system()`, which everybody is unless you
  have changed that.
- **What the copy didn't have yet is lost.** Unless replication is synchronous (`synchronous_commit = on` with
  `synchronous_standby_names`), that is what happened in the last moments. IAMS compares the store with its audit log
  as soon as the database is back, brings back who was disabled or signed out, and [says what is
  missing](RECOVERY.md#if-you-have-copies-but-no-backup).
- **A frozen instance holds up nobody.** The database ends whatever has stood still in the middle of a change for ten
  seconds, so the others get to it.

`max_connections` under `[storage]` is for each instance, and several front machines of one share it equally. All
together have to fit into what the database allows, and ten are enough for most.

## A process that stands still

One that has ended is started again. One that is still there and does nothing would hold up everybody
until somebody looks. So [the processes of IAMS](ARCHITECTURE.md) tell each other every five seconds that they are alive:

- The key keeper ends the server if there was nothing from it for 30 seconds. The audit log then has a `system.stop`
  with `how: came to a halt`.
- The server ends if the key keeper or the porter doesn't answer for that long, and the others with it.
- Each one ends itself if its own work stands still.

They count the seconds in which they were at work themselves. So a machine that was paused, or a laptop that was
closed, is no reason for anything.

In a container, the server is the first process, and Linux lets nobody inside end that one. The key keeper hangs
up then, and it is the container's health check (`/readyz`) that has to start it again.

## A crash

[`deploy/iams.service`](../deploy/iams.service) starts IAMS again after a second, and if that doesn't help, less and less
often, up to every 30 seconds. It never gives up: whoever can make it end must not get it to stay away. In a
container, use a restart policy such as `--restart=always`.

A restart gives nobody [fresh tries](DEPLOYMENT.md#limit-what-a-break-in-gets): wrong passwords go on counting, and used codes stay used.

**The `security_contacts` get mail** when IAMS starts after an end that nobody had asked for, the first, third, tenth and
thirtieth time within a day, and so on. In the audit log, it is `system.restarted`. A machine that has lost its power is one
reason for it, and too little memory another. But it is also what it looks like if somebody has found out how to make IAMS
crash. Please [report](../SECURITY.md) that.

## A mistake in IAMS itself

No program is without mistakes, and attackers look for them: a request with which it can't cope, again and
again, until nobody gets in any more. In IAMS, it costs only the answer to that request. The rest goes on, in the
processes with the keys and the database as well. There is one exception: if the mistake was in the middle of a
change, nobody knows what is left of it, and IAMS rather [starts again](#a-crash) than let somebody in by
accident.

You hear of either: the audit log has a `system.mistake` with the place in the program, and the
`security_contacts` get mail, the first, third, tenth and thirtieth time, and so on. Please
[report](../SECURITY.md) it with that place. What was in the request is written nowhere, because it could
have been a password.

## A full disk

Nothing happens in IAMS that isn't on record. If the audit log can't be written, everything that would have to be in it
is refused, so nobody can sign in. With the file store, the same goes for the store. IAMS tries again every
five seconds. Once there is room, the audit log gets a `system.unrecorded` that says since when nothing could be
written and how many things were refused, and the `security_contacts` get mail. An incomplete line that is left in
the log does no harm.

Keep the data folder on a file system of its own, so that nothing else can fill it, and watch how full it is.

## Too many requests

Whoever wants to keep people out sends more requests than IAMS can answer, or a few that cost it a lot.
There is a limit for everything that costs something:

| What somebody does | What it costs IAMS |
| --- | --- |
| Opens connections and leaves them open | [Those that do nothing](DEPLOYMENT.md#many-connections) are closed when there are too many |
| Tries passwords, which take memory and time on purpose | Only as many are checked at once as the machine can take. Those who sign in with a browser that their account knows have a queue of their own |
| Opens the sign-in page again and again | Nothing is stored until somebody has entered something. The page has all of it, encrypted |
| Sends requests of one kind until the database can't keep up | There is a queue for each kind: opening pages, signing in, applications with their tokens, and administrators with everything about accounts. They take turns, so a flood in one holds up nobody in the others. What IAMS has to do itself goes first |
| Sends more than can be answered at all | What can't be answered within three seconds is refused before it has cost anything. What has begun gets done |
| Sends many requests from one address | It gets 60 a minute (`rate_limit_per_minute`) that cost something |
| Looks for a request that makes IAMS crash or stand still | [One answer](#a-mistake-in-iams-itself), or a [restart](#a-crash) within seconds, and you hear of it |

If your line to the internet is full, nothing gets as far as IAMS, and nothing in here helps. For that, you need a
provider or a proxy in front that can take more than whoever sends it. Then set
[`trusted_proxies`](GETTING_STARTED.md#before-real-people-use-it), or all requests seem to come from one address.

## Several instances

With PostgreSQL, [several instances](GETTING_STARTED.md#several-instances) can do the same work, so that one can fail, or be
updated, and nobody notices. The same is true of [several front
machines](DEPLOYMENT.md#several-machines-behind-a-load-balancer) that share one back machine, but not of that one.

- **Have the load balancer ask `/readyz`,** every five seconds for example, and send nobody to an instance that
  answers with `503`. It does so if its database, its key keeper or its audit log doesn't work. However many ask, the
  database hears of it once a second at most.
- **Give it time to notice when you stop one:**

  ```toml
  [server]
  leave_secs = 15     # longer than two of those questions
  ```

  When it is asked to stop, `/readyz` says `503` at once, and everything else goes on as before for that long. Then
  IAMS finishes what it has begun and ends. The service manager has to wait for both: IAMS needs up to 45 seconds after
  `leave_secs`, so set `TimeoutStopSec=60` for this example.
- **Each of them protects itself.** The queues and limits above are for one instance, and
  what it notices about [attacks](ATTACKS.md) is known to the others within seconds. If one comes to a halt in the middle of something, the
  database [lets go of it](#the-database) after ten seconds.
- **Don't let the load balancer ask for anything else** to find out whether IAMS works. A sign-in page is no
  sign of that.

## Look into it

- `/healthz` says whether the server answers at all, `/readyz` whether it can work. The log says once what is wrong
  (`IAMS can't do its work`), and once that it is over.
- The log has one line when the store is gone (`the store is gone`), with the reason, and one when it is back
  (`the store can be reached again`), and how long it took.
- [Metrics and alarms](MONITORING.md#let-a-monitoring-system-watch) tell you before people do.
