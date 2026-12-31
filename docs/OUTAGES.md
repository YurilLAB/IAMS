# When something fails

What IAMS does by itself when the database is gone, a process stands still or a machine is lost, and what you
have to prepare for it.

- [What happens by itself](#what-happens-by-itself)
- [The database](#the-database)
- [A process that stands still](#a-process-that-stands-still)
- [A crash](#a-crash)
- [A mistake in IAMS itself](#a-mistake-in-iams-itself)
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

`max_connections` under `[storage]` is for each instance. All together have to fit into what the database allows, and
ten are enough for most.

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

## Look into it

- `/healthz` says whether the server answers at all, `/readyz` whether it can work. A load balancer should go by
  `/readyz`.
- The log has one line when the store is gone (`the store is gone`), with the reason, and one when it is back
  (`the store can be reached again`), and how long it took.
- [Metrics and alarms](MONITORING.md#let-a-monitoring-system-watch) tell you before people do.
