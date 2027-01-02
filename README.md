<p align="center">
  <img src="docs/iams-owl.png" width="112" height="112" alt="IAMS gold owl">
</p>

# IAMS

**Identity and access management that expects to be attacked.**

IAMS (Identity Access Management Security) signs people in to your applications, decides who may do
what, and keeps a record that shows if somebody has tampered with it. You run it yourself. It speaks OpenID
Connect and OAuth 2.0, and SAML 2.0 with applications that know nothing newer, so most of them can use it as they are
or with a library that they already have.

Attackers now let AI agents do the work: thousands of accounts at once, each with only a few tries. IAMS
[notices that and reacts by itself](docs/ATTACKS.md), and it is built so that whoever breaks into one part of
it doesn't get the rest. It is written in Rust by [YurilLAB](https://github.com/YurilLAB), and free for
everybody.

> **Status: version 0.3, before 1.0.** What is listed here works and is tested, also against attacks. But
> nobody outside the project has reviewed its security yet. Read [what it doesn't defend
> against](docs/THREAT_MODEL.md#known-gaps) before you use it for anything important.

## Contents

**Set it up**

- [Getting started](docs/GETTING_STARTED.md): get it, sign in for the first time, get ready for real people
- [Run it safely](docs/DEPLOYMENT.md): as a service or in a container, on one machine or two, with keys in an HSM
- [Every setting](config/iams.example.toml): the example configuration, with explanations

**Use it**

- [People and how they sign in](docs/SIGN_IN.md): passkeys, passwords, invitations, alerts by e-mail, SCIM
- [Applications](docs/APPLICATIONS.md): connect them, sign in once for all, sign out everywhere
- [Administrators, rules and accounts](docs/ADMINISTRATION.md): the console, roles, rules, a second person's approval
- [APIs](docs/API.md) and [commands](docs/COMMANDS.md): for programs of your own, and for the command line

**When it matters**

- [Attacks](docs/ATTACKS.md): what IAMS notices, and what it does by itself
- [After a break-in, and after a loss](docs/RECOVERY.md): what to do, backups, and how to go on from one
- [When something fails](docs/OUTAGES.md): the database, a process or a machine, and what IAMS does by itself
- [Keep an eye on it](docs/MONITORING.md): metrics, and an audit log that stays true

**Look inside**

- [Everything it can do](docs/FEATURES.md): the full list, with the standards
- [Architecture](docs/ARCHITECTURE.md): how it is built, and why
- [Threat model](docs/THREAT_MODEL.md): what it defends against, and what not
- [Roadmap](docs/ROADMAP.md): what is done, and what comes next
- [Changes](CHANGELOG.md): what is new in each version
- [Approval by several key keepers](docs/QUORUM.md): an experiment, not for real use yet

**Take part**

- [Contributing](CONTRIBUTING.md), [how changes are tested](docs/CI.md) and [fuzzing](fuzz/README.md)
- [Security policy](SECURITY.md): how to report a security problem

## What it does

- **Signs people in** with passkeys, which fake pages can't steal, or with a password and a second factor.
  Passwords that are known from data leaks are refused.
- **Opens your applications**, all of them with one sign-in if you like, and closes all of them again when
  somebody signs out.
- **Goes by roles and rules**: who may do what, at what time, from which network and with which computer.
- **Limits administrators, too.** They need a second factor and a recent sign-in, each area is separate, and
  what opens a door to an account can take a second administrator. Making a new administrator can take
  [three of five people](docs/ADMINISTRATION.md#three-of-five-people-say-who-is-an-administrator) with keys of their own.
- **Tells people when something happens to their account.** Every alert has a "This wasn't me" button that signs
  everybody out of that account, so that the owner can take it back.
- **Notices attacks** that are spread over many accounts and addresses, and asks new browsers for more than a
  password while they last. Decoy accounts and secrets give intruders away.
- **Keeps up with who works for you**: invitations by e-mail, accounts that your HR system creates and switches
  off, and an end to accounts that nobody has used for 45 days.
- **Writes everything down** in an audit log that shows whether somebody has changed it. It can go to another
  machine as well, where an intruder can't get at it.
- **Goes on after the worst case**, with encrypted backups, a command that undoes what an intruder has changed, and
  [one](docs/RECOVERY.md#a-stolen-master-key) that makes a stolen master key worthless everywhere.

It runs as one program, with files on a single machine or with PostgreSQL for several.

## How it protects itself

On Linux, IAMS splits itself into three processes that don't trust each other:

| Process | What it does | What it can't do |
| --- | --- | --- |
| **Server** | Answers the internet: pages, tokens, APIs | Open files, start programs or connect to anything. It has no keys |
| **Key keeper** | Checks passwords and passkeys, signs tokens and accounts, writes the audit log | Use the network |
| **Porter** | Gets data from the store, sends mail, makes every connection | See what people type, or sign anything |

So a hole in the part that faces the internet isn't yet a hole in your accounts: there are no keys in there, no
stored passwords and no way out. What the server is allowed to ask, the key keeper checks itself. The server
can also have [a machine of its own](docs/DEPLOYMENT.md#give-the-internet-a-machine-of-its-own), or several that
share one set of keys. The
[threat model](docs/THREAT_MODEL.md#if-the-server-itself-is-taken-over) says what an intruder still gets in each case.

## Quick start

On any Linux with an x86-64 or ARM64 processor:

```sh
name=iams-0.3.0-$(uname -m)-linux
from=https://github.com/YurilLAB/IAMS/releases/download/v0.3.0
curl -fL -O $from/$name.tar.gz -O $from/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf $name.tar.gz && cd $name && export PATH="$PWD:$PATH"

cp config/iams.example.toml iams.toml
iams hash-password             # asks for a password for the first administrator
iams new-client-secret         # makes a secret for the example application
```

Put the two hashes into `iams.toml`, where it says `REPLACE_WITH_OUTPUT_OF_...`, then start it:

```sh
iams check-config -c iams.toml
iams serve -c iams.toml
```

IAMS now answers at `http://localhost:8080`. [Getting started](docs/GETTING_STARTED.md) says how to [check where the
program comes from](docs/GETTING_STARTED.md#get-it) or build it yourself, and goes on from here: the
administrator console, a first application, PostgreSQL, and [what to do before real people use
it](docs/GETTING_STARTED.md#before-real-people-use-it).

## What it can't do yet

- **Signing in through another identity provider.** That is [on the list](docs/ROADMAP.md).
- **Reset a forgotten password by e-mail.** For now, it takes a [command on the
  server](docs/ADMINISTRATION.md#accounts-that-nobody-uses), while IAMS is stopped. People with a passkey get in without a password.
- **Container images that are ready to download.** For now, you [build your
  own](docs/DEPLOYMENT.md#as-a-service-or-in-a-container).
- **Separate processes on anything but Linux.** They are what limits a break-in, so use Linux for real people.

## Contributing, security and licence

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems privately, as
[SECURITY.md](SECURITY.md) says, and not in an issue.

IAMS is free software under the Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
