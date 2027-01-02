# Security policy

IAMS is security software, and we take reports seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Include:

- the affected version or commit;
- a description of the issue and its impact;
- steps or a proof of concept to reproduce it;
- any suggested fix.

We aim to acknowledge reports within 3 business days and to agree a disclosure
timeline with you. We're happy to credit reporters who want to be named.

## Supported versions

IAMS is pre-1.0. Security fixes are made on the `main` branch and come with the next
release. Only the latest release gets them, so update when there is a new one: under **Watch**,
**Custom** and **Releases**, GitHub tells you. [Check what you
download](docs/GETTING_STARTED.md#get-it) before you run it.

## Scope

In scope: everything in this repository, including the protocol logic,
cryptography usage, sign-in pages, admin and account APIs, CLI and default
configuration.

Out of scope: vulnerabilities that require an attacker who already controls the
host or the `data/` directory (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)),
and denial of service through volumetric traffic.
