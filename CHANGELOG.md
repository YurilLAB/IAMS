# Changes

What is new in each version, and what you have to do when you update. The newest one is at the top.

## 0.3.0

The first release with programs to download. [Get it](docs/GETTING_STARTED.md#get-it) for Linux on x86-64 or ARM64.

**Sign-in**
- Passkeys, or a password with a second factor. Leaked passwords are refused, and browsers encrypt what people type for
  the one process that checks it.
- One sign-in for all applications, and one sign-out that reaches every application that listens.
- OpenID Connect and OAuth 2.0, and SAML 2.0 for [applications that know nothing newer](docs/APPLICATIONS.md#applications-that-only-know-saml).
- Invitations by e-mail, accounts from your HR system (SCIM 2.0), and alerts with a "This wasn't me" button.

**Administration**
- A console in the browser, roles that end by themselves, and rules about time, network and computer.
- A second administrator, or three of five people with keys of their own, for what opens doors.

**Against attacks**
- IAMS notices attacks that are spread over many accounts and addresses, asks for more while they last, and has decoys.
- It runs as separate processes: the one that faces the internet has no keys, no passwords and no way out. It can have a
  machine of its own, or several behind a load balancer.
- Operators approve each new instance, so stolen keys aren't enough to add one.
- Instances defend themselves as one, and confirm to each other that they know whose account was disabled. If one that is
  running doesn't, the `security_contacts` get mail.
- The audit log shows whether somebody has changed it, and a copy can go to another machine.

**When something goes wrong**
- It waits for its database, follows it to another host, and starts again by itself when something stands still.
- Encrypted backups, a command that undoes what an intruder has changed, and one that makes a stolen master key worthless at
  every instance.

[Everything it can do](docs/FEATURES.md) is the full list. Nobody outside the project has reviewed its security yet, so read
[what it doesn't defend against](docs/THREAT_MODEL.md#known-gaps) before you rely on it.

**Updating** from a build of your own: make a [backup](docs/RECOVERY.md#back-up-and-go-on-after-losing-everything), replace the
program and `iams.service`, and run `iams check-config` before you start it. With several instances, update all of them before
you register the first application that only knows SAML: earlier builds can't read it. [More about
updates](docs/GETTING_STARTED.md#update-iams).
