# Threat model

This document lists what IAMS defends against, how, and what it currently does
**not** defend against. It should be updated with every security-relevant change.

## The filter in front of the porter

The optional Linux scanner can see sensitive IPC bytes. It has the keeper's
restricted system-call profile, no key material and no authority. A compromised
scanner can drop or substitute requests or answers. The Porter must still check
signed records, time, destinations and alarms. Requests pass one after the other and
answers in any order, so whoever waits for a slow one holds up nobody else.
A malformed frame, or an answer that nobody has asked for, stops the service. Only a
compromised server or porter can send one: whatever strangers type is checked before it is sent
and fails their own request only. The same happens if an answer takes 30 seconds; the database
gives up long before that. Existing direct authority calls,
CLI access and background jobs are outside the filter.

## Experimental boundaries

The [quorum experiment](QUORUM.md) assumes an honest provisioner and trusted
ordering and signing. Independent Ed25519 approvals do not split the deployment
master key. Existing backends with shared secrets or unrestricted write or
signing access remain individually trusted. Signed journal heads catch stale
restores only when independently retained. Restoring the entire local host can
also roll back a local checkpoint. The test relay has pinned transport keys
and carries only bounded vote traffic. Compromise of a relay can prevent
progress. Independent fencing, externally enforced signing and authenticated
current evidence remain necessary. The experimental hold journal requires
independent retention of its exact head. The supervised grant Porter
trusts the launcher to isolate its control, voting and submission sockets.
A compromised collector can stall or withhold votes. Both the Porter and
the writer recheck the signed bundle. The writer's single connection
requires a trusted local PostgreSQL listener and network namespace.
The role fixture's authentication and ordering stores
are distinct. The fixture cannot detect a change known only to the
authentication store until its projection is updated.

The [OIDC fixture](QUORUM-OIDC.md) uses one PostgreSQL schema across
independent connections. It trusts the original credential verifier for
factors, device possession and user intent. Voters rely on a second
attestation for live account, client and credential state. The application
has a verification-only JWT key. The token orderer holds its own signing
key and the key for encrypted retries. Neither Porter has these keys.
The authentication Porter can inspect private records for the pinned
subject and consume credentials. Only the credential Porter can insert
approved successors. Both workers start their own scanner before receiving
a restricted database password. The authority needs exclusive custody of
the authentication channel. Exposing it would disclose internal records
and permit denial of service. Signed records, the role checks, invoker
triggers and lease fence all depend on trusted database administration.
The test supervisor controls that administration and worker startup.
The reader reconstructs a TOTP update from one live attempt. PostgreSQL
requires an advancing step inside the default time window and preserves
the signed card and last-use record. Clock disagreement can stop sign-in.
The authentication service remains trusted for attempt accounting and
replay protection. Neither a counter change nor a watermark can authorize
a code or a token.
The dedicated loopback listener handles live credentials. It and the
TLS termination point are trusted for their confidentiality. The
separate verifier owns the record key, the sealing and password entry
keys, the factor attestation key and its audit file. It can misrepresent
a factor if compromised. Its two narrow application channels convey
login questions and bounded HTTP event codes. The verifier has no
database password, JWT signing key or voter identities. Its private
audit checkpoint is trusted independently of PostgreSQL. The supervisor
must preserve each new end before restarting. A per-run policy change
can invalidate outstanding credentials. This issuer cannot offer
transparent failover.
The local family journal requires a trusted supervisor, independent
checkpoint retention and correct descriptor handoff. The evidence Porter
can cause denial of service through its refusal-only incident channel. It
cannot use it to inspect, clear or confirm a hold. A disconnected reporter
or journal blocks new issuance and storage. Replay detection requires the
store and an unexpired evidence lease. Independently record the journal head
on every change, including automatic incidents. Losing an acknowledgement
can require offline verification before restart. Ending the family in PostgreSQL
requires a separate incident decision by operators and three current
voters. Orderer credentials can stop issuance, so their custody matters
for availability. The termination-only worker takes the same ordering key
lock as the online worker and checks its own launch pin. It cannot mint
JWTs or recover encrypted replies. A file lock covers a single inode on
one machine. Provisioning must exclude other copies of the key.
Restoring a database from before an end can lose the
decision. Keep the independently checkpointed refusal, reconcile all
signed receipts and fence old writers before allowing new work.
An already delivered JWT can outlast even a committed family termination. Independent custody and safe restoration still need
deployment controls. Access tokens still depend on one
issuer, one signer, a correct enrollment and trustworthy serialization.
An intercepted JWT remains subject to the existing DPoP checks. Session
state, token revocation and key exposure outside this narrow fixture remain
deployment risks. Production activation is blocked.

## Assets

1. User credentials: passwords, TOTP seeds, recovery codes.
2. Token signing keys, and the integrity of issued tokens.
3. Authorization state: who holds which role in which tenant.
4. The audit trail.
5. Availability of sign-in.

## Trust boundaries

- **Browser ↔ IAMS**: untrusted input; sign-in pages and form posts.
- **Relying party ↔ IAMS**: semi-trusted; confidential clients authenticate,
  public clients only prove possession via PKCE.
- **Application that only knows SAML ↔ IAMS**: what it asks for comes through the browser of anybody who likes,
  so nothing in it is believed, signed or not. It only chooses among what an administrator has registered.
- **Admin/account API callers**: authenticated by bearer token + scope + live RBAC.
  The admin API is divided into four areas (users, recovery, roles,
  applications), and each is a boundary of its own: a token for one is worthless
  in the others.
- **Mailbox ↔ IAMS**: a mailbox is *not* trusted to prove who somebody is. What
  an alert link can do on its own is limited to signing the account out. The exception is
  an account that nobody has ever used: whoever reads its mail chooses the first password.
- **Console ↔ admin API**: the page that administrators work with comes from another process and
  another address than the API. The API believes it no more than any other application, and the key
  keeper believes only what the page has signed.
- **System that says who works there ↔ IAMS** (SCIM): trusted to say that somebody has left, and for
  little else. Its token is long-lived and lies in a system that isn't ours, so it is limited as if it
  had been stolen already.
- **IAMS ↔ Have I Been Pwned** (unless a local list is used): sees the first five
  digits of SHA-1 hashes and IAMS's address; its answers are checked for shape
  and never fail open into an error message or a sign-in decision.
- **Server process ↔ key keeper, porter** (Linux): the process that faces the internet
  is *not* trusted by the one that holds the keys and the audit log, nor by the one that has
  the store and makes connections. See [below](#if-the-server-itself-is-taken-over).
- **Porter ↔ key keeper**: the porter reads what other machines answer, so it is not trusted
  with keys, passwords or sign-ins, either.
- **Front machine ↔ back machine** (if there are two or more): one that answers the internet is trusted as little
  as the server process, whoever is root there, and from its first moment on. They know each other by their keys alone.
  Several fronts don't talk to each other.
- **Store ↔ IAMS**: the file or database is *not* trusted to say who somebody
  is. Accounts, roles, applications and the browsers that an account knows are signed,
  and count for nothing if somebody else has written or changed them.
- **Host / data directory**: trusted, on the machine with the key keeper. Anyone who can read `data/master.key` can
  decrypt sealed secrets, and forge accounts and audit records. With `master_key_command`, that file
  is not there, and the folder alone is worth nothing.
- **IAMS ↔ KMS or signing agent**: trusted to give out the right key and to sign for nobody else.
  IAMS checks each signature, so an agent that signs something else only ends the sign-in.

## Threats and mitigations

| Threat | Mitigation | Tested |
| --- | --- | --- |
| Phishing, including look-alike sites and proxies that relay the real sign-in page | Passkeys: the browser puts the true origin in what is signed; origin, RP ID, ceremony type, challenge and framing are all checked | yes (unit, flow and real-browser tests) |
| Downgrade from a passkey to something phishable | An account with a passkey refuses TOTP codes, valid or not; only a single-use recovery code remains. Turning the feature off in the config doesn't lift this | yes |
| Passkey response captured or replayed | 256-bit challenge bound to one flow and browser, replaced before every check; empty or short challenges never match | yes (concurrency tests) |
| Cloned authenticator | Signature counters must increase when the authenticator keeps one | yes |
| Skipping a mandatory passkey, or registering one before all factors have passed | Registration and "continue" are valid only in the stage reached after a complete sign-in, and are re-checked on the flow record actually taken | yes |
| Leaked passwords (credential stuffing with a correct password) | Have I Been Pwned lookup, online or in a local copy: refused for new passwords; at sign-in audited and reported to the owner. An unreadable, damaged or wrongly sorted local list is an error, never a pass. Answers are reused for a day at most, and only for the same password hash and the same list | yes |
| A first password that others get to know: from a chat, a note, or an administrator who is told on the phone that somebody is new | Nobody but its owner chooses it, on a page that a link in an e-mail leads to. The link counts once, for 72 hours, for this address and for an account that has never been used. The server doesn't get to read it before it is opened, and the owner is told when somebody has used it | yes (also with the real program and real browsers) |
| Password that leaks after it was chosen, while its owner stays signed in | Signing in with a password lasts `password_recheck_secs` (14 days) at most, whatever the refresh token lifetime, and then it has to be typed and looked up again. A local list older than 90 days is reported | yes |
| Stolen database or backup, to guess passwords offline | The result of Argon2id is encrypted with a key that is not in the store, so there is nothing to compare a guess with. The same goes for the secrets of applications | yes |
| Someone writing to the database: another password hash, a role, a passkey, a redirect address, a new administrator | Records carry a signature. Changed or planted ones are ignored and audited as `system.record_refused` | yes, field by field |
| The same, with a genuine record in the place of another: an administrator's account under somebody else's ID or name, an application with laxer addresses | Every record has to be the one that was asked for, one by one and in lists, and a token has to be for the account that comes back | yes |
| Reading the code from an e-mail in the database, or writing there that a browser is known or that a sign-in needs no code | The key keeper makes the code and keeps it in the sealed ticket, which is worth nothing without it. Each browser that an account knows carries a signature, which takes a complete sign-in with it, or the link from an alert together with the password | yes |
| Taking an account out of the database, so that the next start creates it again with the password in the configuration file | The key keeper has a list of what the file has created. If something on it is missing, it stays away, a warning says so, and it is recorded as `system.record_missing`. `iams sign-records --accept` creates it again | yes (also with the real program) |
| Deleting accounts, roles or applications from the database, or putting an older copy of all of it in its place | The key keeper knows from the audit log what there was. It compares at every start, and every five minutes looks for what is gone. The `security_contacts` get mail with the names; a backup has the accounts | yes (also with the real program) |
| Waiting until an instance starts with a new data folder, which could take planted records for those of an earlier version | A folder without an audit log signs nothing that it finds, and creates nothing in a store that is in use. Signing it takes `iams sign-records --accept` | yes (also with the real program) |
| Putting back a browser or a network that the owner has had forgotten with "This wasn't me" | The signature of a browser and the fingerprint of a network are only good until then. This is part of the signed account, and the audit log has it as well, so neither an older version of the account nor a restart brings them back | yes |
| Putting back an older version of an account | Once an account was disabled or signed out, or a role was taken from it, that stays so, after a restart as well: the key keeper reads it in the audit log. It also remembers replaced passwords and removed passkeys and authenticator apps, but only until it restarts. After that, an old copy that is genuine counts again: that is also what restoring a backup is. Used recovery codes and links in older alerts stay used. What IAMS only reads goes by this, too: whether a token still counts for its APIs, UserInfo and `/introspect`, which roles open the admin API, and what administrators and SCIM get to see of an account. An older version that is there a minute after a newer one was saved is recorded as `system.record_outdated`, or as `system.store_older` if there are several, and the `security_contacts` hear of it: at once if somebody uses the account, or else within an hour | yes |
| The same at another instance than the one that made the change | The key keepers tell each other within five seconds, past the servers. Replaced passwords and removed keys count as soon as the store has the new version, and until a restart, as above | yes (also with two real servers) |
| A backup, to read what is in it | It is encrypted for recovery keys, whose secret halves don't belong on the machine. Whoever takes that over can't open earlier ones either | yes |
| Changing a backup, cutting it short, or putting it together from several | It opens as it was made, or not at all | yes |
| Making a false backup, which anybody can who knows the public key, so that it writes elsewhere or crashes something | Names come from a list, every length has to fit, and the log and the keys in it have to be whole. Nothing is written before that | yes |
| Making a false backup with a copied master key, where everything fits together | Every backup is in the audit log with its digest. A copy of the log that has left the machine shows that this one isn't, and `iams backup restore` then refuses it | yes |
| Having an old backup restored, to bring back an account or a role that was taken away | With a later log, all of that is taken away again. The command says how old the backup is, and the `security_contacts` get mail | yes (also with the real program) |
| Signing an account, a role or an application with a copied master key, and writing it to the database | Every key keeper marks what it signs with a key that only its memory has, and puts a fingerprint of it into the audit log. What has neither counts for nothing: nobody signs in with it, nobody gets a role by it, and nothing is signed that was made from it. That is an alarm (`system.records_forged`), at once if somebody uses it, or else within minutes, also after a restart and with any date in it | yes (accounts, roles and applications, with a copied key, also with the real program) |
| The same with an excuse: the end of the audit log is missing, an instance has crashed, or the date is from before there were fingerprints | It counts for nothing either until somebody at the machine has looked at it (`system.records_unclear`) | yes |
| Making an access token or a link with copied keys | They have no mark. Trying one out sets off an alarm. Only applications that check access tokens by themselves don't know (see [Known gaps](#known-gaps)) | yes |
| Taking the mark of something genuine for something else, or saying in the name of an instance what it has signed | The mark is a signature over all of it, and so is that of a message between key keepers | yes |
| Starting an instance of one's own with a copy of the master key, the keys for tokens and the password of the database | With `instances = true` in `[operators]`, only those count that people on other computers have approved, by a key that each instance has for itself. What others sign or say counts for nothing, and the `security_contacts` get mail | yes (also with real programs: with the settings of an instance, without them, with an old approval, after a restored backup) |
| Going on with a copy of a master key that the operators have revoked, also with the audit log and everything else of a machine | After `iams replace-master-key`, nothing in the store is signed or sealed with it any more, every instance ends and never starts with it again, and it takes the operators to become one of the new ones | yes (also with real programs: with a copy of a whole machine, with the keys alone, and with the work interrupted at every step) |
| Getting the keys that a new instance is given through the database | They are encrypted for a key that only the waiting machine has (HPKE), and that one is signed with the identity that the operators have approved. Somebody who can write to the database can keep it waiting, but can't put in a key of their own | yes |
| Keeping an instance that was removed, or taking the order out of the database that removes it | The others stop believing it within five seconds of the order, and it ends. Each says which order it goes by, so a missing one shows. An order counts for one installation, and an older one never again | yes (also with real programs) |
| Pretending to be an instance of an earlier version, which marks nothing | That counts for a day after an update, and for a week if it was there by then. The first instance of an installation knows that there is none | yes |
| Signing an account, a role or an application with a copied master key, in a backup or with a date from long ago | The log has a fingerprint of everything that was signed. `iams backup check` names what isn't in there, `restore` only brings it back if it is told to, and `--intruder-since` switches it off or leaves it out. The log also says when the store had it for the first time | yes (with a copied key) |
| Using `iams let-in`, `take-back`, `sign-records` or `enable-account` on the machine, or getting somebody there to do it | With `[operators]`, each of them takes the signature of people on other computers, for exactly this command, account, installation and day, and once. The request says in plain words what it is about. A server that was taken over can't start any of them, with or without operators | yes (every option changed, too few, the wrong ones, used twice, for something else, too old) |
| Forging an account or a role with a copied master key, and waiting until somebody at the machine signs it with the best intentions | `let-in` and `enable-account` change nothing if IAMS hasn't signed the account or one of the roles as they are, and neither does a start. `take-back` and `restore --intruder-since` leave nothing in such an account. `sign-records --accept` lists it, and it loses everything that somebody could sign in with, unless somebody says otherwise, which the operators see | yes (every command, before and after IAMS has noticed it) |
| Copying the key of an operator from their computer, or finding a recovery key | The key of an operator takes a passphrase, unless they don't want one, and a recovery key can: Argon2id with 256 MiB, four times. The terminal doesn't show it | yes (also with a real terminal) |
| Getting around these commands with the master key and a program of one's own | Nobody can make the signature. The next start finds that it is missing: an alarm, mail, no new rights for four hours, and `iams audit verify` names it from then on. If the audit log doesn't have it at all, what was signed counts for nothing | yes (with the real keys) |
| Using these commands with a data folder of one's own and a copy of the keys, where the configuration file has no operators | They change nothing if another instance with the same database has some. If the thief's program doesn't ask, see above | yes (also with the real program) |
| Making oneself or somebody else an administrator with a copied master key, or with the sign-ins of all administrators that there are | With `administrators = true` in `[operators]`, the role counts for nothing without the signatures of as many operators as it takes, for this account, role, power and end. They stay with the account and are checked at every use. They can't be used for somebody else, for more, or again after the role was taken away | yes (with the real keys: none, too few, strangers, those of somebody else, from a copy of the installation, for another role, a later end, a role with more power, put back later) |
| Naming oneself an operator in the configuration file, or taking the operators out of it | Those in the audit log count until they have approved others. The `security_contacts` get mail | yes |
| Adding a recovery key of one's own to the configuration file, to read every backup from then on, also after a new beginning | `iams backup create` makes none for a key that the operators haven't approved. `restore` says who can open the next backups, and which keys are new | yes |
| Adding an account, a role, an application or a system that says who works there to the configuration file | With operators, it waits for their approval. Any other change of the file is told to the `security_contacts` | yes |
| Getting somebody to restore a backup that isn't theirs: anybody can make one who knows a public key | `restore` takes the digest from elsewhere, or a later log that knows of the backup. If somebody was in, such a log isn't enough, because it takes only the master key to write one | yes |
| Removing the file that says that the store is signed, so that planted records get a signature at the next start | The audit log says it as well, and counts | yes (also with the real program) |
| Coming back with a backup that was made after they had broken in | With `--intruder-since`, accounts that were signed since are switched off, and roles and applications left out, also those that the log can't explain | yes |
| Keeping a copy of the master key for later, when the machine is long replaced | `iams backup restore --new-master-key` seals and signs everything anew. Accounts, tokens, cookies, links and decoys that are made with the old key count for nothing. Passwords that were typed while they were there go as well, and so does a secret of an application that was replaced after the backup, going by the logs | yes (with a copied key, also with the real program) |
| Putting something into the store that nobody can open, so that nobody can go on with a new master key later | Such an account or application comes back without it, and all others as they were | yes |
| Changing an account at one instance in the very moment in which it is disabled at another, so that one of the two changes gets lost | The store takes one of them. The key keeper of the other instance knows which version its own change was made from, and adds that change to the version in the store instead of putting its own version over it | yes (also with two real servers) |
| Forged signatures in XML: an element that is signed and another one that is read, comments in names, parsers that disagree | IAMS goes by no signature in XML, so there is nothing of the kind to get wrong. What it signs itself is written in canonical form, so that nothing has to be read in another way than it is sent | yes (also with two SAML libraries that others use) |
| A SAML request that somebody has made up: another address for the answer, entities that grow, a document that never ends | The answer goes only to an address that is registered. The reader knows no document types and no entities of its own, and has limits for size, depth and number | yes (also with random and altered documents) |
| A SAML statement for one application that is used at another one, later, or as the answer to a question of somebody else | It names the application, its address and the request, and is good for three minutes. The application has to check that, and all libraries can. With `starts_here`, there is no request to name | yes |
| Removing these messages from the database, so that the others don't hear of it | They are numbered, and each key keeper says which there should be. The `security_contacts` get mail, and what is missing is said again | yes (also with two real servers) |
| Keeping one instance from hearing of it, with another database or from inside of its porter, so that an account that was disabled can still be used there | Each key keeper says what it has heard of the others. If one that is running hasn't heard something for two minutes, those who have said it write to the `security_contacts`. Somebody with a copy of the keys can't say that it has | yes (also with two whole servers) |
| Rows that are no accounts, to keep the search for unused accounts from ever getting to the others | They are skipped, in the file store and in PostgreSQL | yes |
| Stolen database pointing out crackable passwords | Which passwords are known to have leaked is kept in memory, not in user records (the audit log has it, by design) | yes |
| Password lookups revealing passwords | Only five of 40 hash digits are sent, with padded answers so that their size says nothing; redirects are not followed; the request carries nothing about the deployment or the user | yes |
| Account break-in that nobody notices | E-mail alert for a new browser, any recovery-code use, every lockout with a wrong code in it, a right password in a new browser that leads nowhere, too many wrong proofs in the account API, and every change to sign-in methods; repeated sign-ins can't use up the allowance of other alerts | yes |
| Intruder staying in after the owner reacts | "This wasn't me" ends access and refresh tokens, unredeemed codes, refreshes in flight and half-finished sign-ins; browser and network are forgotten for good; new passkeys and authenticator apps are listed and removed; used or replaced recovery codes are voided as a set | yes |
| Intruder changing the password first | The password from before the change proves ownership on that page for 7 days, however often the intruder changes it. It never signs anybody in | yes |
| Adding a passkey, an authenticator app or recovery codes right after breaking in, to stay for good; the same, by talking the owner through it on the phone | From a new browser, they work a day later, by the reckoning of the key keeper. The owner gets mail and is asked at each sign-in from a browser that is known or with a passkey, in case somebody has deleted the mail. One button stops it, for as long as it waits | yes, in real browsers as well |
| The same to many accounts, by a fake sign-in page that adds a key of its own wherever it gets in | From the third account within a day, `security_contacts` hear of every one to which the same address has added a way to sign in, if the account knows neither the browser nor the network. That is while what was added still waits | yes |
| Writing sentences into the audit log that mislead whoever reads it, a person or an AI | Nobody without an account can get words of their own into it. What isn't the ID of an application, for example, is only called that | yes, with sentences in every field and header of every endpoint |
| Alert link stolen, guessed or leaked | Sealed, bound to its purpose, 7-day life, dead once the account is secured. On its own it can only sign the account out. Setting a password needs a password too, with 5 tries an hour, reserved before checking | yes |
| Mail scanners and link previews | Opening the link changes nothing; actions are POST forms | yes |
| Keeping the owner out by triggering lockouts | Tries on the alert page have their own budget, and securing the account lifts the lockout | yes |
| Alerts read or altered on the way | TLS to the mail server is mandatory (plaintext only to localhost); no link or address in logs or the audit trail | yes |
| Authorization code interception | Mandatory PKCE S256; `plain` refused; code bound to client and redirect URI; 60 s lifetime | yes |
| Code replay | Atomic single-use redemption, and the key keeper counts as well; replay revokes every refresh token issued from that code, and one that is being issued at that moment | yes (also at the same time, in PostgreSQL) |
| Refresh token theft | Rotation on every use; reuse of an old token revokes the whole family; client binding; absolute lifetime | yes |
| A thief who renews without a pause, so that the family is ended while the next token is on its way | A family that has ended takes no more tokens, whatever was begun before | yes (also at the same time, in PostgreSQL, and with the real program) |
| A thief who renews so often that the owner's token is forgotten | All tokens of a family begin alike. One that is no longer on the list is recognised by that, and ends the family | yes (also with the real program) |
| Filling the store, or slowing it down, with used refresh tokens or made-up ones | Of the used ones, 100 stay for each family. What changes nothing isn't written | yes (also with the real program) |
| Open redirect / token leakage | Exact-match redirect URIs; registration requires HTTPS (except loopback) and **canonical form** (what is registered is exactly where the browser goes); OAuth response parameters (`code`, `state`, `iss`, ...) may not appear in a registered query; invalid client or redirect never redirects | yes |
| Response-mode confusion | Only `response_mode=query` is accepted; others are rejected, not ignored | yes |
| Mix-up attacks | `iss` returned in authorization responses (RFC 9207) | yes |
| Login CSRF / session fixation | Flow handle bound to an HttpOnly, SameSite=Strict cookie | yes |
| Credential stuffing / brute force | Per-flow attempt limit; per-account lockout; Argon2id cost; generic errors | yes |
| Password attack spread over many accounts and addresses, each used once or twice (as AI agents do it) | Counted across all accounts, over minutes and over hours, and compared with the people who sign in with new browsers. While it goes on, new browsers need more than a password, and passwords that no page has encrypted are refused unchecked | yes (also with the real program) |
| The same password on one account after the other | The key keeper notices the tenth account within a day, by fingerprints that exist only in its memory | yes |
| Waiting until an attack seems to be over, or hiding it behind other people | Refused tries keep it going, a third of the accounts is enough when it comes back, and it takes longer to end each time. People in browsers they have used before don't count, and no address is above suspicion | yes |
| Finding out which passwords are right during an attack, to use them later | In a new browser, the page after the password is the same for right and wrong ones, and for names that don't exist, and so are the answers to codes. An account that has nothing but a password stays closed to new browsers afterwards, and the security contacts are told | yes (byte for byte, apart from random values) |
| Stolen password, tried from the thief's own browser | An account without a second factor takes an 8-digit code from an e-mail in a browser that is new to it. Five wrong ones, over any number of sign-ins and requests at once, lock new browsers out. The key keeper counts as well, and the store doesn't give the code away | yes |
| Trying codes for weeks, with a right password and a wrong one in between | Each lockout with a wrong code in it is mailed to the owner, whatever came last. After three in a row, new browsers wait 1, 4, then 24 hours: about 5 codes a day are left | yes |
| The same thief asking for one code after another, so that the owner gets none and is told that one is on its way | Of the 20 codes an hour, five are only for networks that the owner has signed in from. If none was sent, the page says so, but not during an attack: it would say that the password was right. The owner is told that somebody has it. Known browsers and passkeys take no code | yes (also with the real program) |
| One address working through a list of accounts, or looking for holes | Passwords from new browsers aren't accepted from there for an hour, longer each time; the answer is the same for right and wrong ones | yes |
| Keeping people out by typing wrong passwords for them | Browsers that an account has used before have tries of their own, and wrong passwords alone never lead to longer pauses | yes |
| Keeping people out by sending more passwords than the server can check | Known browsers go first. The line for the others is short and says so, larger IPv6 networks have a limit as well, and secrets of applications can use a quarter of the machine at most | yes (also with the real program) |
| Hanging up before the answer, so that a try isn't counted, or stays reserved and keeps the owner out | What has begun is finished, whoever is still there | yes (also with the real program) |
| A page elsewhere that has its visitors use up the limits of their office, or use a decoy in their name | Browsers say when another site is behind a request. Such requests are refused before they are counted, except coming to the sign-in page, and hidden frames with `prompt=none` and scripts that use `/token`, which have a limit of their own | yes (also in a real browser) |
| Intruder elsewhere who collects secrets and tries them, unnoticed | Decoy secrets and accounts raise an alarm when they are used, say where they were left, and look like the real thing to everybody without the key, in answers, in the store and in the audit log. The pause after a decoy account begins some random minutes later | yes |
| Nobody looking while it happens | `security_contacts` get mail within seconds about attacks, decoys, reused tokens, changes to the store and alarms of the key keeper; the same is in the system's log | yes (also with the real program) |
| Staying after a break-in, with a second administrator or a key for an application that is already there | The key keeper reports both to the `security_contacts`, whichever account has done it. It writes the record itself, so a server that somebody has taken over can neither leave it out nor make one up | yes |
| What an intruder in the server has left behind with other people's sign-ins: accounts, roles, passkeys, applications, secrets | `iams take-back` lists what was signed since a moment, and undoes it, for all instances. It goes by what the key keeper has written down, not by what the server says, and that stays so if somebody puts an older version back into the store | yes (also with the real program) |
| Setting off harmless alarms by the hundred, to hide a real one | Every kind has room and time of its own, and so has every place of a decoy, in the key keeper as well as in the mail. The same thing again is one line with a count, the worst comes first, and neither messages to security contacts nor codes wait behind others | yes (also with the real program) |
| Sessions of an intruder after a break-in that concerned many | `sign_ins_since` ends all sign-ins, tokens and alert links from before; the key keeper enforces it as well | yes |
| Stolen cookie of the sign-in for all applications | If the browser has a key (Device Bound Session Credentials), the cookie needs a fresh signature with it every 10 minutes, for a challenge that counts once at each instance. If not, it only works in the network where it was made. Either way it ends with the account's other sessions, after `session_max_secs` and after an hour without use, and it never opens IAMS itself, nor applications with `own_sign_in` | yes (also in a real browser) |
| Somebody else's key on a session, or the key of an earlier session on a later one | A key is added once, in the network of the sign-in, for a challenge of that session, and the proof of presence is for this key only | yes |
| A page or a program that uses the sign-in for all applications to get a code | Codes only go to registered addresses. Programs on the computer, which anybody can start, get one after somebody has pressed "Continue as"; that button isn't selected, so holding down the Enter key does nothing. Pages of other sites can't press it, and in their frames no cookie comes along | yes (also in a real browser) |
| Signing people out from another page, or keeping them from it | Without an ID token of that very session, IAMS asks. What has ended is in the signed account: neither an older version nor another instance brings it back, and an account that has ended too many ends all of them | yes |
| Stolen session of an application, which goes on after the account was disabled or got a new password | Applications with a `backchannel_logout_uri` are told within seconds, and again if they don't answer. If one can't be reached, the security contacts hear of it | yes (also with the real program) |
| An administrator, or whoever registers an application, who has IAMS send requests to something inside: the machine itself, the keys that a cloud hands out | The address has to be on the server of the application, and the key keeper signs no other. IAMS looks at the IP address when it connects, follows no redirects, and reads out nothing of the answer | yes |
| A message about a sign-out, used as a token | It has a type of its own, no `nonce`, one application that it is for, and two minutes. IAMS takes it for nothing | yes |
| Talking people into reading out a code | The page and the message say that nobody will ever ask for it. Passkeys have nothing to read out | the words are |
| Parallel guessing (racing the lockout) | Attempts are **reserved atomically before** any credential is checked; failures and in-flight checks share one budget (`failed + in_flight <= max`), so a burst of N parallel requests gets at most `max` verdicts | yes (concurrency + property tests) |
| User enumeration | Identical messages for unknown/wrong/locked/disabled; a name that nobody has costs as much work as any other: one Argon2 verification, the same number of writes to the store, as many signatures to check. On top of that, a **minimum response time** for every sign-in submission, but whoever keeps the server busy enough gets past it | yes (timing test with a slow store and without the minimum, and the writes are counted) |
| TOTP brute force | Failures count toward lockout; counters reset only after all factors succeed; ±1 step window | yes |
| Sign-in flow races | Version-checked flow updates (no rewinding a stage or resurrecting a finished flow); a flow is completed only by the request that atomically takes it, so one request mints one code | yes |
| TOTP replay | Last used time step stored; equal or older steps refused | yes |
| JWT forgery / alg confusion | Key decides algorithm; `alg:none` and mismatched `alg` refused; embedded-key headers refused; strict Ed25519 verification | yes |
| Token type confusion | `typ` enforced (`at+jwt` vs `JWT`); `aud` and `iss` checked | yes |
| Cross-tenant access | Tenant ID in every record; RBAC denies cross-tenant; roles from other tenants ignored | yes |
| Privilege escalation by admins | Escalation guard on role creation and assignment | yes |
| Stolen admin token used elsewhere in IAMS | One token opens one admin area; a request for two `iams:` scopes is refused, and refreshing can't switch | yes |
| Stolen administrator password | The admin API refuses sign-ins without a second factor, and with `admin_require_passkey` everything that could be typed into a fake page | yes |
| Stolen administrator token used from somewhere else | Tied to the network it was issued to, when it is used and when it is renewed; the owner is e-mailed, the attempt recorded, a refresh token ends | yes |
| Talking somebody into copying the address with the code for a program on their own computer (`localhost`) | It is noticed that the code comes from another network than the browser is in. The owner is told and can end it with one click, or it doesn't work at all (`localhost_codes`). For the admin API, it never does. There is no device flow, which is used for the same trick | yes |
| Copied token of an application with a key (DPoP, RFC 9449) | Useless without a proof signed with that key for this method, address, minute and token; each proof counts once; the refresh token takes the same key | yes (also with a client library that is not ours) |
| Administrator walks away | A refresh token for the admin API ends after 15 minutes without use and after the longest admin session | yes |
| Secrets of IAMS lying around in files and logs | They have a prefix and a checksum, so that scanners find them without false alarms; `iams find-secrets` looks for them and for well-known API keys | yes |
| The secret of an application, found in a repository, a backup or a log, or read on its way | An application can have a key of its own instead. IAMS only has the public part; what is signed with it is for IAMS alone, good for minutes, and counts once. The key keeper checks that, and only an administrator with a recent sign-in can give the application another key, never a secret again | yes (also with a client library that is not ours) |
| The secret or key of an application, used by whoever has stolen it | With `networks`, it is good in the application's own networks only. Whoever has the right one elsewhere gets the answer for a wrong one, and the `security_contacts` hear of it at once. The list is signed by the key keeper, so that writing to the store changes nothing, and every change to it is reported | yes (also with the real program) |
| Stolen long-lived admin session | Changes need a sign-in within `step_up_max_age_secs`, reading within `admin_session_max_age_secs`; refreshing doesn't extend either | yes |
| Hijacked administrator doing damage quickly or quietly | Hourly change budget per administrator, across areas and tokens; the administrator is e-mailed about risky actions; an address change is announced to the old address | yes |
| Hijacked administrator who creates an account to come back with | The administrator is e-mailed about the first one at once, and about more of them together every ten minutes, with their names | yes |
| A cloned voice or a made-up story talks an administrator into resetting a second factor or changing an address | With `admin_require_approval`, a second one has to approve it, and the owner hears of it first and can stop it | yes (also with the real program) |
| One hijacked administrator letting others in: roles, revived accounts, redirected mail | The same. The key keeper refuses, whatever the server says | yes (every such change, with requests of others, made-up, changed and outdated ones) |
| Rights of an administrator that nobody needs any more, waiting for a thief | A role can be given for some hours, and `admin_role_max_hours` makes that the rule. The key keeper goes by its own clock | yes |
| An administrator until tonight, or whoever has their sign-in, who wants to stay | They can't give a role for longer than they have it, nor get into the account of an administrator who stays for longer. What they have asked for ends with their role | yes (against the key keeper as well) |
| Rogue application collecting IAMS tokens | Applications with `iams:` scopes can only be added in the configuration file; replacing the secret of one takes a permission of its own | yes |
| Reaching the admin API from the internet | Optional separate listener; on the public one the admin paths don't exist | yes |
| Accounts of people who have left, or that were never used | Switched off after 45 days without use, by the key keeper's own reckoning: passwords, passkeys, sign-ins that are half done and refresh tokens all stop. Enabling one again takes an administrator, or two | yes |
| Accounts of people who have left, until somebody thinks of them | The system that knows it says so through SCIM, and the account is off at once, with every token. A request that says so does at least that, in every form that Entra ID is known to use | yes (also with the real program) |
| Stolen SCIM token: switching everybody off | `most_disabled_per_hour`, counted for all instances together; accounts for emergencies are out of reach; the security contacts are told | yes |
| Stolen SCIM token: a way in | No roles, passwords or other ways to sign in; only its own accounts; new ones only at `email_domains`; addresses in use stay; administrators aren't switched on. Each rule is the key keeper's | yes (every kind of change) |
| SCIM token that was copied or forgotten | It ends within a year, can be limited to networks, and trying it elsewhere is reported. IAMS keeps only its fingerprint, and scanners recognise it | yes |
| Misuse of an account for emergencies | Every sign-in is recorded by the key keeper and mailed to the security contacts at once | yes |
| Lateral action against superiors | Disabling/enabling (and other actions *on* an account) require the caller to hold every permission the target holds | yes |
| Stolen or refreshed token used to take over MFA | Enrolling, confirming, disabling TOTP, regenerating recovery codes and every change through the admin API require a sign-in within `step_up_max_age_secs`; refreshed tokens keep the original `auth_time` | yes |
| Guessing secrets with a stolen token | Current-password and TOTP proofs in the account API use the same reserve-then-verify lockout | yes |
| Confused deputy (app token used on admin API) | Admin API requires the scope of the area as well as permissions | yes |
| Stale permissions in tokens | Permissions are not in tokens; RBAC evaluated live on every call; disabled users rejected immediately | yes |
| Lost updates (e.g. re-enabling a disabled user) | Optimistic concurrency on users; atomic counter operations | yes |
| Partial writes | Snapshot writes are all-or-nothing: a change is applied to a copy, fsynced (file and directory) and only then made visible | yes |
| XSS on sign-in pages | Two constant scripts (passkeys, encrypting passwords), allowed by hash; all output HTML-escaped; CSP `default-src 'none'` with a hashed stylesheet | yes |
| Clickjacking | `frame-ancestors 'none'` + `X-Frame-Options: DENY`; pages of other sites can't load the sign-in page into a frame at all | yes |
| Secrets at rest | Argon2id, SHA-256 fingerprints, XChaCha20-Poly1305 sealing bound to owner; files 0600, dir 0700 | yes |
| Passwords, codes and keys left in memory | Freed memory is always wiped (by the allocator, so parser and network buffers too); a connection ends after a submission, which frees what it had buffered | yes (the memory of the running program is searched for them) |
| Reading secrets in the log of the program, or in one that was sent to somebody who should look for a problem | Passwords, codes, tokens and cookies are never logged, neither by IAMS nor by the libraries it uses, also not at the most detailed level (`RUST_LOG=trace`) | yes (the log of a whole day at work is searched for everything that was sent) |
| Watching the numbers for the monitoring system to see whether an attack has been noticed | They are off by default, have an address of their own, and need a token if other machines can reach it. They have no names or addresses | yes |
| Taking over the machine and removing the last records of the audit log, or all of it | IAMS has told the database, the security contacts and the system's log where it ended, and says so at the next start, or within five seconds if it is running | yes (with the real programs) |
| Taking over the machine with all its keys, and writing another audit log | With a [collector](ARCHITECTURE.md#the-audit-log-on-another-machine): it has the records within about a second, only ever adds, and keeps what contradicts them next to them. Both sides send mail | yes (with the real programs, and an attacker who has every key) |
| The same, while the collector can't be reached | Each record has a second MAC, with a key that no longer exists. Changing, removing or replacing what is waiting shows when it is read | yes |
| Using the keys of a machine to write a record today that is supposed to be older | The collector notes when each record comes, by its own clock, and `iams collector read` says which came later than they could have | yes |
| Leaving out what a check needs, so that nobody can check | `iams collector read` has a line for everything that it can't check, and ends with an error | yes (each part left out, one after the other) |
| Setting off an alarm in the server, and being faster than whoever hears of it | The alarm is on its way to the collector before the server gets an answer, and the collector sends mail as well, even if that instance has sent too much already. Nobody waits for longer than 0.3 seconds, so alarms can't be used to stop the keeper | yes |
| Copying the whole machine with all its keys, and running both | As soon as both have recorded something, one contradicts the other: `forked` at the collector, and `system.audit_log_differs` at the one that comes later | yes (with every key) |
| Going on as an instance with its backup | The key for the collector isn't in a backup. Somebody has to enter the new one first, and what was there before stays | yes (with the real programs) |
| Cutting IAMS off from its collector, or stopping it without a word | Both sides send mail after a minute. If the settings say so, nobody gets new powers until then | yes (also with the real programs) |
| Taking over the collector to remove or change something, or having it lie to an instance | Its state is signed, and has to go on from every state before. The instances check that each time, and so does `iams collector witness` from a third machine. The process itself can only add | yes (a collector that rewrites, forgets, invents, or answers with something old) |
| Reading the audit log on the collector, or in its backup | It is encrypted for a key that is on neither machine | yes |
| Filling the disk of the collector from an instance that was taken over | So many MiB a day (`most_mib_per_day`), and so many contradictions, then nothing more, and mail. Others aren't affected | yes |
| Strangers who send something to the collector, or keep it busy | They need the key of an instance. Connections have limits, and those that keep it waiting go first | yes |
| Memory reaching the disk or other programs | On Linux: no crash dumps, no access for other processes of the same user, and no swapping where locking memory is allowed (otherwise a warning) | yes, except swapping |
| Passwords seen by a proxy that ends TLS, in its log or in leaked memory, or by the server | The browser encrypts them for the key keeper, at sign-in and where they are changed (HPKE, RFC 9180), filled up so that the length says nothing. Browsers without JavaScript send them as they are, which the audit log shows | yes (real browsers through a proxy that records everything; the server's memory while it works on a sign-in or a change) |
| Recorded sign-in sent again | What the browser encrypts is tied to the challenge of one page, which counts once and is bound to one browser | yes |
| Secrets in logs | Passwords, codes, tokens and client secrets in requests have a type that prints as `(secret)` | yes |
| Passwords in the audit log, because somebody typed theirs as the user name | A name that doesn't exist is recorded as its first two letters and a fingerprint under a key | yes |
| Audit tampering | HMAC hash chain; startup and CLI verification; server refuses to start on a broken chain | yes |
| A full disk or a power failure in the middle of a record | The line that was cut off stays where it is, and the next record goes on after it. The start and `iams audit verify` say how many there are. Whatever can't be recorded doesn't happen | yes (also with the real program) |
| Finding a request that IAMS can't cope with, and sending it again and again | A mistake in the program costs the answer to that request, in the server, the porter and the key keeper. If something may be half changed, the process ends and is started again within a second or two. The security contacts hear of both | yes (also with mistakes planted in the real program) |
| Getting a process of IAMS to stand still | The others notice within half a minute and end it, and each ends itself if its own work stands still. The service manager starts all of them again, however often it takes | yes (also with the real program) |
| Going on with an old copy of the database, where nobody was disabled and no code was used | Of several database servers, IAMS uses only the one that was put in charge last, and never one from before | yes (also with two real servers) |
| Request flooding (body) | 64 KiB body limit; 30 s request timeout | yes |
| Opening the sign-in page a million times, to fill the memory or to push out people who are signing in | Nothing is stored until somebody has entered something: the page carries all of it, encrypted. Of those who have, there are 50,000 unfinished sign-ins at most. If there are more, the oldest go of the step that most of them are at, so a flood pushes out itself. The page that everybody gets during an attack is a step of its own, for right and wrong passwords alike | yes, in both stores |
| Sending so many requests of one kind that the database has no time for the others | Each kind has a queue of its own, and they take turns: opening pages, signing in, applications, and everything about accounts. What can't be answered within three seconds is refused at its first question, and what has begun gets done | yes (also with the real program and a database that is far away) |
| Asking for `/readyz` again and again, to keep the database busy | It is asked once a second at most, and everybody gets the same answer | yes |
| Filling the disk, so that nothing is on record | Nothing happens then. `/readyz` says so to load balancers, IAMS tries again by itself, and the log says afterwards how long it was and how much was refused | yes |
| Opening connections until nobody else gets one, or sending requests that never end | A request has a minute from its first byte to the answer. There is a limit on connections, below that of the system, and a quarter of it for one address (a /64 with IPv6). When it is reached, those go that have waited longest, and the new one gets in. Only one in 16 can send a request of more than 16 KiB, so that requests that never end don't fill the memory either | yes (also with the real program) |
| Ending IAMS again and again, for fresh tries or to use something twice | Wrong passwords, codes of authenticator apps and recovery codes that were used are on record. Pages, sign-ins that are half done, codes for applications and proofs (DPoP) from before the start don't count any more | yes (also with the real program) |
| A command that root starts and that works on files the service's user has prepared, such as links | It goes on as the user whom the folder, or a link on the way there, belongs to | yes |
| A setting that gives everybody's address away to anybody, or quietly switches a defence off | A network in `trusted_proxies` that covers everybody is an error. `iams check-config` lists the others | yes |
| Online guessing / credential stuffing at volume | Per-client token-bucket rate limit on sign-in, token, revoke and introspection endpoints (IPv6 keyed per /64) | yes |
| Spoofed client address | `X-Forwarded-For` honoured only from configured trusted proxies, read right-to-left; client-written entries cannot influence the result, also when they aren't text | yes |
| Stolen access token after revocation | Per-user `tokens_valid_after`; enforced by IAMS APIs and introspection | yes |
| Token probing by other tenants | Introspection requires a confidential client and only describes same-tenant tokens; refresh tokens only to their own client | yes |
| Vulnerable dependencies | `cargo audit` in CI | CI |

## If the server itself is taken over

Suppose somebody finds a hole that lets them run code inside the process that
faces the internet. This section says what they get, with `isolation` on and on
a kernel that has everything it needs (Linux 6.7 or later with Landlock, or 6.12 if the
database is reached through a socket file). IAMS is three processes there: the server, the key
keeper and the porter (see [Architecture](ARCHITECTURE.md#processes)).

| They try to | What happens | Tested |
| --- | --- | --- |
| Start a shell or another program | The process is ended | yes |
| Run code of their own from memory or from a file they wrote | Memory can't become executable, and the server can write no files | yes |
| Copy the signing keys or the master key | They were never in this process, and their files can't be opened | yes (including a search of the memory of the running server) |
| Plant a signing key of their own | The folder can't be written, and the keeper seals nothing for it | yes |
| Sign in as somebody else | The keeper makes tokens itself, and only for a sign-in whose factors it has checked itself. There is no question that makes it issue one for an account of the intruder's choice | yes (tokens, codes, refresh tokens and proofs of others, made-up ones, swapped ones) |
| Use a sign-in several times, for another application or another area of the admin API, or in another browser | One sign-in is for one request, and a code counts once, for the keeper too. What it hands out for a password, a passkey or a code is only good together with the browser, the token or the alert link that it was made for | yes |
| Skip or remove a second factor, also with a password that leaked | The keeper asks for it, checks it, and lets each code count once. An alert link removes only what was added within a day before the alert | yes |
| Try passwords or codes against the keeper | 10 wrong ones per account in 15 minutes, for all of its passwords and codes together. 10 more take something of the owner that the server has to have seen: the cookie of a browser that the account knows, their access token, or the link from an alert. After that, every answer is "wrong", and soon there is an alarm. Ending the server, and with it the keeper, doesn't change that | yes (also with the real program) |
| Use a refresh token that they have caught several times | It counts once for the keeper, too, and then there is an alarm | yes |
| Have the keeper sign the hash of a new password that is easy to try, or takes forever to check | It takes only hashes that were made with the configured settings | yes |
| Make themselves an administrator, or plant an account, a role, a passkey or an application | The keeper signs a change only for somebody who may make it: the owner, right after signing in, or an administrator with a fresh token for that area, a second factor and every permission involved | yes (every kind of change with every kind of proof) |
| Have an administrator create a role, an account or an application that takes the place of another one, or that looks old | The keeper chooses the ID and the time of everything new, and begins a new signature | yes |
| Keep an account, a role or a passkey that was taken away, by not saving the change or by showing the version from before | What the keeper has taken away stays away, whatever the server says about saving. Further changes are made to the newest version. An honest server that couldn't save it does so within seconds | yes |
| Take the password hashes and crack them | They are encrypted, and the key is with the keeper | yes |
| Read along when people type their passwords | They are encrypted for the keeper, and what was sent can't be used again. The server learns 20 bits of the SHA-1 hash of a right one, to look it up in the list of leaked passwords, and whether it is on the list that it hands over. That one can't be made up to spell out the hash: it has to look like a real one, and gets one answer for each sign-in. Someone who comes back for many sign-ins could still find out which one of the passwords in a dictionary of theirs it is. To get any other, the intruder has to change the page (see below) | yes |
| Choose a new password for somebody who signs in | The keeper takes only one that its owner has typed, together with the old one, and makes the hash itself | yes |
| Copy authenticator-app seeds | The keeper checks codes, by its own clock, but gives out no seeds | yes |
| Speak for the system that says who works there | The keeper wants the token itself, and applies the same limits. Requests that pass through show it to them, though: see below | yes (against the key keeper) |
| Add a passkey to somebody's account and make it look years old, so that the link from the alert neither shows it nor removes it | The keeper says when it was added, and signs that | yes |
| Make alert-mail links that still work years later | The keeper seals none with a date to come, so they end a week after the break-in | yes |
| Erase, rewrite or invent entries in the audit log | The keeper only adds to it, with its own time. It records sign-ins, tokens and changes itself, and nobody else can write such entries | yes |
| Leave without a trace | The end of the server is recorded, and as a failure unless it was orderly | yes |
| Shut the system's log, so that the keeper fails when it wants to say something | The keeper records first and logs afterwards, and a log that fails ends nothing | yes (also with the real program) |
| Write lines into the system's log that look like the keeper's, or so many that its own get lost | The server doesn't have that log. What it says goes through the keeper, with `[server]` in front of each line, 1000 lines in 10 seconds at most, and without control characters | yes |
| Hide one alarm behind another | Each kind is recorded, once a minute at most | yes |
| Attack other processes, or the kernel through rarely used parts of it | No signals, no debugging; most system calls and all unusual kinds of sockets are gone | yes |
| Fetch tools, have the program call home, look around in the network behind it, or go on to other services of this machine: databases, Docker, the service manager | The server can't connect to anything, over any protocol, nor open a port. It can only answer over connections that others have made to it. That goes for old kernels as well | yes (also with the real program) |
| Read files: settings, certificates, those of other programs | The server can't open any | yes |
| Copy the passwords of the database or the mail account | They were never in this process. It starts anew without them before the first request arrives | yes (including its environment and a search of its memory) |
| Copy all accounts at once | The porter reads out a list only for an administrator who is at work and may see it. One account at a time can still be looked up by its name | yes |
| Leave another administrator, an application or an account behind with the sign-in of an administrator who is at work, after they have set off an alarm | The keeper signs no such change for some hours, at any instance, and a restart doesn't end that. Only the configuration file does | yes (several instances with the database, a restart with the real program) |
| Delete accounts, or have everything thrown away that is valid | The porter has no way to delete accounts, and goes by its own clock | yes |
| Save something that isn't genuine, so that it is in the way | The porter saves only what the keeper has signed | yes |
| Send mail in the name of IAMS to anybody, or with a text or link of their own, for phishing | Only to the address of an account, in IAMS's own words, with links to IAMS | yes |
| Read a code that IAMS sends by e-mail, without having the mailbox | The keeper encrypts it for the porter. The server hears of it when somebody types it, and where the settings ask for one, the keeper itself insists on it | yes |
| Keep the security contacts from hearing about it | The porter gets what they should know from the keeper, and sends it even if the server has ended | yes (also with the real program) |
| Use a sign-in for all applications as somebody else, for IAMS itself, after it has ended, or without the key or the network | The keeper makes and opens these cookies and decides each time, from the signed account. The server can end a session that it has the cookie of, and change nothing else along with that | yes |
| Have a SAML statement signed about somebody else, with a role that they don't have, or for another application or address | The keeper writes it itself, from the signed records, after the same checks as for a token. It takes the code of a finished sign-in and the cookie of the browser that has begun it | yes |
| Keep applications from hearing that somebody was signed out, or tell them so about somebody who wasn't | The porter tells them when it saves the account, even if the server has ended. The keeper signs a message only for the porter, and only about somebody who was signed out in the last 10 minutes | yes (also with the real program) |
| Get around a policy about the time, a role, the kind of sign-in or the browser, or change one | The keeper has them from the configuration file and decides, by its own clock and what it has signed. About the address and the certificate of a computer it has to believe the server | yes (also with the real program) |
| Use the sign-in of an administrator with a key of their own | With `device = "confirmed"`, the keeper wants an answer that takes the link from an e-mail and the key itself. It records a key that was swapped | yes (also in a browser) |
| Use up the memory with a flood of sign-ins | Only as many passwords are checked at once as there are cores and as fit in a quarter of the memory | yes |
| Take over the database server | Refused or warned about if the role is a superuser. With `iams prepare-database`, the role can't delete accounts or change tables | yes |

An alarm is an entry `system.keeper_alarm` in the audit log. Nothing in IAMS
causes one, so treat it as a break-in. Nobody can set one off from outside either,
by pressing a button twice, doing two things at the same time or sending an old
copy of their own cookie: tested, with two rare exceptions (see
[Known gaps](#known-gaps)). The same kind is recorded once a minute at
most, so one entry can stand for many attempts.

For 4 hours after an alarm (`alarm_hold_secs`), the keeper signs nothing that would let somebody in, for
no administrator and at no instance, however many sign-ins of administrators the
intruder has caught. The kinds of alarm that can have another reason are left out (see below).
If nobody says that they have looked into it, the `security_contacts` hear of it again every day for a week.
With `stop_after_alarm`, the instance ends instead: the keeper hangs up on the server and kills it,
and doesn't answer the next one either until somebody has looked into it.

**What they do get**, for as long as they are inside:

- **The people who sign in during that time.** The intruder is between them and
  the keeper: they can use that sign-in or a refresh token that passes through, and
  can add passkeys to that account while they are at it, which work a day later unless
  that person used a passkey or a browser the account has long known. Reading along doesn't show
  them the password. Sending people a page of their own does, one that doesn't
  encrypt it or also sends it to them. The audit log shows the first
  (`auth.password` with `"sent": "readable"`), not the second. The same goes for
  passwords that are being changed. If one of them is an administrator, that includes what this
  administrator may do in the area they signed in for. Accounts that nobody uses
  meanwhile are out of reach. Passkeys keep the password out of it, because
  there is none.
  An administrator whose application has a key (DPoP) is better off: their
  requests are signed, so the intruder can't turn one into a change to another
  account, another kind of record, or a second one a minute later. In the console, and in applications
  that sign what they have shown, they can't change what is in the request, either, nor have
  somebody approve something that they describe as something else. What they can still do is to use the
  sign-in of an administrator, when its code comes by, for a key of their own: then the
  requests are theirs, for as long as that sign-in is good and in that area. A policy with
  `device = "confirmed"` stops that: the owner of the account has to confirm the key by a link in an
  e-mail, which the intruder can't read and which only works for the key in the owner's browser.
  With `admin_require_approval`, the sign-in of one administrator isn't enough to open
  a door. That of two is, if both sign in for the same area meanwhile.
- **What they can ask for by name.** They can look up accounts whose names they know, with
  addresses, roles and sessions, and all of them while an administrator is looking. They can
  put back an older version of a record. The
  keeper doesn't go along with those that have since been disabled or changed, but
  other instances and the next start may (see [Known gaps](#known-gaps)).
- **The token of a system that says who works there**, when it asks for something meanwhile. With it, they
  can do what that system can, within its limits. The keeper counts for itself, and lets no more than twice
  `most_disabled_per_hour` be switched off. Where the token is only good in some networks, the keeper goes by
  the address that the server gives it, so that is no help here. Replace the token after a break-in.
- **They can turn people away** and sign out whom they like. They can have IAMS's own
  messages sent to the people they are about, and keep such messages from being sent. They can
  also keep attacks from outside to themselves that only the server sees. What
  the key keeper finds, it writes to the system's log itself, in lines without `[server]`, and
  the security contacts get it from the porter.
- **They can add failures and notes to the audit log**, though not remove
  anything, and they can pretend that a stop was orderly.
- **They can carry off what they find**, but only as an answer to a request of theirs, through
  the front door. The log of a proxy in front of IAMS shows such requests.

After a break-in, update or replace the program. The audit log says which accounts were in use
(`auth.login`, `oauth.token`) and what changed (`record.signed`). `iams take-back` goes through it,
undoes what lets somebody in, and says who needs a new password. New signing keys aren't
needed because of this alone.

**If it is the porter instead**, for example through a hole in the code that reads the answers of a
mail server, they have the store and its password, the mail account, and connections to the ports in
use, over UDP to anywhere. The systemd unit has a setting for an address list (`IPAddressAllow`).
They can read what the user of IAMS can in `/etc` and `/usr`. They can read the codes in e-mails,
which are of no use without the password, delete or put back records, and keep mail and messages to
applications to themselves. They can't sign in as anybody, read passwords, sign anything or change
the audit log. Change the passwords of the database and the mail account after that.

**If it is the console**, they can send administrators a page of their own, which then does what they
like with the sign-ins of those who open it. Getting there takes a hole in the part that reads
requests, because this process reads nothing else. It has no secrets, no accounts and no connections, and the
other processes don't listen to it. The browser goes by the headers that come with the page, so they don't help
here. Restart IAMS, which starts it afresh.

What the three processes still share: the machine and its kernel, the user ID and the program file.
A hole in the kernel gets around all of this. Therefore the server can [have a machine of its
own](#if-a-whole-machine-is-taken-over). The wall between them is Landlock and seccomp. Without
Landlock, each gets a file system of its own in which the key files don't exist, and the porter can
connect to every TCP port. Even where the system allows neither, which is common inside containers
on older kernels, the server can't open files, because seccomp leaves it no way to. The porter could
then open the key files, as its user may. IAMS warns about that when it starts, and `iams
check-isolation` shows it. The admin API runs in the same process as sign-in. Its separate address
(`admin_bind`) keeps outsiders away from it, but not an intruder in the server, who can use the
tokens of administrators at work.

With `isolation = "off"`, and outside Linux, the same checks are made, but in
the same process as everything else: they still hold against somebody who can
only change the store, not against somebody inside the program.

## If a whole machine is taken over

Which one it is makes all the difference:

| Machine | What somebody with root there has | Tested |
| --- | --- | --- |
| Front machine (`iams front`) | What an intruder in the server has, see above, and the key for the connection to the back machine. No master key, no key for anything that is signed or sealed, no password for database or mail, no hash of anybody's password, no path on the other machine, in memory or in files | yes (memory and files searched, with the real programs) |
| Back machine, or the only one | **Everything**, and because all instances have the same master key, that of every other instance as well. Afterwards, only [a new master key](RECOVERY.md#a-new-master-key-if-somebody-was-root) keeps them out. Not: the key for tokens if an HSM has it, what the collector already has, and what only the recovery key opens | - |
| Collector | Hashes and sizes of records, and when they came. It can't read them, and can't change them unnoticed | yes |
| Database | What is encrypted and signed. Old versions can be put back, which is [noticed](#known-gaps) in most cases | yes |

What the back machine does about a front machine that may have been taken over:

| Attempt | What stops it | Tested |
| --- | --- | --- |
| Doing what only a start may do: signing records without a reason, creating accounts | The back machine does the start itself, and lets the front in when that is over | yes |
| Sending the key keeper away, so that everything it has counted is forgotten | It doesn't go on the word of a front (`system.keeper_alarm`), and neither do questions that make no sense end it, as they do on one machine | yes |
| Writing into the audit log that it started, stopped, connected or went | Only the back machine writes that | yes |
| Being two machines at once, or opening more lines for more guesses | One session for each key, and each line once. A second machine with the same key is on record, and the security contacts hear of it | yes |
| Asking in the name of another front, or using its session | The back machine says with each question whose it is, and a session is only for the key that it began with | yes |
| Keeping the other fronts from working | Each has its own lines, passwords are checked in the order in which they come, and a question that makes no sense ends only the connection of whoever sent it. It can still [slow them down](#known-gaps) | yes |
| Having more guesses by asking several fronts | What the key keeper counts, it counts for all. The limits for requests reach the others within a second or two | yes |
| Ending the porter with something that it can't read | The process at the end of the connection reads the frame of every question before it passes it on | yes |
| Going on from another machine with the key of the front | Works until the key is replaced in `[back]`, but not at the same time as the real one | yes (the second half) |
| Strangers who reach the port | TLS 1.3 with one key at each end (RFC 7250), and no other name or authority counts. At most one record a minute, with the number of attempts, so that they can't fill the audit log | yes |
| Pretending to be the back machine | The front has its public key | yes |

**Noticing it.** On a machine whose kernel somebody else has, nothing that a program finds out can be believed, so IAMS
doesn't claim to notice that there. What it can do is leave traces elsewhere before that: the
[collector](ARCHITECTURE.md#the-audit-log-on-another-machine) has each alarm before whoever caused it gets an answer, hears
within a minute if an instance falls silent, and has contradictions side by side.

## How this is tested

- **Attack tests** (`tests/adversarial.rs` in `iams-oidc` and `iams-server`):
  every row above marked *yes* that came from a review finding was first
  reproduced as a failing test, then fixed. Concurrency tests use a deliberately
  slow hasher so every parallel request reads state before any finishes.
- **Property tests** (`tests/properties.rs` in each crate, proptest): JWT
  mutation resistance, forged headers, sealing tamper-resistance, permission
  prefix containment and transitivity, RBAC decision table, the lockout
  invariant under arbitrary interleavings, canonical redirect URIs, TOTP
  window and replay, recovery single-use, bit-flips and garbage in every part
  of a passkey response, breached-list search against a set, audit-chain edit/drop/swap detection,
  Basic-auth round trips.
- **Fuzzing** ([`fuzz/`](../fuzz/README.md), libFuzzer): sequences of whole requests
  against a server with accounts in it, tokens and proofs that are properly signed or
  not, everything a browser sends for a passkey, and the fields people fill in. It looks for more
  than crashes: whoever knows no password must get no token and no code, no answer may
  break out of its page or lead elsewhere, and no key may be accepted for which every
  signature is right. A crash alone would matter as well, because it ends the
  process, and with it the service until it has started again.
- **Mutation checks**: key checks (PKCE, flow cookie, escalation guard, code
  single use, tenant isolation, every passkey rule, the alert link, every wall
  between admin areas) are deliberately broken to confirm the suite fails.
- **Passwords on their way** (`tests/typed.rs` in `iams-oidc`): new and old ones, copies, old pages,
  changed messages and keys of other days, and what somebody with a direct line to
  the authority could learn.
- **After a restart** (`tests/intruder.rs` in `iams-oidc`): the authority starts again with
  its log and its file, and everything from before is tried once more. Wrong passwords get the
  same answers as without a restart.
- **Attacks on many** (`tests/attacks.rs` in `iams-oidc` and `iams-server`): passwords
  sprayed over accounts and addresses, quickly and slowly, stolen passwords, guessed codes,
  decoys, more passwords than can be checked, clients that hang up, what the pages give away,
  and that everybody else can go on meanwhile.
- **Pages of other sites** (`tests/other_sites.rs` in `iams-server`): what they can have a
  browser send, and that applications go on working.
- **Stolen refresh tokens** (`tests/renewals.rs` in `iams-oidc`): two requests at the same
  moment, a thief who never pauses, and one who renews hundreds of times.
- **Codes by e-mail** (`tests/codes.rs` in `iams-oidc`): who gets one, who needs none, and
  what the page says if there is none, or doesn't say during an attack.
- **An intruder in the server** (`tests/intruder.rs` in `iams-oidc`): has the
  store, every record and a direct line to the keeper's authority, and tries to
  get tokens, rights and changes from it that they shouldn't.
- **Somebody with the database** (`tests/store.rs` in `iams-oidc`): puts genuine records in
  the place of others.
- **Changes that go wrong** (`tests/saving.rs` in `iams-oidc`): the database is out of reach
  or restored from a backup, or two people change an account at once, and nobody is
  locked out or let in by that.
- **The real program under attack** (`tests/isolation.rs` in `iams-server`): the
  three processes do everything they are for, with files and with PostgreSQL,
  while `iams check-isolation` tries what an intruder would. The same attempts
  are made without isolation, where all of them have to succeed.
- **Everything at once** (`tests/isolation/together.rs` in `iams-server`): two instances with two machines in front
  of each, operators, a collector, and all protections switched on. People work there, somebody is dismissed, somebody
  attacks, an intruder gets in, and a new master key puts an end to that.
- **Backups** (`tests/backup.rs` in `iams-server`): restored with files and with PostgreSQL, altered in every
  part, cut short, false ones, with logs that fit and logs that don't, and interrupted at every step. Accounts
  are deleted, and older copies of the store put back.
- **Older systems**: the same static program on kernels 4.15, 4.18, 5.4 and 5.15
  in virtual machines, on processors (emulated) without instructions for AES,
  and as a service on RHEL-compatible systems 8 and 9.
  `deploy/test-containers.sh` repeats the last part. Not tried: SELinux rules of
  one's own, and hardware that is really old.
- **Real browser runs** on emulated phones, a tablet and a desktop: passkeys,
  encrypted passwords (also with the back button, impatient clicks and without
  JavaScript), the alert e-mail, and taking an account back.

## Known gaps

Tracked in the roadmap:

- **Local-only JWT validation.** Resource servers that verify access tokens
  themselves (without `/introspect`) accept a revoked token until `exp`
  (10 minutes by default). They also accept one that somebody has signed with a copy of the key for
  tokens, because only IAMS knows the marks. Use introspection where that matters, or keep that key
  in an HSM, which nobody can copy.
- **Applications with sessions of their own have to listen.** Without a
  `backchannel_logout_uri`, or if they ignore what comes, a session there goes on after a
  sign-out here. They aren't told when `sign_ins_since` signs everybody out, nor when only a
  refresh token has ended, for example because it was used twice.
- **Applications that only know SAML never hear of a sign-out.** Their sessions go on until the time that the
  statement names, and longer if they don't go by it. Their statements pass through the browser and through the
  server process, so whoever has taken over the server can use one before its owner does, unless the application
  compares it with its own cookie for that browser. A statement isn't encrypted, and an application that
  doesn't check whom it is for can't be helped from here.
- **A copied code for a program on the owner's own computer** still works for somebody in the same
  network, behind the same VPN for example. With `localhost_codes = "notice"`, which is the default,
  it works everywhere, until the owner reads the e-mail: people do use such programs on other
  machines, and nobody can tell the two apart.
- **Behind a proxy for outgoing connections**, IAMS can't see which address a name leads to. The
  proxy has to keep it away from what is inside.
- **Strangers can still keep an owner from using a new browser** for `lockout_secs`, by
  typing wrong passwords. Somebody who knows the password can do so for a day at a time, by
  typing wrong codes as well. The browsers they have used before, and passkeys, go on
  working.
- **A very slow attack is not noticed**: fewer than `attack_accounts` accounts in 6 to 12
  hours, and different passwords for all of them. Nor is one that hides among twice as many
  people who sign in with new browsers at the same time. The code for new browsers and the
  lockout still stand in its way.
- **Without `[email]` or an address, and without a second factor, a stolen password is enough**
  until an attack is noticed. That is for a thief who is patient, or for one who is lucky with
  the first `attack_accounts` tries (30 by default). In our own campaigns with 1,500 stolen
  passwords, that is how one of them got in.
- **The same password only means exactly the same one.** Somebody who adds another digit for
  each account is noticed by the number of accounts, or not at all.
- **An attack makes things harder for people with new browsers**, and that is something an
  attacker can bring about: they need a code or a passkey, and if somebody has the password of an
  account with nothing else, its owner needs a browser they have used before, or an
  administrator. Give every account an address or a second factor.
- **When an attack is over, the pages differ again**: whoever enters a right password in a new
  browser is asked for a code, or told that somebody else may know it. A wrong one is called
  wrong. Attackers who are patient enough to stay below the thresholds learn that much, though it
  doesn't let them in.
- **A code can be talked out of somebody, or typed into a fake page** that passes it
  on at once. The same goes for codes of authenticator apps. Passkeys help.
- **Malicious software on a computer** takes the cookie by which its browser is known
  along with the password. Then no code is asked for.
- **What is noticed is kept in memory.** With the file store, a restart forgets attacks and
  pauses that are going on, and how many codes and alerts an account has got in this hour. With
  PostgreSQL, instances tell each other and read that again when they start. In both cases, right
  passwords that led nowhere and that the owner hasn't heard of yet are forgotten, and what the
  `security_contacts` were to hear of with the next message. The audit log has all of that but the
  pauses.
- **Instances tell each other of an attack a second or two late.** In that time, each of them
  allows what it would allow alone. Three things stay with the instance that has seen them:
  many accounts with the same wrong password, because nothing that is made from a password
  leaves the key keeper; when to write to the `security_contacts` again about the same kind of
  thing, because whoever can write to the database could otherwise keep them from hearing of it;
  and who comes first when there are more passwords than can be checked.
- **An intruder in one of several servers can mislead the others** about what happens outside: have
  them pause addresses, use up limits, or believe that people sign in who don't, so that an attack
  looks like an ordinary morning. They can't keep the others from reporting one that is
  noticed, and none of it opens an account.
- **Whoever can write to the database can keep instances from hearing each other**, by deleting
  their messages again and again. What the key keepers tell each other is said again, up to three times. After that, each
  defends itself, as before, and each writes to the `security_contacts`.
- **Whoever can write to the store can open accounts that were held back**, and end pauses after
  wrong passwords. Those marks are counters and not signed. The password is still needed, and
  the key keeper has its own count.
- **Old browsers don't say who is behind a request** (before Chrome 76, Firefox 90 and Safari
  16.4). In those, pages of other sites can still use up the limits of the network that their
  visitors are in. Programs can say what they like, so a scanner that calls itself the page of
  another site isn't paused for what it looks for. Using a decoy raises the alarm in any case.
- **The code from an e-mail is no hurdle for an intruder in the server**, who sees it when it is typed
  in. On other systems than Linux, they can also read mail before it is sent.
- **Whoever reads the mail of somebody new gets their account**, if they are faster. The owner notices,
  because their link doesn't work, and gets a message. That is why people should get their roles later. An
  intruder in the server can do the same at the moment when somebody opens the link: they see it, and can
  choose a password of their own.
- **An account counts as used by whoever uses it.** Somebody who has left and signs in once a
  month keeps their account, and so does a thief. Disabling accounts when people leave is
  still up to the organisation. Administrators can see `last_used_at`.
- **An intruder in the server can have accounts switched off early**, by dropping the dates of
  their last use. It takes an administrator to enable them again. They can't do that to
  accounts that are younger than 45 days, or for emergencies, or before counting has gone
  on for that long, and they can't keep an account alive that nobody uses.
- **A thief with the password can use up the codes for networks that are new to the owner**, 15
  an hour. An owner who travels then has to use a browser that they have used before, or a
  passkey, or wait. During an attack, the page doesn't tell them that there is no code.
  Somebody in a network that the owner has used, such as that of the office, can use up all 20.
- **50,000 passwords within 10 minutes during an attack**, right or wrong ones, push out people
  who are at the page that everybody gets then. They have to begin again. The browsers that they
  have used before don't get that page.
- **More than 20 different things of one kind** are only counted in the mail to the
  `security_contacts`, until the next one. The audit log has them.
- **What a hijacked administrator does is told by e-mail to that administrator.** If the same
  intruder can read their mail, nobody else hears of it. New accounts that still wait for their
  message are lost if IAMS is killed, but not if it is stopped.
- **A short name that somebody typed** can be read from its first two letters. Whoever has
  `master.key` can try out which one a fingerprint in the audit log belongs to, and somebody in
  the server can ask the key keeper for the fingerprint of whatever they like. That goes for the
  networks that an account knows as well.
- **Access tokens outlive their sign-in.** If a code or a refresh token was used twice, no
  more tokens come out of it, but an access token that was issued before works until `exp`, 10
  minutes by default, also at `/introspect`. Signing the account out everywhere ends it.
- **Refresh tokens from earlier builds of version 0.3** begin alike only after their first
  renewal. Until then, one that was used more than 100 renewals ago is refused, but nobody is
  told.
- **The file store is for small installations.** It writes everything whenever something
  changes. From about 40 MB on, which is 45,000 people who are signed in, that takes
  longer than an answer to a sign-in takes at least, and one waits for the other.
  PostgreSQL doesn't have that problem.
- **Decoys only catch those who try them.** A careful intruder may not, and those who
  know that there are some try less. Whoever has `master.key` can tell them apart.
- **After a restart, some old versions count again.** The audit log says who was disabled, signed
  out or relieved of a role, and whose browsers were forgotten, but not which password, passkey or
  authenticator app was replaced: after the store was restored from a backup, people may have no
  other. So somebody who can write to the database, and has kept an old copy of an account whose
  password they know, can put it back and wait. Signing the account out everywhere doesn't help
  against that, disabling it does. The same goes for what versions before this one have recorded,
  and for everything if the audit log is moved away. A change that two administrators have agreed on
  could be made once more in the same way, for up to 24 hours after the request.
- **Other instances hear within five seconds, not at once.** For that long, an account that one
  has disabled can be used at another one if somebody puts back the old version in the database
  right away. Without that, the change counts everywhere as soon as it is saved: every instance
  asks the database each time.
- **Codes count once per instance for an intruder in the server.** The same goes for sign-ins.
  For everybody else, the database sees to it that they count once.
- **The key keeper forgets which refresh tokens were used** when it restarts, and after 50,000
  to 100,000 others. For everybody but an intruder in the server, the database sees to it
  that each is used once. Making all of them worthless at a restart would sign everybody out.
- **Two things can still look like a break-in.** The alarm "guess a password or code" also comes if
  an administrator lifts the lockout of one account four times within 15 minutes while somebody goes on
  guessing there. The one "pretend that it is another time" also comes if the clock of the machine jumps by more
  than five minutes in the very moment of a request, for example when a virtual machine wakes up.
- **An alarm holds up only those who set one off.** Whoever takes over the server and does nothing but what
  the administrators at work could do as well is not noticed by the key keeper. What it signs for them is in the
  audit log and goes to the `security_contacts` if it makes somebody an administrator.
  `admin_require_approval` and applications with a key (DPoP) are what helps against that.
- **Operators don't stop somebody who is root and has the master key.** That person doesn't need our commands, and can do with a
  program of their own what these do. The operators are there so that it doesn't stay hidden, and so that everybody else
  gets nowhere: somebody with a shell but without the key, a colleague with `sudo` for one command, a caller who talks an
  administrator into something. An intruder with everything can also stop IAMS from starting again, or cut off
  its mail; then the [collector](MONITORING.md#keep-the-audit-log-where-an-intruder-cant-reach-it) shows it. Whoever can
  choose which configuration file a command reads can have it start any program (`master_key_command`), so don't give
  anybody `sudo` for `iams` with options of their choice.
- **Operators see what the machine shows them.** If somebody has taken it over, the request is true, but the reason that
  they are told may not be. Long lists are cut off in a request, and the approval counts for all of it.
  Limits, policies and mail addresses in the configuration file take no approval: there is only a mail that the
  file has changed. The first operators are believed as they are found in the file.
- **An administrator whom operators have approved can still be robbed.** Their approval says who may be one, and not
  which passkey is theirs. Somebody with the master key could sign other ways to sign in for an account that is approved
  already. The marks of the key keeper and the audit log are what helps against that, as for every account. Three
  keys of one person look like those of three.
- **Without operators, whoever can start commands as IAMS can use all of them.** The `security_contacts` hear of it at
  the next start.
- **A recovery key opens everything.** Whoever has one and gets a backup has the master key, all accounts, and can
  name other operators where they restore it. Keep it offline, and away from the backups. A passphrase
  (`iams backup new-key --passphrase`) helps against somebody who finds it, and not against somebody who sees it typed.
- **Taking back goes by the audit log.** `iams take-back` is no help if the key keeper itself was taken over,
  or somebody was root there. It can't bring back what was there before, such as an old
  address or a password, and says nothing about what somebody has only read. An account that
  was used in that time is signed out but stays on, though its password may be known: the list says
  whose that is. And it does not notice a record with an old date and an old serial number that somebody has
  signed with a copy of the master key. What was changed with commands on the machine counts as in
  order: a server that was taken over can't start any.
- **`stop_after_alarm` lets an intruder in the server end that instance.** They can keep it from answering
  anybody anyway, but this lasts until somebody comes. If all instances have the same hole, they
  can end one after the other. Whoever can write to the database can bring that about as well, at
  each instance that comes across what they have changed. In a container where the server is the first process, the
  system doesn't let the keeper kill it. The real one ends by itself; an intruder could stay and answer
  people, but has neither the keeper nor the porter any more, so nobody can sign in there. The same goes for a
  server on a machine of its own, which the keeper can't reach.
- **The hold can be brought about and kept up by an intruder.** Then no administrator can let
  anybody in until the server is clean, at any instance. Signing in, disabling
  and signing out are not affected. Another instance hears of the alarm within some seconds, by way of the
  database. Whoever controls the database as well can keep that back, which the other keepers notice
  (`system.messages_missing`).
- **What the key keeper has to remember doesn't wait for the disk.** After a power failure, the
  last wrong passwords may be missing. Nobody can cause one through the server.
- **Many addresses at once can still slow things down.** Somebody with thousands of them who
  replaces all connections within seconds, again and again, makes pages fail to load. That
  takes a firewall or a provider that filters such floods.
- **An empty database looks like a first start** to an instance with a new data folder: it
  creates what is in the configuration file, with the passwords from there. An instance
  that keeps its folder doesn't.
- **Updating several instances of v0.2** one after the other leaves a gap: each signs what it
  finds without a signature the first time it starts, unless there are signed records already.
  Somebody who can write to the database at that moment could take away all signatures and add
  something. Each time, `system.records_signed` is recorded and mailed to the
  `security_contacts`: it should come once.
- **Keeping instances apart.** Somebody who can write to the database can remove *everything* that an
  instance says, from its start on or from some moment on. To the others, it looks as if that one were off: only
  `iams_instances` and its alarm show it. But that one sees that the others don't hear it, and says so
  (`system.instance_behind`), unless it is kept from hearing them as well. An instance that was off for more than 30 days doesn't
  hear what the others have said before that.
- **Organisations aren't signed.** Somebody who can write to the database can rename one, or
  add one, which has no accounts then.
- **Without a collector, cutting off the audit log is noticed, not prevented.** Somebody who has the machine *and* can
  write to the database can put an older end there. Then it takes the mail, the collected logs or
  the monitoring system to notice, by hand (`iams audit verify --end`). What happened in the
  last five seconds before somebody ends IAMS by force isn't known anywhere else. With the file
  store, there is no comparison at the start at all. Damage to the last line looks like a record that was cut off, which
  `iams audit verify` mentions. With several instances, each keeps its own audit chain.
- **The machine with the key keeper is worth everything.** Root there has the master key, which every instance has.
  `iams backup restore --new-master-key` makes it worthless, but somebody has to notice first and do that. Whoever uses a
  copy of it from elsewhere gives themselves away. Root on the running machine doesn't have to: the key for the marks is in
  the memory there, which is kept out of swap and crash dumps, but root can read it. If you have
  [operators](ADMINISTRATION.md#commands-that-need-the-approval-of-somebody-elsewhere), [one
  command](RECOVERY.md#a-stolen-master-key) at any instance has all of them stop trusting the master key. Two machines move
  the internet away from it. They don't help against somebody who comes from the inside.
- **Two machines share a line.** Whoever has the front machine can keep the key keeper busy with questions, up to the limits
  that a server has, and can cut the connection. Then nobody can sign in, which was so before. With several fronts, the others
  go on, but whoever has one of them can take up its share of the key keeper and of the database all the time, can tell the
  others of attacks that there aren't, so that they pause addresses, and can raise alarms, which hold some things
  up for everybody. The audit log shows that, and removing its key ends it.
  TLS between the two isn't safe against somebody who records it for a quantum computer; typed passwords in it
  are encrypted once more, but no better in that respect.
- **With a collector, some things remain.** What happens in the last second before somebody takes over the
  machine or cuts the connection is on it alone. They can't change that unnoticed, but they can remove it, and then it is
  only known that something is missing, from the next record on. From then on, they can write whatever they
  like in the name of that instance: what is outside is as true as the machine was at that moment. With its keys,
  they can also say every ten seconds that all is well, whether or not IAMS still runs, or stop the machine and go on
  with a copy of it. The collector notices a copy only if both have something to record. The
  collector sees how many records come when, which says how busy people are. Recorded traffic could be read by somebody
  with a large quantum computer one day: HPKE uses X25519. Keys that have been replaced may be found on an SSD that keeps old blocks.
  After a power failure, the last records may have no second MAC, which looks the same as if somebody had
  removed it. A record longer than 64 KiB is sent only in part. Somebody who has taken over *both*
  machines can remove everything that no witness and nobody's copy knows of.
- **What was in the audit log before there was a collector** is as true as the machine was until then. `iams collector
  read` says how many records that is.
- **The collector is one machine.** If it is down, IAMS goes on and says so. It has no second one that takes
  over; the records wait. Whoever can reach its port can keep long parcels out with some hundred
  connections, which also shows after a minute.
- **Key compromise.** Anyone with `master.key` can decrypt sealed secrets, sign
  accounts and re-MAC the audit log, until somebody [replaces
  it](RECOVERY.md#a-new-master-key-if-somebody-was-root). Whoever loses it loses every password and
  authenticator app with it. A TPM chip, a KMS or an HSM keeps it from being copied with the disk or a
  backup, but root on the running machine can still read it. The key for tokens can stay in an HSM:
  root can then have tokens signed while they are there, but takes no key along. That doesn't
  protect accounts and the audit log, whose keys come from the master key; separate
  audit-signing keys are planned. A break-in through the server doesn't reach any of them,
  one through the host does.
- **A backup knows nothing about what came later.** With a later audit log, IAMS knows what was taken away,
  but not which password or passkey was chosen instead: people have the old one back, also if it was replaced because
  somebody else knew it. The command lists them. Without a later log, disabled accounts come back as well.
  Copy the log away more often than the store. During recovery, a record
  serial can run ahead of the clock after rapid updates. For an observed peer
  version, IAMS uses an authenticated observation strictly before the cutoff
  only when the exact fingerprint and serial match. A refusal or a later
  access-granting change still requires review. Preserve each instance’s log.
- **A backup has the same master key** as the machine that it is from, so if somebody was root there, it takes
  `--new-master-key`. IAMS can't know that. Whether a backup is a real one shows only in its digest or a copy of the log
  from elsewhere; with `--not-on-record`, IAMS takes your word for it.
- **A new master key doesn't make anybody forget.** Whoever had the old one and the store can still guess
  passwords, as fast as their computers can, and knows the seeds of authenticator apps. `--forget-passwords` helps
  against that, and costs everybody without a passkey an invitation. Which passwords were typed in front of an
  intruder is in the audit log, where root can take it out. IAMS isn't there while the key is replaced, which takes
  seconds for the others to end and then as long as it takes to sign everything again. Without operators who approve instances,
  the others have to be stopped by hand.
- **One account that goes back to an older version** while IAMS isn't running isn't told apart from a change that
  couldn't be saved, so there is no mail about it. If it happens to several while it is running, there is one, and
  the next start doesn't say it again, not even if the newer versions were back in the meantime. Nothing in the log shows that the store ever had an account from the
  configuration file until somebody uses or changes it: if one is deleted before that while IAMS isn't running, that is
  `system.record_missing`.
- **Membership of a shared store.** By default, a new keeper with the shared keys and database
  access is reported and trusted. Single-instance deployments can set `only_instance = true`, and all others
  should have their operators [approve each instance](DEPLOYMENT.md#approve-each-new-instance): that takes one approval for all of
  them, and a removed one loses its trust within seconds. Whoever has the folder `signing` can still make tokens
  for applications that check them by themselves, because these don't know who is an instance.
  With [a list in the configuration file](DEPLOYMENT.md#approve-the-key-keepers-that-share-a-database),
  a fresh identity needs approval on each existing backend before it can introduce runs or
  participate in the message exchange, and a removed identity loses that trust after coordinated
  restart. Operators must verify the initial list and any restored configuration separately.
  This does not exclude a compromised approved host, revoke earlier database changes or protect
  shared secrets from root on the keeper machine. A copied local identity still represents that
  keeper. Treat such a compromise as a deployment-wide incident.
- **After an update, there is a time without marks.** For a day, or as long as an instance of an earlier version is there, but no
  longer than a week, IAMS can't tell what a thief has signed from the work of that one. What was in the store before the
  first start of this version, or of an instance with a new data folder, counts as known.
- **`system.records_unclear` isn't always an attack**, and until somebody has looked, those who own these accounts can't
  sign in. That happens if a machine loses power right after the first start of an instance, or if somebody puts back a very old
  copy of the store.
- **An old snapshot of the whole machine** has an audit log that fits. IAMS only sees that the last line of it is
  old, and only if it is more than a day. A later copy of the log from elsewhere knows what is undone.
- **Whoever has a recovery key and a backup has everything**, as with the data folder itself. IAMS doesn't split
  the key among several people.
- **What the network check can't tell.** Somebody in the administrator's own
  network, or on their computer, passes it. That takes an application with a key,
  and against malicious software on the computer nothing here helps.
- **With the file store, a copied request that only reads something can be sent once more after a
  restart**, within a minute, even if it carries a proof (DPoP): the list of those is in
  memory. PostgreSQL keeps it. For tokens and for everything that changes something, the key keeper takes no
  proof from before the start.
- **Services without a file.** Before Linux 6.12, and only if IAMS reaches its database through
  a socket file, the porter can also connect to services that have an abstract socket.
- **Isolation is for Linux.** On other systems, IAMS is one process with the
  rights of its user, and says so when it starts.
- **Killing a container leaves no last record.** When the first process of a
  container is killed, the kernel ends the keeper with it, before it can record
  that. It still shows: a `system.start` that follows no `system.stop` means
  that the last run didn't end in order.
- **One sign-in for all applications is as good as the computer that it is on.** Malicious software there
  can use the browser itself while it is signed in, key or no key. If the browser has a key, whoever copies
  all of its cookies can use them elsewhere for up to 10 minutes. In browsers that can't make a key, a stolen cookie
  works for somebody in the same network, behind the same VPN for example, until the session ends.
  A server that somebody has taken over sees the cookies that come by, and can get codes for
  applications with them, up to 100 an hour for each session. After that, that person has to sign in, and the
  `security_contacts` hear of it (`session.overused`). It is no alarm, because people can do the same with an old
  copy of their own cookie. Every code is in the audit log.
  The setting is off by default.
- **Signing out reaches the applications that listen.** The others keep what they have.
- **Breached-password screening fails open online.** If Have I Been Pwned can't
  be reached, passwords are accepted without the check (and a warning logged),
  or an outage there would stop every sign-in here. A local list has no such
  gap. A leaked password noticed at sign-in is reported but not blocked.
- **A local list can be wrong about a password that has not leaked**, about once in
  140 billion. The user has to choose another one.
- **Encrypting in the browser is only as good as the page.** Whoever can change the
  page, in a proxy that ends TLS or in the server, can also have the password sent to
  them. Only passkeys help against that.
- **Not encrypted this way**: the first password that an administrator chooses for
  somebody, passwords from applications that don't use what the account API offers,
  and codes from an authenticator app, which count once. They pass through proxies
  that end TLS and through the server.
- **Recorded sign-ins and quantum computers.** The key exchange is P-256, the only kind that
  every browser has built in. Somebody who records sign-ins behind the proxy that ends TLS
  today, and has a quantum computer one day, could then read the passwords.
- **Passwords are in memory while they are checked**, for a fraction of a second.
  Someone who controls the machine as root can catch them then, or change the
  program. The signing keys are there all the time, and so are the others that the key keeper works
  with. They are covered while nobody uses them, which stops whoever can only read memory slowly
  or with mistakes, through the processor or the memory chips. Root reads it at once and
  without any. The key of the connection between two machines isn't covered. What Argon2id
  makes of the secrets of applications that have been used stays in the memory of the server, or it
  would have to be done again for each request. They pass through there anyway.
- **Outside Linux**, crash dumps, swapping and access by other programs are up to the
  operating system.
- **First passkey on a password-only account.** Whoever signs in with the
  password, and the code from an e-mail if there is an address, can register a
  passkey, the owner or somebody who stole both. From a new browser, it works a day
  later. The owner is e-mailed and is asked about it at each sign-in until then. If they
  do neither in that time, it works, and the thief is in until the owner uses the link, for a
  week, or an administrator resets their sign-in methods.
- **Somebody with the token of a system that says who works there** can create accounts at its
  `email_domains`. They can only use one if they can read its mail, and it has no role in IAMS. But an
  application that lets in everybody who has an account lets in that one as well.
- **What malware does in the owner's own browser** looks like the owner. A passkey that is
  added there works at once.
- **Recovery codes can be phished**, unlike passkeys. Each works once, and the
  owner is told every time.
- **Alerts need e-mail to work.** They are off until `[email]` is configured,
  reach only accounts with an address, and those waiting for a retry are lost
  on restart (sending is audited as `alert.email`, so a gap can be seen).
- **Alert mail names the account, the time, the IP address and the device.** That is
  visible to whoever runs the recipient's mailbox.
- **Someone with both the mailbox and a password** of an account can take it
  over through an alert link. A second factor doesn't stop that person setting a
  new password, but signing in afterwards still needs it, unless it was added within
  a day before the alert or doesn't work yet.
- **A full administrator** (`iams:*`) can still reach every area, by signing in
  for each. Use narrow roles, and keep these accounts few.
- **Two administrators are off by default**, because many small organisations have one.
  Without `admin_require_approval`, one who believes the wrong caller is enough.
  With it, both can still be fooled, and nobody can tell two accounts of one person
  from two people. New applications, new secrets for them, new accounts and new roles
  still take one.
- **With the file store, the change budget starts afresh when IAMS restarts.**
- **No post-quantum key exchange** on connections to the mail server and Have I
  Been Pwned. Neither carries anything worth decrypting years later.
- **Passkey attestation is not evaluated**, so IAMS can't enforce particular
  authenticator models.

## Reporting

See [SECURITY.md](../SECURITY.md).
