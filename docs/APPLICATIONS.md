# Applications

What an application needs to sign people in with IAMS, and what you can ask of it.

- [Connect an application](#connect-an-application)
- [Give applications a key instead of a secret](#give-applications-a-key-instead-of-a-secret)
- [Applications that only know SAML](#applications-that-only-know-saml)
- [Keep applications in their own networks](#keep-applications-in-their-own-networks)
- [Programs on people's own computers](#programs-on-peoples-own-computers)
- [Sign in once for all applications](#sign-in-once-for-all-applications)
- [Sign out of all applications](#sign-out-of-all-applications)
- [Tell applications when somebody is signed out](#tell-applications-when-somebody-is-signed-out)

## Connect an application

Point any standard OIDC client library at the issuer. It discovers everything
from `/.well-known/openid-configuration`.

| Endpoint | Path |
| --- | --- |
| Discovery | `GET /.well-known/openid-configuration` |
| Authorization | `GET /authorize` (`response_type=code`, PKCE S256 required) |
| Token | `POST /token` (`private_key_jwt`, `client_secret_basic`, `client_secret_post` or `none` for public clients; with a `DPoP` header, the tokens go with that key) |
| UserInfo | `GET` / `POST /userinfo` |
| JWKS | `GET /jwks.json` |
| Revocation | `POST /revoke` |
| Introspection | `POST /introspect` (confidential clients; same-tenant tokens only) |
| Accounts from another system | `/scim/v2/Users`, with a token of [its own](SIGN_IN.md#let-another-system-say-who-works-there) |
| Signing out | `GET` / `POST /logout`, see [below](#sign-out-of-all-applications) |
| Sign-outs | IAMS calls the application, see [below](#tell-applications-when-somebody-is-signed-out) |
| Health / readiness | `GET /healthz`, `GET /readyz` |

Scopes: `openid`, `profile`, `email`, `offline_access` (refresh token),
`iams:account` (self-service API), and one for each area of the admin API:
`iams:admin:users`, `iams:admin:recovery`, `iams:admin:roles` and
`iams:admin:clients`. A request can include only one `iams:` scope.

## Give applications a key instead of a secret

A secret is in two places, travels with every request, and is what tools of attackers look for first
in repositories, backups and logs. An application that has a key keeps it to itself, and IAMS only
gets the public part (`private_key_jwt`). What the application sends is signed for one request, and
good for minutes.

```sh
# Where the application runs. The private part stays there.
iams new-client-key portal.pem
```

It prints the public part, for the configuration file, in place of `secret_hash`:

```toml
keys = [{ kty = "EC", crv = "P-256", x = "...", y = "...", alg = "ES256", kid = "..." }]
```

or for an application that exists already, whose secret then ends:

```sh
curl -X PUT https://id.example.com/admin/v1/clients/acme-portal/jwks \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"keys": [{"kty": "EC", "crv": "P-256", "x": "...", "y": "...", "alg": "ES256"}]}'
```

- **Any library** for OpenID Connect that knows `private_key_jwt` will do. `aud` has to be the issuer,
  and nothing else, as RFC 10070 asks for. Older libraries put the address of `/token` there and have
  to be told. `jti` and `exp` are needed, `exp` no more than ten minutes ahead, and send `iat`.
- **Keys** can be P-256 (`ES256`), Ed25519 (`EdDSA`), or RSA with 2048 bits or more and
  `"alg": "PS256"` or `"RS256"`. One that your cloud or a security module holds is even better, if
  you can get its public part as a JWK.
- **A new key**: register both, let the application change over, then register only the new one.
- **There is no way back** to a secret for that application. Register it again if you need one.

## Applications that only know SAML

If an application offers OpenID Connect, take that: IAMS can do more for it. For those that don't, it speaks SAML
2.0. In the configuration file:

```toml
[[tenants.clients]]
client_id = "expenses"
name = "Expenses"
redirect_uris = ["https://expenses.example.com/saml/acs"]    # there it is the "ACS URL" or "reply URL"
saml = { entity_id = "https://expenses.example.com/saml", attributes = { mail = "email", groups = "roles" } }
```

or in the [console](ADMINISTRATION.md#administrator-console), or with `POST /admin/v1/clients` and the same fields. There are
no scopes, secrets or networks. Then put this into the application:

| It asks for | |
| --- | --- |
| Metadata | `https://id.example.com/saml/expenses/metadata`. Many take the rest from there |
| Entity ID or issuer of the identity provider | `https://id.example.com/saml/expenses` |
| Sign-in or SSO URL | `https://id.example.com/saml/expenses/sso` |
| Certificate | The console shows it, and so does `GET /admin/v1/clients/expenses/saml` |

An application that you register in the console or with the API has an ID that IAMS has made up, and that is in these addresses
in place of `expenses`. These are the settings:

| In `saml` | |
| --- | --- |
| `entity_id` | What the application calls itself. It says so in its own metadata |
| `name` | What it knows people by: `"id"` (default), `"username"` or `"email"`. Only the ID stays the same for ever, and belongs to one person. With the others, whoever gets the address of somebody else also gets what is theirs over there |
| `attributes` | What else it learns, by the names that the application uses: `"id"`, `"username"`, `"email"`, `"name"`, `"roles"` (one value for each), `{ text = "always the same" }`, or something for those who have a role: `{ by_role = { cloud-admin = "arn:aws:iam::123456789012:role/Admin" } }` |
| `starts_here` | `true`: people can begin at the sign-in URL above, without having been to the application. Some insist on it. But then, any page can send people into an account that isn't theirs, and wait for what they leave there |
| `certificate` | 1, and one more each time you want another one, see below |

- **Everything else holds as well**: [policies](ADMINISTRATION.md#rules-who-when-from-where-and-how), `own_sign_in`, [one sign-in for
  all applications](#sign-in-once-for-all-applications), the [defence against attacks](ATTACKS.md#when-somebody-attacks). An
  application can ask for a new sign-in (`ForceAuthn`), for none (`IsPassive`), or for a kind of sign-in
  (`RequestedAuthnContext`), such as a passkey or two factors.
- **Each application has a key and a certificate of its own.** They follow from the master key, so there
  is no file to look after, but [with another master key](RECOVERY.md#a-stolen-master-key), each application needs its new
  certificate. To change one, take the next one from the console or from `next_certificate` in the answer above,
  put it into the application in addition to the old one, and then set `certificate` to the next number.
- **Signing out doesn't reach these applications.** IAMS tells them until when the session is good
  (`SessionNotOnOrAfter`), and those that go by it ask again then. Until that time, disabling an account doesn't
  end what somebody has open there. That is the best reason to take OpenID Connect. If you need to be sure, end the
  session in the application as well.
- **What passes through the browser** is signed (RSA with 3072 bits, SHA-256; the whole answer and the statement in it),
  but not encrypted: put nothing into `attributes` that the person may not see. It is good for one application,
  for three minutes and as the answer to one question.
- **Update all instances before you register the first one.** Earlier versions than 0.3 can't read it, and there is no way
  back to them except to a backup.

This was tried with python3-saml and pysaml2, two libraries that many applications use, with their strictest settings,
and checked with xmlsec1, but not with the products of the big vendors. Not supported: encrypted statements,
single logout, the artifact binding, and other identity providers that sign people in to IAMS.

## Keep applications in their own networks

The servers of an application are usually in one place. Say where, and a stolen secret is no good
anywhere else. The same goes for a stolen key:

```toml
# In [[tenants.clients]], for a new application
networks = ["203.0.113.0/28", "2001:db8:5::/48"]
```

```sh
# For one that exists. [] means everywhere again.
curl -X PUT https://id.example.com/admin/v1/clients/acme-portal/networks \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"networks": ["203.0.113.0/28"]}'
```

- **If somebody uses the right secret or key elsewhere**, they are turned away as if it were wrong, and
  the `security_contacts` hear of it within seconds. It isn't a guess that went wrong: somebody has it.
- **What counts** is the address that the application's servers have when they call `/token`,
  `/introspect` and `/revoke`, not that of the people who sign in. In the audit log, it is the
  `source_ip`. Behind a proxy, IAMS needs `trusted_proxies` to know it.
- **If the servers move**, add the new network first. Until then nobody can sign in to the application.
- **Not for public clients**, such as pages that run in the browser: people use them from everywhere.

## Programs on people's own computers

Command-line tools and desktop programs have the browser come back to an address that begins with
`http://localhost`. There is a trick with that: a fake page starts such a sign-in, the browser ends up
at an address that nobody answers, with a code in it, and the page asks to copy that address "to
prove that you are human". Whoever gets it signs in as that person. A passkey doesn't help, because
the sign-in itself is genuine.

Program and browser are on the same computer, so IAMS notices when the code comes from another
network. What happens then is up to you:

| `localhost_codes` in `[security]` | |
| --- | --- |
| `"notice"` (default) | It works, and the owner of the account gets an e-mail with the button "This wasn't me", once a month for each network that they have never signed in from |
| `"same-network"` | It doesn't work, and they get the e-mail. Best if nobody uses such programs over SSH, or with a VPN that only one of the two goes through |
| `"anywhere"` | Nothing. The audit log doesn't have it, either |

Codes for the admin API never work in another network, unless `admin_same_network` is `false`.
IAMS doesn't offer sign-ins with a code to type in on another device (device flow), which is used for
the same trick.

## Sign in once for all applications

Without this, every application sends people to the sign-in page. That is safe, but it teaches them to type
their password wherever a page asks for it, and that is what fake pages live on. With this, they
sign in once, and the next application opens without a page:

```toml
[security]
session_max_secs = 28800    # 8 hours, then sign in again. 0 (default): every application asks
session_idle_secs = 3600    # or after an hour without opening an application
```

The price is a cookie that is worth something. Programs that steal cookies from browsers are an
industry, and a stolen one needs neither password nor passkey. So

| If | then |
| --- | --- |
| the browser can make a key that doesn't leave the computer ([Device Bound Session Credentials](https://www.w3.org/TR/dbsc/), at the end of 2026 mainly Chrome on Windows) | it has to prove every ten minutes that it still has it. That happens by itself, and people can take their laptop anywhere. What somebody copies is worth nothing on another computer, after those ten minutes at most |
| it can't | the session only works in the network where it was made. With `session_same_network = false` it works everywhere, for a thief as well |

The first one was tried with Chrome 159 on Linux, with a key in software, on a desktop and in the sizes
of phones, and not yet with a security chip (TPM). Browsers that don't know about it use the second one by
themselves.

These always take a sign-in of their own:

- **IAMS itself**: everything with an `iams:` scope, so the settings of an account and all of the
  administration.
- **Applications where you want that**, for example the payroll: `own_sign_in = true` in the
  configuration file, or `PUT /admin/v1/clients/{id}/own-sign-in` with `{"required": true}`.
- **Whatever an application asks for**: `prompt=login`, `max_age` if the sign-in is longer ago, and
  `acr_values=phr` if it was without a passkey. The ID token says when people signed in
  (`auth_time`), how (`amr`, and `acr` is `phr` for a passkey), and in which session (`sid`).
- **[Programs on people's own computers](#programs-on-peoples-own-computers)** show a page with
  "Continue as", because any program can open a browser and wait for the answer. So does
  `prompt=select_account`.
- Accounts for emergencies, everybody whose password has to be
  [compared with leaked ones](SIGN_IN.md#refuse-leaked-passwords) again, and an application that sends the same
  browser here more than 30 times in an hour.

A new password, disabling an account, "This wasn't me" and everything else that signs somebody out ends their
sessions in all browsers at once, at every instance. The audit log has `auth.continued` for each application that was
opened this way, and `session.refused` when a cookie came from another computer or network.
Nobody gets into more than 100 applications in an hour with copies of the same cookie. Whoever tries has to sign in,
and `session.overused` is recorded once and mailed to the `security_contacts`: ask that person, because
somebody else may have their cookie, or the server.
`prompt=none` works with a redirect, and in a hidden frame if the application is under the same domain as
IAMS, like `portal.example.com` for `id.example.com`. In the frame of any other site, browsers send no
cookies, and the answer is `login_required`.

## Sign out of all applications

An application that has a button "Sign out" ends its own session and sends the browser to `/logout`
([OpenID Connect RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)):

```
https://id.example.com/logout?id_token_hint=ID_TOKEN&post_logout_redirect_uri=https://portal.example.com/bye&state=...
```

- **With an ID token of this session**, it ends at once. Without one, IAMS asks first, because any
  page can send people there.
- **Afterwards, the browser goes to** `post_logout_redirect_uri`, if you have registered exactly that
  address: `post_logout_redirect_uris = ["https://portal.example.com/bye"]` in the configuration file,
  or `PUT /admin/v1/clients/{id}/post-logout-redirect-uris` with `{"uris": [...]}`. Otherwise
  IAMS shows a page of its own.
- **The other applications** hear of it if they have a `backchannel_logout_uri` (next section). The message has a
  `sid`, and only the session with that number is over: the phone stays signed in. Whatever doesn't
  listen has to be signed out of by hand, and the page says so.
- **Refresh tokens** (`offline_access`) go on after that, as OpenID Connect wants it. To end those as well,
  use "sign out everywhere" (`POST /account/v1/sessions/revoke`).

## Tell applications when somebody is signed out

Disabling an account ends all of its tokens. But most applications make a session of their
own when somebody signs in, with a cookie of their own, and don't ask again for hours.
Whoever has stolen that cookie stays in. So IAMS can tell applications, in the way that
[OpenID Connect Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html)
describes and many libraries understand.

It does so within seconds, whenever an account is signed out everywhere: by a new password, by
an administrator who disables it or resets its second factor, by its owner, with the button in
an alert, or because nobody has used it for a long time. Give IAMS the address where the
application wants to hear of it, in the configuration file for a new application, or with the
admin API for one that exists:

```sh
curl -X PUT https://id.example.com/admin/v1/clients/acme-portal/backchannel-logout-uri \
  -H "authorization: Bearer $TOKEN" -H "content-type: application/json" \
  -d '{"uri": "https://portal.example.com/signed-out"}'
```

- **The address** has to be on the same server as one of the application's `redirect_uris`, with
  HTTPS. If it has a port other than 443, add that to `server.app_ports` and restart IAMS.
- **The application** gets a `POST` with a `logout_token`, a token signed by IAMS. It has to check
  the signature, `iss`, `aud`, `exp` and `events` (the library does that), end every session of the
  person in `sub`, and answer `200`. If there is a `sid`, it only has to end the session that began
  with an ID token with the same `sid`. Messages come for everybody in the organisation, also for people
  who have never used the application.
- **If it doesn't answer**, IAMS tries again four times within about nine minutes, and then
  records `logout.failed` and tells your `security_contacts`: end the session there yourself.
- **Not told** are applications when you sign everybody out with `sign_ins_since`. Then end the
  sessions of each application yourself, too.
