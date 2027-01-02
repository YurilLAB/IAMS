# APIs

For programs of your own: one API for administrators, and one for what people do with their own account.

- [Admin API (`/admin/v1`)](#admin-api-adminv1)
  - [Look for people](#look-for-people)
  - [Sign what somebody has seen](#sign-what-somebody-has-seen)
- [Account API (`/account/v1`, needs the `iams:account` scope)](#account-api-accountv1-needs-the-iamsaccount-scope)

## Admin API (`/admin/v1`)

Every call needs the area's scope in the token **and** the permission.

| Method & path | Scope | Permission |
| --- | --- | --- |
| `GET /users` · `GET /users/{id}` | `iams:admin:users` | `iams:users:read`; [some at a time](#look-for-people) with `?search=`, `?after=` and `?limit=` |
| `POST /users` · `PUT /users/{id}/email` | `iams:admin:users` | `iams:users:write`; with `"decoy": true`, the new account is a [decoy](ATTACKS.md#decoys) |
| `POST /users/{id}/invite` | `iams:admin:users` | `iams:users:write`; sends another [invitation](SIGN_IN.md#invite-people) to somebody who hasn't chosen a password yet |
| `PUT /users/{id}/provisioned-by` · `DELETE /users/{id}/provisioned-by` | `iams:admin:users` | `iams:users:write`; [another system](SIGN_IN.md#let-another-system-say-who-works-there) looks after the account, or doesn't any more |
| `PUT /users/{id}/for-emergencies` | `iams:admin:users` | `iams:users:write`; the account [stays on when nobody uses it](ADMINISTRATION.md#accounts-that-nobody-uses). Also `"for_emergencies": true` in `POST /users` |
| `POST /users/{id}/disable` · `/enable` · `/unlock` | `iams:admin:users` | `iams:users:write` (disabling revokes every token) |
| `POST /users/{id}/mfa/reset` | `iams:admin:recovery` | `iams:users:mfa-reset`; never on yourself |
| `POST /users/{id}/roles` · `DELETE /users/{id}/roles/{role}` | `iams:admin:roles` | `iams:roles:assign`; with `"hours": 8`, the role [ends by itself](ADMINISTRATION.md#administrators-for-some-hours) |
| `GET /approvals` · `POST /approvals/{id}/approve` · `POST /approvals/{id}/refuse` | that of the change | that of the change |
| `GET /roles` · `POST /roles` | `iams:admin:roles` | `iams:roles:read` · `iams:roles:write` |
| `GET /clients` · `GET /clients/{id}/saml` | `iams:admin:clients` | `iams:clients:read`; the second one says what to put into an application that [only knows SAML](APPLICATIONS.md#applications-that-only-know-saml) |
| `GET /policies` | `iams:admin:clients` | `iams:clients:read`; the [rules](ADMINISTRATION.md#rules-who-when-from-where-and-how), which only the configuration file can change |
| `POST /clients` · `POST /clients/{id}/rotate-secret` · `PUT /clients/{id}/jwks` · `PUT /clients/{id}/networks` · `PUT /clients/{id}/backchannel-logout-uri` · `PUT /clients/{id}/post-logout-redirect-uris` · `PUT /clients/{id}/own-sign-in` · `PUT /clients/{id}/saml` | `iams:admin:clients` | `iams:clients:write` (secrets are returned once); for an application with `iams:` scopes also `iams:trusted-clients:write` |

`role_ends` of a user has the Unix time for each role that ends by itself; one that has ended isn't
in `roles` any more.
The `status` of a user is `active`, `disabled` (by an administrator) or `unused`
(switched off by IAMS). `last_used_at` is exact to the day. `held_back_at` is there if somebody
has entered the right password [during an attack](ATTACKS.md#when-somebody-attacks) and could not be told
from the owner; `/unlock` ends that, along with every pause after wrong passwords and codes.
`provisioned_by` says which other system looks after the account, and whether that says the person has
left. `role_names` has the name of each role, and `administrator` says whether one of them opens
anything in IAMS itself.

With `admin_require_approval`, resetting MFA, changing an address, giving a role and
enabling an account answer `202` with `{"approval_required": true, "request": {"id",
"description", "expires_at", ...}, "approvers": 2}`. `approvers` is how many others
could approve it.

If [operators approve administrators](ADMINISTRATION.md#three-of-five-people-say-who-is-an-administrator), whatever makes one,
or opens the account of one, answers `202` as well, and `request` has `"for_operators": {"request": "iams_request_…", "needed": 3,
"operators": [...]}`, with the names of their keys. Send them `request`, and `POST /approvals/{id}/approve` with all that they
send back: `{"approvals": ["iams_approval_…", ...]}`. Whoever has asked may do that. If there are too few or wrong ones, the
answer is `400` with `operators_required`, and says what is missing; nothing is lost, and the request is still there. The same
word with `403` means that the caller has a role for administrators that the operators haven't approved. `no_owner_yet`: the person
has to choose a password first.

Refusals say what to do: `mfa_required`, `passkey_required` and `login_required`
mean sign in again, `too_many_changes` means wait, `on_hold` that there was
[an alarm](RECOVERY.md#after-an-alarm-nobody-new-gets-in), and `invalid_dpop_proof` that
the application has to sign its requests. `not_as_shown` means that something else has
arrived than the application says that it [has shown](#sign-what-somebody-has-seen).

Every action *on* another account also requires the caller to hold all of that
account's permissions, and nobody can grant a permission they don't hold.

### Look for people

`GET /users` alone lists everybody. With `?search=`, `?after=` or `?limit=` (1 to 500, otherwise 50),
the answer is `{"users": [...], "more_after": "matilda"}`: those with the text somewhere in their
username, name or address, by username. If `more_after` isn't `null`, ask again with it as `after`.

### Sign what somebody has seen

An application that signs its requests (DPoP) signs the address. That says which account it
is about, by a number that no administrator has read, and not what is in the request. It
can add that to the same proof, as the claim `iams_change`:

```json
{"htm": "POST", "htu": "https://id.acme.example/admin/v1/users/0f…/roles", "ath": "…", "jti": "…", "iat": 1798434250,
 "iams_change": {"user": "matilda", "role": "helpdesk", "hours": 8}}
```

Say what was on the screen, not what the API has answered. The key keeper refuses the change if it comes down to anything
else. Without the claim, everything is as before.

| To | `iams_change` has |
| --- | --- |
| change an account | `user` (its username), and what is new: `email`, `role`, `for_emergencies` if it is `true`, `source` for another system. A role for some hours also has `hours`, as in the request, or `until` |
| create one | `user`, `email`, `name` (what people read), and whichever is `true` of `for_emergencies`, `decoy`, `password` (there is one already) |
| approve a request | the same as for the change, and `change`: `mfa_reset`, `email`, `role` (with `until` if it ends) or `enable` |
| create a role | `role`, `permissions` |
| register an application | `name`, `redirect_uris`, `scopes` (`["openid"]` if it only knows SAML), `saml` with what is in the request, and `public`, `own_sign_in`, `networks`, `backchannel_logout_uri`, `post_logout_redirect_uris` if they are in the request |
| change one | `name`, and what is new: `networks`, `backchannel_logout_uri`, `post_logout_redirect_uris`, `own_sign_in`, or `saml` with all of its settings. A new secret has only the name |

The order in lists doesn't matter. A change that brings public keys along (`jwks`) can't have this claim.

## Account API (`/account/v1`, needs the `iams:account` scope)

`GET /me` · `GET /password` · `POST /password` · `POST /mfa/totp/enroll` ·
`POST /mfa/totp/confirm` (returns 10 recovery codes) · `POST /mfa/totp/disable` ·
`POST /mfa/recovery-codes` · `POST /sessions/revoke` (sign out everywhere) ·
`GET /mfa/passkeys` · `POST /mfa/passkeys` (offers to add one at the next
sign-in) · `DELETE /mfa/passkeys/{id}`.
MFA changes need a sign-in within the last 10 minutes.

`POST /password` takes `{"current_password", "new_password"}`, or both encrypted so
that nothing between the application and the key keeper can read them: `GET
/password` returns a `public_key` and a `challenge`, good for one change. Encrypt
`{"password", "new_password"}`, filled up with spaces to a multiple of 256 bytes, with
HPKE (RFC 9180, the `suite` and `info` are in the answer; the challenge as it is
goes in as `aad`), and send `{"challenge", "sealed"}` with the encapsulated key and
the ciphertext, one after the other in base64url.
[`password.js`](../crates/iams-server/src/password.js) shows how to do that with what
browsers have built in.
