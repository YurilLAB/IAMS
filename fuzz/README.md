# Fuzzing

These programs make up input for hours, keep whatever reaches new code, and go on from
there. Each of them also knows what must never happen, whatever comes in:

| Target | Input | Never |
| --- | --- | --- |
| `pages` | One or more whole requests to a server with accounts and an application | An error 500, a token, code or SAML statement for whoever knows no password, the same for a copied session cookie, text that breaks out of its page, a redirect to elsewhere |
| `tokens` | Access tokens, DPoP proofs, proofs of browsers, assertions and keys of applications, signed or not | One that counts without a signature, or for something other than what it says; a key for which every signature is right |
| `passkeys` | What a browser and an authenticator send | Anybody getting in without the private key, or with a page of another site |
| `scim` | What another system says about who works there | Somebody who has left and is taken for one who is still there |
| `saml` | Requests of applications that only know SAML, and names of people for the answers | A document that another library refuses, or sees something else in; a name that breaks out of its place |
| `fields` | Names, addresses, scopes, codes, credentials | An address that sends codes in the clear or carries out code; a value that is accepted once and refused when it is read again |

```sh
cargo install cargo-fuzz --locked
cargo fuzz run --sanitizer none pages -- -max_total_time=600 -dict=fuzz/seeds/pages.words fuzz/corpus/pages fuzz/seeds/pages
cargo fuzz run --sanitizer none tokens -- -max_total_time=600 fuzz/corpus/tokens fuzz/seeds/tokens
```

The usual stable compiler will do. IAMS has no `unsafe` code, so there is nothing for a
memory sanitizer to find in it, and it is much faster without one.

What it finds is in `fuzz/artifacts/`. Run it again with that file as the only
argument, and turn it into an ordinary test where the mistake is. If it can be used against
servers that are running, [report it privately](../SECURITY.md) first.

`fuzz/corpus/` grows by itself and isn't kept in git. `fuzz/seeds/` is small enough to read,
and is where every run begins. In `pages`, what is in braces is filled in, such as a
cookie that fits; see the beginning of [`targets/pages.rs`](targets/pages.rs).
