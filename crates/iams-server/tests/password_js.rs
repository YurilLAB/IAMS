//! `password.js`, run by Node.js in place of a browser: the key keeper has to
//! understand what it sends.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};

use iams_crypto::{b64, hpke};
use iams_oidc::authority::TYPED_PASSWORD;
use serde_json::{Value, json};

/// Just enough of a page. Prints what each form would send.
const BROWSER: &str = r#"
const [script, forms] = JSON.parse(require("fs").readFileSync(0));
globalThis.window = { crypto: require("crypto").webcrypto, TextEncoder, addEventListener() {} };
const sent = [];
const pages = forms.map(({ key, challenge, password }) => {
  const input = (name, value) => ({ name, value, removeAttribute() { this.name = ""; } });
  const field = input("password", password);
  const sealed = { value: "" };
  const form = {
    dataset: { key, for: challenge },
    elements: { sealed },
    querySelectorAll: () => [field, input("new_password", password + "2")],
    addEventListener: (_, f) => { form.press = f; },
    submit: () => sent.push({ sealed: sealed.value, name: field.name, kept: field.value }),
  };
  return form;
});
globalThis.document = { querySelectorAll: () => pages };
new Function(script)();
(async () => {
  for (const form of pages) {
    const before = sent.length;
    for (let i = 0; i < 3; i++) form.press({ preventDefault() {} });
    while (sent.length === before) await new Promise((r) => setTimeout(r, 1));
  }
  await new Promise((r) => setTimeout(r, 50));
  console.log(JSON.stringify(sent));
})();
"#;

#[test]
fn the_key_keeper_understands_the_page() {
    let key = hpke::PrivateKey::derive(&[7; 32]);
    let long = "ä".repeat(256);
    let passwords = [
        "x",
        "correct horse battery staple",
        r#"with "quotes" and \backslashes\"#,
        "pässwörd 🔑\u{0} \u{2028}</script>",
        "  spaces  ",
        &long,
    ];
    let forms: Vec<_> = passwords
        .iter()
        .enumerate()
        .map(|(n, password)| {
            let challenge = format!("challenge-{n}");
            json!({ "key": b64::encode(key.public()), "challenge": challenge, "password": password })
        })
        .collect();

    let node = Command::new("node")
        .args(["-e", BROWSER])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut node = match node {
        Err(e) if e.kind() == ErrorKind::NotFound && std::env::var_os("CI").is_none() => {
            eprintln!("note: skipped, this takes Node.js");
            return;
        }
        started => started.unwrap(),
    };
    let input = json!([include_str!("../src/password.js"), forms]).to_string();
    let mut stdin = node.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    let output = node.wait_with_output().unwrap();
    assert!(output.status.success());

    let sent: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(sent.len(), passwords.len(), "each form once");
    let mut lengths = Vec::new();
    for (n, (sent, password)) in sent.iter().zip(passwords).enumerate() {
        let message = b64::decode(sent["sealed"].as_str().unwrap()).unwrap();
        lengths.push(message.len());
        let open = |challenge: &str| key.open(TYPED_PASSWORD, challenge.as_bytes(), &message);
        let text = open(&format!("challenge-{n}")).expect("readable");
        assert!(open("another").is_none());
        let typed: Value = serde_json::from_slice(&text).unwrap();
        let new = format!("{password}2");
        assert_eq!(typed, json!({ "password": password, "new_password": new }));
        // A field without a name isn't sent, but password managers see it.
        assert_eq!(
            (&sent["name"], &sent["kept"]),
            (&json!(""), &json!(password))
        );
    }
    // The length says nothing about an ordinary password.
    let (long, ordinary) = lengths.split_last().unwrap();
    assert!(ordinary.iter().all(|l| l == &ordinary[0]) && long > &ordinary[0]);
    iams_core::conformance::observed("password-js");
}
