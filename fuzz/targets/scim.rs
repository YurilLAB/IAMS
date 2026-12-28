//! What another system says about who works there.
//!
//! Whatever else is in a request: if it says that somebody has left, that is heard,
//! and nobody is taken for somebody who is there unless it says so.

#![no_main]

use iams_oidc::provisioning::Says;
use iams_server::scim::{Heard, USER, Wrong, read_filter, read_patch, read_user};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value, json};

fn active(heard: Result<Heard, Wrong>) -> Option<bool> {
    heard.and_then(|h| h.about("dana")).ok()?.active
}

/// Without anything that could be about whether somebody is there.
fn silent(object: &Map<String, Value>) -> Map<String, Value> {
    let all = object.iter();
    let rest = all.filter(|(name, _)| {
        let mut name = name.trim().to_ascii_lowercase();
        let schema = USER.to_ascii_lowercase();
        while let Some(rest) = name.strip_prefix(&schema) {
            name = rest.trim_start_matches(':').into();
        }
        !name.is_empty() && name != "active"
    });
    rest.map(|(k, v)| (k.clone(), v.clone())).collect()
}

fuzz_target!(|data: &[u8]| {
    let (Some((which, body)), true) = (data.split_first(), data.len() < 10_000) else {
        return;
    };
    let gone = [
        json!(false),
        json!("False"),
        json!(" false"),
        json!([{ "value": "False" }]),
        json!({ "value": false }),
    ];
    let names = [
        "active",
        "Active",
        &format!("{USER}:active"),
        &format!("{USER}:ACTIVE"),
    ];
    let gone = &gone[usize::from(which % 5)];
    let name = names[usize::from(which / 5 % 4)];

    let (user, patch) = (read_user(body), read_patch(body));
    if let Ok(Value::Object(object)) = serde_json::from_slice(body) {
        let text = Value::from(object.clone()).to_string().to_lowercase();
        for heard in [user.clone(), patch.clone()] {
            assert!(
                active(heard) != Some(true) || text.contains("true"),
                "{text}"
            );
        }

        let mut left = silent(&object);
        assert_eq!(
            active(read_user(Value::from(left.clone()).to_string().as_bytes())),
            None
        );
        left.insert(name.into(), gone.clone());
        let left = Value::from(left).to_string();
        assert_eq!(active(read_user(left.as_bytes())), Some(false), "{left}");

        // Whatever was said before.
        let (key, mut all) = object
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("operations"))
            .and_then(|(k, v)| Some((k.clone(), v.as_array()?.clone())))
            .unwrap_or_else(|| ("Operations".into(), vec![object.clone().into()]));
        all.push(match which % 2 {
            0 => json!({ "op": "Replace", "path": name, "value": gone }),
            _ => json!({ "op": "replace", "value": { (name): gone } }),
        });
        let left = json!({ (key): all }).to_string();
        assert_eq!(active(read_patch(left.as_bytes())), Some(false), "{left}");
    }
    // What is understood once is understood the same way again.
    if let Ok(Says {
        email: Some(email), ..
    }) = user.and_then(|h| h.about("dana"))
    {
        let again = json!({ "emails": [{ "value": email }] }).to_string();
        let again = read_user(again.as_bytes()).and_then(|h| h.about("dana"));
        assert_eq!(again.map(|s| s.email), Ok(Some(email)));
    }

    if let Ok(text) = std::str::from_utf8(body) {
        let _ = read_filter(Some(text));
        let asked = format!("userName eq {}", json!(text));
        assert_eq!(read_filter(Some(&asked)).as_deref(), Ok(text));
    }
});
