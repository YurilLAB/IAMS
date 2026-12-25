//! Text that must not end up in a log or stay in memory.

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

/// A password, code or token on its way through the program. It is wiped from
/// memory when dropped, never shown by `{:?}`, and compared in constant time.
#[derive(Clone, Default)]
pub struct Secret(Zeroizing<String>);

impl Deref for Secret {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Self {
        Self(Zeroizing::new(s))
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        s.to_string().into()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(secret)")
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        crate::hash::ct_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for Secret {}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_usable_but_never_shown() {
        #[derive(Debug, Deserialize)]
        struct Form {
            password: Secret,
        }
        let form: Form = serde_json::from_str(r#"{"password":"hunter2 \u00fc"}"#).unwrap();
        assert_eq!(&*form.password, "hunter2 ü");
        assert_eq!(form.password, Secret::from("hunter2 ü"));
        assert_ne!(form.password, Secret::from("hunter2"));
        assert_eq!(format!("{form:?}"), "Form { password: (secret) }");
        assert!(!format!("{:#?}", Some(form.password.clone())).contains("hunter"));
    }
}
