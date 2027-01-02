//! Kinds of sign-in (`AuthnContextClassRef`): what an application asks for, and what it
//! hears.

/// With a password or something better, over TLS.
pub const PASSWORD: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
/// With a second factor, or a passkey.
pub const STRONG: &str = "https://refeds.org/profile/mfa";

const PLAIN: [&str; 3] = [
    PASSWORD,
    "urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
    "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified",
];
/// The second one is what Microsoft calls it.
const WITH_SECOND_FACTOR: [&str; 2] = [STRONG, "http://schemas.microsoft.com/claims/multipleauthn"];

/// What to call a sign-in, of the kinds in `asked`. Nothing if it is none of them, or if
/// IAMS doesn't know them. Whatever is stronger than what was asked for counts as that.
pub fn name(asked: &[String], is_strong: bool) -> Option<&'static str> {
    let among = |known: &[&'static str]| {
        let asked = |k: &&&'static str| asked.iter().any(|a| a == **k);
        known.iter().find(asked).copied()
    };
    match asked {
        [] if is_strong => Some(STRONG),
        [] => Some(PASSWORD),
        _ => {
            let strong = is_strong.then(|| among(&WITH_SECOND_FACTOR)).flatten();
            strong.or_else(|| among(&PLAIN))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_strong_as_the_application_wants_it() {
        let ask = |asked: &[&str], is_strong| {
            let asked: Vec<_> = asked.iter().map(ToString::to_string).collect();
            name(&asked, is_strong)
        };
        let microsoft = WITH_SECOND_FACTOR[1];
        assert_eq!(
            (ask(&[], false), ask(&[], true)),
            (Some(PASSWORD), Some(STRONG))
        );
        for plain in PLAIN {
            assert_eq!(
                (ask(&[plain], false), ask(&[plain], true)),
                (Some(plain), Some(plain))
            );
        }
        for strong in WITH_SECOND_FACTOR {
            assert_eq!(
                (ask(&[strong], false), ask(&[strong], true)),
                (None, Some(strong))
            );
            // Either will do.
            let either = [PLAIN[1], strong];
            assert_eq!(
                (ask(&either, false), ask(&either, true)),
                (Some(PLAIN[1]), Some(strong))
            );
        }
        let card = "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI";
        assert_eq!((ask(&[card], true), ask(&[""], true)), (None, None));
        assert_eq!(ask(&[card, microsoft], true), Some(microsoft));
    }
}
