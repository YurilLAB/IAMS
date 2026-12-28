//! Telling applications that somebody was signed out (OpenID Connect
//! Back-Channel Logout 1.0).
//!
//! A new password or a disabled account ends every token that IAMS has issued,
//! but not the session that an application has made of one. Whoever has stolen
//! that goes on as if nothing had happened, unless the application is told.
//!
//! What triggers it is the signed date in the account itself, when it is saved.
//! So it doesn't matter why somebody was signed out, and nobody can forget to
//! mention it.

use std::fmt::Debug;

use iams_core::model::User;
use serde::Serialize;
use serde_json::{Value, json};

/// How long after somebody was signed out applications can still be told.
pub const TELL_WITHIN: u64 = 10 * 60;
/// How long one message is good for. The standard recommends two minutes at most.
pub const TOKEN_TTL: u64 = 120;
/// What the message is about.
pub const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Hears of it when somebody is signed out.
pub trait SignOuts: Debug + Send + Sync {
    /// This account has been saved, and that ended `what`.
    fn signed_out(&self, user: &User, what: Ended);
}

/// What was ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// All sessions of somebody.
    Everywhere,
    /// The one with this ID.
    Session(String),
}

/// Whether applications should hear now of something that happened then.
pub fn is_due(at: u64, now: u64) -> bool {
    // Clocks of several servers are never quite the same.
    at > 0 && at <= now.saturating_add(60) && now <= at.saturating_add(TELL_WITHIN)
}

/// Whether saving `user` can be news.
pub fn may_be_news(user: &User, now: u64) -> bool {
    is_due(user.tokens_valid_after, now) || user.ended_sessions.iter().any(|s| is_due(s.at, now))
}

/// Whom saving `user` signs out, and where. `before` is the genuine record that was
/// there. Without one, it may have been news.
///
/// Later changes to the account must not send another message: that would end
/// the session of somebody who has just signed in again.
pub fn news(before: Option<&User>, user: &User, now: u64) -> Vec<Ended> {
    let at = user.tokens_valid_after;
    if is_due(at, now) && before.is_none_or(|b| b.tokens_valid_after < at) {
        return vec![Ended::Everywhere];
    }
    let ended = user.ended_sessions.iter().filter(|s| is_due(s.at, now));
    let ended = ended.filter(|s| before.is_none_or(|b| !b.has_ended(&s.id)));
    ended.map(|s| Ended::Session(s.id.clone())).collect()
}

/// The message. Without a `sid`, it is about every session of this person. Never a
/// `nonce`, or somebody could take it for an ID token.
#[derive(Debug, Serialize)]
pub(crate) struct LogoutClaims<'a> {
    pub iss: &'a str,
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub aud: &'a str,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    pub events: Value,
}

impl LogoutClaims<'_> {
    pub(crate) fn events() -> Value {
        json!({ EVENT: {} })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_core::TenantId;

    #[test]
    fn only_the_change_itself_is_news() {
        let now = 1_800_000_000;
        let at = |at: u64| {
            let mut user = User::new(TenantId::generate(), "alice".into(), 1);
            user.tokens_valid_after = at;
            user
        };
        let long_ago = now - TELL_WITHIN - 1;
        for (before, after, is_it) in [
            (Some(0), now, true),
            (Some(long_ago), now, true),
            (Some(now - 5), now, true),
            (None, now, true),
            (None, now - TELL_WITHIN, true),
            (Some(0), now + 60, true),
            // Something else has changed.
            (Some(now), now, false),
            (Some(now), now - 5, false),
            // Never, too long ago, or not yet.
            (Some(0), 0, false),
            (None, 0, false),
            (Some(0), long_ago, false),
            (Some(0), now + 61, false),
            (Some(0), u64::MAX, false),
        ] {
            let before = before.map(at);
            let found = news(before.as_ref(), &at(after), now);
            let expected: &[_] = if is_it { &[Ended::Everywhere] } else { &[] };
            assert_eq!(found, expected, "{before:?} {after}");
            assert!(!is_it || may_be_news(&at(after), now));
        }
    }

    #[test]
    fn so_is_each_session_that_was_ended() {
        let now = 1_800_000_000;
        let with = |ended: &[(&str, u64)]| {
            let mut user = User::new(TenantId::generate(), "alice".into(), 1);
            for (id, at) in ended {
                user.end_session(id, now + 5000, *at);
            }
            user
        };
        let of = |ids: &[&str]| -> Vec<Ended> {
            let ids = ids.iter().map(|id| Ended::Session((*id).into()));
            ids.collect()
        };
        let (one, two) = (with(&[("a", now - 5)]), with(&[("a", now - 5), ("b", now)]));
        assert_eq!(news(Some(&with(&[])), &one, now), of(&["a"]));
        assert_eq!(news(Some(&one), &two, now), of(&["b"]));
        assert_eq!(news(None, &two, now), of(&["a", "b"]));
        assert!(news(Some(&two), &two, now).is_empty() && may_be_news(&two, now));
        // Too long ago.
        let old = with(&[("a", now - TELL_WITHIN - 1)]);
        assert!(news(None, &old, now).is_empty() && !may_be_news(&old, now));
        // All of them, which says it for each.
        let mut all = two.clone();
        all.tokens_valid_after = now;
        assert_eq!(news(Some(&with(&[])), &all, now), [Ended::Everywhere]);
    }
}
