//! One sign-in for several applications.
//!
//! Whoever has signed in gets a cookie with what they have shown, sealed by the
//! authority. For the next application, that will do. It is in no store: whoever
//! reads that gets nobody's session, and there is nothing to share between
//! instances but the key. What has ended before its time is in the account, which
//! is signed.
//!
//! Cookies get stolen, by programs on somebody's computer or by a page in the
//! middle, and thieves use them somewhere else. So
//!
//! * **a browser that can make a key for it has to show that it still has it**,
//!   every few minutes ([`iams_crypto::dbsc`]). It can't be copied;
//! * **for all others, it only works in the network where it was made**;
//! * **it never opens IAMS itself**, neither the account nor the administration.
//!
//! A server that somebody else has taken over sees the cookies of those who come
//! by. It gets no further with them than a thief who is in the same network, and it
//! gets no code for any application more often than somebody could open one.

use iams_audit::{Event, Outcome};
use iams_core::model::User;
use iams_core::{TenantId, UserId, validate};
use iams_crypto::dbsc::Proof;
use iams_crypto::{VerifyingKey, hash, random};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Grant, LocalAuthority, Request, count};
use crate::authority::policies::{Computer, Visit};
use crate::authority::{
    BoundSession, Finished, Going, Here, NewSession, Presence, Refusal, SessionOf, network_of,
};
use crate::defence::SESSION_OVERUSED;
use crate::discovery::{SESSION_BIND_PATH, SESSION_REFRESH_PATH};

const SESSION: &[u8] = b"iams/session/v1";
const BOUND: &[u8] = b"iams/session-bound/v1";
const HERE: &[u8] = b"iams/session-here/v1";
const CHALLENGE: &[u8] = b"iams/session-challenge/v1";

/// So long, a browser doesn't have to show again that it has the key.
pub const HERE_SECS: u64 = 10 * 60;
/// Browsers answer at once. If one is about to, its computer may go to sleep.
const CHALLENGE_SECS: u64 = 5 * 60;
const HOUR: u64 = 60 * 60;
/// Nobody opens more applications in an hour. One that sends people here again and
/// again gets a page to stop at.
const MOST_AN_HOUR: u32 = 30;
/// The cookie has the count, and an honest server sends the latest one. Several
/// pages can come at once, though, when a browser starts again.
const MOST_COPIES_AN_HOUR: u32 = 100;

/// It was good, but not here.
const NO_KEY: &str = "no proof that it is the same computer";
const ELSEWHERE: &str = "another network";
/// Whoever sends an old copy of their own cookie gets past the count in it. So does
/// somebody who has stolen it, or who sees what comes by in the server.
const OVERUSED: &str = "too many copies";

/// What is in the cookie.
#[derive(Clone, Serialize, Deserialize)]
struct Session {
    id: String,
    user: UserId,
    tenant: TenantId,
    /// When they signed in, and how.
    at: u64,
    amr: Vec<String>,
    ends: u64,
    last: u64,
    /// How often in how long.
    uses: (u32, u64),
    network: Option<String>,
    /// That of the browser, once it has made one.
    key: Option<Value>,
    /// Whether the account had known the browser for a while.
    #[serde(default)]
    known: bool,
}

/// By what a browser knows a session that it has made a key for. It sends this along
/// when it shows the key, and no cookies if a page of another site has sent it here.
/// It is no secret, and good for nothing else.
#[derive(Serialize, Deserialize)]
struct Bound {
    id: String,
    user: UserId,
    at: u64,
    ends: u64,
    key: Value,
}

/// Why somebody has to sign in.
type No = &'static str;

/// The same key for whoever has it, however it is written.
fn key_of(jwk: &Value) -> Option<VerifyingKey> {
    VerifyingKey::from_jwk(jwk).ok()
}

impl LocalAuthority {
    /// For whoever has just signed in, unless there are no sessions. If the browser
    /// has one of theirs already, it goes on: applications know that one, and they
    /// all have to hear when it ends.
    pub(super) fn begin_session(
        &self,
        user: &User,
        at: u64,
        amr: &[String],
        ip: Option<&str>,
        known: bool,
        before: Option<&str>,
    ) -> Option<(String, NewSession)> {
        let max = self.rules.read().session_max;
        // An account for emergencies is for one thing at a time.
        if max == 0 || user.for_emergencies {
            return None;
        }
        let now = self.now();
        let before = before.and_then(|cookie| self.session(cookie).ok());
        let before = before.filter(|s| {
            let is_over = now >= s.ends || user.has_ended(&s.id);
            s.user == user.id && !is_over && self.still_counts(user, s.at)
        });
        let session = Session {
            id: before.map_or_else(random::token, |s| s.id),
            user: user.id,
            tenant: user.tenant_id,
            at,
            amr: amr.to_vec(),
            ends: at.saturating_add(max),
            last: now,
            uses: (0, now),
            network: ip.and_then(network_of),
            key: None,
            known,
        };
        let cookie = self.new_session(&session);
        Some((session.id, cookie))
    }

    fn new_session(&self, session: &Session) -> NewSession {
        let is_bound = session.key.is_some();
        NewSession {
            cookie: self.seal(SESSION, session),
            challenge: (!is_bound).then(|| self.session_challenge(&session.id)),
        }
    }

    fn session(&self, cookie: &str) -> Result<Session, Refusal> {
        // Anybody can send anything as a cookie.
        self.open(SESSION, cookie).ok_or(Refusal::Expired)
    }

    /// Whether it is good for anything at all.
    fn is_alive(&self, session: &Session) -> bool {
        let idle_until = session.last.saturating_add(self.rules.read().session_idle);
        !self.is_over(session.at, session.ends) && self.now() < idle_until
    }

    fn is_over(&self, at: u64, ends: u64) -> bool {
        let max = at.saturating_add(self.rules.read().session_max);
        self.now() >= ends.min(max)
    }

    /// Whether it was sent by the browser that it was made for, as far as anybody
    /// can tell.
    fn is_at_home(&self, s: &Session, here: Option<&str>, ip: Option<&str>) -> Result<(), No> {
        if let Some(key) = &s.key {
            let shown = here.and_then(|here| self.open::<(String, u64)>(HERE, here));
            let key = key_of(key);
            // The same session can have another key, when somebody signs in again.
            return match (shown, key) {
                (Some((kid, until)), Some(key)) if kid == key.kid() && self.now() < until => Ok(()),
                _ => Err(NO_KEY),
            };
        }
        if self.rules.read().session_same_network && ip.and_then(network_of) != s.network {
            return Err(ELSEWHERE);
        }
        Ok(())
    }

    /// Whether `user` can go on to what was requested without signing in. `user` is
    /// as they are now.
    fn may_go_on(
        &self,
        request: &Request,
        session: &Session,
        here: Option<&str>,
        user: &User,
        ip: Option<&str>,
    ) -> Result<Result<Going, No>, Refusal> {
        if (session.user, session.tenant) != (user.id, user.tenant_id) {
            return Err(Refusal::forbidden("go on as somebody else"));
        }
        let now = self.now();
        let (wish, at) = (&request.wish, session.at);
        let is_long_ago = |max: u64| now.saturating_sub(at) > max;
        let has_passkey = ["hwk", "swk"].iter().any(|m| is_in(&session.amr, m));
        let is_for_iams = request.scopes.iter().any(|s| s.starts_with("iams:"));
        let no = if !self.is_alive(session)
            || user.has_ended(&session.id)
            || !self.is_on(user)
            || !self.still_counts(user, at)
        {
            "it is over"
        } else if user.for_emergencies || request.tenant != user.tenant_id {
            "another kind of account"
        } else if now >= self.password_due_at(&session.amr, at) {
            "the password has to be compared with leaked ones"
        } else if is_for_iams || request.own_sign_in {
            "the application takes a sign-in of its own"
        } else if wish.fresh
            || wish.max_age.is_some_and(is_long_ago)
            || (wish.passkey && !has_passkey)
        {
            "the application asks for another sign-in"
        } else if session.uses.0 >= MOST_AN_HOUR && now < session.uses.1 + HOUR {
            "too often"
        } else if let Err(no) = self.is_at_home(session, here, ip) {
            no
        } else if self.is_overused(&session.id) {
            OVERUSED
        } else if wish.select || validate::is_on_this_computer(&request.redirect_uri) {
            // Any program could have opened the browser and be waiting there.
            return Ok(Ok(Going::Ask));
        } else {
            return Ok(Ok(Going::Ahead));
        };
        Ok(Err(no))
    }

    /// What the policies of their organisation have to say about.
    fn visit<'a>(
        &self,
        request: &'a Request,
        session: &'a Session,
        user: &'a User,
        address: Option<&'a str>,
        managed: bool,
    ) -> Visit<'a> {
        Visit {
            user,
            client: &request.client,
            for_admins: false,
            amr: &session.amr,
            address,
            computer: Computer {
                known: session.known,
                managed,
            },
            confirmed: None,
            now: self.now(),
        }
    }

    pub(in crate::authority) fn session_of(
        &self,
        session: String,
    ) -> Result<Option<SessionOf>, Refusal> {
        let session = self.session(&session).ok().filter(|s| self.is_alive(s));
        Ok(session.map(|s| SessionOf {
            id: s.id,
            user: s.user,
            at: s.at,
            ends: s.ends,
        }))
    }

    pub(in crate::authority) fn can_go_on(
        &self,
        request: String,
        session: String,
        here: Option<String>,
        user: Box<User>,
        ip: Option<String>,
        managed: bool,
    ) -> Result<Going, Refusal> {
        let user = self.current(&user)?;
        let request = self.opened_request(&request)?;
        let session = self.session(&session)?;
        let (here, from) = (here.as_deref(), ip.as_deref());
        let no = match self.may_go_on(&request, &session, here, &user, from)? {
            Ok(going) => {
                let visit = self.visit(&request, &session, &user, from, managed);
                let against = self.policies.lock().check(&visit).err();
                // Whatever else is against it doesn't change if they sign in again, so
                // they hear of it as they go on.
                let sign_in = against.is_some_and(|(_, missing)| missing.is_about_signing_in());
                return Ok(if sign_in { Going::SignIn } else { going });
            }
            Err(no) => no,
        };
        if no == OVERUSED {
            self.note_overuse(&user, &session, &request, ip)?;
        } else if [NO_KEY, ELSEWHERE].contains(&no) {
            // They may have moved, or somebody else has the cookie.
            self.record(
                Event::new(user.id.to_string(), "session.refused", Outcome::Denied)
                    .tenant(user.tenant_id)
                    .ip(ip)
                    .detail("reason", no)
                    .detail("session", &session.id)
                    .detail("client_id", &request.client),
            )?;
        }
        Ok(Going::SignIn)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::authority) fn go_on(
        &self,
        request: String,
        session: String,
        here: Option<String>,
        user: Box<User>,
        code_hash: String,
        ip: Option<String>,
        managed: bool,
    ) -> Result<Finished, Refusal> {
        if self.release.is_some() {
            return Err(crate::authority::release::denied());
        }
        let user = self.current(&user)?;
        let request = self.opened_request(&request)?;
        let mut session = self.session(&session)?;
        let now = self.now();
        let going = self.may_go_on(&request, &session, here.as_deref(), &user, ip.as_deref())?;
        if request.exp <= now || going.is_err() {
            if going == Err(OVERUSED) {
                self.note_overuse(&user, &session, &request, ip)?;
            }
            return Err(Refusal::Expired);
        }
        let most = (MOST_COPIES_AN_HOUR, HOUR);
        let is_usual = {
            let continued = &mut self.memory.lock().continued;
            count(continued, session.id.clone(), most, now)
        };
        if !is_usual {
            self.note_overuse(&user, &session, &request, ip)?;
            return Err(Refusal::Expired);
        }
        let visit = self.visit(&request, &session, &user, ip.as_deref(), managed);
        let computer = visit.computer;
        self.check_policies(&visit)?;
        if now >= session.uses.1 + HOUR {
            session.uses = (0, now);
        }
        session.uses.0 += 1;
        session.last = now;
        self.record(
            Event::new(user.id.to_string(), "auth.continued", Outcome::Success)
                .tenant(user.tenant_id)
                .ip(ip.clone())
                .detail("client_id", &request.client)
                .detail("session", &session.id)
                .detail("bound", session.key.is_some()),
        )?;
        let grant = Grant {
            user: user.id,
            tenant: user.tenant_id,
            auth_time: session.at,
            amr: session.amr.clone(),
            settled: false,
            sid: Some(session.id.clone()),
            computer,
            ..self.grant_for_code(&request, code_hash, ip.as_deref())
        };
        Ok(self.finished(request, &grant, &user, Some(self.new_session(&session))))
    }

    /// Whether this session has been used as often as any may be, in this hour.
    fn is_overused(&self, id: &str) -> bool {
        let now = self.now();
        let continued = &self.memory.lock().continued;
        let tally = continued.get(id);
        tally.is_some_and(|t| t.count >= MOST_COPIES_AN_HOUR && !t.is_over(HOUR, now))
    }

    /// Once an hour for each session, however often somebody tries.
    fn note_overuse(
        &self,
        user: &User,
        session: &Session,
        request: &Request,
        ip: Option<String>,
    ) -> Result<(), Refusal> {
        let now = self.now();
        let is_first = {
            let overused = &mut self.memory.lock().overused;
            count(overused, session.id.clone(), (1, HOUR), now)
        };
        if !is_first {
            return Ok(());
        }
        self.record(
            Event::new(user.id.to_string(), SESSION_OVERUSED, Outcome::Denied)
                .tenant(user.tenant_id)
                .target(user.id)
                .ip(ip)
                .detail("username", &user.username)
                .detail("session", &session.id)
                .detail("client_id", &request.client),
        )
    }

    // ---- the key of the browser ----------------------------------------

    /// `id` is that of a session without a key, or of the key.
    fn session_challenge(&self, id: &str) -> String {
        // The number makes each of them another one.
        let number = random::token();
        self.seal(CHALLENGE, &(id, self.now() + CHALLENGE_SECS, number))
    }

    /// Fails unless `proof` answers a challenge that was made for `id`, for the first
    /// time.
    fn is_answer(&self, proof: &Proof<'_>, id: &str) -> Result<(), Refusal> {
        let wrong = || Refusal::Wrong("no such challenge".into());
        let challenge = proof.challenge().ok_or_else(wrong)?;
        let opened: Option<(String, u64, String)> = self.open(CHALLENGE, challenge);
        let (made_for, until, _) = opened.ok_or_else(wrong)?;
        let now = self.now();
        if made_for != id || now >= until {
            return Err(wrong());
        }
        let once = hash::fingerprint(challenge);
        let is_new = self.answered.first_time(&once, until, now)?;
        is_new.then_some(()).ok_or_else(wrong)
    }

    fn here(&self, key: &VerifyingKey) -> String {
        self.seal(HERE, &(key.kid(), self.now() + HERE_SECS))
    }

    pub(in crate::authority) fn bind_session(
        &self,
        session: String,
        proof: String,
        ip: Option<String>,
    ) -> Result<BoundSession, Refusal> {
        if self.release.is_some() {
            return Err(crate::authority::release::denied());
        }
        let mut session = self.session(&session)?;
        if !self.is_alive(&session) {
            return Err(Refusal::Expired);
        }
        let elsewhere = |no: No| Refusal::Wrong(no.into());
        // A session with a key is at home nowhere without it, so it gets no other one.
        self.is_at_home(&session, None, ip.as_deref())
            .map_err(elsewhere)?;
        let read = Proof::read(&proof);
        let url = format!("{}{SESSION_BIND_PATH}", self.rules.read().issuer);
        let read = read.and_then(|proof| Some((proof.new_key(&url)?, proof)));
        let (key, proof) = read.ok_or_else(|| Refusal::Wrong("no proof".into()))?;
        self.is_answer(&proof, &session.id)?;
        session.key = Some(key.jwk().clone());
        // From now on, it doesn't matter where they are.
        session.network = None;
        let bound = Bound {
            id: session.id.clone(),
            user: session.user,
            at: session.at,
            ends: session.ends,
            key: key.jwk().clone(),
        };
        Ok(BoundSession {
            name: self.seal(BOUND, &bound),
            cookie: self.seal(SESSION, &session),
            here: self.here(&key),
        })
    }

    pub(in crate::authority) fn show_here(
        &self,
        name: String,
        proof: Option<String>,
    ) -> Result<Here, Refusal> {
        if self.release.is_some() {
            return Err(crate::authority::release::denied());
        }
        let bound = self.open::<Bound>(BOUND, &name);
        let bound = bound.filter(|b| !self.is_over(b.at, b.ends));
        let bound = bound.and_then(|b| Some((key_of(&b.key)?, b)));
        let (key, bound) = bound.ok_or(Refusal::Expired)?;
        let url = format!("{}{SESSION_REFRESH_PATH}", self.rules.read().issuer);
        let proof = proof.as_deref().and_then(Proof::read);
        let is_good = |proof: &Proof<'_>| {
            proof.is_from(&key, &url) && self.is_answer(proof, key.kid()).is_ok()
        };
        let presence = if proof.is_some_and(|proof| is_good(&proof)) {
            Presence::Shown(self.here(&key))
        } else {
            Presence::Challenge(self.session_challenge(key.kid()))
        };
        Ok(Here {
            session: SessionOf {
                id: bound.id,
                user: bound.user,
                at: bound.at,
                ends: bound.ends,
            },
            presence,
        })
    }

    // ---- the end -------------------------------------------------------

    /// `user` without the session that this cookie is for. Whatever else the server
    /// would like to change along with that doesn't matter.
    pub(super) fn without_session(&self, user: &User, cookie: &str) -> Result<User, Refusal> {
        let session = self.session(cookie).ok();
        let session = session.filter(|s| s.user == user.id);
        let session =
            session.ok_or_else(|| Refusal::forbidden("end the session of somebody else"))?;
        let mut user = user.clone();
        user.end_session(&session.id, session.ends, self.now());
        Ok(user)
    }
}

fn is_in(amr: &[String], method: &str) -> bool {
    amr.iter().any(|m| m == method)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use iams_audit::{AuditLog, MemorySink};
    use iams_core::ManualClock;
    use iams_core::password::PasswordHasher;
    use iams_crypto::dbsc::testing::Browser;
    use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey};

    use super::*;
    use crate::ProviderConfig;
    use crate::authority::{Keys, Rules};

    /// Whoever has one session can answer any number of challenges. That uses up nothing
    /// that others need to sign in, nor the other way round.
    #[test]
    fn challenges_are_remembered_apart_from_sign_ins() {
        let config = ProviderConfig {
            session_max: 8 * HOUR,
            ..ProviderConfig::new("http://localhost:8080")
        };
        let key = || SigningKey::generate(Algorithm::EdDSA);
        let now = 1_800_000_000;
        let authority = LocalAuthority::new(
            Keys {
                tokens: Arc::new(KeyRing::new(key())),
                records: key(),
                seal: SealKey::new(&[9; 32]),
                typing: [4; 32].into(),
                decoys: [3; 32].into(),
                saml: [3; 32].into(),
            },
            PasswordHasher::insecure_fast_for_tests(),
            Rules::new(&config, false, None),
            Arc::new(ManualClock::new(now)),
            Arc::new(AuditLog::new(
                [7; 32],
                Box::new(MemorySink::default()),
                None,
            )),
        );
        let alice = User::new(TenantId::generate(), "alice".into(), now);
        let bind = || {
            let begun = authority.begin_session(&alice, now, &[], None, false, None);
            let (_, session) = begun.unwrap();
            let proof = Browser::default().register(&session.challenge.unwrap());
            authority
                .bind_session(session.cookie, proof, None)
                .map(drop)
        };
        let fill = |seen: &crate::seen::Seen| {
            let mut n = 0;
            while matches!(seen.first_time(&n.to_string(), now + HOUR, now), Ok(true)) {
                n += 1;
            }
        };
        fill(&authority.used);
        bind().unwrap();
        fill(&authority.answered);
        let full = bind().unwrap_err();
        assert!(matches!(full, Refusal::Failed(_)), "{full:?}");
        assert!(authority.asserted.first_time("a", now + 1, now).is_ok());
    }
}
