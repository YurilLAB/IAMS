//! Tells administrators when IAMS is attacked, while it is happening.
//!
//! The audit log has everything, but nobody reads it at the right time. The
//! key keeper sets aside the few records that somebody should act on. They go to
//! the system's log, and by e-mail to `email.security_contacts`: the first of a
//! kind at once, more of the same once an hour.
//!
//! Whoever attacks may know that, and do something harmless a thousand times to
//! hide what matters. So kinds don't get in each other's way, what is the same
//! takes one line, and the worst comes first.

use std::collections::HashMap;
use std::fmt::{self, Write};
use std::time::Duration;

use iams_audit::{Bundle, Happened, MOST_ADDRESSES, Record};
use iams_core::UserId;
use iams_oidc::authority::COPIED_KEYS;
use iams_oidc::defence::{
    ACCOUNT_ENABLED, ADMINISTRATOR_ADDED, ADMINISTRATOR_LEFT, ADMINISTRATOR_NOT_APPROVED,
    AFTER_A_RESTART, ALARM, ALARM_ELSEWHERE, ALARM_OPEN, APPLICATION_ACCESS, APPLICATION_ELSEWHERE,
    AUDIT_LOG_BEGUN, AUDIT_LOG_CUT, AUDIT_LOG_DIFFERS, AUDIT_LOG_NOT_OUTSIDE,
    AUDIT_LOG_OUTSIDE_AGAIN, AUDIT_LOG_TOUCHED, BACKUP_OVERDUE, BACKUP_RESTORED, BROWSER_SWAPPED,
    COLLECTOR_CHANGED, COUNTS, FRONT_REFUSED, INSTANCE_BEHIND, INSTANCE_CAUGHT_UP, INSTANCE_JOINED,
    INSTANCE_REFUSED, INSTANCE_TWICE, LET_IN, LONG_SILENCE, MASTER_KEY_REPLACED, MESSAGES_MISSING,
    MISTAKE, NOT_APPROVED, NOT_AS_SHOWN, OPERATORS_DIFFER, OPERATORS_SET, ORDERS_MISSING,
    RECORD_OUTDATED, RECORDS_FORGED, RECORDS_GONE, RECORDS_UNCLEAR, RESTARTED, SESSION_OVERUSED,
    SETTINGS_CHANGED, SOURCE_ELSEWHERE, SOURCE_ENDS, STORE_OLDER, TAKEN_BACK, TOO_MANY_LEFT,
    UNRECORDED, is_bait, sign,
};
use iams_oidc::unused::Unused;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

use crate::anchor::{Known, how_to_check};
use crate::mail::Mailer;
use crate::{crashes, operators, when};

/// How long it takes at most until somebody hears of an attack.
pub const LOOK_AROUND_EVERY: Duration = Duration::from_secs(5);
/// Time between messages about the same kind of thing.
const AGAIN_AFTER_SECS: u64 = 60 * 60;
/// Lines in one message, unless there are very many kinds.
pub(crate) const MOST_LINES: usize = 20;
/// So many of a kind in any case.
const LEAST_LINES: usize = 3;

/// What has not been told yet.
#[derive(Debug, Default)]
pub struct Notices {
    waiting: Vec<Bundle>,
    /// When each kind was last told, if that is less than an hour ago.
    told: HashMap<String, u64>,
}

impl Notices {
    /// Add what is new, and get everything that is waiting if any of it can't.
    fn due(&mut self, new: Vec<Bundle>, now: u64) -> Option<Vec<Bundle>> {
        for bundle in new {
            match self.waiting.iter_mut().find(|b| b.kind == bundle.kind) {
                Some(waiting) => waiting.join(bundle),
                None => self.waiting.push(bundle),
            }
        }
        self.told.retain(|_, t| now < *t + AGAIN_AFTER_SECS);
        if self.waiting.iter().all(|b| self.told.contains_key(&b.kind)) {
            return None;
        }
        for bundle in &self.waiting {
            self.told.insert(bundle.kind.clone(), now);
        }
        Some(std::mem::take(&mut self.waiting))
    }

    /// Pass on what the key keeper has set aside, and where the audit log ends. To be
    /// called every few seconds, by the process that sends the mail. Says whether
    /// there was something to send.
    pub fn pass_on(
        &mut self,
        new: Result<Vec<Bundle>, impl fmt::Display>,
        mailer: Option<&Mailer>,
        known: Option<Known>,
    ) -> bool {
        let new = match new {
            Ok(new) => new,
            Err(e) => {
                tracing::error!(error = %e, "cannot ask for notices");
                return false;
            }
        };
        let zone = mailer.map_or(TimeZone::UTC, |m| m.zone().clone());
        for thing in new.iter().flat_map(|bundle| &bundle.things) {
            // The others are logged where they happen, even if this process has
            // been taken over.
            let action = thing.record.action.as_str();
            let is_news = !["decoy.used", ALARM, "system.record_refused"].contains(&action);
            if is_news {
                tracing::warn!(action, times = thing.times, "{}", describe(thing, &zone));
            }
        }
        let Some(mailer) = mailer.filter(|m| m.has_contacts()) else {
            return false;
        };
        let Some(bundles) = self.due(new, mailer.now()) else {
            return false;
        };
        let (subject, mut text) = message(bundles, mailer.issuer(), mailer.zone());
        if let Some(known) = known {
            let _ = write!(text, "\n{}", how_to_check(&known));
        }
        mailer.tell_contacts(&subject, &text);
        true
    }
}

/// What matters least, and so on.
const BY_WEIGHT: [&str; 63] = [
    "attack.ended",
    "bait",
    AUDIT_LOG_OUTSIDE_AGAIN,
    INSTANCE_CAUGHT_UP,
    "auth.held_back",
    "admin.approval_refused",
    APPLICATION_ACCESS,
    ADMINISTRATOR_ADDED,
    "attack.started",
    FRONT_REFUSED,
    SOURCE_ENDS,
    TOO_MANY_LEFT,
    ADMINISTRATOR_LEFT,
    ADMINISTRATOR_NOT_APPROVED,
    "authz.escalation_blocked",
    SESSION_OVERUSED,
    NOT_AS_SHOWN,
    BROWSER_SWAPPED,
    "oauth.code_replay",
    "attack.methods_added",
    "logout.failed",
    "oauth.refresh_reuse",
    "emergency.used",
    BACKUP_OVERDUE,
    LONG_SILENCE,
    MISTAKE,
    RESTARTED,
    UNRECORDED,
    ACCOUNT_ENABLED,
    AUDIT_LOG_NOT_OUTSIDE,
    "system.records_signed",
    AUDIT_LOG_BEGUN,
    BACKUP_RESTORED,
    MASTER_KEY_REPLACED,
    TAKEN_BACK,
    LET_IN,
    SETTINGS_CHANGED,
    OPERATORS_SET,
    OPERATORS_DIFFER,
    "system.record_missing",
    "system.record_refused",
    RECORDS_UNCLEAR,
    RECORDS_GONE,
    STORE_OLDER,
    SOURCE_ELSEWHERE,
    APPLICATION_ELSEWHERE,
    "decoy.used",
    RECORD_OUTDATED,
    MESSAGES_MISSING,
    INSTANCE_BEHIND,
    ORDERS_MISSING,
    INSTANCE_TWICE,
    INSTANCE_JOINED,
    INSTANCE_REFUSED,
    COLLECTOR_CHANGED,
    AUDIT_LOG_TOUCHED,
    AUDIT_LOG_DIFFERS,
    AUDIT_LOG_CUT,
    ALARM_OPEN,
    ALARM_ELSEWHERE,
    NOT_APPROVED,
    RECORDS_FORGED,
    ALARM,
];

/// How much one of these matters.
fn weight(record: &Record) -> usize {
    // Anybody can get it, and as often as they like.
    if is_bait(record) {
        return 1;
    }
    let place = BY_WEIGHT.iter().position(|a| *a == record.action);
    place.unwrap_or_default()
}

/// Not the server, but somebody elsewhere.
fn has_copied_keys(alarm: &Record) -> bool {
    alarm
        .details
        .get("tried_to")
        .is_some_and(|it| it == COPIED_KEYS)
}

fn subject(worst: &Record) -> String {
    let what = match worst.action.as_str() {
        ALARM | ALARM_ELSEWHERE if has_copied_keys(worst) => "somebody has a copy of the keys",
        ALARM => "the server may have been taken over",
        ALARM_ELSEWHERE => "another instance may have been taken over",
        ALARM_OPEN => "nobody has looked into an alarm yet",
        "system.record_refused" | "system.record_missing" => "somebody has changed the store",
        "system.records_signed" => "everything in the store was signed",
        ACCOUNT_ENABLED => "an account was enabled at the machine",
        AUDIT_LOG_BEGUN => "there is another audit log",
        BACKUP_OVERDUE => "it is time for a backup",
        BACKUP_RESTORED => "a backup was restored",
        MASTER_KEY_REPLACED => "there is a new master key",
        LET_IN => "somebody was let in without a password",
        TAKEN_BACK => "changes were taken back at the machine",
        NOT_APPROVED => "somebody has got around the operators",
        OPERATORS_DIFFER => "the configuration file names other operators or recovery keys",
        OPERATORS_SET => "there are other operators or recovery keys",
        SETTINGS_CHANGED => "the configuration file has changed",
        LONG_SILENCE => "IAMS is back after a long time",
        RESTARTED => "IAMS has ended without being asked to",
        MISTAKE => "there is a mistake in IAMS itself",
        UNRECORDED => "the audit log could not be written",
        RECORDS_FORGED => "somebody has signed something with a copy of the keys",
        RECORDS_GONE => "something is missing in the store",
        RECORDS_UNCLEAR => "nobody knows who has signed something in the store",
        STORE_OLDER => "the store is older than the audit log",
        AUDIT_LOG_CUT => "the audit log has lost records",
        AUDIT_LOG_DIFFERS => "the audit log is not the one that its collector has",
        AUDIT_LOG_NOT_OUTSIDE => "the audit log does not get to its collector",
        AUDIT_LOG_OUTSIDE_AGAIN => "the audit log gets to its collector again",
        AUDIT_LOG_TOUCHED => "somebody has changed the audit log",
        COLLECTOR_CHANGED => "the collector of the audit log can't be trusted",
        INSTANCE_JOINED => "there is another instance of IAMS",
        INSTANCE_TWICE => "an instance of IAMS is there twice",
        INSTANCE_REFUSED => "something that isn't an approved instance has the keys",
        ORDERS_MISSING => "somebody has removed an order of the operators",
        MESSAGES_MISSING => "somebody has removed messages from the database",
        INSTANCE_BEHIND => "an instance doesn't hear which accounts were disabled",
        INSTANCE_CAUGHT_UP => "all instances know again which accounts were disabled",
        RECORD_OUTDATED => "the database has an older version of an account",
        "decoy.used" if is_bait(worst) => "somebody has taken the bait",
        "decoy.used" => "somebody has used a decoy",
        "emergency.used" => "an account for emergencies was used",
        "logout.failed" => "somebody may still be signed in to an application",
        "oauth.refresh_reuse" | "oauth.code_replay" => "a sign-in may have been stolen",
        SESSION_OVERUSED => "somebody uses one session again and again",
        "authz.escalation_blocked" => "an administrator wanted more than they may have",
        NOT_AS_SHOWN => "somebody may have changed a request on its way",
        BROWSER_SWAPPED => "somebody may be using the sign-in of an administrator",
        FRONT_REFUSED => "another machine wants to be a front of IAMS",
        "admin.approval_refused" => "an administrator has refused a change",
        "attack.ended" => "the attack is over",
        "attack.methods_added" => "one address has added keys to several accounts",
        ADMINISTRATOR_ADDED => "there is another administrator",
        APPLICATION_ACCESS => match worst.details.get("what").map(String::as_str) {
            Some("created") => "there is another application",
            Some("networks") => "the networks of an application were changed",
            Some("saml") => "the settings for SAML of an application were changed",
            _ => "an application got another secret or key",
        },
        APPLICATION_ELSEWHERE => "somebody else has the secret of an application",
        SOURCE_ELSEWHERE => "somebody else has the token of the system that knows who works there",
        SOURCE_ENDS if worst.details.get("is_over").is_some_and(|o| o == "true") => {
            "nobody says any more who has left"
        }
        SOURCE_ENDS => "soon, nobody will say who has left",
        TOO_MANY_LEFT => "very many people leave at once",
        ADMINISTRATOR_LEFT => "the account of an administrator was switched off",
        ADMINISTRATOR_NOT_APPROVED => "somebody is an administrator without the operators",
        _ => "somebody is trying passwords",
    };
    format!("IAMS: {what}")
}

/// What happened, in words. Names in it are other people's input.
fn describe(thing: &Happened, zone: &TimeZone) -> String {
    let record = &thing.record;
    let up_to = |most: usize, name: &str| {
        let value = record.details.get(name).map(String::as_str);
        let printable = value.unwrap_or("?").chars().filter(|c| !c.is_control());
        printable.take(most).collect::<String>()
    };
    let detail = |name: &str| up_to(100, name);
    // Nobody else writes these, and what is missing could be the one that matters.
    let whole = |name: &str| up_to(5_000, name);
    let date = |name: &str| {
        let at = record.details.get(name).and_then(|at| at.parse().ok());
        at.map_or_else(|| "?".into(), |at| when::describe(at, zone))
    };
    let from = match &record.source_ip {
        Some(ip) if thing.addresses.len() > 1 => format!(" from {ip} and others"),
        Some(ip) => format!(" from {ip}"),
        None => String::new(),
    };
    let account = record.target.as_deref().unwrap_or("?");
    match record.action.as_str() {
        "attack.started" => format!(
            "Somebody is trying passwords. {} New browsers now need more than a password; the ones \
             people have used before keep working.",
            how_it_shows(&detail("sign"), &detail("accounts"), &detail("addresses")),
        ),
        "attack.ended" => format!(
            "It has been quiet for a while: nobody seems to be trying passwords any more. There \
             were {} wrong ones.",
            detail("wrong_passwords"),
        ),
        "attack.methods_added" => format!(
            "Within a day, a passkey, an authenticator app or recovery codes were added to {} \
             accounts{from}, the last one {account}, each time in a browser and a network that \
             the account had never been used in. If you don't know the address, it may be that \
             of a fake sign-in page. What was added begins to work a day later. Until then, ask \
             the owners, by a number that you have. If it wasn't them, reset their second \
             factors and have them choose a new password.",
            detail("accounts"),
        ),
        ADMINISTRATOR_ADDED => format!(
            "Administrator {:?} has given {:?} (account {account}) the role {:?}, which makes an \
             administrator of them{}{}{}. If nobody planned that, somebody else may be using the \
             sign-in of {:?} and wants to keep a way in: take the role away and disable both \
             accounts until you know.",
            detail("by"),
            detail("username"),
            detail("role"),
            match record.details.contains_key("hours") {
                true => format!(" for up to {} h", detail("hours")),
                false => String::new(),
            },
            match record.details.contains_key("asked_by") {
                true => format!(", as {:?} had asked for", detail("asked_by")),
                false => String::new(),
            },
            match record.details.contains_key("operators") {
                true => format!(", and {} operators have approved it", detail("operators")),
                false => String::new(),
            },
            detail("by"),
        ),
        ADMINISTRATOR_NOT_APPROVED => format!(
            "{:?} (account {account}) wanted to use the admin API with the role {:?}, but the \
             operators haven't approved that they are an administrator, so nothing came of it. If \
             it is right that they are one, run `iams administrators` on the machine that IAMS runs \
             on and have the operators approve it. If nobody knows why they have the role, somebody \
             may have written it into the store with a copy of the master key: see \"After a \
             break-in\" in docs/RECOVERY.md.",
            detail("username"),
            detail("roles"),
        ),
        APPLICATION_ACCESS if detail("what") == "networks" => format!(
            "Administrator {:?} has changed the networks that the secret or key of the application \
             {:?} ({account}) is good in. If nobody planned that, somebody else may be using the \
             sign-in of {:?}, and has the secret or key as well: disable that account, change the \
             networks back, and give the application a new secret or key.",
            detail("by"),
            detail("application"),
            detail("by"),
        ),
        APPLICATION_ACCESS if detail("what") == "saml" => format!(
            "Administrator {:?} has changed what the application {:?} ({account}) is told about \
             people, or which certificate it is signed with. That decides who somebody is over \
             there, and what they may do. If nobody planned that, somebody else may be using the \
             sign-in of {:?}: disable that account, and compare these settings with what they \
             should be.",
            detail("by"),
            detail("application"),
            detail("by"),
        ),
        APPLICATION_ELSEWHERE => format!(
            "Somebody used the right secret or key of the application {:?} ({account}){from}, which \
             is not in one of its networks. They were turned away. Unless its servers have moved, \
             it was stolen: give the application a new one now, and look for how they got it. \
             Whatever else was kept in the same place is in their hands, too.",
            detail("application"),
        ),
        APPLICATION_ACCESS => format!(
            "Administrator {:?} has {} ({account}). Whoever has the secret or key can speak to \
             IAMS in its name. If nobody planned that, somebody else may be using the sign-in of \
             {:?} and wants to keep a way in: disable that account, and give the application a \
             new secret or key.",
            detail("by"),
            match detail("what").as_str() {
                "created" => format!("registered the application {:?}", detail("application")),
                "keys" => format!(
                    "given the application {:?} other keys",
                    detail("application")
                ),
                _ => format!(
                    "given the application {:?} another secret",
                    detail("application")
                ),
            },
            detail("by"),
        ),
        SOURCE_ELSEWHERE => format!(
            "Somebody used the right token of {account:?}, the system that says who works \
             there{from}, which is not in one of its networks. They were turned away. Unless that \
             system has moved, the token was stolen: make another one with `iams \
             new-provisioning-token`, put its hash into the configuration file, and look for how \
             they got it.",
        ),
        SOURCE_ENDS => format!(
            "The token of {account:?}, the system that says who works there, {} {}. {} Make \
             another one with `iams new-provisioning-token`, put its hash into the configuration \
             file, and the token into that system.",
            match detail("is_over").as_str() {
                "true" => "has ended:",
                _ => "is only good until",
            },
            date("until"),
            match detail("is_over").as_str() {
                "true" =>
                    "IAMS doesn't hear any more when somebody leaves, and they keep their \
                           accounts.",
                _ => "After that, IAMS doesn't hear when somebody leaves.",
            },
        ),
        TOO_MANY_LEFT => format!(
            "The system that says who works there, {account:?}, wanted to switch off more than {} \
             accounts within an hour{from}. The others are still on. If so many people have left, \
             it will go on by itself, or raise most_disabled_per_hour in the configuration file. If \
             not, something is wrong with that system, or somebody else has its token: take it out \
             of the configuration file until you know.",
            detail("most"),
        ),
        ADMINISTRATOR_LEFT => format!(
            "The system that says who works there, {:?}, has switched off the account of \
             administrator {:?} (account {account}). If they haven't left, somebody may be trying \
             to keep you out: ask them, and enable the account again. That system can't.",
            record.actor,
            detail("username"),
        ),
        "auth.held_back" => format!(
            "Somebody entered the right password of {:?} (account {}) in a new browser{from}, \
             during an attack. They were not let in, but they know it. From now on it only works \
             in browsers that its owner has used before. Ask them whether it was them. If so, \
             unlock the account; if not, give it a new password. An e-mail address, a passkey or \
             an authenticator app protects it from now on.",
            detail("username"),
            record.actor,
        ),
        "decoy.used" if record.details.contains_key("changed_by") => format!(
            "The decoy account {:?} was changed by administrator {}. If they didn't mean to, \
             somebody else is using their sign-in.",
            detail("username"),
            detail("changed_by"),
        ),
        "decoy.used" if detail("decoy") == "account" => format!(
            "Somebody tried to sign in to the decoy account {:?}{from}, with the {} password. They \
             have seen the name where you left it, or a list of accounts.",
            detail("username"),
            detail("password"),
        ),
        "decoy.used" => {
            let left_at = detail("left_at");
            let mut text = if is_bait(record) {
                format!(
                    "Somebody looked for forgotten files with secrets in them, got a decoy, and \
                     has used it{from}. It was {left_at}. Nothing in there was real, so nothing \
                     has to be replaced."
                )
            } else {
                format!(
                    "Somebody used a decoy secret{from}. It was left at: {left_at}. Whoever that \
                     is has been there and is collecting secrets, so replace the real ones in the \
                     same place."
                )
            };
            if record.details.contains_key("sent_by") {
                text += " The page of another site has sent it, so the address may be that of \
                         somebody who only looked at that page.";
            }
            text
        }
        "emergency.used" => format!(
            "Somebody signed in to {:?}{from}, an account that is kept for emergencies. If you \
             don't know of one, or of a test, find out who that was. Change its password \
             afterwards if more people have seen it.",
            detail("username"),
        ),
        "logout.failed" => format!(
            "Account {account} was signed out, but IAMS could not tell application {:?}: {}. \
             Whoever is still signed in there stays so. If this is about a break-in, end their \
             sessions in that application yourself.",
            detail("application"),
            detail("problem"),
        ),
        "oauth.refresh_reuse" | "oauth.code_replay" => format!(
            "A sign-in of account {account} to application {} was used a second time{from}. Two \
             have it, and one of them has stolen it. It was ended.",
            record.actor,
        ),
        SESSION_OVERUSED => format!(
            "The session of account {account} ({:?}) was used more often in an hour than any \
             browser does{from}. Whoever that is has to sign in now. Somebody may be trying \
             things out with their own cookie, so ask them. If it wasn't them, somebody else \
             has the cookie: have them choose a new password, which ends the session, and look \
             at the computer they use. If this happens to several people, somebody may have \
             taken over the server.",
            detail("username"),
        ),
        "admin.approval_refused" => format!(
            "Administrator {} has refused what administrator {} asked for: {} for account \
             {account}. If they had a reason not to trust it, find out who wanted it.",
            record.actor,
            detail("asked_by"),
            match detail("action").as_str() {
                "mfa_reset" => "a reset of two-step verification",
                "email" => "another e-mail address",
                "role" => "another role",
                _ => "enabling it again",
            },
        ),
        "authz.escalation_blocked" => format!(
            "Administrator {} tried{from} to give somebody the permission {}, which they don't \
             have themselves.",
            record.actor,
            detail("permission"),
        ),
        NOT_AS_SHOWN => format!(
            "Something else has arrived than {} was shown by the application {}, so it was \
             refused ({}). Either that application has a mistake in it, or somebody changes \
             requests on their way: in a proxy, or in the server itself.",
            record.actor,
            detail("client_id"),
            detail("path"),
        ),
        BROWSER_SWAPPED => format!(
            "Administrator {} has confirmed the browser that they signed in with{from}, but the \
             sign-in came with the key of another one, so nobody got in. Something between that \
             browser and the key keeper has put its own key there: a proxy, or the server itself.",
            record.actor,
        ),
        "system.record_refused" if detail("reason").contains("another") => format!(
            "Record {account} in the store ({}) is in the place of another one and is ignored. \
             Somebody has changed the store behind the back of IAMS.",
            detail("kind"),
        ),
        "system.record_refused" => format!(
            "Record {account} in the store ({}) was not written by IAMS and is ignored. Somebody \
             has changed the store behind its back, or it comes from a backup.",
            detail("kind"),
        ),
        "system.record_missing" => format!(
            "The configuration file has created {:?}, but it isn't in the store any more. Somebody \
             may have taken it out to get it back as it was at first, so it was not created again. \
             If you have removed it yourself, remove it from the configuration file as well, or \
             create it with `iams sign-records --accept`.",
            detail("entry"),
        ),
        "system.records_signed" => format!(
            "IAMS has signed everything it found in the store: {} accounts, {} roles, {} \
             applications. That happens once, after the update from a version that didn't sign \
             them. Look through the accounts of administrators: whoever could write to the store \
             before may have added one. If you have not updated IAMS, somebody has brought it to \
             do this.",
            detail("users"),
            detail("roles"),
            detail("clients"),
        ),
        AUDIT_LOG_BEGUN => format!(
            "This instance has begun a new audit log. The store knows of {} other(s); the latest \
             had {} records ({}). If you have set up another instance, that is all. If not, \
             somebody has removed the log, or has the master key and runs an IAMS of their own.",
            detail("others"),
            detail("records"),
            date("at"),
        ),
        ACCOUNT_ENABLED => format!(
            "Somebody has enabled the account {:?} ({account}), with `iams enable-account` at the \
             machine that IAMS runs on. If nobody of yours has done that, somebody has got at that \
             machine.",
            detail("username"),
        ),
        BACKUP_RESTORED => format!(
            "IAMS goes on from a backup ({}). Everybody has to sign in again. {} record(s) of it \
             were left out, and {} account(s) are switched off until somebody enables them. If \
             nobody of yours has done that, somebody has got at the machine that IAMS runs on, \
             and brings back what was changed since: passwords, for example.{}",
            date("made_at"),
            detail("left_out"),
            detail("switched_off"),
            match record.details.contains_key("master_key") {
                true => {
                    " It has a new master key, so nobody can do anything with a copy of the old one."
                }
                false => "",
            },
        ),
        MASTER_KEY_REPLACED => String::from(
            "IAMS goes on with a new master key, and everything was signed and sealed anew. Nobody \
             can do anything with a copy of the old one. Everybody has to sign in again. If nobody \
             of yours has done that, somebody has got at the machine that IAMS runs on.",
        ),
        LET_IN => format!(
            "Somebody has used `iams let-in` at the machine that IAMS runs on, for the account {:?} \
             ({account}){}. It has lost its password, passkeys and apps, and whoever got the link \
             has chosen a new password, or can do so for an hour.{}{} If nobody of yours has done \
             that, somebody is at the machine: treat it as a break-in.",
            detail("username"),
            match detail("administrator").as_str() {
                "true" => ", which can administrate IAMS",
                _ => "",
            },
            match detail("email").as_str() {
                "" => String::new(),
                goes => format!(" From now on, e-mail about it goes {goes}."),
            },
            match detail("others").as_str() {
                "0" | "" => String::new(),
                others => format!(
                    " {others} other(s) can't administrate IAMS any more, because the command was told \
                     so."
                ),
            },
        ),
        TAKEN_BACK => format!(
            "Somebody has used `iams take-back` at the machine that IAMS runs on, to undo what may \
             have been the work of an intruder. It has changed {:?}: {}. The audit log \
             (system.taken_back) has all that it was about. If nobody of yours has done that, \
             somebody is at the machine: treat it as a break-in.",
            detail("name"),
            detail("what"),
        ),
        NOT_APPROVED => format!(
            "Going by the audit log, `{}` was used at the machine that IAMS runs on, and the \
             operators haven't approved that: {} (record {}). The command itself refuses to go on \
             without them, so somebody has the master key, and a program of their own. Treat the \
             machine as theirs: see \"After a break-in\" in docs/RECOVERY.md, and go on elsewhere \
             with a new master key.",
            detail("command"),
            detail("why"),
            detail("record"),
        ),
        OPERATORS_SET => format!(
            "From now on, commands that give power away take the approval of {} of these operators: \
             {}. And {}. Whose they are is on record because of {}. Compare the names with the \
             keys that your people have. If one is not theirs, somebody is at the machine.",
            detail("needed"),
            operators::names(&whole("keys")),
            operators::for_backups(&whole("recovery_keys")),
            detail("by"),
        ),
        OPERATORS_DIFFER => format!(
            "The configuration file names other operators or recovery keys ({}) than those on \
             record ({}). The ones on record count until the operators approve the others, with \
             `iams operator change`, and no backup is made for another key until then. If nobody \
             of yours has changed the file, somebody is at the machine.",
            whole("wanted"),
            whole("count"),
        ),
        SETTINGS_CHANGED => format!(
            "IAMS has started with a configuration file that is not the one of the last start. \
             Operators approve who can do what, but not everything in that file: how strict IAMS \
             is, for example, or who gets this e-mail. Compare it with a copy that is somewhere \
             else. `sha256sum` says this about it: {}. If nobody of yours has changed the file, \
             somebody is at the machine.",
            detail(operators::FILE),
        ),
        BACKUP_OVERDUE => format!(
            "{} If this machine is lost, or somebody deletes what is on it, IAMS can't go on \
             without one. Look at whatever runs `iams backup create`, and at where the files \
             go. How long is too long is in the settings: [backup] remind_after_days.",
            match record.details.contains_key("last") {
                true => format!(
                    "The last backup that IAMS knows of was made {}.",
                    date("last")
                ),
                false => "IAMS knows of no backup.".into(),
            },
        ),
        LONG_SILENCE => format!(
            "IAMS has started. Before that, the last line of its audit log was written {}{}. If \
             it was switched off that long, or nobody has used it, that is all. But if the \
             machine goes on from an old copy (a snapshot, for example), everything since then \
             is undone, and nothing in the copy says so: whoever was disabled or signed out \
             since can get in again, old passwords are good, and new accounts are gone. If \
             there is another copy of the audit log, it says who that is.",
            date("last"),
            match detail("ended").as_str() {
                "true" => ", when it was switched off",
                _ => "",
            },
        ),
        MISTAKE => format!(
            "In the middle of an answer, {} of IAMS has run into a mistake in its own program, \
             at {}. That answer was lost, and nothing else. {}Somebody may have sent something \
             unusual, to find out what IAMS does with it. Please report this place, with what \
             the log says around that time, as \
             https://github.com/YurilLAB/IAMS/blob/main/SECURITY.md says, and use the newest version.",
            match detail("process").as_str() {
                known @ ("the key keeper" | "the porter") => known,
                _ => "the server",
            },
            place(&detail("at")),
            match detail("times").as_str() {
                "1" => String::new(),
                times => format!("It has happened {times} times since the last start. "),
            },
        ),
        RESTARTED => format!(
            "IAMS has started again. Before that, it was there until {} at least, and then {}. \
             That is what happens if the machine loses its power, or somebody ends IAMS by \
             force. If neither is the case, there is a fault in IAMS or its surroundings, and \
             whoever knows how to cause it can keep everybody from signing in. {}Its log from \
             that time, and that of the system, may say why.",
            date("last"),
            match detail("how").as_str() {
                crashes::HALTED => "it did nothing any more, and was ended for that",
                crashes::CRASHED => "it crashed or was killed",
                _ => "all of it ended at once",
            },
            match detail("times").as_str() {
                "1" => String::new(),
                times => format!("It has happened {times} times within a day. "),
            },
        ),
        UNRECORDED => format!(
            "From {} until now, IAMS could not write its audit log, most likely because the disk \
             was full. Nothing happens in IAMS that isn't on record, so {} thing(s) were refused, \
             and nobody could sign in. It works again. If you don't know what has filled the \
             disk, find out: somebody may have done it to keep people out.",
            date("since"),
            detail("times"),
        ),
        RECORDS_GONE => format!(
            "The store doesn't have {} record(s) any more that were there ({}): {}. The audit log \
             has all their IDs. Nothing in IAMS deletes them. If you haven't taken them out \
             yourself, or put back an older copy of the store, somebody else can write to it. A \
             backup still has them.",
            detail("records"),
            detail("kind"),
            match detail("names").as_str() {
                "" => "nobody knows their names".into(),
                names => format!("{names:?}"),
            },
        ),
        RECORDS_FORGED => format!(
            "The store has {} record(s) ({}) that no instance of IAMS has signed, but the \
             signature is good: {:?}. So somebody has a copy of master.key, and can write to the \
             store. These versions count for nothing: nobody can use an account like that, not \
             even its owner, until somebody at the machine has put it right. The audit log has \
             their IDs. Stop every instance, and see \"After a break-in\" in docs/RECOVERY.md: \
             IAMS needs a new master key.",
            detail("records"),
            detail("kind"),
            detail("names"),
        ),
        RECORDS_UNCLEAR => format!(
            "The store has {} record(s) ({}) with a good signature that are neither in the audit \
             log nor known to another instance: {:?}. They don't count until somebody has looked \
             at them: `iams sign-records` shows them, and signs them with --accept. If you have \
             put back a very old copy of the store, or a machine has lost power and its disk the \
             last lines of the audit log, that is why. If not, somebody has a copy of \
             master.key. Then stop every instance, and see \"After a break-in\" in \
             docs/RECOVERY.md: IAMS needs a new master key.",
            detail("records"),
            detail("kind"),
            detail("names"),
        ),
        STORE_OLDER if detail(COUNTS) == AFTER_A_RESTART => format!(
            "The store is older than it was: it had newer versions of {} accounts, since {} or \
             later. Nobody can use these accounts now. If you have put back an older copy of the \
             store, restart IAMS, all instances of it. After that, the older versions count: \
             passwords and passkeys that were replaced are good again. Accounts that were \
             disabled since then are still disabled, and who was signed out is. The audit log says \
             for which accounts (record.signed). If nobody of yours has done that, somebody can \
             write to the store, and may know one of the old passwords: then don't restart IAMS \
             before the newer versions are back.",
            detail("changes"),
            date("since"),
        ),
        STORE_OLDER => format!(
            "The store is older than the audit log: it doesn't have any of the last {} changes, \
             since {}. Either it couldn't be written to, or somebody has put back an older copy. \
             Accounts that were disabled since then are still disabled, and who was signed out \
             is. But passwords and passkeys that were replaced are good again, and what was \
             added since is gone; the audit log says for which accounts (record.signed). If \
             nobody of yours has done that, somebody can write to the store, and may know one of \
             the old passwords.",
            detail("changes"),
            date("since"),
        ),
        AUDIT_LOG_CUT if detail("how") == "gone" => "IAMS has started without an audit log, \
             although its data folder has been in use. If you have moved the log away yourself, \
             because the master key was lost, that is why. If not, somebody has got at the \
             machine that IAMS runs on, and hides what they did, or whose approval it takes to \
             use commands. Look at what else has a log of that time: the reverse proxy, the \
             database, the system."
            .into(),
        AUDIT_LOG_CUT => format!(
            "The audit log has lost records: it had {} ({}), and at the start of IAMS {}. If you \
             have restored a backup, or the power has failed, that may be why. If not, somebody \
             has got at the machine that IAMS runs on, and hides what they did. Look at what else \
             has a log of that time: the reverse proxy, the database, the system.",
            detail("records"),
            date("at"),
            match detail("how").as_str() {
                "rewritten" => "others were in their place".into(),
                _ => format!("there were only {}", detail("left")),
            },
        ),
        AUDIT_LOG_TOUCHED => {
            "Somebody has changed or removed the file of the audit log while IAMS \
             was using it. Nothing in IAMS does that. Whoever did can write to its data folder: \
             they have got at the machine that it runs on."
                .into()
        }
        AUDIT_LOG_NOT_OUTSIDE => format!(
            "The audit log hasn't got to its collector since {}: {}. {} records are waiting, and \
             will be sent when it can be reached. Until then, somebody who takes over this \
             machine could remove them. If the collector is up and the network is fine, somebody \
             may be in between who doesn't want it to hear of what they do.",
            date("since"),
            detail("why"),
            detail("waiting"),
        ),
        AUDIT_LOG_OUTSIDE_AGAIN => format!(
            "The audit log gets to its collector again. It didn't since {}.",
            date("since"),
        ),
        AUDIT_LOG_DIFFERS if detail("outside") == detail("here") => format!(
            "Among the {} records that the collector has of this audit log, there are others than \
             in the audit log here. If you have restored a backup, that is why. If not, somebody \
             has got at the machine that IAMS runs on, and hides what they did. The collector has \
             the true ones: read them there.",
            detail("outside"),
        ),
        AUDIT_LOG_DIFFERS => format!(
            "The collector has {} records of this audit log, and there are only {} here. If you \
             have restored a backup, that is why. If not, somebody has got at the machine that \
             IAMS runs on, and hides what they did. The collector has the missing ones: read them \
             there.",
            detail("outside"),
            detail("here"),
        ),
        COLLECTOR_CHANGED => format!(
            "Something is wrong with the collector of the audit log: {}. If its files were \
             restored from a backup or its key was replaced, that is why. If not, somebody has got \
             at that machine, or answers in its place. What it had before can be compared with \
             what it has now: `iams collector verify` says how.",
            detail("why"),
        ),
        FRONT_REFUSED => format!(
            "Something at {} has reached the address that is only for the machines in front of \
             this one, and {}. It got nowhere. If you are setting one of them up, compare the \
             keys at both ends. If not, somebody is looking around in the network behind them: \
             no other machine should be able to reach this address.",
            record.source_ip.as_deref().unwrap_or("an unknown address"),
            detail("why"),
        ),
        MESSAGES_MISSING => format!(
            "The instances of IAMS tell each other by way of the database whose account was \
             disabled or signed out. {} of these messages are gone. If you have restored a \
             backup of the database, that is why. If not, somebody has removed them who can write \
             to it, perhaps to use an account that was disabled.",
            detail("missing"),
        ),
        INSTANCE_BEHIND => format!(
            "The instance {:?} is running, but it doesn't say that it has heard what this one tells \
             the others: whose account was disabled or signed out, for example. Somebody may \
             still get in there with such an account. Stop that instance until you know \
             why. It may have another database than the others, or a copy of it that isn't up to \
             date. If not, somebody may have taken over the machine.",
            detail("instance"),
        ),
        INSTANCE_CAUGHT_UP => format!(
            "The instance {:?} has heard everything now that this one has told the others.",
            detail("instance"),
        ),
        RECORD_OUTDATED => format!(
            "The database had a newer version of the account {:?} ({account}), and has an older \
             one again. If you have restored a backup of the database, that is why. If not, \
             somebody can write to it, perhaps to use a password that was replaced or an account \
             that was disabled. Nobody can use this account until the newer version is back. \
             Restarting IAMS would make it take what the database has now.",
            detail("username"),
        ),
        INSTANCE_JOINED => {
            let mut text = format!(
                "An instance of IAMS that this one has never heard of uses the same database and \
                 the same master.key. The others call it {:?}. If you have set one up, or updated \
                 one, that is why. If not, somebody has a copy of the keys and the password of \
                 the database. Then stop every instance, and see \"After a break-in\" in \
                 docs/RECOVERY.md: IAMS needs a new master key.",
                detail("instance"),
            );
            if record.details.contains_key("marks") {
                text += " It has an earlier version of IAMS, or says so. What it makes counts for \
                         nothing here until it is updated.";
            }
            text
        }
        INSTANCE_TWICE => format!(
            "Something else uses the database and says that it is this instance ({:?}): it has a \
             copy of its data folder. If you have restored a backup or copied the machine, that is \
             why; each instance needs a folder of its own, so stop one of the two. If not, \
             somebody else has copied it. Then stop every instance, and see \"After a break-in\" \
             in docs/RECOVERY.md: IAMS needs a new master key.",
            detail("instance"),
        ),
        INSTANCE_REFUSED => {
            let mut text = String::from(
                "Something uses the same database and the same master.key as IAMS, and isn't \
                 among the instances that the operators have approved. No instance believes \
                 anything it says. ",
            );
            text += &match record.details.get("keeper") {
                Some(keeper) => format!(
                    "It shows the identity {keeper}. If that is an instance that you have taken \
                     off the list, or are setting up, stop it until the operators have approved \
                     it (`iams instance add`). "
                ),
                None => String::from(
                    "It shows no identity. If one of your instances hasn't been started again \
                     since the operators have approved the list, start it again. ",
                ),
            };
            text += "If it is none of yours, somebody has a copy of the keys and the password of \
                     the database: see \"After a break-in\" in docs/RECOVERY.md. IAMS needs a new \
                     master key.";
            text
        }
        ORDERS_MISSING => format!(
            "The operators have said which instances of IAMS there are. Another instance has \
             heard order number {} from them, and this one, which goes by number {}, can't find \
             it in the database. If you have restored a backup of the database, that is why: \
             `iams instance list` at the other instance says what it is, and giving it again \
             settles it. If not, somebody has removed it who can write to the database, perhaps \
             to keep an instance that was taken off the list.",
            detail("elsewhere"),
            detail("here"),
        ),
        ALARM => {
            let mut text = match has_copied_keys(record) {
                true => COPIED.to_string(),
                false => format!(
                    "The server tried to {}, which it never does by itself. Somebody may have \
                     taken it over: disconnect it from the network, and don't trust e-mail from it \
                     any more.",
                    detail("tried_to"),
                ),
            };
            if let Some(machine) = record.details.get("front") {
                let _ = write!(
                    text,
                    " It was the server of the front machine with the key {machine}. Without this \
                     key in the section [back] of the configuration file, IAMS goes on with the \
                     others.",
                );
            }
            if record.details.contains_key("hold_until") {
                let _ = write!(
                    text,
                    " Until {}, no administrator can let anybody in or create anything. \
                     alarms_since in the configuration file ends that.",
                    date("hold_until"),
                );
            }
            if record.details.contains_key("then") {
                text += " This instance has stopped, and doesn't start again until you have set \
                         alarms_since. Other instances go on. If its server has a machine of its \
                         own, take that off the network: whoever is in there can still show \
                         people a page that looks like yours.";
            }
            text
        }
        ALARM_ELSEWHERE if has_copied_keys(record) => {
            format!("{COPIED} Another instance has noticed it ({}).", date("at"))
        }
        ALARM_OPEN if has_copied_keys(record) => format!(
            "{COPIED} That was noticed on {}, and nobody has said since then that they have looked \
             into it. A new master key ends these messages. If you know that nobody has a copy, \
             alarms_since in the configuration file does, set to a later time.",
            date("at"),
        ),
        ALARM_ELSEWHERE => format!(
            "Somebody tried to {} at another instance ({}), which IAMS never does by itself. \
             They may have taken over its server or its machine: disconnect that one from the \
             network. This one has heard of it by way of the database.",
            detail("tried_to"),
            date("at"),
        ),
        ALARM_OPEN => format!(
            "On {}, somebody{} tried to {}, which IAMS never does by itself. Nobody has said since \
             then that they have looked into it, so they may still be in there. Disconnect it \
             from the network until you know, and see \"After a break-in\" in docs/RECOVERY.md. \
             Then set alarms_since in the configuration file to a later time, also if it was nothing: that \
             ends these messages.",
            date("at"),
            match detail("elsewhere").as_str() {
                "true" => " at another instance",
                _ => "",
            },
            detail("tried_to"),
        ),
        other => other.to_string(),
    }
}

const COPIED: &str = "Somebody has used something that has a good signature, and that no instance \
     of IAMS has made. So they have a copy of the keys: from a backup, from a machine that IAMS \
     runs on, or from wherever you keep the master key. It was refused, but applications that look \
     at nothing else than the signature would take it, and nobody would notice there. Stop every \
     instance, and see \"After a break-in\" in docs/RECOVERY.md: IAMS needs a new master key.";

/// What gave an attack away.
fn how_it_shows(sign: &str, accounts: &str, addresses: &str) -> String {
    match sign {
        sign::SLOWLY => format!(
            "There were wrong passwords for {accounts} accounts, from {addresses} addresses, \
             within a few hours."
        ),
        sign::SAME_PASSWORD => {
            "They have tried the same wrong password on one account after the other.".into()
        }
        sign::DECOY => "They have the password of a decoy account, so they have been where you \
             left it."
            .into(),
        _ => format!(
            "There were wrong passwords for {accounts} accounts, from {addresses} addresses, \
             within a few minutes."
        ),
    }
}

/// When it happened, and how often.
fn occasions(thing: &Happened, zone: &TimeZone) -> String {
    let first = when::describe(thing.record.ts, zone);
    if thing.times == 1 {
        return first;
    }
    let from = match thing.addresses.len() {
        0 => String::new(),
        1 => ", from one address".into(),
        n if n < MOST_ADDRESSES => format!(", from {n} addresses"),
        n => format!(", from {n} addresses or more"),
    };
    let last = when::describe(thing.last, zone);
    let times = thing.times;
    if first == last {
        return format!("{times} times, {first}{from}");
    }
    format!("{times} times between {first} and {last}{from}")
}

/// What reads the same is the same to whoever reads it.
fn put_together(things: Vec<Happened>, zone: &TimeZone) -> Vec<Happened> {
    let words = |thing: &Happened| {
        let mut anywhere = thing.clone();
        anywhere.record.source_ip = None;
        describe(&anywhere, zone)
    };
    let mut different: Vec<(String, Happened)> = Vec::new();
    for thing in things {
        let words = words(&thing);
        match different.iter_mut().find(|(w, _)| *w == words) {
            Some((_, first)) => first.join(thing),
            None => different.push((words, thing)),
        }
    }
    different.into_iter().map(|(_, thing)| thing).collect()
}

/// Subject and text.
fn message(mut bundles: Vec<Bundle>, issuer: &str, zone: &TimeZone) -> (String, String) {
    let worst = |b: &Bundle| b.things.first().map(|t| weight(&t.record));
    bundles.sort_by_key(|b| std::cmp::Reverse(worst(b)));
    let first = bundles.first().and_then(|b| b.things.first());
    let subject = first.map_or_else(String::new, |t| subject(&t.record));

    let most = (MOST_LINES / bundles.len().max(1)).max(LEAST_LINES);
    let mut text = format!("This is IAMS at {issuer}.\n\n");
    for Bundle { things, more, .. } in bundles {
        let mut things = put_together(things, zone).into_iter();
        for thing in things.by_ref().take(most) {
            let when = occasions(&thing, zone);
            let _ = writeln!(text, "{when}\n{}\n", describe(&thing, zone));
        }
        let more = more + things.map(|t| t.times).sum::<u64>();
        if more > 0 {
            let _ = writeln!(text, "The audit log has {more} more like these.\n");
        }
    }
    text.push_str(
        "The audit log says more about each of these. \"When somebody attacks\" in docs/ATTACKS.md \
         of IAMS says what you can do. More of the same is told once an hour.\n",
    );
    (subject, text)
}

/// Accounts that nobody uses, for the process that sends the mail. It looks at
/// them itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnusedAccounts {
    /// The first 20 disabled accounts and the remaining count.
    pub switched_off: (Vec<UserId>, usize),
    /// Those that will be soon, and when.
    pub warned: (Vec<(UserId, u64)>, usize),
}

impl From<&Unused> for UnusedAccounts {
    fn from(found: &Unused) -> Self {
        fn first<T, U>(all: &[T], id: impl Fn(&T) -> U) -> (Vec<U>, usize) {
            let first = all.iter().take(MOST_LINES).map(id).collect();
            (first, all.len().saturating_sub(MOST_LINES))
        }
        Self {
            switched_off: first(&found.switched_off, |user| user.id),
            warned: first(&found.warned, |(user, at)| (user.id, *at)),
        }
    }
}

/// Say in the system's log what was found.
pub fn log_unused(found: &Unused, zone: &TimeZone) {
    for user in &found.switched_off {
        tracing::info!(user = %user.id, "switched off an account that nobody uses");
    }
    for (user, at) in &found.warned {
        let at = when::describe(*at, zone);
        tracing::info!(user = %user.id, %at, "nobody uses this account; it will be switched off");
    }
}

/// Tells the security contacts about accounts that nobody uses, once a day at
/// most.
#[derive(Debug, Default)]
pub struct UnusedReport {
    off: Names,
    soon: Names,
    told: Option<u64>,
}

/// Some accounts, and how many more there are.
#[derive(Debug, Default)]
struct Names {
    lines: Vec<String>,
    more: usize,
}

impl Names {
    fn add(&mut self, line: String) {
        if self.lines.len() < MOST_LINES {
            self.lines.push(line);
        } else {
            self.more += 1;
        }
    }

    fn count(&self) -> usize {
        self.lines.len().saturating_add(self.more)
    }

    fn write(&self, text: &mut String, title: &str) {
        if self.lines.is_empty() {
            return;
        }
        let _ = writeln!(text, "{title}\n");
        for line in &self.lines {
            let _ = writeln!(text, "  {line}");
        }
        if self.more > 0 {
            let _ = writeln!(text, "  and {} more", self.more);
        }
        text.push('\n');
    }
}

impl UnusedReport {
    /// Add what was found, and how many more there are of both kinds.
    pub fn add(&mut self, found: &Unused, (off, soon): (usize, usize), zone: &TimeZone) {
        for user in &found.switched_off {
            self.off.add(format!("{} ({})", user.username, user.id));
        }
        for (user, at) in &found.warned {
            let at = when::describe(*at, zone);
            self.soon
                .add(format!("{} ({}): {at}", user.username, user.id));
        }
        self.off.more = self.off.more.saturating_add(off);
        self.soon.more = self.soon.more.saturating_add(soon);
    }

    /// Subject and text, if there is something to tell and it is time.
    fn due(&mut self, issuer: &str, now: u64) -> Option<(String, String)> {
        const DAY: u64 = 24 * 60 * 60;
        let (off, soon) = (self.off.count(), self.soon.count());
        if off + soon == 0 || self.told.is_some_and(|t| now < t + DAY) {
            return None;
        }
        self.told = Some(now);
        let subject = match (off, soon) {
            (0, n) => format!("IAMS: unused accounts that will be switched off: {n}"),
            (n, _) => format!("IAMS: unused accounts that were switched off: {n}"),
        };
        let mut text = format!("This is IAMS at {issuer}.\n\n");
        let (off, soon) = (
            std::mem::take(&mut self.off),
            std::mem::take(&mut self.soon),
        );
        off.write(
            &mut text,
            "Nobody has used these accounts for a long time, so nobody can sign in to them any \
             more:",
        );
        soon.write(
            &mut text,
            "These will be next, unless somebody signs in before:",
        );
        text.push_str(
            "Has somebody left? Then disable their account, or anybody who gets it enabled again \
             can go on where they stopped. Are they coming back? Then enable it, once you are sure \
             that it is them who asks. An account that nobody is supposed to use before something \
             goes wrong can be kept for emergencies. \"Accounts that nobody uses\" in \
             docs/ADMINISTRATION.md of IAMS says how.\n",
        );
        Some((subject, text))
    }

    /// Pass it on. To be called now and then.
    pub fn pass_on(&mut self, mailer: &Mailer) {
        if !mailer.has_contacts() {
            // It is in the system's log.
            (self.off, self.soon) = Default::default();
            return;
        }
        if let Some((subject, text)) = self.due(mailer.issuer(), mailer.now()) {
            mailer.tell_contacts(&subject, &text);
        }
    }
}

/// A place in the program. A server that somebody has taken over could say anything.
fn place(at: &str) -> &str {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._-:".contains(c);
    let is_place = (at.starts_with("crates/") || at.starts_with('/'))
        && at.contains(".rs:")
        && at.len() <= 200
        && at.chars().all(is_plain)
        && !["//", "www."].iter().any(|bad| at.contains(bad));
    if is_place { at } else { "an unknown place" }
}

#[cfg(test)]
mod tests {
    use iams_crypto::operator::{OperatorKey, OperatorSecret};

    use super::*;
    use iams_audit::{AuditLog, Event, MemorySink, Outcome};
    use iams_oidc::defence::{NOTABLE, kind_of};

    /// What the key keeper hands out after these events.
    fn after(events: impl IntoIterator<Item = Event>) -> Vec<Bundle> {
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        let log = log.watching(NOTABLE).sorted_by(kind_of);
        for (event, n) in events.into_iter().zip(0..) {
            log.record(1_800_000_000 + n, event).unwrap();
        }
        log.take_bundles()
    }

    fn event(action: &str) -> Event {
        Event::new("system", action, Outcome::Denied)
    }

    fn some(action: &str) -> Vec<Bundle> {
        after([event(action)])
    }

    /// A decoy secret was used.
    fn decoy(left_at: &str, from: u8) -> Event {
        event("decoy.used")
            .ip(Some(format!("192.0.2.{from}")))
            .detail("decoy", "secret")
            .detail("left_at", left_at)
    }

    fn described(event: Event) -> String {
        describe(&after([event])[0].things[0], &TimeZone::UTC)
    }

    fn in_words(bundles: Vec<Bundle>) -> (String, String) {
        message(bundles, "https://id.example.com", &TimeZone::UTC)
    }

    #[test]
    fn the_first_is_told_at_once_and_more_of_the_same_hourly() {
        let mut n = Notices::default();
        assert!(n.due(vec![], 1000).is_none());
        let first = n.due(some("attack.started"), 1000).unwrap();
        assert_eq!(first.len(), 1);
        assert!(n.due(some("attack.started"), 1010).is_none());
        // Something else doesn't wait, and takes along what does.
        let both = n.due(some("emergency.used"), 1020).unwrap();
        assert_eq!(both.len(), 2);
        assert!(n.due(some("emergency.used"), 1030).is_none());
        assert!(n.due(vec![], 1020 + AGAIN_AFTER_SECS - 1).is_none());
        assert!(n.due(vec![], 1020 + AGAIN_AFTER_SECS).is_some());
        assert!(n.due(vec![], 99_999).is_none(), "nothing is left");
        assert!(n.told.is_empty(), "nor kept for longer than it matters");
    }

    #[test]
    fn a_flood_takes_one_line() {
        let mut n = Notices::default();
        n.due(after([decoy("wiki", 1)]), 1000).unwrap();
        for _ in 0..3 {
            let flood = after((0..200).map(|from| decoy("wiki", from % 40)));
            assert!(n.due(flood, 1001).is_none());
        }
        let (subject, text) = in_words(n.due(vec![], 5000).unwrap());
        assert_eq!(subject, "IAMS: somebody has used a decoy");
        let line = "600 times between 15 January 2027 at 8:00 am UTC and 15 January 2027 at 8:03 \
                    am UTC, from 40 addresses\nSomebody used a decoy secret from 192.0.2.0 and \
                    others.";
        assert!(text.contains(line), "{text}");
        assert!(!text.contains("The audit log has"), "{text}");
        assert!(text.len() < 1000);
    }

    #[test]
    fn what_differs_too_much_is_counted() {
        let one = |n: u32| event("auth.held_back").detail("n", n);
        let held = |n: u32| Event {
            actor: format!("account {n}"),
            ..one(0)
        };
        let (_, text) = in_words(after((0..500).map(held)));
        assert_eq!(text.matches("the right password of").count(), 20);
        assert!(
            text.contains("The audit log has 480 more like these."),
            "{text}"
        );
        // What nobody can tell apart takes one line.
        let (_, text) = in_words(after((0..500).map(one)));
        assert_eq!(text.matches("the right password of").count(), 1);
        assert!(
            text.contains("\n20 times, 15 January 2027 at 8:00 am UTC\n"),
            "{text}"
        );
    }

    #[test]
    fn a_message_has_an_end() {
        let one = |action: &str, n: u32| Event {
            actor: format!("account {n}"),
            ..event(action)
        };
        let kinds = ["auth.held_back", "oauth.code_replay", "emergency.used"];
        let all = kinds.iter().flat_map(|kind| (0..500).map(|n| one(kind, n)));
        let (_, text) = in_words(after(all));
        assert_eq!(text.matches("the right password of").count(), 6);
        assert_eq!(text.matches("was used a second time").count(), 6);
        // These read the same.
        let more = "The audit log has 494 more like these.";
        assert_eq!(text.matches(more).count(), 2, "{text}");
    }

    /// Anybody can get bait and use it a thousand times. Whoever does that to
    /// hide something gets nowhere, and neither does it look like the worst.
    #[test]
    fn harmless_things_hide_nothing() {
        let mut n = Notices::default();
        let bait = |from: u8| decoy(&format!("handed out to 192.0.2.{from}"), from);
        let (subject, _) = in_words(n.due(after((0..200).map(bait)), 1000).unwrap());
        assert_eq!(subject, "IAMS: somebody has taken the bait");
        for left_at in ["wiki", "backup"] {
            let mut events: Vec<Event> = (0..200).map(bait).collect();
            events.push(decoy(left_at, 99));
            let found = n.due(after(events), 1005);
            let (subject, text) = in_words(found.expect("every place is told at once"));
            assert_eq!(subject, "IAMS: somebody has used a decoy");
            let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("{what}: {text}"));
            assert!(at(&format!("left at: {left_at}")) < at("handed out to"));
        }
        assert!(n.due(after([decoy("wiki", 1)]), 1010).is_none());
        assert!(n.due(after((0..200).map(bait)), 1010).is_none());
    }

    /// What anybody can do, or have somebody's browser do, must not use up the
    /// hour of what shows more.
    #[test]
    fn a_weaker_sign_does_not_hide_a_stronger_one() {
        let account = |password: &str| Event {
            target: Some("backup-admin's ID".into()),
            ..event("decoy.used")
                .detail("decoy", "account")
                .detail("username", "backup-admin")
                .detail("password", password)
        };
        let by_page = || decoy("wiki", 1).detail("sent_by", "the page of another site");
        let mut n = Notices::default();
        for (weaker, stronger, words) in [
            (
                account("wrong"),
                account("right"),
                "with the right password",
            ),
            (
                by_page(),
                decoy("wiki", 2),
                "from 192.0.2.2. It was left at",
            ),
        ] {
            assert!(n.due(after([weaker.clone()]), 1000).is_some());
            assert!(n.due(after([weaker.clone(), weaker]), 1001).is_none());
            let (_, text) = in_words(n.due(after([stronger.clone()]), 1002).expect(words));
            assert!(text.contains(words), "{text}");
            assert!(n.due(after([stronger]), 1003).is_none());
        }
        // Bait can be had by the thousand, and with pages of other sites, too.
        let bait = |from: u8| decoy(&format!("handed out to 192.0.2.{from}"), from);
        assert!(n.due(after([bait(1)]), 1004).is_some());
        let sent = bait(2).detail("sent_by", "the page of another site");
        assert!(described(sent.clone()).contains("may be that of somebody who only looked"));
        assert!(n.due(after([sent]), 1005).is_none());
    }

    /// Registering something harmless first must not hide what comes after it.
    #[test]
    fn a_new_key_is_not_hidden_by_other_changes() {
        let change = |what: &str, id: &str| {
            event(APPLICATION_ACCESS)
                .target(id)
                .detail("what", what)
                .detail("by", "helen")
                .detail("application", "Payroll")
        };
        let admin = |id: &str| event(ADMINISTRATOR_ADDED).target(id);
        let mut n = Notices::default();
        for (what, id, subject_says, says) in [
            ("created", "c_1", "another application", "registered"),
            ("secret", "c_2", "another secret or key", "another secret"),
            ("keys", "c_3", "another secret or key", "other keys"),
            (
                "networks",
                "c_5",
                "networks of an app",
                "has changed the networks",
            ),
            (
                "saml",
                "c_6",
                "settings for SAML of an app",
                "has changed what the application",
            ),
        ] {
            let new = n.due(after([change(what, id)]), 1000);
            let (subject, text) = in_words(new.expect(what));
            assert!(subject.contains(subject_says), "{subject}");
            assert!(text.contains(says) && text.contains(id), "{text}");
            assert!(text.contains("\"helen\"") && text.contains("\"Payroll\""));
        }
        assert!(n.due(after([change("created", "c_4")]), 1001).is_none());
        let both = n.due(after([admin("a"), change("keys", "c_1")]), 1002);
        assert!(in_words(both.unwrap()).0.contains("another administrator"));
        assert!(n.due(after([admin("b")]), 1003).is_some());
        assert!(n.due(after([admin("b")]), 1004).is_none());
    }

    #[test]
    fn it_says_for_how_long_somebody_is_an_administrator() {
        let new = event(ADMINISTRATOR_ADDED)
            .detail("by", "helen")
            .detail("username", "bob")
            .detail("role", "helpdesk");
        let text = described(new.clone());
        assert!(text.contains("an administrator of them. If"), "{text}");
        let text = described(new.clone().detail("hours", 8).detail("asked_by", "root"));
        let words = "an administrator of them for up to 8 h, as \"root\" had asked for. If";
        assert!(text.contains(words), "{text}");
        let text = described(new.clone().detail("operators", 3));
        let words = "an administrator of them, and 3 operators have approved it. If";
        assert!(text.contains(words), "{text}");
    }

    #[test]
    fn it_says_who_is_no_administrator_without_the_operators() {
        let used = event(ADMINISTRATOR_NOT_APPROVED)
            .detail("username", "eve")
            .detail("roles", "admin");
        let (subject, text) = in_words(after([used]));
        assert!(subject.contains("without the operators"), "{subject}");
        for expected in [
            "\"eve\"",
            "\"admin\"",
            "nothing came of it",
            "After a break-in",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
    }

    #[test]
    fn a_stolen_secret_is_news_for_each_application() {
        let used = |id: &str, from: &str| {
            let event = event(APPLICATION_ELSEWHERE).target(id);
            event
                .ip(Some(from.to_string()))
                .detail("application", "Payroll")
        };
        let mut n = Notices::default();
        let created = event(APPLICATION_ACCESS).detail("what", "created");
        assert!(n.due(after([created]), 1000).is_some());
        let first = n.due(after([used("c_1", "192.0.2.1")]), 1001);
        let (subject, text) = in_words(first.unwrap());
        assert!(
            subject.contains("somebody else has the secret"),
            "{subject}"
        );
        for word in ["\"Payroll\"", "c_1", "from 192.0.2.1", "turned away"] {
            assert!(text.contains(word), "{word}: {text}");
        }
        assert!(n.due(after([used("c_1", "192.0.2.2")]), 1002).is_none());
        assert!(n.due(after([used("c_2", "192.0.2.2")]), 1003).is_some());
    }

    #[test]
    fn an_alarm_says_what_follows_from_it() {
        let alarm = |action: &str| event(action).detail("tried_to", "read the keys");
        let mut n = Notices::default();
        let held = alarm(ALARM).detail("hold_until", 1_800_000_000);
        let (subject, text) = in_words(n.due(after([held]), 1000).unwrap());
        assert!(subject.contains("may have been taken over"), "{subject}");
        for words in ["read the keys", "Until 15 January 2027", "alarms_since"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        let (_, text) = in_words(after([alarm(ALARM)]));
        assert!(
            !text.contains("Until") && !text.contains("alarms_since"),
            "{text}"
        );
        let (_, text) = in_words(after([alarm(ALARM).detail("then", "stopped")]));
        assert!(
            text.contains("has stopped") && text.contains("alarms_since"),
            "{text}"
        );
        assert!(!text.contains("front machine"), "{text}");
        let (_, text) = in_words(after([alarm(ALARM).detail("front", "iams-link:abc")]));
        assert!(
            text.contains("the front machine with the key iams-link:abc"),
            "{text}"
        );
        // This one is all right.
        let elsewhere = alarm(ALARM_ELSEWHERE).detail("at", 1_800_000_000);
        let (subject, text) = in_words(after([elsewhere]));
        assert!(subject.contains("another instance"), "{subject}");
        for words in ["read the keys", "15 January 2027", "disconnect that one"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        let open = alarm(ALARM_OPEN).detail("at", 1_800_000_000);
        let (subject, text) = in_words(after([open.clone()]));
        assert!(subject.contains("nobody has looked into"), "{subject}");
        for words in ["read the keys", "15 January 2027", "alarms_since"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        assert!(!text.contains("another instance"), "{text}");
        let (_, text) = in_words(after([open.detail("elsewhere", true)]));
        assert!(
            text.contains("somebody at another instance tried"),
            "{text}"
        );
    }

    /// Whoever gets these compares names, and has to know whose.
    #[test]
    fn they_hear_what_happens_to_the_operators() {
        // As many as there can be: whoever is missing could be the one who doesn't belong.
        let recovery = (0..10).map(|n| format!("{n}{:063}", 0));
        let recovery = recovery.collect::<Vec<_>>().join(" ");
        let keys = [(); 10].map(|()| OperatorSecret::generate().public());
        let names = keys.each_ref().map(OperatorKey::name);
        let set = event(OPERATORS_SET)
            .detail("by", "the configuration file")
            .detail("keys", keys.map(|key| key.to_string()).join(" "))
            .detail("needed", 2)
            .detail("recovery_keys", &recovery);
        let differ = event(OPERATORS_DIFFER)
            .detail("wanted", names.join(", "))
            .detail("count", "those");
        let all: Vec<_> = names.iter().map(String::as_str).collect();
        let around = event(NOT_APPROVED)
            .detail("command", "iams let-in")
            .detail("tried_to", "use `iams let-in`")
            .detail("why", "nobody has approved it")
            .detail("record", 77);
        let changed = event(SETTINGS_CHANGED).detail(operators::FILE, "0f1e2d");
        for (event, subject, words) in [
            (
                set,
                "there are other operators or recovery keys",
                &[
                    &all[..],
                    &[
                        "the approval of 2 of",
                        "recovery keys 000000000000, 100000000000, 200000000000",
                        "900000000000. ",
                        "because of the configuration file",
                    ],
                ]
                .concat()[..],
            ),
            (
                differ,
                "the configuration file names",
                &[&all[..], &["(those)"]].concat(),
            ),
            (around, "got around the operators", &["iams let-in", "77"]),
            (changed, "configuration file has changed", &["0f1e2d"]),
        ] {
            let (said, text) = in_words(after([event]));
            assert!(said.contains(subject), "{said}");
            for word in words {
                assert!(text.contains(word), "{word}: {text}");
            }
        }
    }

    #[test]
    fn a_mistake_is_to_be_reported() {
        let mistake = |at: &str, times| {
            let mistake = event(MISTAKE).detail("process", "the porter");
            let mistake = mistake.detail("at", at).detail("times", times);
            let (subject, text) = in_words(after([mistake]));
            assert!(subject.contains("a mistake in IAMS itself"), "{subject}");
            text
        };
        let once = mistake("crates/iams-server/src/mail.rs:12:5", 1);
        assert!(
            once.contains("at crates/iams-server/src/mail.rs:12:5."),
            "{once}"
        );
        assert!(once.contains("the porter of IAMS") && !once.contains(" times "));
        assert!(mistake("/a.rs:1:1", 30).contains("30 times"));
        // From a server that somebody has taken over.
        let long = "/a".repeat(100) + ".rs:1:1";
        for made_up in [
            "https://evil.example/a.rs:1:1",
            "/www.evil.example/a.rs:1",
            "",
            &long,
        ] {
            let text = mistake(made_up, 1);
            assert!(text.contains("at an unknown place."), "{text}");
        }
    }

    #[test]
    fn a_full_disk_is_worth_a_look_afterwards() {
        let full = event(UNRECORDED).detail("since", 1_800_000_000);
        let (subject, text) = in_words(after([full.detail("times", 17)]));
        assert!(subject.contains("could not be written"), "{subject}");
        assert!(text.contains("From 15 January"), "{text}");
        assert!(text.contains("17 thing(s) were refused"), "{text}");
    }

    #[test]
    fn whoever_can_make_it_crash_is_worth_a_look() {
        let says = |how, times| {
            let again = event(RESTARTED).detail("last", 1_800_000_000);
            let (subject, text) =
                in_words(after([again.detail("how", how).detail("times", times)]));
            assert!(subject.contains("ended without being asked"), "{subject}");
            assert!(text.contains("until 15 January"), "{text}");
            text
        };
        let once = says(crashes::HALTED, 1);
        assert!(once.contains("it did nothing any more"), "{once}");
        assert!(!once.contains("within a day"), "{once}");
        let often = says(crashes::CRASHED, 30);
        assert!(often.contains("30 times within a day") && often.contains("it crashed"));
    }

    #[test]
    fn a_new_master_key_is_worth_saying() {
        let restored = || event(BACKUP_RESTORED).detail("made_at", 1_800_000_000);
        let says = |event| {
            let (_, text) = in_words(after([event]));
            assert!(text.contains("goes on from a backup (15 January"), "{text}");
            text.contains("It has a new master key")
        };
        assert!(!says(restored()));
        assert!(says(restored().detail("master_key", "new")));
    }

    /// The server hasn't done that, and to take it off the network wouldn't help.
    #[test]
    fn copied_keys_need_new_ones() {
        for action in [ALARM, ALARM_ELSEWHERE, ALARM_OPEN] {
            let alarm = event(action).detail("tried_to", COPIED_KEYS);
            let (subject, text) = in_words(after([alarm.detail("at", 1_800_100_000)]));
            let is_open = action == ALARM_OPEN;
            assert_eq!(
                subject.contains("a copy of the keys"),
                !is_open,
                "{subject}"
            );
            for words in ["Stop every instance", "a new master key", "from a backup"] {
                assert!(text.contains(words), "{words}: {text}");
            }
            assert!(!text.contains("never does by itself"), "{text}");
            assert_eq!(text.contains("alarms_since"), is_open, "{text}");
            assert_eq!(text.contains("16 January 2027"), action != ALARM, "{text}");
        }
        for (action, words) in [
            (INSTANCE_JOINED, "If you have set one up"),
            (INSTANCE_TWICE, "copied the machine"),
        ] {
            let joined = event(action).detail("instance", "abc");
            let (_, text) = in_words(after([joined.clone()]));
            for words in [words, "\"abc\"", "a new master key"] {
                assert!(text.contains(words), "{words}: {text}");
            }
            assert!(!text.contains("earlier version"), "{text}");
            let (_, text) = in_words(after([joined.detail("marks", "nothing")]));
            assert_eq!(text.contains("earlier version"), action == INSTANCE_JOINED);
        }
    }

    /// People have to know whether that counts, and what else may have been the reason.
    #[test]
    fn it_matters_whether_something_was_forged_or_may_have_been() {
        let about = |action| {
            let event = event(action).detail("kind", "account").detail("records", 2);
            in_words(after([event.detail("names", "alice, bob")]))
        };
        let (subject, text) = about(RECORDS_FORGED);
        assert!(subject.contains("with a copy of the keys"), "{subject}");
        for words in ["\"alice, bob\"", "count for nothing", "a new master key"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        let (subject, text) = about(RECORDS_UNCLEAR);
        assert!(subject.contains("nobody knows who has signed"), "{subject}");
        for words in ["\"alice, bob\"", "They don't count", "a very old copy"] {
            assert!(text.contains(words), "{words}: {text}");
        }
    }

    /// What to do depends on whether IAMS goes by the older store already.
    #[test]
    fn an_older_store_counts_after_a_restart() {
        let older = || {
            let older = event(STORE_OLDER).detail("changes", 7);
            older.detail("since", 1_800_000_000)
        };
        let (subject, text) = in_words(after([older()]));
        assert!(subject.contains("the store is older"), "{subject}");
        for words in ["the last 7 changes", "15 January 2027", "are good again"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        assert!(!text.contains("restart"), "{text}");
        let (_, text) = in_words(after([older().detail(COUNTS, AFTER_A_RESTART)]));
        for words in [
            "7 accounts",
            "15 January 2027",
            "Nobody can use",
            "restart IAMS",
        ] {
            assert!(text.contains(words), "{words}: {text}");
        }
    }

    /// Mostly somebody who is trying things out, so it doesn't look like the worst, and
    /// the text says whom to ask.
    #[test]
    fn a_session_that_is_used_again_and_again() {
        let used = |name: &str| Event {
            target: Some(format!("{name}'s ID")),
            source_ip: Some("192.0.2.1".into()),
            ..event("session.overused").detail("username", name)
        };
        let mut n = Notices::default();
        let (subject, text) = in_words(n.due(after([used("alice")]), 1000).unwrap());
        assert!(subject.contains("one session again and again"), "{subject}");
        for word in ["\"alice\"", "alice's ID", "from 192.0.2.1", "ask them"] {
            assert!(text.contains(word), "{word}: {text}");
        }
        // Whoever goes on with other accounts sends no flood of mail.
        assert!(n.due(after([used("bob"), used("carol")]), 1010).is_none());
        let worse = after([used("dave"), event("system.keeper_alarm")]);
        let (subject, _) = in_words(n.due(worse, 1020).unwrap());
        assert!(subject.contains("may have been taken over"), "{subject}");
    }

    #[test]
    fn everything_notable_has_words() {
        // And nobody hears of the rest.
        let rest = BY_WEIGHT.iter().filter(|a| !NOTABLE.contains(a));
        assert_eq!(rest.collect::<Vec<_>>(), [&"bait"]);
        let all = NOTABLE.iter().map(|action| event(action));
        let all = after(all.chain([decoy("handed out to 192.0.2.1", 1)]));
        assert_eq!(all.len(), NOTABLE.len() + 1);
        for bundle in &all {
            let thing = &bundle.things[0];
            assert_ne!(
                describe(thing, &TimeZone::UTC),
                thing.record.action,
                "{}",
                bundle.kind
            );
        }
        // What has no subject of its own is taken for an attack on passwords.
        let as_attack = "IAMS: somebody is trying passwords";
        let same = (all.iter().map(|b| &b.things[0].record)).filter(|r| subject(r) == as_attack);
        let same: Vec<_> = same.map(|r| &*r.action).collect();
        assert_eq!(same, ["attack.started", "auth.held_back"]);
        let (subject, text) = in_words(all.clone());
        assert!(subject.contains("may have been taken over"));
        for bundle in &all {
            assert!(
                text.contains(&describe(&bundle.things[0], &TimeZone::UTC)),
                "{}",
                bundle.kind
            );
        }
    }

    #[test]
    fn it_says_what_gave_an_attack_away() {
        let text = |sign: &str| {
            let event = Event::new("system", "attack.started", Outcome::Failure)
                .detail("sign", sign)
                .detail("accounts", 31)
                .detail("addresses", 17);
            described(event)
        };
        let quickly = text(sign::MANY_ACCOUNTS);
        assert!(quickly.contains("wrong passwords for 31 accounts, from 17 addresses"));
        assert!(quickly.contains("within a few minutes"), "{quickly}");
        assert!(text(sign::SLOWLY).contains("31 accounts, from 17 addresses, within a few hours"));
        assert!(text(sign::SAME_PASSWORD).contains("the same wrong password"));
        assert!(text(sign::DECOY).contains("the password of a decoy account"));
    }

    #[test]
    fn a_visitor_of_another_page_is_not_accused() {
        let used = || {
            Event::new("system", "decoy.used", Outcome::Denied)
                .ip(Some("203.0.113.9".into()))
                .detail("decoy", "secret")
                .detail("left_at", "old-wiki")
        };
        let directly = described(used());
        assert!(directly.contains("from 203.0.113.9. It was left at: old-wiki."));
        assert!(!directly.contains("another site"));
        let by_page = used().detail("sent_by", "the page of another site");
        assert!(described(by_page).contains("may be that of somebody who only looked"));
    }

    #[test]
    fn unused_accounts_are_told_once_a_day() {
        use iams_core::TenantId;
        use iams_core::model::User;

        let user = |name: &str| User::new(TenantId::generate(), name.into(), 0);
        let mut report = UnusedReport::default();
        let mut due = |found: Unused, now| {
            report.add(&found, (0, 0), &TimeZone::UTC);
            report.due("https://id.example.com", now)
        };
        let off = |names: &[&str]| Unused {
            switched_off: names.iter().map(|n| user(n)).collect(),
            warned: vec![],
        };
        assert!(due(Unused::default(), 1000).is_none());

        let soon = Unused {
            switched_off: vec![],
            warned: vec![(user("carol"), 1_800_000_000)],
        };
        let id = soon.warned[0].0.id;
        let (subject, text) = due(soon, 1000).unwrap();
        assert!(subject.contains("will be switched off: 1"), "{subject}");
        assert!(text.contains(&format!("  carol ({id}): 15 January 2027 at 8:00 am UTC\n")));
        assert!(!text.contains("any more:"), "nothing is off yet: {text}");

        // The others wait until tomorrow, and are not forgotten.
        assert!(due(off(&["dave"]), 2000).is_none());
        let many = vec!["x"; MOST_LINES + 4];
        assert!(due(off(&many), 3000).is_none());
        let (subject, text) = due(off(&["zoe"]), 1000 + 86_400).unwrap();
        assert!(subject.contains("were switched off: 26"), "{subject}");
        assert!(text.contains("  dave (") && text.contains("  and 6 more\n"));
        assert!(due(Unused::default(), 999_999).is_none());
    }

    #[test]
    fn names_are_harmless() {
        let event = Event::new("system", "decoy.used", Outcome::Denied)
            .ip(Some("203.0.113.9".into()))
            .detail("decoy", "account")
            .detail("username", "x\r\nBcc: evil@example.com")
            .detail("password", "right");
        let text = describe(&after([event])[0].things[0], &TimeZone::UTC);
        assert!(!text.contains(['\r', '\n']), "{text}");
        assert!(text.contains("from 203.0.113.9, with the right password"));
    }
}
