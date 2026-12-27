//! Tells administrators when IAMS is attacked, while it is happening.
//!
//! The audit log has everything, but nobody reads it at the right time. The
//! key keeper sets aside the few records that somebody should act on. They go to
//! the system's log, and by e-mail to `email.security_contacts`: the first of a
//! kind at once, more of the same once an hour.

use std::collections::HashMap;
use std::fmt::Write;

use iams_audit::{MOST_NOTABLE, Record};
use iams_oidc::Provider;
use iams_oidc::defence::sign;
use iams_oidc::unused::Unused;
use jiff::tz::TimeZone;

use crate::mail::Mailer;
use crate::when;

/// Time between messages about the same kind of thing.
const AGAIN_AFTER_SECS: u64 = 60 * 60;
/// Lines in one message.
const MOST_LINES: usize = 20;

/// What has not been told yet.
#[derive(Debug, Default)]
pub struct Notices {
    waiting: Vec<Record>,
    dropped: usize,
    /// When each kind was last told.
    told: HashMap<String, u64>,
}

impl Notices {
    /// Add records, and get everything that is waiting if any of it can't.
    fn due(&mut self, new: Vec<Record>, now: u64) -> Option<(Vec<Record>, usize)> {
        self.waiting.extend(new);
        let excess = self.waiting.len().saturating_sub(MOST_NOTABLE);
        // The first ones say how it began.
        self.waiting.truncate(MOST_NOTABLE);
        self.dropped += excess;
        let is_due = |r: &Record| {
            let last = self.told.get(&r.action);
            last.is_none_or(|t| now >= t + AGAIN_AFTER_SECS)
        };
        if !self.waiting.iter().any(is_due) {
            return None;
        }
        for r in &self.waiting {
            self.told.insert(r.action.clone(), now);
        }
        let dropped = std::mem::take(&mut self.dropped);
        Some((std::mem::take(&mut self.waiting), dropped))
    }

    /// Look for something new and pass it on. To be called every few seconds.
    pub fn pass_on(&mut self, provider: &Provider, mailer: Option<&Mailer>, zone: &TimeZone) {
        let new = match provider.authority.notices() {
            Ok(new) => new,
            Err(e) => {
                tracing::error!(error = %e, "cannot ask for notices");
                return;
            }
        };
        for record in &new {
            // The others are logged where they happen, even if this process has
            // been taken over.
            let is_news = !["decoy.used", "system.keeper_alarm", "system.record_refused"]
                .contains(&record.action.as_str());
            if is_news {
                tracing::warn!(action = record.action, "{}", describe(record));
            }
        }
        let Some(mailer) = mailer.filter(|m| m.has_contacts()) else {
            return;
        };
        if let Some((records, dropped)) = self.due(new, provider.now()) {
            let text = message(&records, dropped, &provider.config.issuer, zone);
            mailer.tell_contacts(&subject(&records), &text);
        }
    }
}

/// How much one of these matters.
fn weight(record: &Record) -> usize {
    [
        "attack.ended",
        "auth.held_back",
        "admin.approval_refused",
        "attack.started",
        "authz.escalation_blocked",
        "oauth.code_replay",
        "oauth.refresh_reuse",
        "emergency.used",
        "system.records_signed",
        "system.record_missing",
        "system.record_refused",
        "decoy.used",
        "system.keeper_alarm",
    ]
    .iter()
    .position(|a| *a == record.action)
    .unwrap_or_default()
}

fn subject(records: &[Record]) -> String {
    let worst = records.iter().max_by_key(|r| weight(r));
    let what = match worst.map(|r| r.action.as_str()) {
        Some("system.keeper_alarm") => "the server may have been taken over",
        Some("system.record_refused" | "system.record_missing") => "somebody has changed the store",
        Some("system.records_signed") => "everything in the store was signed",
        Some("decoy.used") => "somebody has used a decoy",
        Some("emergency.used") => "an account for emergencies was used",
        Some("oauth.refresh_reuse" | "oauth.code_replay") => "a sign-in may have been stolen",
        Some("authz.escalation_blocked") => "an administrator wanted more than they may have",
        Some("admin.approval_refused") => "an administrator has refused a change",
        Some("attack.ended") => "the attack is over",
        _ => "somebody is trying passwords",
    };
    format!("IAMS: {what}")
}

/// What happened, in words. Names in it are other people's input.
fn describe(record: &Record) -> String {
    let detail = |name: &str| {
        let value = record.details.get(name).map(String::as_str);
        let printable = value.unwrap_or("?").chars().filter(|c| !c.is_control());
        printable.take(100).collect::<String>()
    };
    let from = match &record.source_ip {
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
            let mut text = format!(
                "Somebody used a decoy secret{from}. It was left at: {}. Whoever that is has been \
                 there and is collecting secrets, so replace the real ones in the same place.",
                detail("left_at"),
            );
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
        "oauth.refresh_reuse" | "oauth.code_replay" => format!(
            "A sign-in of account {account} to application {} was used a second time{from}. Two \
             have it, and one of them has stolen it. It was ended.",
            record.actor,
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
        "system.keeper_alarm" => format!(
            "The server tried to {}, which it never does by itself. Somebody may have taken it \
             over: disconnect it from the network, and don't trust e-mail from it any more.",
            detail("tried_to"),
        ),
        other => other.to_string(),
    }
}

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

fn message(records: &[Record], dropped: usize, issuer: &str, zone: &TimeZone) -> String {
    let mut text = format!("This is IAMS at {issuer}.\n\n");
    for r in records.iter().take(MOST_LINES) {
        let _ = writeln!(text, "{}\n{}\n", when::describe(r.ts, zone), describe(r));
    }
    let more = records.len().saturating_sub(MOST_LINES) + dropped;
    if more > 0 {
        let _ = writeln!(text, "The audit log has {more} more.\n");
    }
    text.push_str(
        "The audit log says more about each of these. \"When somebody attacks\" in the README of \
         IAMS says what you can do. More of the same is told once an hour.\n",
    );
    text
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
        self.lines.len() + self.more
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
    /// Add what was found.
    pub fn add(&mut self, found: &Unused, zone: &TimeZone) {
        for user in &found.switched_off {
            tracing::info!(user = %user.id, "switched off an account that nobody uses");
            self.off.add(format!("{} ({})", user.username, user.id));
        }
        for (user, at) in &found.warned {
            let at = when::describe(*at, zone);
            tracing::info!(user = %user.id, %at, "nobody uses this account; it will be switched off");
            self.soon
                .add(format!("{} ({}): {at}", user.username, user.id));
        }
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
             goes wrong can be kept for emergencies. \"Accounts that nobody uses\" in the README \
             of IAMS says how.\n",
        );
        Some((subject, text))
    }

    /// Pass it on. To be called now and then.
    pub fn pass_on(&mut self, provider: &Provider, mailer: Option<&Mailer>) {
        let Some(mailer) = mailer.filter(|m| m.has_contacts()) else {
            // It is in the system's log.
            (self.off, self.soon) = Default::default();
            return;
        };
        if let Some((subject, text)) = self.due(&provider.config.issuer, provider.now()) {
            mailer.tell_contacts(&subject, &text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_audit::{AuditLog, Event, MemorySink, Outcome};
    use iams_oidc::defence::NOTABLE;

    fn record(event: Event) -> Record {
        let log = AuditLog::new([1; 32], Box::new(MemorySink::default()), None);
        log.record(1_800_000_000, event).unwrap()
    }

    fn some(action: &str) -> Record {
        record(Event::new("system", action, Outcome::Denied))
    }

    #[test]
    fn the_first_is_told_at_once_and_more_of_the_same_hourly() {
        let mut n = Notices::default();
        assert!(n.due(vec![], 1000).is_none());
        let (first, _) = n.due(vec![some("attack.started")], 1000).unwrap();
        assert_eq!(first.len(), 1);
        assert!(n.due(vec![some("attack.started")], 1010).is_none());
        // Something else doesn't wait, and takes along what does.
        let (both, _) = n.due(vec![some("decoy.used")], 1020).unwrap();
        assert_eq!(both.len(), 2);
        assert!(n.due(vec![some("decoy.used")], 1030).is_none());
        assert!(n.due(vec![], 1020 + AGAIN_AFTER_SECS - 1).is_none());
        assert!(n.due(vec![], 1020 + AGAIN_AFTER_SECS).is_some());
        assert!(n.due(vec![], 99_999).is_none(), "nothing is left");
    }

    #[test]
    fn a_flood_is_counted_and_not_kept() {
        let mut n = Notices::default();
        n.due(vec![some("decoy.used")], 1000).unwrap();
        for _ in 0..3 {
            let flood = vec![some("decoy.used"); MOST_NOTABLE];
            assert!(n.due(flood, 1001).is_none());
        }
        let (records, dropped) = n.due(vec![], 5000).unwrap();
        assert_eq!((records.len(), dropped), (MOST_NOTABLE, 2 * MOST_NOTABLE));
        let text = message(&records, dropped, "https://id.example.com", &TimeZone::UTC);
        assert!(text.contains("The audit log has 580 more."), "{text}");
        assert!(text.len() < 10_000);
    }

    #[test]
    fn everything_notable_has_words() {
        for action in NOTABLE {
            assert_ne!(describe(&some(action)), *action, "{action}");
            assert!(subject(&[some(action)]).len() > 10);
        }
        let worst = [some("attack.started"), some("decoy.used")];
        assert!(subject(&worst).contains("decoy"));
    }

    #[test]
    fn it_says_what_gave_an_attack_away() {
        let text = |sign: &str| {
            let event = Event::new("system", "attack.started", Outcome::Failure)
                .detail("sign", sign)
                .detail("accounts", 31)
                .detail("addresses", 17);
            describe(&record(event))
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
        let directly = describe(&record(used()));
        assert!(directly.contains("from 203.0.113.9. It was left at: old-wiki."));
        assert!(!directly.contains("another site"));
        let by_page = used().detail("sent_by", "the page of another site");
        assert!(describe(&record(by_page)).contains("may be that of somebody who only looked"));
    }

    #[test]
    fn unused_accounts_are_told_once_a_day() {
        use iams_core::TenantId;
        use iams_core::model::User;

        let user = |name: &str| User::new(TenantId::generate(), name.into(), 0);
        let mut report = UnusedReport::default();
        let mut due = |found: Unused, now| {
            report.add(&found, &TimeZone::UTC);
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
        let text = describe(&record(event));
        assert!(!text.contains(['\r', '\n']), "{text}");
        assert!(text.contains("from 203.0.113.9, with the right password"));
    }
}
