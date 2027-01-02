//! A new master key right where IAMS runs, because somebody has a copy of the old one.

use iams_audit::outside::CollectorKey;
use iams_server::backup::{Wanted as Replace, replace_master_key};
use iams_server::config::AuditCollectorConfig;
use iams_server::orders::is_revoked;

use super::*;

impl Machine {
    async fn replace(&self, wanted: &Replace) -> Result<String, String> {
        let mut said = String::new();
        let mut say = |line: String| said = format!("{said}{line}\n");
        replace_master_key(&self.cfg, FOLDER, wanted, &mut say).await?;
        Ok(said)
    }

    /// What belongs to the old key.
    fn old(&self) -> PathBuf {
        let folders = fs::read_dir(self.data()).unwrap();
        let mut folders = folders.map(|e| e.unwrap().path());
        let is_old = |p: &PathBuf| p.file_name().unwrap().to_string_lossy().contains("before-");
        let old = folders.find(is_old).unwrap();
        assert!(!folders.any(|p| is_old(&p)));
        old
    }

    /// Which accounts, roles and applications have a good signature with this key.
    async fn genuine(&self, secrets: &Secrets) -> Vec<String> {
        let all = self.contents().await;
        let all = records::genuine_in(secrets.records.verifying_key(), all);
        names(&all).iter().map(ToString::to_string).collect()
    }
}

/// Parts of every IAMS that was started in this process go on, and have connections.
fn nobody_was_in() -> Replace {
    Replace {
        nobody_was_in: true,
        accept: true,
        while_others_run: true,
        ..Replace::default()
    }
}

fn since(intruder_since: u64) -> Replace {
    Replace {
        how: How {
            intruder_since: Some(intruder_since),
            ..How::default()
        },
        accept: true,
        while_others_run: true,
        ..Replace::default()
    }
}

#[tokio::test]
async fn everything_goes_on_with_the_new_key_and_the_old_one_is_worth_nothing() {
    for site in Site::each() {
        let one = site.running().await;
        one.hire("dora").await;
        one.start().await;
        one.change("bob", |u| u.status = UserStatus::Disabled).await;
        let (key, secrets) = one.secrets();
        let signed_in = one.alice(&one.open(), SCOPE_ADMIN_USERS).await;
        let before = one.contents().await;

        // Somebody who only looks changes nothing.
        let refused = one.replace(&Replace::default()).await.unwrap_err();
        assert!(refused.contains("--nobody-was-in"), "{refused}");
        let only_look = Replace {
            accept: false,
            ..nobody_was_in()
        };
        let shown = one.replace(&only_look).await.unwrap();
        assert!(shown.contains("Nothing was changed yet"), "{shown}");
        assert_eq!(
            (one.contents().await, one.secrets().0),
            (before, key.clone())
        );
        one.start().await;

        let said = one.replace(&nobody_was_in()).await.unwrap();
        assert!(said.contains("has a new master key"), "{said}");
        assert!(said.contains("Passwords are the same"), "{said}");
        let (new_key, new) = one.secrets();
        assert_ne!(new_key, key);
        let everybody = ["alice", "app", "bob", "boss", "carol", "dora", "reader"];
        assert_eq!(names(&one.contents().await), everybody);
        assert_eq!(one.genuine(&new).await, everybody);
        assert!(one.genuine(&secrets).await.is_empty());
        assert!(one.accepts("alice", "first").await && one.accepts_app("first").await);
        assert!(!one.accepts("alice", "another").await);
        let there = one.contents().await;
        assert_eq!(of(&there, "bob").status, UserStatus::Disabled);
        // Roles are as they were.
        assert_eq!(of(&there, "alice").roles.len(), 1);

        // People hear of it, once.
        let heard = one.start().await;
        assert!(
            heard.contains(&"system.master_key_replaced".into()),
            "{heard:?}"
        );
        for nothing_else in [
            "system.records_forged",
            "system.records_gone",
            "system.store_older",
        ] {
            assert!(!heard.contains(&nothing_else.into()), "{heard:?}");
        }
        assert!(one.start().await.is_empty());
        // Nothing of this is an alarm.
        let mut all = one.records();
        all.retain(|r| r.outcome != Outcome::Success);
        assert!(all.is_empty(), "{all:#?}");
        one.hire("erik").await;
        assert!(one.start().await.is_empty());

        // Nobody is signed in any more, and a server that says otherwise sets off an alarm.
        let user = User::new(there.tenants[0].id, "eve".into(), SystemClock.now());
        let held = one.open();
        let refused = held.authority.change_user(None, user.into(), signed_in);
        assert!(refused.is_err());
        drop(held);
        assert_eq!(one.count("system.keeper_alarm"), 1);

        // The old files are complete, and say how they have ended.
        let old = one.old();
        let old_log = iams_audit::parse_jsonl(&*fs::read(old.join("audit.jsonl")).unwrap());
        let old_log = old_log.unwrap().0;
        secrets
            .audit_key
            .with(|key| iams_audit::verify(key, &old_log))
            .unwrap();
        assert!(is_revoked(&old_log));
        let stored = fs::read(old.join("store.before.json")).unwrap();
        let stored: Contents = serde_json::from_slice(&stored).unwrap();
        assert_eq!(names(&stored), everybody);

        // Nothing starts with them again.
        let mut cfg = one.cfg.clone();
        cfg.server.data_dir = old;
        let refused = runtime::open_keys(KeySettings::new(&cfg, FOLDER, ONE)).unwrap_err();
        assert!(refused.to_string().contains("was replaced"), "{refused}");

        // And another time.
        let said = one.replace(&nobody_was_in()).await.unwrap();
        assert!(said.contains("has a new master key"), "{said}");
        assert_ne!(one.secrets().0, new_key);
        assert!(one.accepts("alice", "first").await);
    }
}

/// Somebody has the key and can write to the store.
#[tokio::test]
async fn what_somebody_has_signed_with_the_copy_gets_no_new_signature() {
    for site in Site::each() {
        let one = site.running().await;
        one.start().await;
        // Everything before this second counts.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let at = SystemClock.now();
        let evil = |u: &mut User, _: &Secrets| u.email = Some("bob@evil.example".into());
        one.forge("bob", evil).await;
        let mut there = one.contents().await;
        let mut admin = of(&there, "alice").clone();
        (admin.id, admin.username) = (iams_core::UserId::generate(), "mallory".into());
        // Long before anybody was in, as it says.
        admin.card = sign(&one.secrets().1.records, &admin, 5);
        there.users.push(admin);
        one.put(there).await;

        let refused = one.replace(&nobody_was_in()).await.unwrap_err();
        assert!(
            refused.contains("2 are signed with the master key"),
            "{refused}"
        );
        assert!(refused.contains("mallory") && refused.contains("--intruder-since"));
        one.start().await;
        let said = one.replace(&since(at)).await.unwrap();
        assert!(said.contains("2 account(s) are switched off"), "{said}");
        let there = one.contents().await;
        for name in ["bob", "mallory"] {
            let user = of(&there, name);
            assert_eq!(user.status, UserStatus::Disabled, "{name}");
            assert!(
                user.password_hash.is_none() && user.roles.is_empty(),
                "{name}"
            );
        }
        assert!(one.accepts("alice", "first").await);
        one.start().await;

        // It is somebody's own work, and they know that.
        one.forge("carol", evil).await;
        let keep = Replace {
            keep_unexplained: true,
            ..nobody_was_in()
        };
        one.replace(&keep).await.unwrap();
        let there = one.contents().await;
        assert_eq!(of(&there, "carol").status, UserStatus::Active);
    }
}

/// Whoever was in may have read along.
#[tokio::test]
async fn passwords_that_somebody_may_know_are_gone() {
    for forget_passwords in [false, true] {
        let site = Site::new();
        let one = site.running().await;
        one.set_up("carol", |u| {
            u.password_hash = Some(hasher().hash("hers").unwrap());
        })
        .await;
        one.start().await;
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let at = SystemClock.now();
        {
            // Carol signs in after that.
            let held = one.open();
            let carol = of(&one.contents().await, "carol").id.to_string();
            let event = Event::new(carol.clone(), "auth.password", Outcome::Success);
            let event = event.target(carol);
            held.audit.record(at, event).unwrap();
        }
        let mut wanted = since(at);
        wanted.how.forget_passwords = forget_passwords;
        let said = one.replace(&wanted).await.unwrap();
        assert!(said.contains("have no password any more"), "{said}");
        let there = one.contents().await;
        assert!(of(&there, "carol").password_hash.is_none());
        let alice = of(&there, "alice").password_hash.is_some();
        assert_eq!(alice, !forget_passwords);
    }
}

/// Or the audit log would wait here for a collector that takes it for that of somebody else.
#[tokio::test]
async fn the_collector_has_to_hear_of_the_new_key() {
    let site = Site::new();
    let mut one = site.running().await;
    let said = one.replace(&nobody_was_in()).await.unwrap();
    assert!(!said.contains("collector"), "{said}");
    one.start().await;
    let key = SigningKey::generate(iams_crypto::Algorithm::EdDSA);
    let reader = iams_crypto::hpke::PrivateKey::derive(&[1; 32]);
    one.cfg.audit_collector = Some(AuditCollectorConfig {
        // Nobody is there just now.
        url: "http://127.0.0.1:1".into(),
        key: CollectorKey::of("127.0.0.1:1", &key).to_string(),
        reader_key: b64::encode(reader.public()),
        instance: None,
        certificate: None,
        alarm_after_secs: 60,
        needed_for_new_powers: false,
    });
    let said = one.replace(&nobody_was_in()).await.unwrap();
    assert!(said.contains("iams collector instance"), "{said}");
}

/// It comes from somewhere else, and only its owner can put a new one there.
#[tokio::test]
async fn a_master_key_from_elsewhere_goes_where_somebody_says() {
    let site = Site::new();
    let one = site.running().await;
    let kms = one.path("kms.key");
    fs::rename(one.data().join("master.key"), &kms).unwrap();
    let from = || MasterKeyFrom::File(kms.clone());
    let new_key = one.path("new.key");
    let run = async |wanted: &Replace| {
        let mut said = String::new();
        let mut say = |line: String| said = format!("{said}{line}\n");
        let done = replace_master_key(&one.cfg, from(), wanted, &mut say).await;
        done.map(|()| said)
    };
    let refused = run(&nobody_was_in()).await.unwrap_err();
    assert!(refused.contains("--new-key-to"), "{refused}");
    let mut wanted = nobody_was_in();
    wanted.how.new_master_key = Some(NewKey::To(new_key.clone()));
    // Never over something else.
    fs::write(&new_key, "something").unwrap();
    let refused = run(&wanted).await.unwrap_err();
    assert!(refused.contains("is there already"), "{refused}");
    fs::remove_file(&new_key).unwrap();
    let said = run(&wanted).await.unwrap();
    assert!(said.contains(new_key.to_str().unwrap()), "{said}");
    assert!(!one.data().join("master.key").exists());

    // Until then, nothing starts.
    let start = || {
        let settings = KeySettings::new(&one.cfg, from(), ONE);
        runtime::open_keys(settings).map(drop)
    };
    start().unwrap_err();
    fs::rename(&new_key, &kms).unwrap();
    start().unwrap();
}

/// Only the log of each instance says whose passwords were typed there.
#[tokio::test]
async fn logs_of_other_instances_have_to_be_there() {
    let Some(site) = Site::with_database() else {
        return;
    };
    let mut one = site.running().await;
    let two = site.another(&mut one);
    one.start().await;
    two.start().await;
    let at = SystemClock.now();
    two.set_up("carol", |u| {
        u.password_hash = Some(hasher().hash("hers").unwrap());
    })
    .await;
    {
        let held = two.open();
        let carol = of(&two.contents().await, "carol").id.to_string();
        let event = Event::new(carol.clone(), "auth.password", Outcome::Success);
        let event = event.target(carol);
        held.audit.record(SystemClock.now(), event).unwrap();
    }
    let log = two.path("half.jsonl");
    fs::write(&log, two.log()).unwrap();
    two.start().await;
    let mut wanted = since(at);
    // Nobody can tell the others without operators, and one of them goes on.
    let other = runtime::open_store(&two.cfg, None).await.unwrap();
    let alone = Replace {
        while_others_run: false,
        ..wanted.clone()
    };
    wanted.how.forget_passwords = true;
    let refused = one.replace(&alone).await.unwrap_err();
    assert!(refused.contains("--forget-passwords"), "{refused}");
    let alone = Replace {
        how: wanted.how.clone(),
        ..alone
    };
    let refused = one.replace(&alone).await.unwrap_err();
    assert!(refused.contains("another instance"), "{refused}");
    drop(other);
    wanted.how.forget_passwords = false;
    let refused = one.replace(&wanted).await.unwrap_err();
    assert!(refused.contains("--forget-passwords"), "{refused}");
    // That one has gone on since.
    wanted.logs = vec![log.clone()];
    let refused = one.replace(&wanted).await.unwrap_err();
    assert!(refused.contains("not to their end"), "{refused}");
    assert!(refused.contains("Stop IAMS at each of them"), "{refused}");
    fs::write(&log, two.log()).unwrap();
    one.replace(&wanted).await.unwrap();
    let there = one.contents().await;
    assert!(of(&there, "carol").password_hash.is_none());
    assert!(of(&there, "alice").password_hash.is_some());

    // The other one still has the old key, and nobody is genuine there.
    let (_, old) = two.secrets();
    assert!(two.genuine(&old).await.is_empty());
}

/// The command does what its options say, and nothing without them.
#[tokio::test]
async fn somebody_has_to_say_what_they_want() {
    let site = Site::new();
    let one = site.running().await;
    let key = one.secrets().0;
    let run = |args: &[&str]| one.command(&[&["replace-master-key"], args].concat());
    for (args, says) in [
        (&[][..], "--nobody-was-in"),
        (&["--accept"], "--nobody-was-in"),
        (
            &[
                "--nobody-was-in",
                "--intruder-since",
                "2026-01-01T00:00:00Z",
            ],
            "cannot be used",
        ),
        (
            &["--intruder-since", "2100-01-01T00:00:00Z"],
            "time to come",
        ),
        (&["--nobody-was-in"], "--accept"),
        (
            &["--nobody-was-in", "--accept", "--log", "/nowhere"],
            "/nowhere",
        ),
    ] {
        let said = run(args);
        assert!(said.contains(says), "{args:?}: {said}");
        assert_eq!(one.secrets().0, key, "{args:?}");
    }
    let said = run(&["--nobody-was-in", "--accept", "--forget-passwords"]);
    assert!(said.contains("has a new master key"), "{said}");
    assert_ne!(one.secrets().0, key);
    let alice = of(&one.contents().await, "alice").clone();
    assert!(alice.password_hash.is_none());
}
