//! Backups: what comes back, what must not, and what somebody could try with them.

#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;

use iams_audit::{Event, Outcome, Record};
use iams_core::model::{Card, ClientKind, Role, Tenant, User, UserStatus};
use iams_core::password::PasswordHasher;
use iams_core::{Clock, Contents, RoleId, SystemClock, TenantId};
use iams_crypto::issued::{self, Kind};
use iams_crypto::locked::{self, PublicHalf, RecoveryKey};
use iams_crypto::{SigningKey, b64, hash, jwt, random};
use iams_oidc::authority::compared::{self, History};
use iams_oidc::authority::records::{self, is_genuine};
use iams_oidc::authority::{Caller, Proof, Refusal};
use iams_oidc::{SCOPE_ADMIN_CLIENTS, SCOPE_ADMIN_ROLES, SCOPE_ADMIN_USERS};
use iams_server::backup::{self, Backup, Made, portable_store};
use iams_server::config::Config;
use iams_server::isolation::Outside;
use iams_server::keystore::{self, MasterKeyFrom, Secrets};
use iams_server::runtime::{self, Held, KeySettings, RESTORING};
use iams_server::stock;
use jiff::tz::TimeZone;
use serde_json::{Value, json};

const FOLDER: MasterKeyFrom = MasterKeyFrom::Folder;
const ONE: NonZeroUsize = NonZeroUsize::MIN;

fn hasher() -> PasswordHasher {
    PasswordHasher::new(64, 1, 1).unwrap()
}

/// A machine with IAMS on it, or an empty one.
struct Machine {
    folder: tempfile::TempDir,
    cfg: Config,
    settings: String,
}

/// Recovery keys and the machine that they are for.
struct Site {
    keys: [RecoveryKey; 2],
    pg: bool,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let Some(schema) = self.cfg.storage.schema.clone() else {
            return;
        };
        let url = std::env::var("IAMS_TEST_DATABASE_URL").unwrap();
        let drop = format!("DROP SCHEMA IF EXISTS {schema} CASCADE");
        let psql = Command::new("psql").args(["-Xqc", &drop, &url]).output();
        assert!(psql.is_ok_and(|p| p.status.success()));
    }
}

impl Site {
    fn new() -> Self {
        Self {
            keys: [RecoveryKey::generate(), RecoveryKey::generate()],
            pg: false,
        }
    }

    /// The same with files and with PostgreSQL.
    fn each() -> Vec<Self> {
        let with_pg = Self {
            pg: true,
            ..Self::new()
        };
        if std::env::var("IAMS_TEST_DATABASE_URL").is_ok() {
            return vec![Self::new(), with_pg];
        }
        eprintln!("note: without PostgreSQL, IAMS_TEST_DATABASE_URL is not set");
        vec![Self::new()]
    }

    /// A machine that nothing has run on.
    fn machine(&self) -> Machine {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path().join("data");
        let keys: Vec<_> = self.keys.iter().map(|k| k.public().to_string()).collect();
        let storage = if self.pg {
            let schema = format!("b_{:x}", u64::from_le_bytes(*random::bytes::<8>()));
            format!(
                "[storage]\nbackend = \"postgres\"\ndatabase_url_env = \
                 \"IAMS_TEST_DATABASE_URL\"\nschema = {schema:?}\n"
            )
        } else {
            String::new()
        };
        let secret = hasher().hash("first").unwrap();
        let settings = format!(
            r#"{storage}
[server]
issuer = "http://localhost:1"
data_dir = {data:?}
isolation = "off"
[security]
admin_require_mfa = false
admin_same_network = false
breached_passwords = "off"
[backup]
recovery_keys = {keys:?}
[[tenants]]
slug = "acme"
name = "Acme"
[[tenants.roles]]
name = "boss"
permissions = ["iams:*", "docs:*"]
[[tenants.roles]]
name = "reader"
permissions = ["docs:read"]
[[tenants.users]]
username = "alice"
roles = ["boss"]
[[tenants.users]]
username = "bob"
roles = ["reader"]
[[tenants.users]]
username = "carol"
[[tenants.clients]]
client_id = "app"
name = "App"
secret_hash = {secret:?}
redirect_uris = ["http://localhost:9000/cb"]
scopes = ["openid"]
"#
        );
        let mut cfg = Config::parse(&settings).unwrap();
        // Weaker than it may be: every start tries it.
        let sec = &mut cfg.security;
        (sec.argon2_memory_kib, sec.argon2_iterations) = (64, 1);
        Machine {
            cfg,
            settings,
            folder,
        }
    }

    /// One that has run.
    async fn running(&self) -> Machine {
        let machine = self.machine();
        machine.start().await;
        machine
    }

    fn open(&self, made: &Made) -> Backup {
        Backup::open(&fs::read(&made.path).unwrap(), &self.keys[0]).unwrap()
    }
}

/// What people call an account, a role or an application.
fn names(contents: &Contents) -> Vec<&str> {
    let users = contents.users.iter().map(|u| u.username.as_str());
    let roles = contents.roles.iter().map(|r| r.name.as_str());
    let clients = contents.clients.iter().map(|c| c.client_id.as_str());
    let mut names: Vec<_> = users.chain(roles).chain(clients).collect();
    names.sort_unstable();
    names
}

const EVERYBODY: [&str; 6] = ["alice", "app", "bob", "boss", "carol", "reader"];

impl Machine {
    fn data(&self) -> &Path {
        &self.cfg.server.data_dir
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    /// Start the server and end it again. What administrators hear of.
    async fn start(&self) -> Vec<String> {
        let settings = KeySettings::new(&self.cfg, FOLDER, ONE);
        let (held, _) = runtime::open_keys(settings).unwrap();
        let audit = held.audit.clone();
        let outside = Outside::Here(Box::default());
        let running = runtime::build(&self.cfg, held, outside, None, ONE)
            .await
            .unwrap();
        let provider = &running.state.provider;
        let (authority, store) = (&*provider.authority, provider.store.as_ref());
        let ends = store.audit_ends().await.unwrap();
        authority.check_audit_ends(ends).unwrap();
        stock::take(store, &authority).await.unwrap();
        // It looks for new backups when it is asked for this.
        authority.audit_end().unwrap();
        let bundles = audit.take_bundles();
        let things = bundles.into_iter().flat_map(|b| b.things);
        things.map(|t| t.record.action).collect()
    }

    /// Alice makes an account for somebody who isn't in the configuration file, and
    /// changes it once more.
    async fn hire(&self, name: &str) {
        let tenant = self.contents().await.tenants[0].id;
        let user = {
            let held = self.open();
            let by = self.alice(&held, SCOPE_ADMIN_USERS).await;
            let user = User::new(tenant, name.into(), SystemClock.now());
            let user = held.authority.change_user(None, user.into(), by);
            *user.unwrap()
        };
        let store = runtime::open_store(&self.cfg, None).await.unwrap();
        store.create_user(user).await.unwrap();
        self.change(name, |u| u.email = Some(format!("{name}@acme.example")))
            .await;
    }

    fn sql(&self, statement: &str) {
        let schema = self.cfg.storage.schema.as_ref().unwrap();
        let url = std::env::var("IAMS_TEST_DATABASE_URL").unwrap();
        let statement = format!("SET search_path = {schema}; {statement}");
        let psql = Command::new("psql")
            .args(["-Xqc", &statement, &url])
            .output();
        assert!(psql.is_ok_and(|p| p.status.success()));
    }

    fn store_file(&self) -> PathBuf {
        self.data().join("store/store.json")
    }

    /// Somebody who can write to the store takes an account out of it.
    fn take_out(&self, name: &str) {
        if self.cfg.storage.schema.is_some() {
            return self.sql(&format!("DELETE FROM users WHERE username = '{name}'"));
        }
        let mut store: Value =
            serde_json::from_slice(&fs::read(self.store_file()).unwrap()).unwrap();
        let users = store["users"].as_object_mut().unwrap();
        users.retain(|_, user| user["username"] != name);
        fs::write(self.store_file(), store.to_string()).unwrap();
    }

    /// Copy the store, or put the copy in its place.
    fn copy_store(&self, back: bool) {
        if self.cfg.storage.schema.is_some() {
            return self.sql(if back {
                "DELETE FROM users; INSERT INTO users SELECT * FROM old_users"
            } else {
                "CREATE TABLE old_users AS SELECT * FROM users"
            });
        }
        let (mut from, mut to) = (self.store_file(), self.path("old"));
        if back {
            std::mem::swap(&mut from, &mut to);
        }
        fs::copy(from, to).unwrap();
    }

    /// Without anybody who could reach it.
    fn open(&self) -> Held {
        let settings = KeySettings::new(&self.cfg, FOLDER, ONE);
        runtime::open_keys(settings).unwrap().0
    }

    /// Alice is an administrator, and has signed in for this.
    async fn alice(&self, held: &Held, scope: &str) -> Proof {
        let there = self.contents().await;
        let (user, now) = (of(&there, "alice").clone(), SystemClock.now());
        let issuer = &self.cfg.server.issuer;
        let claims = json!({
            "iss": issuer, "aud": issuer, "sub": user.id, "tid": user.tenant_id, "iat": now,
            "exp": now + 60, "auth_time": now, "jti": "x", "client_id": "app", "scope": scope,
        });
        let key = held.keys.active();
        Proof::Token(Box::new(Caller {
            token: jwt::encode(key, jwt::TYP_ACCESS_TOKEN, &claims),
            roles: there.roles,
            user,
            ticket: None,
            possession: None,
        }))
    }

    async fn contents(&self) -> Contents {
        let store = portable_store(&self.cfg).await.unwrap();
        store.contents().await.unwrap()
    }

    /// Alice changes an account, and that is saved.
    async fn change(&self, name: &str, change: impl FnOnce(&mut User)) {
        let user = self.change_unsaved(name, change).await;
        let store = runtime::open_store(&self.cfg, None).await.unwrap();
        store.update_user(user).await.unwrap();
    }

    /// Alice changes an account. The store never hears of it.
    async fn change_unsaved(&self, name: &str, change: impl FnOnce(&mut User)) -> User {
        let before = self.contents().await;
        let before = before.users.into_iter().find(|u| u.username == name);
        let (held, before) = (self.open(), before.unwrap());
        let mut after = before.clone();
        change(&mut after);
        let scope = match before.roles == after.roles {
            true => SCOPE_ADMIN_USERS,
            false => SCOPE_ADMIN_ROLES,
        };
        let by = self.alice(&held, scope).await;
        let signed = held
            .authority
            .change_user(Some(before.into()), after.into(), by);
        *signed.unwrap()
    }

    /// Whoever can write to the store has other plans with it.
    async fn put(&self, contents: Contents) {
        let store = runtime::open_store(&self.cfg, None).await.unwrap();
        let there = self.contents().await;
        for role in contents.roles {
            if !there.roles.contains(&role) {
                store.create_role(role).await.unwrap();
            }
        }
        for client in contents.clients {
            if !there.clients.contains(&client) {
                store.create_client(client).await.unwrap();
            }
        }
        for user in contents.users {
            match there.users.iter().any(|u| u.id == user.id) {
                true => store.update_user(user).await.unwrap(),
                false => store.create_user(user).await.unwrap(),
            }
        }
    }

    async fn backup(&self) -> Made {
        self.backup_to(self.folder.path()).await.unwrap()
    }

    async fn backup_to(&self, to: &Path) -> Result<Made, String> {
        backup::make(&self.cfg, &FOLDER, self.settings.clone(), to).await
    }

    async fn restore(&self, backup: &Backup) -> Result<String, String> {
        backup::restore(backup, &self.cfg, FOLDER, None).await
    }

    async fn restore_since(&self, backup: &Backup, since: u64) -> Result<String, String> {
        backup::restore(backup, &self.cfg, FOLDER, Some(since)).await
    }

    /// The master key and what comes from it.
    fn secrets(&self) -> (Vec<u8>, Secrets) {
        let key = keystore::existing_master_key(self.data(), &FOLDER).unwrap();
        (key.to_vec(), Secrets::derive(&key).unwrap())
    }

    /// Change an account with a copy of the master key.
    async fn forge(&self, name: &str, change: impl FnOnce(&mut User, &Secrets)) {
        let mut there = self.contents().await;
        let secrets = self.secrets().1;
        let mut user = of(&there, name).clone();
        change(&mut user, &secrets);
        user.card = sign(&secrets.records, &user, user.card.serial + 1);
        there.users = vec![user];
        self.put(there).await;
    }

    fn log(&self) -> Vec<u8> {
        fs::read(self.data().join("audit.jsonl")).unwrap()
    }

    fn records(&self) -> Vec<Record> {
        iams_audit::parse_jsonl(&*self.log()).unwrap().0
    }

    fn count(&self, action: &str) -> usize {
        let all = self.records();
        all.iter().filter(|r| r.action == action).count()
    }
}

/// Sign a record as only the authority should.
fn sign<R: records::Record>(key: &SigningKey, record: &R, serial: u64) -> Card {
    Card {
        serial,
        signature: b64::encode(key.sign(&record.message(serial))),
    }
}

fn describe(backup: &Backup) -> String {
    backup.describe(None, SystemClock.now(), &TimeZone::UTC)
}

fn of<'a>(contents: &'a Contents, name: &str) -> &'a User {
    let mut users = contents.users.iter();
    users.find(|u| u.username == name).unwrap()
}

/// Nobody is signed in any more. Otherwise, everything is as it was.
#[tokio::test]
async fn everything_comes_back() {
    for site in Site::each() {
        let old = site.running().await;
        let made = old.backup().await;
        // Also what the settings have made is in the log, version by version.
        for word in ["warning", "not certain"] {
            assert!(!made.says.contains(word), "{}", made.says);
        }
        assert!(made.says.contains("can change it: \"alice\""));
        let records = old.records();
        let signed = records.iter().filter(|r| r.action == "record.signed");
        let mut signed: Vec<_> = signed.map(|r| r.details["name"].as_str()).collect();
        signed.sort_unstable();
        assert_eq!(signed, ["App", "alice", "bob", "boss", "carol", "reader"]);
        let before = old.contents().await;
        assert_eq!(names(&before), EVERYBODY);

        for key in &site.keys {
            let new = site.machine();
            let backup = Backup::open(&fs::read(&made.path).unwrap(), key).unwrap();
            assert_eq!(backup.settings(), old.settings.as_bytes());
            assert_eq!(new.restore(&backup).await.unwrap(), "");
            let after = new.contents().await;
            assert_eq!(after.tenants, before.tenants);
            assert_eq!(after.roles, before.roles);
            assert_eq!(after.clients, before.clients);
            let held = new.open();
            assert_eq!(after.users.len(), 3);
            for (user, old) in after.users.iter().zip(&before.users) {
                assert!(is_genuine(&held.records, user));
                assert!(user.tokens_valid_after >= made.noted.at, "still signed in");
                assert!(user.card.serial > old.card.serial);
                assert_eq!((user.status, &user.roles), (old.status, &old.roles));
                assert_eq!(user.password_hash, old.password_hash);
            }
            let signing = |m: &Machine| -> BTreeMap<_, _> {
                let all = fs::read_dir(m.data().join("signing")).unwrap();
                all.map(|e| e.unwrap())
                    .map(|e| (e.file_name(), fs::read(e.path()).unwrap()))
                    .collect()
            };
            assert_eq!(signing(&new), signing(&old));
            drop(held);

            // Administrators hear of it once.
            assert_eq!(new.start().await, ["system.backup_restored"]);
            assert_eq!(new.start().await, [""; 0]);
            assert_eq!(names(&new.contents().await), EVERYBODY);
            assert!(new.records().len() > old.records().len());
            assert!(!new.data().join(RESTORING).exists());
        }
    }
}

/// The server learns of it while it runs, or at the next start.
#[tokio::test]
async fn the_audit_log_knows_every_backup() {
    let site = Site::new();
    let machine = site.running().await;
    let (a, b) = (machine.path("a"), machine.path("b"));
    let first = machine.backup_to(&a).await.unwrap();
    machine.backup_to(&b).await.unwrap();
    assert_eq!(machine.count("system.backup_made"), 0);
    for _ in 0..2 {
        machine.start().await;
        assert_eq!(machine.count("system.backup_made"), 2);
    }
    let records = machine.records();
    let mut noted = records.iter().filter(|r| r.action == "system.backup_made");
    let noted = noted.next().unwrap();
    let digest: String = {
        let digest = hash::sha256(fs::read(&a).unwrap());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    };
    assert_eq!(noted.target, Some(digest.clone()));
    assert_eq!(first.noted.digest, digest);
    let to = site.keys.each_ref().map(|k| k.public().name()).join(", ");
    assert_eq!(noted.details["to"], to);
    assert_eq!(noted.details["made_at"], first.noted.at.to_string());

    // Whoever has a copy of the log can tell this one from a false one.
    let mut backup = site.open(&first);
    assert!(!backup.is_unknown());
    let says = describe(&backup);
    assert!(says.contains(&digest) && says.contains("Compare the digest"));
    assert!(says.contains("since then:   unknown"), "{says}");
    backup.add_log(&machine.log()).unwrap();
    assert!(!backup.is_unknown());
    let says = describe(&backup);
    assert!(
        says.contains("The log says that this one was made"),
        "{says}"
    );
    assert!(!says.contains("warning"), "{says}");
}

/// Everything that the log says about it, though the store of then has it.
#[tokio::test]
async fn what_was_taken_away_since_stays_away() {
    for site in Site::each() {
        let old = site.running().await;
        let made = old.backup().await;
        let role = of(&old.contents().await, "bob").roles.first().copied();
        old.change("bob", |u| assert!(u.roles.remove(&role.unwrap())))
            .await;
        old.change("carol", |u| u.status = UserStatus::Disabled)
            .await;
        // This one was never saved, but whoever did it was told that it is done.
        old.change_unsaved("alice", |u| u.alert_links_after = SystemClock.now())
            .await;
        old.start().await;

        let new = site.machine();
        let mut backup = site.open(&made);
        let says = backup.add_log(&old.log()).unwrap();
        assert!(says.contains("goes on after the backup"), "{says}");
        let says = describe(&backup);
        let older = says.split("\nolder: ").nth(1).unwrap();
        for word in [
            "\"alice\"",
            "\"bob\"",
            "\"carol\"",
            "disabled",
            "by \"alice\"",
        ] {
            assert!(older.contains(word), "{word} in {says}");
        }
        assert_eq!(new.restore(&backup).await.unwrap(), "");
        for _ in 0..2 {
            let now = new.contents().await;
            assert_eq!(of(&now, "carol").status, UserStatus::Disabled);
            assert_eq!(of(&now, "bob").status, UserStatus::Active);
            assert_eq!(of(&now, "bob").roles.len(), 0);
            assert_eq!(of(&now, "alice").roles.len(), 1);
            assert!(of(&now, "alice").alert_links_after >= made.noted.at);
            new.start().await;
        }
        // Other instances may remember later versions than that of the backup.
        let (now, before) = (new.contents().await, old.contents().await);
        for (user, before) in now.users.iter().zip(&before.users) {
            assert_eq!(user.id, before.id);
            assert!(user.card.serial > before.card.serial);
        }
        // It is the same log, and it goes on.
        assert!(new.log().starts_with(&old.log()));

        // Nobody can know that without the log.
        let new = site.machine();
        new.restore(&site.open(&made)).await.unwrap();
        let now = new.contents().await;
        assert_eq!(of(&now, "carol").status, UserStatus::Active);
        assert_eq!(of(&now, "bob").roles.len(), 1);
    }
}

/// Two instances have the same store and the same master key, but each has a log of its
/// own.
#[tokio::test]
async fn the_logs_of_other_instances_count_too() {
    let site = Site {
        pg: true,
        ..Site::new()
    };
    if std::env::var("IAMS_TEST_DATABASE_URL").is_err() {
        eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
        return;
    }
    let one = site.running().await;
    let mut two = site.machine();
    fs::create_dir(two.data()).unwrap();
    for name in ["master.key", "signing"] {
        let to = two.data().join(name);
        let from = one.data().join(name);
        if from.is_dir() {
            fs::create_dir(&to).unwrap();
            for key in fs::read_dir(from).unwrap() {
                let key = key.unwrap();
                fs::copy(key.path(), to.join(key.file_name())).unwrap();
            }
        } else {
            fs::copy(from, to).unwrap();
        }
    }
    two.cfg.storage.schema.clone_from(&one.cfg.storage.schema);
    two.start().await;
    two.change("carol", |u| u.email = Some("c@acme.example".into()))
        .await;
    let made = one.backup().await;
    two.change("bob", |u| u.status = UserStatus::Disabled).await;

    let new = site.machine();
    let mut backup = site.open(&made);
    // Nobody has told the first one.
    let unknown = "1 are signed with the master key, but the log doesn't say";
    let says = describe(&backup);
    assert!(says.contains(unknown), "{says}");
    {
        // Once it knows that there is another one, what was there before somebody broke in
        // may be the work of that.
        let of_two = two.records();
        let settings = KeySettings::new(&one.cfg, FOLDER, ONE);
        let (_, authority) = runtime::open_keys(settings).unwrap();
        authority.learn_from(&of_two).unwrap();
        drop(authority);
        one.start().await;
        let backup = site.open(&one.backup().await);
        let since = SystemClock.now() + 1;
        let says = backup.describe(Some(since), since, &TimeZone::UTC);
        assert!(says.contains(unknown), "{says}");
        let spared = says.split("1 of them were there before").nth(1).unwrap();
        assert!(spared.contains("account \"carol\""), "{says}");
        assert!(says.contains("suspicious:   0"), "{says}");
        let new = site.machine();
        new.restore_since(&backup, since).await.unwrap();
        assert!(of(&new.contents().await, "carol").is_active());
    }
    let says = backup.add_log(&two.log()).unwrap();
    assert!(says.contains("the log of another instance"), "{says}");
    assert!(!describe(&backup).contains(unknown));
    // It has no reason to know of the backup.
    assert!(!backup.is_unknown());
    assert!(describe(&backup).contains("\"bob\""));
    new.restore(&backup).await.unwrap();
    assert!(new.count("record.signed_elsewhere") > 0);
    // Nobody can go back to that account, whatever becomes of the database.
    let old = of(&one.contents().await, "carol").clone();
    assert_eq!(old.status, UserStatus::Active);
    for _ in 0..2 {
        let now = new.contents().await;
        assert_eq!(of(&now, "bob").status, UserStatus::Disabled);
        assert_eq!(of(&now, "carol").status, UserStatus::Active);
        new.start().await;
    }
    two.cfg.storage.schema = None;
}

/// Somebody was in, and made themselves at home before the backup was made.
#[tokio::test]
async fn an_intruder_does_not_come_back_with_it() {
    for site in Site::each() {
        let old = site.running().await;
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let since = SystemClock.now();
        let store = runtime::open_store(&old.cfg, None).await.unwrap();
        let there = old.contents().await;
        let tenant = there.tenants[0].id;
        {
            let held = old.open();
            let role = Role {
                id: RoleId::generate(),
                name: "helper".into(),
                ..there.roles[0].clone()
            };
            let by = old.alice(&held, SCOPE_ADMIN_ROLES).await;
            let role = held.authority.sign_role(role, by).unwrap();
            store.create_role(role).await.unwrap();
            let mallory = User::new(tenant, "mallory".into(), since);
            let by = old.alice(&held, SCOPE_ADMIN_USERS).await;
            let mallory = held.authority.change_user(None, mallory.into(), by);
            store.create_user(*mallory.unwrap()).await.unwrap();
            let mut client = there.clients[0].clone();
            client.name = "backdoor".into();
            client.kind = ClientKind::Public;
            let by = old.alice(&held, SCOPE_ADMIN_CLIENTS).await;
            let client = held.authority.change_client(None, client, by);
            store.create_client(client.unwrap()).await.unwrap();
        }
        old.change("bob", |u| u.email = Some("bob@evil.example".into()))
            .await;
        // An administrator has closed a door in that time, which nobody has to undo.
        old.change("carol", |u| u.tokens_valid_after = SystemClock.now())
            .await;
        let made = old.backup().await;

        let backup = site.open(&made);
        let says = backup.describe(Some(since), SystemClock.now(), &TimeZone::UTC);
        let suspicious = says.split("suspicious: ").nth(1).unwrap();
        for name in ["mallory", "helper", "backdoor", "bob"] {
            let found = suspicious.contains(&format!(" {name:?} ("));
            assert!(found, "{name} in {says}");
        }
        for name in ["alice", "carol", "reader"] {
            let found = suspicious.contains(&format!(" {name:?} ("));
            assert!(!found, "{name} in {says}");
        }
        let new = site.machine();
        assert_eq!(new.restore_since(&backup, since).await.unwrap(), "");
        new.start().await;
        let now = new.contents().await;
        assert_eq!(
            names(&now),
            ["alice", "app", "bob", "boss", "carol", "mallory", "reader"]
        );
        for (name, status) in [
            ("alice", UserStatus::Active),
            ("carol", UserStatus::Active),
            ("bob", UserStatus::Disabled),
            ("mallory", UserStatus::Disabled),
        ] {
            assert_eq!(of(&now, name).status, status, "{name}");
        }
        let records = new.records();
        let restored = records
            .iter()
            .find(|r| r.action == "system.backup_restored");
        let details = &restored.unwrap().details;
        assert_eq!(details["switched_off"], "2");
        assert_eq!(details["left_out"], "2");
        assert_eq!(details["intruder_since"], since.to_string());

        // From the first day on, that is everybody.
        let new = site.machine();
        let says = new.restore_since(&backup, 1).await.unwrap();
        assert!(says.contains("no administrator who can sign in"), "{says}");
        let now = new.contents().await;
        assert!(now.users.iter().all(|u| u.status == UserStatus::Disabled));
        assert_eq!((now.roles.len(), now.clients.len()), (0, 0));
    }
}

/// A copy of the master key is enough to sign anything, from any time. The log doesn't
/// have that.
#[tokio::test]
async fn what_somebody_signs_with_a_copied_master_key_is_noticed() {
    for site in Site::each() {
        let old = site.running().await;
        let key = old.secrets().1.records;
        // Long before anybody noticed anything.
        let then = 1_700_000_000;
        let there = old.contents().await;
        let mut role = Role {
            id: RoleId::generate(),
            name: "helper".into(),
            created_at: then,
            ..there.roles[0].clone()
        };
        role.card = sign(&key, &role, then);
        let mut mallory = User::new(there.tenants[0].id, "mallory".into(), then);
        mallory.roles.insert(role.id);
        mallory.card = sign(&key, &mallory, then);
        let mut client = there.clients[0].clone();
        (client.client_id, client.created_at) = ("backdoor".into(), then);
        (client.name, client.kind) = ("backdoor".into(), ClientKind::Public);
        client.card = sign(&key, &client, then);
        // The number that it has already.
        let mut bob = of(&there, "bob").clone();
        bob.email = Some("bob@evil.example".into());
        bob.card = sign(&key, &bob, bob.card.serial);
        let changed = Contents {
            users: vec![
                mallory,
                bob,
                of(&there, "alice").clone(),
                of(&there, "carol").clone(),
            ],
            roles: [&there.roles[..], &[role]].concat(),
            clients: [&there.clients[..], &[client]].concat(),
            ..there
        };
        old.put(changed).await;
        // It is on record since when the store had them. That was before anybody noticed.
        old.start().await;
        let records = old.records();
        let found = records
            .iter()
            .filter(|r| r.action == "system.records_found");
        assert!(found.clone().any(|r| r.details["what"] == "later"));
        let made = old.backup().await;
        assert!(
            made.says
                .contains("4 are signed with the master key, but the log"),
            "{}",
            made.says
        );
        let backup = site.open(&made);
        let since = SystemClock.now() + 1;
        let says = backup.describe(Some(since), since, &TimeZone::UTC);
        assert!(!says.contains("stay as they are"), "{says}");
        let suspicious = says.split("suspicious: ").nth(1).unwrap();
        for name in EVERYBODY.iter().chain(&["mallory", "helper", "backdoor"]) {
            let name = if *name == "app" { "App" } else { name };
            let found = suspicious.contains(&format!(" {name:?} ("));
            let is_forged = ["mallory", "helper", "backdoor", "bob"].contains(&name);
            assert_eq!(found, is_forged, "{name} in {says}");
        }

        let new = site.machine();
        assert_eq!(new.restore_since(&backup, since).await.unwrap(), "");
        new.start().await;
        let now = new.contents().await;
        assert_eq!(
            names(&now),
            ["alice", "app", "bob", "boss", "carol", "mallory", "reader"]
        );
        for (name, is_on) in [
            ("alice", true),
            ("carol", true),
            ("bob", false),
            ("mallory", false),
        ] {
            assert_eq!(of(&now, name).is_active(), is_on, "{name}");
        }
    }
}

/// Whoever is in a hurry doesn't read every line. So the command ends with an error if
/// something would come back that nobody can explain.
#[tokio::test]
async fn what_nobody_can_explain_only_comes_back_on_request() {
    let site = Site::new();
    let old = site.running().await;
    old.start().await;
    let first = old.backup().await;
    old.forge("bob", |u, _| u.email = Some("bob@evil.example".into()))
        .await;
    let forged = old.backup_to(&old.path("forged")).await.unwrap();
    let key = old.path("key");
    fs::write(&key, &*site.keys[0].to_text()).unwrap();
    let restore = |made: &Made, args: &[&str]| {
        let new = site.machine();
        let settings = new.path("iams.toml");
        fs::write(&settings, &new.settings).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
        command.args(["backup", "restore", "-c"]).arg(settings);
        command.arg(&made.path).arg("--key").arg(&key).args(args);
        let done = command.output().unwrap();
        let says = String::from_utf8(done.stderr).unwrap();
        assert_eq!(done.status.success(), new.data().exists(), "{says}");
        (done.status.success(), says)
    };
    let (is_done, says) = restore(&first, &[]);
    assert!(is_done, "{says}");
    let (is_done, says) = restore(&forged, &[]);
    assert!(
        !is_done && says.contains("1 are signed with the master key"),
        "{says}"
    );
    assert!(says.contains("--keep-unexplained"), "{says}");
    let (is_done, says) = restore(&forged, &["--keep-unexplained"]);
    assert!(is_done, "{says}");
    // Then it is switched off.
    let since = "2100-01-01T00:00:00Z";
    let (is_done, says) = restore(&forged, &["--intruder-since", since]);
    assert!(is_done, "{says}");

    // The same with a backup that a later log doesn't have.
    old.start().await;
    let log = old.path("log");
    fs::write(&log, old.log()).unwrap();
    let other = {
        let mut packed = Forged::from(&first, &site.keys[0]);
        packed.about["made_at"] = json!(5);
        let path = old.path("false.backup");
        fs::write(&path, packed.lock(&site.keys[0].public())).unwrap();
        Made { path, ..first }
    };
    let log = ["--log", log.to_str().unwrap()];
    let (is_done, says) = restore(&other, &log);
    assert!(!is_done && says.contains("says nothing about it"), "{says}");
    let (is_done, says) = restore(&other, &[&log[..], &["--not-on-record"]].concat());
    assert!(is_done, "{says}");
}

/// Rows that somebody else has written count for nothing, and aren't taken along.
#[tokio::test]
async fn what_iams_has_not_written_is_left_out() {
    let site = Site::new();
    let old = site.running().await;
    let path = old.data().join("store/store.json");
    let mut store: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let users = store["users"].as_object_mut().unwrap();
    let mut mallory = users.values().next().unwrap().clone();
    let id = iams_core::UserId::generate().to_string();
    mallory["id"] = json!(id);
    mallory["username"] = json!("mallory\n\u{1b}[2J");
    users.insert(id, mallory);
    // Neither a role nor an application that nobody has signed.
    for (kind, id, name) in [("roles", "id", "name"), ("clients", "client_id", "name")] {
        let all = store[kind].as_object_mut().unwrap();
        let mut forged = all.values().next().unwrap().clone();
        let new = RoleId::generate().to_string();
        forged[id] = json!(new);
        forged[name] = json!("mallory's");
        all.insert(new, forged);
    }
    fs::write(&path, store.to_string()).unwrap();
    assert_eq!(names(&old.contents().await).len(), EVERYBODY.len() + 3);
    let made = old.backup().await;
    assert!(made.says.contains("not written 3 of them"), "{}", made.says);
    assert!(!made.says.contains('\u{1b}'), "{}", made.says);
    let new = site.machine();
    new.restore(&site.open(&made)).await.unwrap();
    assert_eq!(names(&new.contents().await), EVERYBODY);
}

/// Nobody can change anything in it, whatever they do.
#[tokio::test]
async fn an_altered_backup_is_refused() {
    let site = Site::new();
    let machine = site.running().await;
    let whole = fs::read(machine.backup().await.path).unwrap();
    let other = fs::read(machine.backup_to(&machine.path("x")).await.unwrap().path).unwrap();
    let refused = |locked: &[u8]| Backup::open(locked, &site.keys[0]).unwrap_err();
    Backup::open(&whole, &site.keys[0]).unwrap();
    for at in (0..whole.len()).step_by(37).chain([0, whole.len() - 1]) {
        let mut altered = whole.clone();
        altered[at] ^= 1;
        refused(&altered);
        refused(&whole[..at]);
    }
    refused(&[&whole[..], b"\n"].concat());
    // The start of one, the rest of another.
    let head = |locked: &[u8]| {
        let mut lines = locked.iter().enumerate().filter(|(_, b)| **b == b'\n');
        lines.nth(1).unwrap().0 + 1
    };
    let (a, b) = (head(&whole), head(&other));
    refused(&[&whole[..a], &other[b..]].concat());
    let error = Backup::open(&whole, &RecoveryKey::generate()).unwrap_err();
    assert!(error.contains(&site.keys[1].public().name()), "{error}");
    // It says nothing to whoever has only the file.
    for secret in ["alice", "Acme", "boss", "localhost", "issuer"] {
        let is_there = |w: &[u8]| w == secret.as_bytes();
        assert!(!whole.windows(secret.len()).any(is_there), "{secret}");
    }
}

/// Takes one apart as whoever has the recovery key can, and puts it together again as
/// anybody can.
struct Forged {
    about: Value,
    parts: Vec<(String, Vec<u8>)>,
}

impl Forged {
    fn from(made: &Made, key: &RecoveryKey) -> Self {
        let text = locked::unlock("backup", key, &fs::read(&made.path).unwrap()).unwrap();
        let end = text.iter().position(|b| *b == b'\n').unwrap();
        let about: Value = serde_json::from_slice(&text[..end]).unwrap();
        let mut rest = &text[end + 1..];
        let mut parts = Vec::new();
        for part in about["parts"].as_array().unwrap() {
            let bytes = usize::try_from(part["bytes"].as_u64().unwrap()).unwrap();
            let (content, after) = rest.split_at(bytes);
            parts.push((part["name"].as_str().unwrap().into(), content.to_vec()));
            rest = after;
        }
        Self { about, parts }
    }

    fn part(&mut self, name: &str) -> &mut Vec<u8> {
        &mut self.parts.iter_mut().find(|p| p.0 == name).unwrap().1
    }

    fn put(&mut self, name: &str, content: &[u8]) {
        self.parts.push((name.into(), content.to_vec()));
    }

    fn lock(&self, to: &PublicHalf) -> Vec<u8> {
        let parts = self.parts.iter();
        let parts = parts.map(|(name, content)| json!({"name": name, "bytes": content.len()}));
        let mut about = self.about.clone();
        about["parts"] = parts.collect();
        self.lock_as(&about, to)
    }

    fn lock_as(&self, about: &Value, to: &PublicHalf) -> Vec<u8> {
        let mut text = format!("{about}\n").into_bytes();
        for (_, content) in &self.parts {
            text.extend_from_slice(content);
        }
        locked::lock("backup", std::slice::from_ref(to), &text).unwrap()
    }
}

/// Anybody can lock something with the public half of a recovery key.
#[tokio::test]
async fn a_false_backup_does_no_harm() {
    let site = Site::new();
    let machine = site.running().await;
    machine.start().await;
    let made = machine.backup().await;
    let (key, to) = (&site.keys[0], site.keys[0].public());
    let forge = |change: &dyn Fn(&mut Forged)| {
        let mut forged = Forged::from(&made, key);
        change(&mut forged);
        Backup::open(&forged.lock(&to), key)
    };
    forge(&|_| {}).unwrap();
    let refused = |what: &str, change: &dyn Fn(&mut Forged)| {
        let error = forge(change).expect_err(what);
        assert!(error.contains("can't be used"), "{what}: {error}");
    };
    // Most parts become files.
    for name in [
        "../evil",
        "/etc/cron.d/evil",
        "signing/../../evil.json",
        "signing/.json",
        "signing/a/b.json",
        "signing/evil",
        "restoring",
        "backups.made",
        "store/store.json",
        "",
        "signing/a\0.json",
    ] {
        refused(name, &|f| f.put(name, b"x"));
        // Also if it is a key that opens.
        refused(name, &|f| {
            let key = f.parts.iter().find(|p| p.0.starts_with("signing/"));
            let key = key.unwrap().1.clone();
            f.put(name, &key);
        });
    }
    refused("twice", &|f| f.put("iams.toml", b"x"));
    refused("not a key", &|f| f.put("signing/evil.json", b"{}"));
    for name in ["master.key", "store", "audit.jsonl", "iams.toml"] {
        refused(name, &|f| f.parts.retain(|p| p.0 != name));
    }
    refused("another key", &|f| {
        let key = iams_server::keystore::print_master_key(&[7; 32]);
        *f.part("master.key") = key.as_bytes().to_vec();
    });
    refused("no key", &|f| *f.part("master.key") = b"AAAA".to_vec());
    refused("no store", &|f| *f.part("store") = b"[]".to_vec());
    refused("a shorter log", &|f| {
        let log = f.part("audit.jsonl");
        log.pop();
        let end = log.iter().rposition(|b| *b == b'\n').unwrap();
        log.truncate(end + 1);
    });
    refused("an altered log", &|f| {
        let log = String::from_utf8(f.part("audit.jsonl").clone()).unwrap();
        *f.part("audit.jsonl") = log.replacen("system.start", "system.stop", 1).into_bytes();
    });
    refused("no end", &|f| f.about["log_end"] = Value::Null);
    let newer = forge(&|f| f.about["version"] = json!(2)).unwrap_err();
    assert!(newer.contains("newer version"), "{newer}");
    // Lengths that don't add up.
    let forged = Forged::from(&made, key);
    for bytes in [0, u64::MAX, 1 << 40] {
        let mut about = forged.about.clone();
        about["parts"][1]["bytes"] = json!(bytes);
        Backup::open(&forged.lock_as(&about, &to), key).unwrap_err();
    }
    let mut about = forged.about.clone();
    about["parts"].as_array_mut().unwrap().pop();
    Backup::open(&forged.lock_as(&about, &to), key).unwrap_err();

    // Whoever had the master key can make one where everything fits together. But it
    // isn't on record.
    machine.start().await;
    machine.start().await;
    let mut false_one = forge(&|f| f.about["made_at"] = json!(made.noted.at + 1)).unwrap();
    assert!(!false_one.is_unknown(), "nobody can tell without a log");
    false_one.add_log(&machine.log()).unwrap();
    assert!(false_one.is_unknown());
    assert!(describe(&false_one).contains("somebody may have made a false one"));
    let mut real = site.open(&made);
    real.add_log(&machine.log()).unwrap();
    assert!(!real.is_unknown());
}

/// A log that somebody has put together with the master key begins like the real one,
/// but can't have the same records.
#[tokio::test]
async fn logs_have_to_fit() {
    let site = Site::new();
    let machine = site.running().await;
    let early = machine.log();
    machine.start().await;
    let made = machine.backup().await;
    let at_backup = machine.log();

    let mut backup = site.open(&made);
    for log in [&early, &at_backup] {
        let says = backup.add_log(log).unwrap();
        assert!(!says.contains("another instance"), "{says}");
    }
    assert!(!backup.is_unknown());
    assert!(backup.add_log(b"").unwrap_err().contains("nothing"));
    let stranger = site.running().await;
    let error = backup.add_log(&stranger.log()).unwrap_err();
    assert!(error.contains("isn't a log of the IAMS"), "{error}");
    let cut = &at_backup[..at_backup.len() - 20];
    backup.add_log(cut).unwrap();
    let lines: Vec<_> = at_backup.split_inclusive(|b| *b == b'\n').collect();
    let error = backup.add_log(&[lines[0], lines[2]].concat()).unwrap_err();
    assert!(error.contains("isn't a log of the IAMS"), "{error}");

    // Two copies go on after the backup, but in different ways. Or one goes on in
    // another way from before the backup.
    machine.start().await;
    let later = machine.log();
    for (from, log, email) in [
        (&at_backup, &later, "bob@acme.example"),
        (&early, &at_backup, "b@acme.example"),
    ] {
        fs::write(machine.data().join("audit.jsonl"), from).unwrap();
        // Starts in the same second look alike.
        machine
            .change("bob", |u| u.email = Some(email.into()))
            .await;
        for _ in 0..2 {
            machine.start().await;
        }
        for logs in [[log, &machine.log()], [&machine.log(), log]] {
            let mut backup = site.open(&made);
            let mut added = logs.map(|log| backup.add_log(log).err()).into_iter();
            let error = added.find_map(|e| e).unwrap();
            assert!(error.contains("disagrees with it"), "{error}");
        }
    }
    for logs in [[&at_backup, &later], [&later, &at_backup], [&later, &later]] {
        let mut backup = site.open(&made);
        for log in logs {
            backup.add_log(log).unwrap();
        }
        assert!(!describe(&backup).contains(" 0 more record(s)"));
    }
}

/// Nothing is ever written over.
#[tokio::test]
async fn only_an_empty_machine_takes_a_backup() {
    for site in Site::each() {
        let old = site.running().await;
        let made = old.backup().await;
        let backup = site.open(&made);
        let (log, store) = (old.log(), old.contents().await);
        let error = old.restore(&backup).await.unwrap_err();
        assert!(error.contains("isn't empty"), "{error}");
        assert_eq!(old.log(), log);
        assert_eq!(old.contents().await, store);

        // The folder is, but the database isn't.
        if site.pg {
            fs::rename(old.data(), old.path("before")).unwrap();
            let error = old.restore(&backup).await.unwrap_err();
            assert!(error.contains("in the store already"), "{error}");
            assert_eq!(old.contents().await, store);
            assert!(!old.data().exists());
            fs::rename(old.path("before"), old.data()).unwrap();
        }
        let mut new = site.machine();
        fs::create_dir_all(new.data().join("lost+found")).unwrap();
        // Applications and passkeys go by the name.
        new.cfg.server.issuer = "http://localhost:2".into();
        let says = new.restore(&backup).await.unwrap();
        let warning = "warning: the backup is of \"http://localhost:1\", and the issuer here is \
                       \"http://localhost:2\"";
        assert!(says.starts_with(warning), "{says}");
        let error = new.restore(&backup).await.unwrap_err();
        assert!(error.contains("isn't empty"), "{error}");

        // Nor does making one.
        let error = old.backup_to(&made.path).await.unwrap_err();
        assert!(error.contains("there already"), "{error}");
        assert_eq!(fs::read(&made.path).unwrap().len() as u64, made.noted.bytes);
    }
}

/// The master key can come from the service manager. Then it isn't written to the disk,
/// and it has to be the one of the backup.
#[tokio::test]
async fn the_master_key_stays_where_it_is() {
    let site = Site::new();
    let old = site.running().await;
    let made = old.backup().await;
    let backup = site.open(&made);
    let new = site.machine();
    let wrong = new.path("wrong.key");
    fs::write(&wrong, &*iams_server::keystore::print_master_key(&[7; 32])).unwrap();
    let from = MasterKeyFrom::File(wrong);
    let error = backup::restore(&backup, &new.cfg, from, None).await;
    assert!(error.unwrap_err().contains("another one than that"));
    assert!(!new.data().exists());
    let right = new.path("right.key");
    fs::copy(old.data().join("master.key"), &right).unwrap();
    let from = MasterKeyFrom::File(right);
    let done = backup::restore(&backup, &new.cfg, from.clone(), None).await;
    assert_eq!(done.unwrap(), "");
    assert!(!new.data().join("master.key").exists());
    let settings = KeySettings::of_a_command(&new.cfg, from);
    runtime::open_keys(settings).unwrap();
}

/// Copy a data folder as it is at this moment.
fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

/// The machine can stop at any moment. The same command goes on, and until then, IAMS
/// doesn't start with half of it.
#[tokio::test]
async fn it_goes_on_after_an_interruption() {
    for site in Site::each() {
        let old = site.running().await;
        let made = old.backup().await;
        let backup = site.open(&made);
        let new = site.machine();
        let mark = new.data().join(RESTORING);

        fs::create_dir(new.data()).unwrap();
        let half = |machine: &Machine| {
            let settings = KeySettings::new(&machine.cfg, FOLDER, ONE);
            let error = runtime::open_keys(settings).unwrap_err().to_string();
            assert!(error.contains("only half restored"), "{error}");
        };
        let done = site.machine();
        done.restore(&backup).await.unwrap();
        // The very first step was cut off, so there is nothing else.
        fs::write(&mark, &made.noted.digest[..20]).unwrap();
        half(&new);
        new.restore(&backup).await.unwrap();
        assert!(!mark.exists());
        new.start().await;
        let text = {
            // Everything is there but the store, which didn't take it.
            let mut forged = Forged::from(&made, &site.keys[0]);
            let mut store: Value = serde_json::from_slice(forged.part("store")).unwrap();
            store["tenants"] = json!([]);
            *forged.part("store") = store.to_string().into_bytes();
            let forged = forged.lock(&site.keys[0].public());
            let forged = Backup::open(&forged, &site.keys[0]).unwrap();
            let failed = site.machine();
            let error = failed.restore(&forged).await.unwrap_err();
            assert!(error.contains("cannot fill the store"), "{error}");
            assert!(failed.contents().await.is_empty());
            half(&failed);
            let text = fs::read_to_string(failed.data().join(RESTORING)).unwrap();
            text.replace(forged.digest(), backup.digest())
        };
        assert!(text.starts_with(&made.noted.digest));

        // Some files are there, one of them only in part.
        for left in [
            &["master.key"][..],
            &["signing", "audit.jsonl"],
            &["records.signed"],
        ] {
            let new = site.machine();
            copy(done.data(), &new.path("all"));
            fs::create_dir(new.data()).unwrap();
            for name in left {
                let (from, to) = (new.path("all").join(name), new.data().join(name));
                fs::rename(from, to).unwrap();
            }
            fs::write(new.data().join("config.created"), "x").unwrap();
            fs::write(new.data().join(RESTORING), &text).unwrap();
            half(&new);
            new.restore(&backup).await.unwrap();
            assert_eq!(new.start().await, ["system.backup_restored"]);
            assert_eq!(names(&new.contents().await), EVERYBODY);
        }

        // Something is in the way. It must not become a part of what is restored.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let new = site.machine();
            let stuck = new.data().join("signing");
            fs::create_dir_all(&stuck).unwrap();
            fs::write(stuck.join("old.json"), "{}").unwrap();
            fs::write(new.data().join(RESTORING), &text).unwrap();
            let allow = |mode| fs::set_permissions(&stuck, fs::Permissions::from_mode(mode));
            allow(0o500).unwrap();
            if fs::write(stuck.join("x"), "").is_ok() {
                eprintln!("note: skipped in part, nothing can be in the way of root");
            } else {
                let error = new.restore(&backup).await.unwrap_err();
                assert!(error.contains("signing"), "{error}");
                half(&new);
                assert!(new.contents().await.is_empty());
                allow(0o700).unwrap();
                new.restore(&backup).await.unwrap();
                assert_eq!(new.start().await, ["system.backup_restored"]);
            }
        }

        // Only the end is missing.
        fs::write(done.data().join(RESTORING), &text).unwrap();
        half(&done);
        let before = done.contents().await;
        done.restore(&backup).await.unwrap();
        assert_eq!(done.contents().await, before);
        done.start().await;

        // With something else in the store, it isn't the end.
        fs::write(done.data().join(RESTORING), &text).unwrap();
        let other = site.running().await;
        let error = {
            let mut mixed = site.machine();
            mixed
                .cfg
                .storage
                .schema
                .clone_from(&other.cfg.storage.schema);
            fs::create_dir(mixed.data()).unwrap();
            if !site.pg {
                copy(&other.data().join("store"), &mixed.data().join("store"));
            }
            fs::write(mixed.data().join(RESTORING), &text).unwrap();
            let error = mixed.restore(&backup).await.unwrap_err();
            mixed.cfg.storage.schema = None;
            error
        };
        assert!(error.contains("in the store already"), "{error}");
        assert_eq!(names(&other.contents().await), EVERYBODY);

        // Not even with an organisation that hasn't got anybody yet: nobody signs those.
        let another = site.machine();
        fs::create_dir(another.data()).unwrap();
        fs::write(another.data().join(RESTORING), &text).unwrap();
        let tenant = Tenant {
            id: TenantId::generate(),
            slug: "acme".into(),
            name: "Acme".into(),
            created_at: 1,
        };
        {
            // This is how the store of an earlier attempt is opened.
            let store = portable_store(&another.cfg).await.unwrap();
            let only = Contents {
                tenants: vec![tenant.clone()],
                ..Contents::default()
            };
            store.fill(only).await.unwrap();
        }
        let error = another.restore(&backup).await.unwrap_err();
        assert!(error.contains("in the store already"), "{error}");
        assert_eq!(another.contents().await.tenants, [tenant]);

        // It has to be the same command.
        let error = done.restore_since(&backup, 5).await.unwrap_err();
        assert!(error.contains("run that command again"), "{error}");
        let another = site.open(&old.backup_to(&old.path("y")).await.unwrap());
        let error = done.restore(&another).await.unwrap_err();
        assert!(error.contains("run that command again"), "{error}");
        // With the later log, too: what that takes away is only half taken away by now.
        old.change("bob", |u| u.status = UserStatus::Disabled).await;
        let new = site.machine();
        fs::create_dir(new.data()).unwrap();
        fs::write(new.data().join(RESTORING), &text).unwrap();
        fs::write(new.data().join("config.created"), "x").unwrap();
        let mut later = site.open(&made);
        later.add_log(&old.log()).unwrap();
        let error = new.restore(&later).await.unwrap_err();
        assert!(error.contains("run that command again"), "{error}");
        new.restore(&backup).await.unwrap();
        assert!(of(&new.contents().await, "bob").is_active());
    }
}

/// It would be of no use, and somebody should look at the machine.
#[tokio::test]
async fn there_is_no_backup_of_a_broken_log() {
    let site = Site::new();
    let machine = site.running().await;
    let path = machine.data().join("audit.jsonl");
    let whole = fs::read_to_string(&path).unwrap();
    let to = machine.path("backup");
    fs::write(&path, whole.replacen("system", "sistem", 1)).unwrap();
    let error = machine.backup_to(&to).await.unwrap_err();
    assert!(error.contains("the audit log is broken"), "{error}");
    assert!(!to.exists());
    // The server may be writing the last line right now.
    fs::write(&path, format!("{whole}{{\"seq\":")).unwrap();
    let made = machine.backup_to(&to).await.unwrap();
    let new = site.machine();
    new.restore(&site.open(&made)).await.unwrap();
    assert!(new.log().starts_with(whole.as_bytes()));
    let (_, unfinished) = iams_audit::parse_jsonl(&*new.log()).unwrap();
    assert_eq!(unfinished, 0);

    // Without a section for it, or without a server, there is none either.
    let mut without = site.running().await;
    without.cfg.backup = None;
    let error = without.backup_to(&to).await.unwrap_err();
    assert!(error.contains("[backup]"), "{error}");
    let empty = site.machine();
    empty.backup_to(&empty.path("x")).await.unwrap_err();
    assert!(!empty.data().exists());
}

/// Nobody else can read it, or what was left of an attempt.
#[cfg(unix)]
#[tokio::test]
async fn a_backup_is_private_and_whole() {
    use std::os::unix::fs::PermissionsExt;

    let site = Site::new();
    let machine = site.running().await;
    let to = machine.path("backups");
    fs::create_dir(&to).unwrap();
    let made = machine.backup_to(&to).await.unwrap();
    assert_eq!(made.path.parent(), Some(&*to));
    let mode = fs::metadata(&made.path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let files = || fs::read_dir(&to).unwrap().count();
    assert_eq!(files(), 1, "nothing else");
    machine
        .backup_to(&to.join("no/such/folder"))
        .await
        .unwrap_err();
    assert_eq!(files(), 1);
}

/// People write recovery keys down and type them in.
#[test]
fn recovery_keys_are_read_from_files_and_from_paper() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    let public = backup::new_key(&path).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains(&public.to_string()) && text.contains(&public.name()));
    assert_eq!(backup::read_key(&text).unwrap().public(), public);
    let secret = text
        .lines()
        .find(|l| l.starts_with(Kind::RecoveryKey.prefix()));
    let secret = secret.unwrap();
    assert!(issued::carried(secret).is_some());
    let typed = format!("  {secret}\r\n");
    assert_eq!(backup::read_key(&typed).unwrap().public(), public);
    let mut wrong = secret.to_string();
    let last = wrong.pop().unwrap();
    wrong.push(if last == 'a' { 'b' } else { 'a' });
    for text in ["", "# nothing", &public.to_string(), &wrong] {
        backup::read_key(text).unwrap_err();
    }
    backup::new_key(&path).unwrap_err();
    assert_eq!(fs::read_to_string(&path).unwrap(), text);

    // Only public halves belong into the settings.
    let parse = |keys: &str| {
        let text = "[server]\nissuer = \"http://localhost:1\"\n[backup]\nrecovery_keys = ";
        let parsed = Config::parse(&format!("{text}{keys}"));
        parsed.map(drop).map_err(|e| e.to_string())
    };
    parse(&format!("[\"{public}\"]")).unwrap();
    let error = parse(&format!("[\"{secret}\"]")).unwrap_err();
    assert!(error.contains("secret half"), "{error}");
    parse("[]").unwrap_err();
    parse("[\"iams_backup_to_AAAA\"]").unwrap_err();
}

/// An application that got a new secret doesn't go back to the one of the backup.
#[tokio::test]
async fn an_old_secret_of_an_application_stays_worthless() {
    let site = Site::new();
    let old = site.running().await;
    let made = old.backup().await;
    let before = old.contents().await.clients[0].clone();
    {
        let held = old.open();
        let mut after = before.clone();
        after.kind = ClientKind::Confidential {
            secret_hash: hasher().hash("second").unwrap(),
        };
        let by = old.alice(&held, SCOPE_ADMIN_CLIENTS).await;
        let signed = held.authority.change_client(Some(before), after, by);
        let store = runtime::open_store(&old.cfg, None).await.unwrap();
        store.update_client(signed.unwrap()).await.unwrap();
    }
    let accepts = async |machine: &Machine, secret: &str| {
        let client = machine.contents().await.clients[0].clone();
        let ClientKind::Confidential { secret_hash } = &client.kind else {
            panic!("{client:?}");
        };
        let derived = hasher().derive(secret, secret_hash).unwrap();
        let derived = iams_crypto::b64::encode(&*derived);
        let authority = machine.open().authority;
        authority.check_client_secret(client, derived).unwrap()
    };
    let mut backup = site.open(&made);
    let new = site.machine();
    new.restore(&backup).await.unwrap();
    assert!(accepts(&new, "first").await, "without the log");
    assert!(!accepts(&new, "second").await);

    backup.add_log(&old.log()).unwrap();
    let says = describe(&backup);
    let older = says.split("\nolder: ").nth(1).unwrap();
    assert!(older.contains("application \"App\""), "{says}");
    let new = site.machine();
    new.restore(&backup).await.unwrap();
    for secret in ["first", "second"] {
        assert!(!accepts(&new, secret).await, "{secret}");
    }
}

/// Nothing in IAMS deletes an account, so somebody else has done it.
#[tokio::test]
async fn an_account_that_is_gone_is_missed() {
    for site in Site::each() {
        let machine = site.running().await;
        machine.hire("dora").await;
        machine.hire("emil").await;
        assert_eq!(machine.start().await, [""; 0]);
        let made = machine.backup().await;
        machine.take_out("dora");
        assert_eq!(machine.start().await, ["system.records_gone"]);
        let records = machine.records();
        let gone = records.iter().find(|r| r.action == "system.records_gone");
        assert_eq!(gone.unwrap().details["names"], "dora");
        assert_eq!(machine.start().await, [""; 0], "administrators know");

        // A backup from before still has it.
        let mut backup = site.open(&made);
        let after = site.open(&machine.backup_to(&machine.path("after")).await.unwrap());
        backup.add_log(&machine.log()).unwrap();
        for (backup, dora) in [(&backup, 1), (&after, 0)] {
            let new = site.machine();
            new.restore(backup).await.unwrap();
            assert_eq!(new.start().await, ["system.backup_restored"]);
            assert_eq!(new.start().await, [""; 0]);
            let there = new.contents().await;
            let doras = there.users.iter().filter(|u| u.username == "dora");
            assert_eq!(doras.count(), dora);
            // It goes on being watched.
            new.take_out("emil");
            assert_eq!(new.start().await, ["system.records_gone"]);
        }
    }
}

/// What was made or changed after a backup isn't in the store when it is restored. The
/// operator knows that, and so does whoever looks at the next backup.
#[tokio::test]
async fn nobody_is_warned_of_what_a_backup_does_not_have() {
    for site in Site::each() {
        let old = site.running().await;
        old.hire("dora").await;
        let made = old.backup().await;
        old.hire("emil").await;
        for name in ["bob", "dora", "alice"] {
            old.change(name, |u| {
                u.email = Some(format!("{}@acme.example", u.username))
            })
            .await;
        }
        old.start().await;
        let mut backup = site.open(&made);
        backup.add_log(&old.log()).unwrap();
        let new = site.machine();
        new.restore(&backup).await.unwrap();
        assert_eq!(new.start().await, ["system.backup_restored"]);
        assert_eq!(new.start().await, [""; 0]);
        let next = site.open(&new.backup_to(&new.path("next")).await.unwrap());
        let says = describe(&next);
        assert!(
            !says.contains("were gone") && !says.contains("were older"),
            "{says}"
        );
    }
}

/// Somebody puts back an older copy of the store.
#[tokio::test]
async fn an_older_store_is_noticed() {
    for site in Site::each() {
        let machine = site.running().await;
        machine.hire("dora").await;
        machine.copy_store(false);
        // What happened in one second is only missing if all of it is.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        machine
            .change("dora", |u| u.email = Some("other@acme.example".into()))
            .await;
        machine
            .change("bob", |u| u.email = Some("bob@acme.example".into()))
            .await;
        // The last moment before IAMS ends doesn't count: a machine can fail then.
        std::thread::sleep(std::time::Duration::from_secs(11));
        assert_eq!(machine.start().await, [""; 0]);
        machine.copy_store(true);
        assert_eq!(machine.start().await, ["system.store_older"]);
        let records = machine.records();
        let older = records.iter().find(|r| r.action == "system.store_older");
        assert_eq!(older.unwrap().details["changes"], "2");
        assert_eq!(machine.start().await, [""; 0]);
        // From then on, the older versions count: somebody can go on with them.
        machine
            .change("bob", |u| u.email = Some("bob@globex.example".into()))
            .await;
    }
}

/// Whoever says that they know gets no mail. Apart from that, it makes no difference: the
/// older versions count from the next start on.
#[tokio::test]
async fn an_older_store_can_be_accepted() {
    for site in Site::each() {
        let machine = site.running().await;
        machine.copy_store(false);
        for name in ["bob", "carol"] {
            let email = format!("{name}@acme.example");
            machine.change(name, |u| u.email = Some(email)).await;
        }
        std::thread::sleep(std::time::Duration::from_secs(11));
        assert_eq!(machine.start().await, [""; 0]);
        machine.copy_store(true);
        let mut history = History::default();
        history.add(&machine.records());
        let found = history.compare(&machine.contents().await);
        assert_eq!(found.len(), 2);
        let held = machine.open();
        for event in compared::accepted(&found) {
            held.audit.record(SystemClock.now(), event).unwrap();
        }
        drop(held);
        assert_eq!(machine.start().await, [""; 0]);
        let there = machine.contents().await;
        for name in ["bob", "carol"] {
            assert_eq!(of(&there, name).email, None);
            let email = format!("{name}@globex.example");
            machine.change(name, |u| u.email = Some(email)).await;
        }
        assert_eq!(machine.start().await, [""; 0]);
    }
}

/// Somebody was in the server, and the machine is given up. What the alarm holds up is
/// held up at the new one, too, and the command says until when.
#[tokio::test]
async fn an_alarm_from_before_still_counts() {
    let site = Site::new();
    let machine = site.running().await;
    let alarm = Event::new("system", "system.keeper_alarm", Outcome::Denied);
    let alarm = alarm.detail("tried_to", "read the keys");
    let held = machine.open();
    held.audit.record(SystemClock.now(), alarm).unwrap();
    drop(held);
    let backup = site.open(&machine.backup().await);
    let hire = async |machine: &Machine| {
        let held = machine.open();
        let by = machine.alice(&held, SCOPE_ADMIN_USERS).await;
        let tenant = machine.contents().await.tenants[0].id;
        let user = User::new(tenant, "dora".into(), SystemClock.now());
        held.authority.change_user(None, user.into(), by)
    };
    let mut new = site.machine();
    let says = new.restore(&backup).await.unwrap();
    let warning = "warning: there was an alarm shortly before, so until ";
    assert!(says.starts_with(warning), "{says}");
    assert!(says.contains("alarms_since"), "{says}");
    assert!(matches!(hire(&new).await, Err(Refusal::Held(_))));
    new.cfg.security.alarms_since = SystemClock.now() + 1;
    assert!(hire(&new).await.is_ok());

    // Whoever knows that already hears nothing of it.
    let mut other = site.machine();
    other.cfg.security.alarms_since = new.cfg.security.alarms_since;
    assert_eq!(other.restore(&backup).await.unwrap(), "");
    assert!(hire(&other).await.is_ok());
}

/// Backups that have stopped are the usual reason why there is none on the day that
/// somebody needs one.
#[tokio::test]
async fn somebody_hears_if_there_are_no_backups() {
    const DAY: u64 = 24 * 60 * 60;
    let mut machine = Site::new().machine();
    let within = |machine: &Machine| KeySettings::new(&machine.cfg, FOLDER, ONE).backup_within;
    assert_eq!(within(&machine), 8 * DAY);
    machine.cfg.backup.as_mut().unwrap().remind_after_days = 0;
    assert_eq!(within(&machine), 0);
    machine.cfg.backup = None;
    assert_eq!(within(&machine), 0);
    let text = machine
        .settings
        .replace("[backup]", "[backup]\nremind_after_days = 3");
    machine.cfg = Config::parse(&text).unwrap();
    assert_eq!(within(&machine), 3 * DAY);
}
