//! Backups: what comes back, what must not, and what somebody could try with them. And how
//! somebody gets back into an account when no administrator can help.

#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::num::NonZeroUsize;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use iams_audit::{AuditLog, Event, MemorySink, Outcome, Record};
use iams_core::model::{
    Card, ClientKind, KnownDevice, LastUse, OAuthClient, Passkey, PreviousPassword, Role, Tenant,
    TotpEnrollment, User, UserStatus,
};
use iams_core::password::{PasswordHasher, Sealed};
use iams_core::{Clock, Contents, RoleId, SystemClock, TenantId};
use iams_crypto::issued::{self, Kind};
use iams_crypto::locked::{self, PublicHalf, RecoveryKey};
use iams_crypto::operator::OperatorSecret;
use iams_crypto::{SigningKey, b64, hash, random};
use iams_oidc::alert::Visitor;
use iams_oidc::authority::appointed::{Appointing, Appointment, Matter};
use iams_oidc::authority::compared::{self, History};
use iams_oidc::authority::decoy::Decoys;
use iams_oidc::authority::records::{self, is_genuine};
use iams_oidc::authority::{
    Caller, LocalAuthority, Passwords, Proof, Refusal, Shown, Typed, Which,
};
use iams_oidc::invite::Accepted;
use iams_oidc::{SCOPE_ADMIN_CLIENTS, SCOPE_ADMIN_ROLES, SCOPE_ADMIN_USERS};
use iams_server::accept;
use iams_server::administrators;
use iams_server::backup::{self, Backup, How, Made, NewKey, portable_store};
use iams_server::config::{Config, ProvisioningSeed};
use iams_server::isolation::Outside;
use iams_server::keystore::{self, MasterKeyFrom, Secrets};
use iams_server::let_in::{self, LINK_TTL_SECS, LetIn, SETTLES_WITHIN_SECS, Whom};
use iams_server::operators::{self, Operators, Standing};
use iams_server::others::{Others, Teller};
use iams_server::runtime::{self, Held, KeySettings, RESTORING};
use iams_server::stock;
use iams_server::takeback::{self, Wanted};
use jiff::tz::TimeZone;
use serde_json::{Value, json};

#[path = "backup/replace.rs"]
mod replace;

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

/// The keys, without anybody who could reach them.
struct Opened {
    held: Held,
    keeper: Arc<LocalAuthority>,
}

impl Deref for Opened {
    type Target = Held;

    fn deref(&self) -> &Held {
        &self.held
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let Some(schema) = self.cfg.storage.schema.clone() else {
            return;
        };
        let url = std::env::var("IAMS_TEST_DATABASE_URL").unwrap();
        // If a test fails in the middle of something, its connection still holds a lock, and
        // nothing closes that connection while this waits.
        let close = format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE application_name LIKE 'iams/{schema}/%'"
        );
        let drop = format!("DROP SCHEMA IF EXISTS {schema} CASCADE");
        let both = ["-Xqc", &close, "-c", &drop, &url];
        let psql = Command::new("psql").args(both).output();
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
                 \"IAMS_TEST_DATABASE_URL\"\nschema = {schema:?}\nonly_instance = true\n"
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
password_hash = {secret:?}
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

    /// One more for the same store, with a copy of the keys and a folder of its own.
    fn another(&self, one: &mut Machine) -> Machine {
        let mut two = self.machine();
        for machine in [&mut *one, &mut two] {
            machine.cfg.storage.only_instance = false;
        }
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
        two
    }

    /// Where there is a database, which more than one instance can use.
    fn with_database() -> Option<Self> {
        if std::env::var("IAMS_TEST_DATABASE_URL").is_err() {
            eprintln!("note: skipped, IAMS_TEST_DATABASE_URL is not set");
            return None;
        }
        Some(Self {
            pg: true,
            ..Self::new()
        })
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

    /// What one of the commands says.
    fn command(&self, args: &[&str]) -> String {
        let settings = self.path("iams.toml");
        fs::write(&settings, &self.settings).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
        let done = command.args(args).arg("-c").arg(settings).output().unwrap();
        String::from_utf8([done.stdout, done.stderr].concat()).unwrap()
    }

    /// Why the server doesn't start.
    async fn try_start(&self) -> Result<(), String> {
        let (held, _) = runtime::open_keys(KeySettings::new(&self.cfg, FOLDER, ONE)).unwrap();
        let outside = Outside::Here(Box::default());
        let running = runtime::build(&self.cfg, held, outside, None, ONE).await;
        running.map(drop).map_err(|e| e.to_string())
    }

    /// Start the server and end it again. What administrators hear of.
    async fn start(&self) -> Vec<String> {
        let (heard, audit) = self.crash().await;
        // What the key keeper writes when it is asked to stop.
        let stop = Event::new("system", "system.stop", Outcome::Success);
        audit
            .record(SystemClock.now(), stop.detail("how", "as asked"))
            .unwrap();
        heard
    }

    /// The same, but nobody has asked it to stop.
    async fn crash(&self) -> (Vec<String>, Arc<AuditLog>) {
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
        let (mut others, now) = (Others::default(), SystemClock.now());
        others.go(&authority, store, vec![], now).await;
        stock::take(store, &authority).await.unwrap();
        // Nothing new, but what the others have said is known by now.
        others.go(&authority, store, vec![], now).await;
        if let Some(end) = authority.audit_end().unwrap() {
            let log = end.end.log();
            store.keep_audit_end(&log, &end.sealed, now).await.unwrap();
        }
        // It looks for new backups when it is asked for this.
        authority.audit_end().unwrap();
        let bundles = audit.take_bundles();
        let things = bundles.into_iter().flat_map(|b| b.things);
        (things.map(|t| t.record.action).collect(), audit)
    }

    /// What this one has signed lately.
    async fn tell_the_others(&self) {
        let store = runtime::open_store(&self.cfg, None).await.unwrap();
        let by = self.open();
        let mut teller = Teller::new(&self.cfg, &by.keeper, store.as_ref());
        teller.all().await.unwrap();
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

    /// As if an earlier version had written everything, or somebody else.
    fn take_the_signatures(&self) {
        let text = fs::read(self.store_file()).unwrap();
        let mut store: Value = serde_json::from_slice(&text).unwrap();
        for part in ["users", "roles", "clients"] {
            for record in store[part].as_object_mut().unwrap().values_mut() {
                record["card"] = json!({"serial": 0, "signature": ""});
            }
        }
        fs::write(self.store_file(), store.to_string()).unwrap();
    }

    /// Whether accounts have one: all of them, or none.
    async fn has_signatures(&self) -> bool {
        let users = self.contents().await.users;
        let signed = users.iter().filter(|u| !u.card.signature.is_empty());
        let signed = signed.count();
        assert!([0, users.len()].contains(&signed), "{signed}");
        signed > 0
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
    fn open(&self) -> Opened {
        let settings = KeySettings::new(&self.cfg, FOLDER, ONE);
        let (held, keeper) = runtime::open_keys(settings).unwrap();
        Opened { held, keeper }
    }

    /// Alice is an administrator, and has signed in for this.
    async fn alice(&self, by: &Opened, scope: &str) -> Proof {
        let there = self.contents().await;
        let (user, now) = (of(&there, "alice").clone(), SystemClock.now());
        let issuer = &self.cfg.server.issuer;
        let claims = json!({
            "iss": issuer, "aud": issuer, "sub": user.id, "tid": user.tenant_id, "iat": now,
            "exp": now + 60, "auth_time": now, "jti": "x", "client_id": "app", "scope": scope,
        });
        Proof::Token(Box::new(Caller {
            token: by.keeper.token_for_tests(&claims).unwrap(),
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
            match there.roles.iter().find(|r| r.id == role.id) {
                Some(before) if *before == role => {}
                Some(_) => store.update_role(role).await.unwrap(),
                None => store.create_role(role).await.unwrap(),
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
        loop {
            // The name says in which second it was made, and none is written over another.
            match self.backup_to(self.folder.path()).await {
                Err(e) if e.ends_with("is there already") => {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                made => return made.unwrap(),
            }
        }
    }

    async fn backup_to(&self, to: &Path) -> Result<Made, String> {
        backup::make(&self.cfg, &FOLDER, self.settings.clone(), to).await
    }

    async fn restore(&self, backup: &Backup) -> Result<String, String> {
        backup::restore(backup, &self.cfg, FOLDER, &How::default()).await
    }

    async fn restore_since(&self, backup: &Backup, since: u64) -> Result<String, String> {
        let how = How {
            intruder_since: Some(since),
            ..How::default()
        };
        backup::restore(backup, &self.cfg, FOLDER, &how).await
    }

    async fn restore_anew(&self, backup: &Backup, how: How) -> Result<String, String> {
        let how = How {
            new_master_key: Some(how.new_master_key.unwrap_or(NewKey::InDataFolder)),
            ..how
        };
        backup::restore(backup, &self.cfg, FOLDER, &how).await
    }

    async fn let_in(&self, name: &str, whom: Whom) -> Result<LetIn, String> {
        let username = name.into();
        let_in::let_in(&self.cfg, FOLDER, &Whom { username, ..whom }).await
    }

    /// Whoever has the link chooses this password. Whether it was good for that.
    async fn choose(&self, link: &str, password: &str) -> bool {
        let settings = KeySettings::new(&self.cfg, FOLDER, ONE);
        let (held, _) = runtime::open_keys(settings).unwrap();
        let outside = Outside::Here(Box::default());
        let running = runtime::build(&self.cfg, held, outside, None, ONE)
            .await
            .unwrap();
        let typed = Typed::Readable(Passwords {
            password: "".into(),
            new_password: Some(password.into()),
        });
        let provider = &running.state.provider;
        let token = link.split("?t=").nth(1).unwrap();
        let visitor = Visitor::default();
        let accepted = provider.accept_invitation(token, typed, &visitor);
        match accepted.await.unwrap() {
            Accepted::Done => true,
            Accepted::Expired => false,
            other => panic!("{other:?}"),
        }
    }

    /// Whether this is the password of that account.
    async fn accepts(&self, name: &str, password: &str) -> bool {
        let there = self.contents().await;
        let typed = Typed::Readable(Passwords {
            password: password.into(),
            new_password: None,
        });
        let user = Some(of(&there, name).clone().into());
        let (flow, shown) = ("flow".to_string(), Shown::Nothing);
        let authority = self.open().held.authority;
        match authority.check_password(user, Which::Current, typed, flow, None, shown) {
            Ok(_) => true,
            Err(Refusal::Wrong(_)) => false,
            Err(e) => panic!("{e}"),
        }
    }

    /// Whether the application gets in with this secret.
    async fn accepts_app(&self, secret: &str) -> bool {
        let client = self.contents().await.clients[0].clone();
        let ClientKind::Confidential { secret_hash } = &client.kind else {
            panic!("{client:?}");
        };
        let derived = hasher().derive(secret, secret_hash).unwrap();
        let authority = self.open().held.authority;
        let answer = authority.check_client_secret(client, b64::encode(&*derived));
        answer.unwrap()
    }

    /// The master key and what comes from it.
    fn secrets(&self) -> (Vec<u8>, Secrets) {
        let key = keystore::existing_master_key(self.data(), &FOLDER).unwrap();
        (key.to_vec(), Secrets::derive(&key).unwrap())
    }

    /// IAMS itself signs an account like that, which takes a lot to come about otherwise.
    async fn set_up(&self, name: &str, change: impl FnOnce(&mut User)) {
        let mut user = of(&self.contents().await, name).clone();
        change(&mut user);
        let authority = self.open().held.authority;
        let signed = authority.change_user(None, user.into(), Proof::Setup);
        let store = runtime::open_store(&self.cfg, None).await.unwrap();
        store.update_user(*signed.unwrap()).await.unwrap();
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
        mark: None,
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
    let Some(site) = Site::with_database() else {
        return;
    };
    let mut one = site.running().await;
    one.set_up("carol", |u| {
        u.password_hash = Some(hasher().hash("hers").unwrap())
    })
    .await;
    let mut two = site.another(&mut one);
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
        two.tell_the_others().await;
        one.start().await;
        assert_eq!(one.count("system.records_forged"), 0);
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
    // Somebody has to look at that account either way. But if it was an instance that has signed
    // it, its owner goes on with the same password.
    let after_an_intruder = async |backup: &Backup| {
        let new = site.machine();
        new.restore_since(backup, 1).await.unwrap();
        let carol = of(&new.contents().await, "carol").clone();
        assert!(!carol.is_active());
        carol.password_hash.is_some()
    };
    assert!(!after_an_intruder(&backup).await);
    let says = backup.add_log(&two.log()).unwrap();
    assert!(says.contains("the log of another instance"), "{says}");
    assert!(!describe(&backup).contains(unknown));
    assert!(after_an_intruder(&backup).await);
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
    iams_core::conformance::observed("pg-backup-peer");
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
        let says = new.restore_since(&backup, since).await.unwrap();
        // This is the first backup, so the recovery keys may be the intruder's as well.
        assert!(says.starts_with("Nothing here shows"), "{says}");
        assert_eq!(says.lines().count(), 1, "{says}");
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
        assert!(
            says.contains("no administrator who can sign in. Once"),
            "{says}"
        );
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
        let old = site.machine();
        old.crash().await;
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
        mallory.roles.insert(there.roles[0].id);
        mallory.password_hash = Some(hasher().hash("mallory's").unwrap());
        mallory.mfa.passkeys.push(passkey("theirs", then));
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
        // It is on record since when the store had them. Nobody else uses it, so IAMS knows
        // what they are.
        let heard = old.start().await;
        assert!(heard.contains(&"system.keeper_alarm".to_string()));
        let named = |action: &str| {
            let records = old.records();
            let some = records.iter().filter(|r| r.action == action);
            let names = some.map(|r| r.details["names"].clone());
            names.collect::<Vec<_>>()
        };
        let forged = named("system.records_forged");
        assert_eq!(forged, ["mallory", "helper", "backdoor"]);
        // It hasn't been stopped as it should, and might have forgotten the last thing.
        assert_eq!(named("system.records_unclear"), ["bob"]);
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
        let says = new.restore_since(&backup, since).await.unwrap();
        assert!(says.starts_with("warning: there was an alarm"), "{says}");
        new.start().await;
        let now = new.contents().await;
        // Whoever enables that one day doesn't let the thief in.
        let user = of(&now, "mallory");
        assert!(!user.is_active() && user.roles.is_empty());
        assert!(user.password_hash.is_none() && user.mfa.is_empty());
        // These were only there while somebody was in.
        assert!(of(&now, "alice").password_hash.is_some() && !of(&now, "alice").roles.is_empty());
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
    let run = |made: &Made, args: &[&str]| {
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
    let restore =
        |made: &Made, args: &[&str]| run(made, &[args, &["--digest", &made.noted.digest]].concat());
    let (is_done, says) = run(&first, &[]);
    assert!(!is_done && says.contains("--digest"), "{says}");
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
    // A new master key doesn't make it any better.
    let args = ["--new-master-key", "--nobody-was-in"];
    let (is_done, says) = restore(&forged, &args);
    assert!(!is_done && says.contains("--keep-unexplained"), "{says}");

    // The same with a backup that a later log doesn't have.
    old.start().await;
    let log = old.path("log");
    fs::write(&log, old.log()).unwrap();
    let other = {
        let mut packed = Forged::from(&first, &site.keys[0]);
        packed.about["made_at"] = json!(5);
        let path = old.path("false.backup");
        fs::write(&path, packed.lock(&site.keys[0].public())).unwrap();
        Made {
            path,
            says: String::new(),
            noted: first.noted.clone(),
        }
    };
    let log = ["--log", log.to_str().unwrap()];
    let (is_done, says) = run(&other, &log);
    assert!(!is_done && says.contains("says nothing about it"), "{says}");
    let (is_done, says) = run(&other, &[&log[..], &["--not-on-record"]].concat());
    assert!(is_done, "{says}");
    // The log vouches for this one. If somebody was in, they may have written it.
    let (is_done, says) = run(&first, &log);
    assert!(is_done, "{says}");
    for was_in in [
        ["--new-master-key", "--nobody-was-in"],
        ["--intruder-since", since],
    ] {
        let (is_done, says) = run(&first, &[&log[..], &was_in].concat());
        assert!(!is_done && says.contains("before the break-in"), "{says}");
    }
    // Whatever else somebody says, this isn't the one that they have written down.
    let (is_done, says) = restore(&other, &[&log[..], &["--not-on-record"]].concat());
    assert!(!is_done && says.contains("has another digest"), "{says}");
}

/// The command does what its options say.
#[tokio::test]
async fn the_command_makes_a_new_master_key() {
    let site = Site::new();
    let old = site.running().await;
    let made = old.backup().await;
    let (key, new_key) = (old.path("key"), old.path("new.key"));
    fs::write(&key, &*site.keys[0].to_text()).unwrap();
    let new_key = new_key.to_str().unwrap();
    let restore = |args: &[&str]| {
        let new = site.machine();
        let settings = new.path("iams.toml");
        fs::write(&settings, &new.settings).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
        command.args(["backup", "restore", "-c"]).arg(settings);
        command.arg(&made.path).arg("--key").arg(&key).args(args);
        command.args(["--digest", &made.noted.digest]);
        let done = command.output().unwrap();
        let says = String::from_utf8([done.stdout, done.stderr].concat()).unwrap();
        (done.status.success(), says, new)
    };
    for alone in [&["--forget-passwords"][..], &["--new-key-to", new_key]] {
        let (is_done, says, new) = restore(alone);
        assert!(!is_done && says.contains("--new-master-key"), "{says}");
        assert!(!new.data().exists());
    }
    let (is_done, says, new) = restore(&["--new-master-key"]);
    assert!(!is_done && says.contains("--intruder-since"), "{says}");
    assert!(!new.data().exists());
    let (is_done, says, new) = restore(&["--new-master-key", "--nobody-was-in"]);
    assert!(is_done && says.contains("Passwords are the same"), "{says}");
    assert_ne!(new.secrets().0, old.secrets().0);
    let alice = of(&new.contents().await, "alice").clone();
    assert!(alice.password_hash.is_some());

    let since = ["--intruder-since", "2100-01-01T00:00:00Z"];
    let to = [
        "--new-master-key",
        "--new-key-to",
        new_key,
        since[0],
        since[1],
    ];
    let (is_done, says, new) = restore(&[&to[..], &["--forget-passwords"]].concat());
    assert!(is_done && says.contains(new_key), "{says}");
    assert!(!says.contains(fs::read_to_string(new_key).unwrap().trim()));
    assert!(!new.data().join("master.key").exists());
    let alice = of(&new.contents().await, "alice").clone();
    assert!(alice.password_hash.is_none());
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
    // Nor does it get a signature with a new key.
    let anew = site.machine();
    let restored = anew.restore_anew(&site.open(&made), How::default()).await;
    restored.unwrap();
    assert_eq!(names(&anew.contents().await), EVERYBODY);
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
    for (from, log, name) in [(&at_backup, &later, "bob"), (&early, &at_backup, "carol")] {
        fs::write(machine.data().join("audit.jsonl"), from).unwrap();
        // Starts in the same second look alike.
        machine
            .change(name, |u| u.email = Some("b@acme.example".into()))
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
    let error = backup::restore(&backup, &new.cfg, from, &How::default()).await;
    assert!(error.unwrap_err().contains("another one than that"));
    assert!(!new.data().exists());
    let right = new.path("right.key");
    fs::copy(old.data().join("master.key"), &right).unwrap();
    let from = MasterKeyFrom::File(right);
    let done = backup::restore(&backup, &new.cfg, from.clone(), &How::default()).await;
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
            // What is in the backup as well, and what isn't.
            for name in ["signing", "left"] {
                let new = site.machine();
                let stuck = new.data().join(name);
                fs::create_dir_all(&stuck).unwrap();
                fs::write(stuck.join("old.json"), "{}").unwrap();
                fs::write(new.data().join(RESTORING), &text).unwrap();
                let allow = |mode| fs::set_permissions(&stuck, fs::Permissions::from_mode(mode));
                allow(0o500).unwrap();
                if fs::write(stuck.join("x"), "").is_ok() {
                    eprintln!("note: skipped in part, nothing can be in the way of root");
                    break;
                }
                let error = new.restore(&backup).await.unwrap_err();
                assert!(error.contains(name), "{error}");
                half(&new);
                assert!(new.contents().await.is_empty());
                allow(0o700).unwrap();
                new.restore(&backup).await.unwrap();
                assert!(!stuck.join("old.json").exists());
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

/// Somebody may be looking over their shoulder, and terminals keep what was on them.
#[cfg(target_os = "linux")]
#[test]
fn a_terminal_does_not_show_the_passphrase() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{LocalModes, tcgetattr};
    use std::fs::File;
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let words = "three words that nobody guesses";
    for (name, again) in [
        ("ann.key", words),
        ("ben.key", "three words that nobody knows"),
    ] {
        let theirs = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&theirs).unwrap();
        unlockpt(&theirs).unwrap();
        let path = ptsname(&theirs, Vec::new()).unwrap();
        let mut end = File::options();
        let end = end.read(true).write(true);
        let end = end.open(path.to_str().unwrap()).unwrap();
        let shows = || tcgetattr(&end).unwrap().local_modes;
        let shows = || shows().contains(LocalModes::ECHO);
        assert!(shows());
        let key = dir.path().join(name);
        let mut running = Command::new(env!("CARGO_BIN_EXE_iams"));
        running.args(["operator", "new-key"]).arg(&key);
        running.stdin(end.try_clone().unwrap());
        running.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut running = running.spawn().unwrap();
        let (mut theirs, mut asks) = (File::from(theirs), running.stderr.take().unwrap());
        let mut until = |text: &str| {
            let mut said = Vec::new();
            while !said.ends_with(text.as_bytes()) {
                let mut byte = [0];
                asks.read_exact(&mut byte).unwrap();
                said.push(byte[0]);
            }
        };
        until("press Enter:\n");
        assert!(!shows());
        theirs.write_all(format!("{words}\n").as_bytes()).unwrap();
        until("again:\n");
        theirs.write_all(format!("{again}\n").as_bytes()).unwrap();
        assert_eq!(running.wait().unwrap().success(), again == words);
        assert_eq!(key.exists(), again == words, "a mistake in typing it");
        assert!(shows(), "it is as it was");
        // Something to end with, as nothing else may come.
        (&end).write_all(b"end").unwrap();
        let mut shown = Vec::new();
        while !shown.ends_with(b"end") {
            let mut some = [0; 100];
            let count = theirs.read(&mut some).unwrap();
            shown.extend(&some[..count]);
        }
        assert_eq!(String::from_utf8(shown).unwrap().trim(), "end");
    }
}

/// A recovery key can take a passphrase as well, and then the commands ask for it.
#[tokio::test]
async fn a_recovery_key_with_a_passphrase() {
    let mut site = Site::new();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    let iams = |args: &[&str], stdin: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
        command.args(args).stdin(Stdio::piped());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut running = command.spawn().unwrap();
        // It may have ended already.
        let _ = running.stdin.take().unwrap().write_all(stdin.as_bytes());
        let done = running.wait_with_output().unwrap();
        let says = String::from_utf8([done.stdout, done.stderr].concat()).unwrap();
        (done.status.success(), says)
    };
    let words = "three words that nobody guesses\n";
    let path = key.to_str().unwrap();
    let (ok, says) = iams(&["backup", "new-key", "--passphrase", path], words);
    assert!(ok && !says.contains("three words"), "{says}");
    let text = fs::read_to_string(&key).unwrap();
    let opened = backup::read_key(&text, || Ok(words.trim().to_string().into()));
    site.keys[0] = opened.unwrap();

    let old = site.running().await;
    let made = old.backup().await;
    let check = [
        "backup",
        "check",
        "--key",
        path,
        made.path.to_str().unwrap(),
    ];
    for wrong in ["", "something else\n"] {
        let (ok, says) = iams(&check, wrong);
        assert!(!ok && says.contains("passphrase is wrong"), "{says}");
    }
    let (ok, says) = iams(&check, words);
    assert!(ok && says.contains("ok: the backup is whole"), "{says}");
}

/// People write recovery keys down and type them in.
#[test]
fn recovery_keys_are_read_from_files_and_from_paper() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key");
    let public = backup::new_key(&path, None).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains(&public.to_string()) && text.contains(&public.name()));
    let nobody = || panic!("asked for nothing");
    let read = |text: &str| backup::read_key(text, nobody).map(|key| key.public());
    assert_eq!(read(&text).unwrap(), public);
    let secret = text
        .lines()
        .find(|l| l.starts_with(Kind::RecoveryKey.prefix()));
    let secret = secret.unwrap();
    assert!(issued::carried(secret).is_some());
    let typed = format!("  {secret}\r\n");
    assert_eq!(read(&typed).unwrap(), public);
    let mut wrong = secret.to_string();
    let last = wrong.pop().unwrap();
    wrong.push(if last == 'a' { 'b' } else { 'a' });
    for text in ["", "# nothing", &public.to_string(), &wrong] {
        read(text).unwrap_err();
    }
    backup::new_key(&path, None).unwrap_err();
    assert_eq!(fs::read_to_string(&path).unwrap(), text);

    // Whoever finds this one has nothing yet.
    let (path, words) = (dir.path().join("locked"), "three words that nobody guesses");
    let public = backup::new_key(&path, Some(words)).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains(Kind::RecoveryKey.prefix()), "{text}");
    let with = |words: &str| backup::read_key(&text, || Ok(words.to_string().into()));
    assert_eq!(with(words).unwrap().public(), public);
    with("something else").unwrap_err();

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
    let mut backup = site.open(&made);
    let new = site.machine();
    new.restore(&backup).await.unwrap();
    assert!(new.accepts_app("first").await, "without the log");
    assert!(!new.accepts_app("second").await);

    backup.add_log(&old.log()).unwrap();
    let says = describe(&backup);
    let older = says.split("\nolder: ").nth(1).unwrap();
    assert!(older.contains("application \"App\""), "{says}");
    let new = site.machine();
    new.restore(&backup).await.unwrap();
    for secret in ["first", "second"] {
        assert!(!new.accepts_app(secret).await, "{secret}");
    }
    // Nor with a new master key, whose log begins with nothing.
    let new = site.machine();
    let says = new.restore_anew(&backup, How::default()).await.unwrap();
    for secret in ["first", "second"] {
        assert!(!new.accepts_app(secret).await, "{secret}");
    }
    assert!(says.contains("doesn't get in before that"), "{says}");
    assert!(says.contains("\"App\""), "{says}");
}

/// What an application that only knows SAML heard too much of, it doesn't hear again. And
/// whoever makes a new master key reads that it needs another certificate.
#[tokio::test]
async fn old_settings_for_saml_stay_worthless() {
    let saml = |attributes: Value| {
        let saml = json!({ "entity_id": "old", "attributes": attributes });
        ClientKind::Saml(serde_json::from_value(saml).unwrap())
    };
    let (much, less) = (
        saml(json!({ "groups": { "text": "admins" } })),
        saml(json!({})),
    );
    let site = Site::new();
    let old = site.running().await;
    let mut before = old.contents().await.clients[0].clone();
    (before.client_id, before.name) = ("old".into(), "Wiki".into());
    before.kind = much.clone();
    let before = {
        let authority = old.open().held.authority;
        let signed = authority.change_client(None, before, Proof::Setup);
        let store = runtime::open_store(&old.cfg, None).await.unwrap();
        store.create_client(signed.unwrap()).await.unwrap();
        store.client("old").await.unwrap().unwrap()
    };
    let made = old.backup().await;
    {
        let held = old.open();
        let after = OAuthClient {
            kind: less.clone(),
            ..before.clone()
        };
        let by = old.alice(&held, SCOPE_ADMIN_CLIENTS).await;
        let signed = held.authority.change_client(Some(before), after, by);
        let store = runtime::open_store(&old.cfg, None).await.unwrap();
        store.update_client(signed.unwrap()).await.unwrap();
    }
    let of_wiki = async |machine: &Machine| {
        let clients = machine.contents().await.clients;
        let client = clients.into_iter().find(|c| c.client_id == "old").unwrap();
        let authority = machine.open().held.authority;
        (
            authority.certificate(client.clone(), false).ok(),
            client.kind,
        )
    };
    let (certificate, _) = of_wiki(&old).await;
    assert!(certificate.is_some());

    let mut backup = site.open(&made);
    let new = site.machine();
    new.restore(&backup).await.unwrap();
    // The same key, so it stays as it is there.
    assert_eq!(of_wiki(&new).await, (certificate.clone(), much));
    backup.add_log(&old.log()).unwrap();
    let says = describe(&backup);
    let older = says.split("\nolder: ").nth(1).unwrap();
    assert!(older.contains("application \"Wiki\""), "{says}");
    let new = site.machine();
    new.restore(&backup).await.unwrap();
    assert_eq!(of_wiki(&new).await.0, None, "until somebody sets it again");

    let new = site.machine();
    let says = new.restore_anew(&backup, How::default()).await.unwrap();
    let (another, kind) = of_wiki(&new).await;
    assert_eq!(kind, less);
    assert!(another.is_some() && another != certificate);
    for part in [
        "1 application(s) only know SAML",
        "\"Wiki\"",
        "only hears people's IDs",
    ] {
        assert!(says.contains(part), "{part}: {says}");
    }
    let without = site.open(&site.running().await.backup().await);
    let new = site.machine();
    let says = new.restore_anew(&without, How::default()).await.unwrap();
    assert!(!says.contains("SAML"), "{says}");
}

/// Whoever restores a backup has said that it is in order. A new master key doesn't change that.
#[tokio::test]
async fn an_application_that_nobody_can_explain_comes_with_a_new_master_key() {
    let site = Site::new();
    let old = site.running().await;
    let mut there = old.contents().await;
    let mut client = there.clients[0].clone();
    client.client_id = "elsewhere".into();
    client.card = sign(&old.secrets().1.records, &client, 7);
    there.clients = vec![client];
    let hash = of(&there, "alice").password_hash.clone();
    old.put(there).await;
    // Nor does one that can't be opened keep all others from coming back.
    old.forge("bob", |u, _| u.password_hash = hash).await;
    let backup = site.open(&old.backup().await);
    for is_known in [true, false] {
        let how = How {
            intruder_since: (!is_known).then_some(1),
            ..How::default()
        };
        let new = site.machine();
        new.restore_anew(&backup, how).await.unwrap();
        let clients = new.contents().await.clients;
        let is_there = clients.iter().any(|c| c.client_id == "elsewhere");
        assert_eq!(is_there, is_known);
        let now = new.contents().await;
        assert!(of(&now, "bob").password_hash.is_none());
        assert_eq!(of(&now, "bob").is_active(), is_known);
        assert_eq!(new.accepts("alice", "first").await, is_known);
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

/// With a new master key there is a new audit log, which knows nothing of an account that
/// was gone before. It doesn't come back from the settings, with the password from there.
#[tokio::test]
async fn an_account_that_was_gone_does_not_come_back_with_a_new_key() {
    let site = Site::new();
    let old = site.running().await;
    old.take_out("bob");
    let backup = site.open(&old.backup().await);
    let new = site.machine();
    new.restore_anew(&backup, How::default()).await.unwrap();
    let records = new.records();
    let mut restored = records
        .iter()
        .filter(|r| r.action == "system.backup_restored");
    assert_eq!(restored.next().unwrap().details["master_key"], "new");
    new.start().await;
    let there = new.contents().await;
    assert!(there.users.iter().any(|u| u.username == "alice"));
    assert!(!there.users.iter().any(|u| u.username == "bob"));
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

    // Nor whoever has a new master key: nobody from before has anything there.
    let anew = site.machine();
    let says = anew.restore_anew(&backup, How::default()).await.unwrap();
    assert!(!says.contains("alarm"), "{says}");
    assert!(hire(&anew).await.is_ok());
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

/// Everything that the old master key was good for is over, and everybody can go on.
#[tokio::test]
async fn whoever_has_the_old_master_key_can_do_nothing_with_it() {
    for site in Site::each() {
        let old = site.running().await;
        let bait = old.open().authority.decoy_account().unwrap();
        let tenant = old.contents().await.tenants[0].id;
        {
            let mut decoy = User::new(tenant, "root".into(), 5);
            decoy.id = bait;
            decoy.password_hash = Some(hasher().hash("left there").unwrap());
            let held = old.open();
            let decoy = held
                .authority
                .change_user(None, decoy.into(), Proof::Setup)
                .unwrap();
            let store = runtime::open_store(&old.cfg, None).await.unwrap();
            store.create_user(*decoy).await.unwrap();
        }
        let seed = iams_mfa::totp::generate_secret();
        let sealed = |user: &User, secrets: &Secrets, password: &str| {
            let context = format!("iams/password/{}", user.id);
            let phc = hasher().hash(password).unwrap();
            Sealed::from_phc(&phc, |hash| secrets.seal.seal(context.as_bytes(), hash))
        };
        old.forge("alice", |u, s| u.password_hash = sealed(u, s, "alice's"))
            .await;
        let place = KnownDevice {
            fingerprint: "a browser".into(),
            last_seen: 5,
            since: 5,
            signature: String::new(),
        };
        let key = passkey("phone", 5);
        old.forge("bob", |u, s| {
            u.password_hash = sealed(u, s, "bob's");
            let context = format!("iams/totp/{}", u.id);
            u.mfa.totp = Some(TotpEnrollment {
                sealed_secret: s.seal.seal(context.as_bytes(), &seed),
                last_used_step: None,
                enrolled_at: 5,
                counts_from: 0,
            });
            u.mfa.passkeys = vec![key.clone()];
            u.known_devices = vec![place.clone()];
            u.known_networks = vec![place];
        })
        .await;
        let made = old.backup().await;
        let before = old.contents().await;
        let (stolen, theirs) = old.secrets();
        let backup = site.open(&made);

        let new = site.machine();
        let says = new.restore_anew(&backup, How::default()).await.unwrap();
        for word in [
            "\"bob\"",
            "\"App\"",
            "--intruder-since",
            "--forget-passwords",
        ] {
            assert!(says.contains(word), "{word} in {says}");
        }
        assert!(!says.contains("warning"), "{says}");
        let (key, ours) = new.secrets();
        assert_ne!(key, stolen);
        let after = new.contents().await;
        assert_eq!(names(&after).len(), EVERYBODY.len() + 1);
        let is_new = |record: &dyn Fn(&iams_crypto::VerifyingKey) -> bool| {
            record(ours.records.verifying_key()) && !record(theirs.records.verifying_key())
        };
        assert!(after.roles.iter().all(|r| is_new(&|k| is_genuine(k, r))));
        assert!(after.clients.iter().all(|c| is_new(&|k| is_genuine(k, c))));
        for user in &after.users {
            assert!(is_new(&|k| is_genuine(k, user)));
            let was = of(&before, &user.username);
            assert_eq!((user.status, &user.roles), (was.status, &was.roles));
            assert!(user.known_devices.is_empty() && user.known_networks.is_empty());
            assert!(user.browsers_since > was.browsers_since);
            assert!(user.tokens_valid_after >= made.noted.at);
            assert!(user.alert_links_after >= made.noted.at);
            assert_eq!(user.mfa.passkeys, was.mfa.passkeys);
            assert_eq!(user.id == was.id, user.username != "root");
        }

        // What was sealed can only be opened here.
        let bob = of(&after, "bob");
        let context = format!("iams/totp/{}", bob.id);
        let app = bob.mfa.totp.as_ref().unwrap();
        assert_eq!((app.enrolled_at, app.counts_from), (5, 0));
        let app = &app.sealed_secret;
        assert!(theirs.seal.open(context.as_bytes(), app).is_err());
        let found = ours.seal.open(context.as_bytes(), app).unwrap();
        assert_eq!(*found, *seed);
        let hash = bob.password_hash.as_ref().unwrap();
        let context = format!("iams/password/{}", bob.id);
        let hash = Sealed::parse(hash).unwrap().sealed;
        assert!(theirs.seal.open(context.as_bytes(), hash).is_err());

        // The same people and applications get in as before.
        assert!(new.accepts("alice", "alice's").await);
        assert!(!new.accepts("alice", "bob's").await);
        assert!(new.accepts("bob", "bob's").await);
        assert!(new.accepts_app("first").await);
        assert!(!new.accepts("root", "left there").await);
        assert_eq!(new.count("decoy.used"), 1, "it is still a decoy");

        // Tokens of the old keys are good for nothing.
        let kids = |m: &Machine| -> Vec<String> {
            let keys = m.open().held.keys;
            let keys = keys.jwks(0)["keys"].as_array().unwrap().clone();
            keys.iter().map(|k| k["kid"].to_string()).collect()
        };
        assert!(kids(&new).iter().all(|kid| !kids(&old).contains(kid)));

        // The old log is there, and the new one says so.
        let files = fs::read_dir(new.data()).unwrap();
        let files: Vec<_> = files.map(|f| f.unwrap().path()).collect();
        let name = |p: &PathBuf| p.file_name().unwrap().to_string_lossy().to_string();
        let kept = files.iter().find(|f| name(f).starts_with("audit-until-"));
        let kept = fs::read(kept.unwrap()).unwrap();
        // Making the backup was recorded after it.
        assert!(old.log().starts_with(&kept) && !kept.is_empty());
        let first = &new.records()[0];
        assert_eq!(first.action, "system.master_key_replaced");
        let digest: String = hash::sha256(&kept)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(first.details["sha256"], digest);
        assert!(
            (ours.audit_key)
                .with(|key| iams_audit::verify(key, &new.records()))
                .is_ok()
        );
        assert!(
            (theirs.audit_key)
                .with(|key| iams_audit::verify(key, &new.records()))
                .is_err()
        );
        for file in files.iter().filter(|f| f.is_file()) {
            let content = String::from_utf8(fs::read(file).unwrap()).unwrap();
            let old = keystore::print_master_key(&stolen);
            assert!(!content.contains(old.trim()), "{}", file.display());
        }
        assert!(!new.data().join("before").exists() && !new.data().join(RESTORING).exists());

        // Nothing is created again from the settings, and nobody is worried.
        let heard = ["system.master_key_replaced", "system.backup_restored"];
        assert_eq!(new.start().await, heard);
        assert_eq!(new.start().await, [""; 0]);
        assert_eq!(names(&new.contents().await), names(&after));

        // Whoever has the old key and gets at the new store signs an account of theirs.
        let mut mallory = of(&after, "alice").clone();
        mallory.password_hash = sealed(&mallory, &theirs, "mallory's");
        mallory.card = sign(&theirs.records, &mallory, mallory.card.serial + 5);
        let there = Contents {
            users: vec![mallory],
            ..Contents::default()
        };
        new.put(there).await;
        let authority = new.open().held.authority;
        let there = new.contents().await;
        let typed = Typed::Readable(Passwords {
            password: "mallory's".into(),
            new_password: None,
        });
        let user = Some(of(&there, "alice").clone().into());
        let refused = authority.check_password(
            user,
            Which::Current,
            typed,
            "flow".into(),
            None,
            Shown::Nothing,
        );
        assert!(refused.is_err());
    }
}

/// Another instance that nobody has told. It would find nobody it believes in, and write
/// into the store all the same.
#[tokio::test]
async fn an_instance_with_the_old_master_key_does_not_start() {
    for site in Site::each() {
        let old = site.running().await;
        let made = old.backup().await;
        let new = site.machine();
        let backup = site.open(&made);
        new.restore_anew(&backup, How::default()).await.unwrap();
        new.start().await;
        let right = new.path("right");
        copy(new.data(), &right);
        // Everything of the old one, but the store.
        let theirs = new.path("theirs");
        copy(old.data(), &theirs);
        if theirs.join("store").exists() {
            fs::remove_dir_all(theirs.join("store")).unwrap();
            copy(&new.data().join("store"), &theirs.join("store"));
        }
        fs::remove_dir_all(new.data()).unwrap();
        copy(&theirs, new.data());
        let before = new.contents().await;
        let error = new.try_start().await.unwrap_err();
        assert!(error.contains("set this instance up anew"), "{error}");
        assert_eq!(new.contents().await, before);
        // The command that would sign everything says so, too.
        let shown = new.command(&["sign-records"]);
        assert!(shown.contains("set this instance up anew"), "{shown}");

        // One record is enough, whatever somebody else has done to the others.
        fs::remove_dir_all(new.data()).unwrap();
        copy(&right, new.data());
        let there = new.contents().await;
        {
            let store = runtime::open_store(&new.cfg, None).await.unwrap();
            for mut user in there.users {
                user.card.signature = "AAAA".into();
                store.update_user(user).await.unwrap();
            }
            for mut client in there.clients {
                client.card.signature = "AAAA".into();
                store.update_client(client).await.unwrap();
            }
            let mut role = there.roles[0].clone();
            role.card.signature = "AAAA".into();
            store.update_role(role).await.unwrap();
        }
        new.try_start().await.unwrap();
        assert!(!new.command(&["sign-records"]).contains("set this instance"));
    }
}

/// Nobody knows their browsers any more, and some policies ask for that.
#[tokio::test]
async fn policies_that_keep_people_out_for_a_day_are_named() {
    let site = Site::new();
    let mut old = site.running().await;
    let made = old.backup().await;
    let policy = |name: &str, except: &[&str], device: &str| {
        let policy = format!(
            "name = {name:?}\nfor.administration = true\nfor.except = {except:?}\n\
             require.device = {device:?}"
        );
        toml::from_str(&policy).unwrap()
    };
    let policies = vec![
        policy("Payroll", &[], "known"),
        policy("Console", &["alice"], "confirmed"),
        policy("Laptops", &[], "managed"),
    ];
    let mut new = site.machine();
    new.cfg.tenants[0].policies.clone_from(&policies);
    let backup = site.open(&made);
    let says = new.restore_anew(&backup, How::default()).await.unwrap();
    assert!(
        says.contains(": \"Console\", \"Payroll\". A new one is known 24 hour(s)"),
        "{says}"
    );
    // There is no machine in front of this one.
    assert!(!says.contains("front.toml"), "{says}");
    let mut with_front = site.machine();
    let front = format!("iams-link:{}", b64::encode([7; 32]));
    let back = format!("listen = \"127.0.0.1:9\"\nfront = {front:?}");
    with_front.cfg.back = Some(toml::from_str(&back).unwrap());
    let done = with_front.restore_anew(&backup, How::default()).await;
    assert!(done.unwrap().contains("front.toml"));

    let says = old.let_in("alice", Whom::default()).await.unwrap().says;
    assert!(!says.contains("policies"), "{says}");
    old.cfg.tenants[0].policies = policies;
    let says = old.let_in("alice", Whom::default()).await.unwrap().says;
    assert!(says.contains(": \"Payroll\". A new one"), "{says}");
}

/// The new site is a site like any other.
#[tokio::test]
async fn what_was_sealed_anew_can_be_backed_up_and_changed() {
    for site in Site::each() {
        let old = site.running().await;
        old.hire("dave").await;
        let backup = site.open(&old.backup().await);
        let new = site.machine();
        new.restore_anew(&backup, How::default()).await.unwrap();
        new.start().await;
        new.change("bob", |u| u.status = UserStatus::Disabled).await;
        let made = new.backup().await;
        for word in ["warning", "not certain"] {
            assert!(!made.says.contains(word), "{}", made.says);
        }
        let third = site.machine();
        let mut backup = site.open(&made);
        // The log of the old machine has nothing to do with this any more.
        assert!(backup.add_log(&old.log()).is_err());
        backup.add_log(&new.log()).unwrap();
        assert_eq!(third.restore(&backup).await.unwrap(), "");
        third.start().await;
        let there = third.contents().await;
        assert!(!of(&there, "bob").is_active());
        assert!(of(&there, "dave").is_active());
    }
}

/// Somebody who was on the machine may know the passwords that were typed there. Their
/// owners are invited to choose others, and everybody else goes on as before.
#[tokio::test]
async fn passwords_that_somebody_may_know_do_not_count() {
    let site = Site::new();
    let mut old = site.machine();
    let hash = hasher().hash("a password").unwrap();
    let bob = "username = \"bob\"\n";
    let text = old
        .settings
        .replace(bob, &format!("{bob}password_hash = {hash:?}\n"));
    let sec = old.cfg.security.clone();
    old.cfg = Config::parse(&text).unwrap();
    old.cfg.security = sec;
    old.start().await;
    old.forge("carol", |user, secrets| {
        let context = format!("iams/password/{}", user.id);
        let seal = |hash: &[u8]| secrets.seal.seal(context.as_bytes(), hash);
        user.password_hash = Sealed::from_phc(&hash, seal);
        user.mfa.recovery_hashes = vec!["x".into()];
        user.held_back = Some(5);
    })
    .await;
    let since = {
        let held = old.open();
        let now = SystemClock.now();
        let there = old.contents().await;
        let typed = |name: &str, outcome| {
            let id = of(&there, name).id.to_string();
            iams_audit::Event::new(id, "auth.password", outcome)
        };
        let log = |at, event| held.audit.record(at, event).unwrap();
        log(now, typed("alice", iams_audit::Outcome::Success));
        log(now + 5, typed("bob", iams_audit::Outcome::Success));
        log(now + 5, typed("alice", iams_audit::Outcome::Failure));
        now + 5
    };
    let backup = site.open(&old.backup().await);
    let restored = async |how: How| {
        let new = site.machine();
        let says = new.restore_anew(&backup, how).await.unwrap();
        let there = new.contents().await;
        let is_waiting = |name: &str| {
            let user = of(&there, name);
            assert!(user.held_back.is_none());
            let is_waiting = user.is_waiting_for_owner();
            assert_eq!(user.password_hash.is_none() && user.is_active(), is_waiting);
            assert!(user.mfa.recovery_hashes.is_empty());
            is_waiting
        };
        let names = ["alice", "bob", "carol"];
        let waiting: Vec<_> = names.into_iter().filter(|name| is_waiting(name)).collect();
        let invite = says.lines().find(|l| l.contains("Invite their owners"));
        let invite = invite.unwrap();
        for name in names {
            let is_named = invite.contains(&format!("{name:?}"));
            assert_eq!(is_named, waiting.contains(&name), "{name} in {says}");
        }
        (waiting, says)
    };
    // An attacker had that of carol already. If it matters since when, she can't come back
    // before somebody has looked at her account: whoever has signed it had a copy of the key.
    let (waiting, _) = restored(How::default()).await;
    assert_eq!(waiting, ["carol"]);
    let (waiting, _) = restored(How {
        intruder_since: Some(since),
        ..How::default()
    })
    .await;
    assert_eq!(waiting, ["bob"]);
    let (waiting, says) = restored(How {
        forget_passwords: true,
        ..How::default()
    })
    .await;
    assert_eq!(waiting, ["alice", "bob", "carol"]);
    let nobody = says
        .lines()
        .find(|l| l.contains("no administrator who can sign in"));
    assert!(
        nobody
            .unwrap()
            .contains("that counts: \"alice\". `iams let-in NAME`"),
        "{says}"
    );
}

/// A new key can go to a file, from where the operator puts it into the KMS. It is
/// never written over anything, and never into the data folder.
#[tokio::test]
async fn a_new_master_key_goes_where_the_operator_says() {
    let site = Site::new();
    let old = site.running().await;
    let backup = site.open(&old.backup().await);
    let new = site.machine();
    let elsewhere = MasterKeyFrom::File(new.path("credential"));
    let in_folder = How {
        new_master_key: Some(NewKey::InDataFolder),
        ..How::default()
    };
    let error = backup::restore(&backup, &new.cfg, elsewhere.clone(), &in_folder).await;
    let error = error.unwrap_err();
    assert!(error.contains("--new-key-to"), "{error}");
    let to = new.path("new.key");
    fs::write(&to, "something else").unwrap();
    let how = How {
        new_master_key: Some(NewKey::To(to.clone())),
        ..How::default()
    };
    let error = backup::restore(&backup, &new.cfg, elsewhere.clone(), &how).await;
    assert!(error.unwrap_err().contains("is there already"));
    assert_eq!(fs::read(&to).unwrap(), b"something else");
    assert!(!new.data().exists());

    fs::remove_file(&to).unwrap();
    let says = backup::restore(&backup, &new.cfg, elsewhere, &how).await;
    let says = says.unwrap();
    assert!(says.contains(&to.display().to_string()), "{says}");
    assert!(!new.data().join("master.key").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&to).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let there = new.contents().await;
    let key = keystore::load_existing_secrets(new.data(), &MasterKeyFrom::File(to)).unwrap();
    let key = key.records.verifying_key();
    assert!(there.users.iter().all(|u| is_genuine(key, u)));
}

/// Wherever it stops, the same command goes on, and there is never a store that is half
/// in the one key and half in the other.
#[tokio::test]
async fn a_new_master_key_survives_an_interruption() {
    for site in Site::each() {
        let old = site.running().await;
        let made = old.backup().await;
        let backup = site.open(&made);
        let done = site.machine();
        let to = done.path("new.key");
        // It has to be the same command, so the file has to be the same, too.
        let how = || How {
            new_master_key: Some(NewKey::To(to.clone())),
            ..How::default()
        };
        let text = {
            fs::create_dir_all(done.data()).unwrap();
            // The store doesn't take what is in this one.
            let mut forged = Forged::from(&made, &site.keys[0]);
            let mut store: Value = serde_json::from_slice(forged.part("store")).unwrap();
            store["tenants"] = json!([]);
            *forged.part("store") = store.to_string().into_bytes();
            let forged = forged.lock(&site.keys[0].public());
            let forged = Backup::open(&forged, &site.keys[0]).unwrap();
            let error = done.restore_anew(&forged, how()).await.unwrap_err();
            assert!(error.contains("cannot fill the store"), "{error}");
            assert!(done.contents().await.is_empty());
            let error = runtime::open_keys(KeySettings::new(&done.cfg, FOLDER, ONE));
            assert!(
                error
                    .unwrap_err()
                    .to_string()
                    .contains("only half restored")
            );
            let mark = done.data().join(RESTORING);
            let text = fs::read_to_string(&mark).unwrap();
            let text = text.replace(forged.digest(), backup.digest());
            fs::write(&mark, &text).unwrap();
            text
        };
        // Everything was there but the store.
        let key = fs::read(&to).unwrap();
        done.restore_anew(&backup, how()).await.unwrap();
        assert_eq!(
            fs::read(&to).unwrap(),
            key,
            "the operator may have it already"
        );
        let secrets = || {
            let from = MasterKeyFrom::File(to.clone());
            keystore::load_existing_secrets(done.data(), &from).unwrap()
        };
        let is_whole = |there: &Contents| {
            let key = secrets().records.verifying_key().clone();
            assert_eq!(names(there), EVERYBODY);
            assert!(there.users.iter().all(|u| is_genuine(&key, u)));
            assert!(!done.data().join("before").exists());
            assert!(!done.data().join(RESTORING).exists());
        };
        let there = done.contents().await;
        is_whole(&there);

        // Only the end was missing, with or without the old folder.
        for with_old in [false, true] {
            fs::write(done.data().join(RESTORING), &text).unwrap();
            if with_old {
                let before = done.data().join("before");
                fs::create_dir(&before).unwrap();
                fs::write(before.join("audit.jsonl"), "half").unwrap();
                fs::write(before.join("master.key"), "half").unwrap();
            }
            done.restore_anew(&backup, how()).await.unwrap();
            assert_eq!(done.contents().await, there);
            is_whole(&there);
            let files = fs::read_dir(done.data()).unwrap().map(|f| f.unwrap());
            let mut files = files.filter(|f| {
                let name = f.file_name().to_string_lossy().to_string();
                name.starts_with("audit-until-")
            });
            let kept = fs::read(files.next().unwrap().path()).unwrap();
            assert!(old.log().starts_with(&kept) && !kept.is_empty());
        }

        // The key was lost before the store was finished with: nothing is written over.
        fs::write(done.data().join(RESTORING), &text).unwrap();
        fs::rename(&to, done.path("lost.key")).unwrap();
        let error = done.restore_anew(&backup, how()).await.unwrap_err();
        assert!(error.contains("in the store already"), "{error}");
        assert_eq!(done.contents().await, there);
        fs::rename(done.path("lost.key"), &to).unwrap();
        // It has to be the same command, too.
        let error = done.restore(&backup).await.unwrap_err();
        assert!(error.contains("run that command again"), "{error}");
        let mut other = how();
        other.forget_passwords = true;
        let error = done.restore_anew(&backup, other).await.unwrap_err();
        assert!(error.contains("run that command again"), "{error}");
        done.restore_anew(&backup, how()).await.unwrap();
        is_whole(&done.contents().await);
    }
}

/// Give an account whatever somebody could sign in with, and turn it off.
fn lock_up(user: &mut User, now: u64) {
    user.mfa.passkeys = vec![passkey("key", 1)];
    user.mfa.totp = Some(TotpEnrollment {
        sealed_secret: "seed".into(),
        last_used_step: None,
        enrolled_at: 1,
        counts_from: 0,
    });
    user.mfa.recovery_hashes = vec!["code".into()];
    user.remember_device("laptop", 1);
    user.previous_password = Some(PreviousPassword {
        hash: user.password_hash.clone().unwrap(),
        until: now + 1000,
    });
    user.last_use = Some(LastUse {
        at: 1,
        signature: String::new(),
    });
    user.status = UserStatus::Disabled;
}

/// Alice is the only administrator, and whoever was in her account has locked it up.
#[tokio::test]
async fn the_last_administrator_gets_back_in() {
    for site in Site::each() {
        let there = site.running().await;
        let began = SystemClock.now();
        there.set_up("alice", |u| lock_up(u, began)).await;
        let was = of(&there.contents().await, "alice").clone();
        assert!(!there.accepts("alice", "first").await);

        let let_in = there.let_in("Alice", Whom::default()).await.unwrap();
        let base = "http://localhost:1/invitation?t=";
        assert!(let_in.link.starts_with(base), "{}", let_in.link);
        assert!(!let_in.says.contains("no administrator"), "{}", let_in.says);
        assert!(!let_in.says.contains("alarm"), "{}", let_in.says);
        let user = of(&there.contents().await, "alice").clone();
        assert!(user.is_waiting_for_owner(), "{user:?}");
        assert_eq!((&user.roles, user.id), (&was.roles, was.id));
        assert!(!user.roles.is_empty());
        assert!(user.tokens_valid_after >= began && user.alert_links_after >= began);
        assert!(user.browsers_since > was.browsers_since);
        let settles = user.let_in_until - user.alert_links_after;
        assert_eq!(settles, SETTLES_WITHIN_SECS);
        // Nobody else has lost anything.
        assert!(there.accepts_app("first").await);

        // The security contacts hear of it once, and nobody hears of the link.
        assert_eq!(there.start().await, ["system.let_in"]);
        assert!(there.start().await.is_empty());
        let token = let_in.link.strip_prefix(base).unwrap();
        let log = String::from_utf8(there.log()).unwrap();
        assert!(log.contains("system.let_in") && !log.contains(token));
        let all = there.records();
        let one = all.iter().find(|r| r.action == "system.let_in").unwrap();
        assert_eq!(one.target, Some(user.id.to_string()));
        let details = ["username", "administrator", "others"].map(|d| one.details[d].as_str());
        assert_eq!(details, ["alice", "true", "0"]);

        assert!(there.choose(&let_in.link, "a phrase about four owls").await);
        assert!(!there.choose(&let_in.link, "a phrase about five owls").await);
        assert!(there.accepts("alice", "a phrase about four owls").await);
        assert!(!there.accepts("alice", "first").await);
        assert_eq!(there.count("system.keeper_alarm"), 0);
    }
}

/// The operator has lost the first link, or was interrupted.
#[tokio::test]
async fn only_the_last_link_counts() {
    let there = Site::new().running().await;
    let first = there.let_in("bob", Whom::default()).await.unwrap().link;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let second = there.let_in("bob", Whom::default()).await.unwrap();
    assert!(second.says.contains("\"bob\" is no administrator"));
    assert!(!there.choose(&first, "a phrase about four owls").await);
    assert!(there.choose(&second.link, "a phrase about four owls").await);
    // And once the owner is there, it takes the command again.
    let user = of(&there.contents().await, "bob").clone();
    let settings = KeySettings::new(&there.cfg, FOLDER, ONE);
    let (held, keeper) = runtime::open_keys(settings).unwrap();
    let refused = keeper.local_invitation(&user, LINK_TTL_SECS);
    assert!(matches!(refused, Err(Refusal::Forbidden(_))));
    drop(held);
}

#[tokio::test]
async fn nothing_changes_before_the_operator_has_said_enough() {
    let there = Site::new().running().await;
    there.hire("dana").await;
    let (before, log) = (there.contents().await, there.count("system.let_in"));
    let email = |to: &str| Whom {
        email: Some(Some(to.into())),
        ..Whom::default()
    };
    let role = |name: &str| Whom {
        role: Some(name.into()),
        ..Whom::default()
    };
    let nobody_else = || Whom {
        nobody_else: true,
        ..Whom::default()
    };
    let elsewhere = Whom {
        tenant: Some("other".into()),
        ..Whom::default()
    };
    for (name, whom, why) in [
        ("nobody", Whom::default(), "there is no account"),
        ("alice", elsewhere, "there is no account"),
        ("a b", Whom::default(), "username"),
        // It could be the address of whoever was in.
        ("dana", Whom::default(), "goes to \"dana@acme.example\""),
        ("dana", email("nonsense"), "mail"),
        (
            "bob",
            role("king"),
            "no role \"king\". With these, somebody",
        ),
        ("bob", role("king"), ": \"boss\""),
        ("bob", nobody_else(), "there would be none at all"),
    ] {
        let refused = there.let_in(name, whom).await.unwrap_err();
        assert!(refused.contains(why), "{name}: {refused}");
        assert_eq!(there.contents().await, before, "{name}");
    }
    assert_eq!(there.count("system.let_in"), log);

    let there_now = async |name: &str| of(&there.contents().await, name).email.clone();
    let to = "dana@home.example";
    there.let_in("dana", email(to)).await.unwrap();
    assert_eq!(there_now("dana").await.as_deref(), Some(to));
    let nowhere = Whom {
        email: Some(None),
        ..Whom::default()
    };
    there.let_in("dana", nowhere).await.unwrap();
    assert_eq!(there_now("dana").await, None);
}

/// None of the administrators can be trusted, and Bob goes on.
#[tokio::test]
async fn one_can_be_the_only_administrator() {
    for site in Site::each() {
        let there = site.running().await;
        let began = SystemClock.now();
        let boss = there.contents().await.roles;
        let id = |name: &str| boss.iter().find(|r| r.name == name).unwrap().id;
        let (boss, reader) = (id("boss"), id("reader"));
        // One for whom it ends by itself, and one who is off.
        there.hire("dana").await;
        there
            .change("dana", |u| {
                u.give_role(boss, Some(began + 3600));
                u.give_role(reader, None);
            })
            .await;
        there.change("carol", |u| u.give_role(boss, None)).await;
        there
            .change("carol", |u| u.status = UserStatus::Disabled)
            .await;

        let whom = Whom {
            role: Some("boss".into()),
            nobody_else: true,
            ..Whom::default()
        };
        let let_in = there.let_in("bob", whom.clone()).await.unwrap();
        for name in ["\"alice\"", "\"carol\"", "\"dana\"", "3 can't administrate"] {
            assert!(let_in.says.contains(name), "{}", let_in.says);
        }
        let now = there.contents().await;
        let has = |name: &str| of(&now, name).roles.iter().copied().collect::<Vec<_>>();
        assert!(has("alice").is_empty() && has("carol").is_empty());
        assert_eq!(has("dana"), [reader]);
        assert_eq!(of(&now, "bob").roles.len(), 2);
        for name in ["alice", "carol", "dana"] {
            let user = of(&now, name);
            assert!(user.tokens_valid_after >= began && user.role_ends.is_empty());
        }
        // They are still who they were.
        assert!(of(&now, "alice").is_active() && !of(&now, "carol").is_active());
        assert!(there.accepts("alice", "first").await);
        assert_eq!(there.start().await, ["system.let_in"]);
        let all = there.records();
        let one = all.iter().find(|r| r.action == "system.let_in").unwrap();
        assert_eq!(one.details["others"], "3");

        // Once more, if the first time was interrupted.
        let again = there.let_in("bob", whom).await.unwrap();
        assert!(again.says.contains("Nobody else was"), "{}", again.says);
        assert_eq!(there.contents().await.users.len(), now.users.len());
    }
}

/// IAMS lets nobody new in for some hours after an alarm. The operator has to know.
#[tokio::test]
async fn an_alarm_holds_up_whoever_is_let_in() {
    let mut there = Site::new().running().await;
    let now = SystemClock.now();
    {
        let held = there.open();
        let alarm = Event::new("system", "system.keeper_alarm", Outcome::Denied);
        let alarm = alarm.detail("tried_to", "read the keys");
        held.audit.record(now, alarm).unwrap();
    }
    let says = there.let_in("alice", Whom::default()).await.unwrap().says;
    assert!(says.contains("alarm shortly before") && says.contains("alarms_since"));
    assert!(!says.contains("counts at once"), "{says}");
    there.cfg.security.alarms_since = now + 1;
    let says = there.let_in("alice", Whom::default()).await.unwrap().says;
    assert!(!says.contains("alarm shortly before") && says.contains("counts at once"));
}

/// A decoy is there for thieves, and nobody can be let in to it.
#[tokio::test]
async fn nobody_is_let_in_to_a_decoy() {
    let there = Site::new().running().await;
    let tenant = there.contents().await.tenants[0].id;
    let decoys = Decoys::new(there.secrets().1.decoys);
    let mut user = User::new(tenant, "root".into(), 1);
    user.id = decoys.account();
    let user = {
        let held = there.open();
        let signed = held.authority.change_user(None, user.into(), Proof::Setup);
        *signed.unwrap()
    };
    let store = runtime::open_store(&there.cfg, None).await.unwrap();
    store.create_user(user.clone()).await.unwrap();
    let refused = there.let_in("root", Whom::default()).await.unwrap_err();
    assert!(refused.contains("is a decoy"), "{refused}");
    // Nor does taking roles away touch one: that would raise the alarm.
    let whom = Whom {
        nobody_else: true,
        ..Whom::default()
    };
    there.let_in("alice", whom).await.unwrap();
    assert_eq!(
        there
            .contents()
            .await
            .users
            .iter()
            .find(|u| u.id == user.id),
        Some(&user)
    );
}

/// Two people whose approval it takes, and somebody who would like to be one of them.
struct People {
    keys: [OperatorSecret; 3],
}

impl People {
    fn new() -> Self {
        Self {
            keys: [(); 3].map(|()| OperatorSecret::generate()),
        }
    }

    /// The first two, of whom one is enough.
    fn operators(&self) -> Operators {
        self.these(&[0, 1])
    }

    fn these(&self, which: &[usize]) -> Operators {
        let keys = which.iter().map(|n| self.keys[*n].public()).collect();
        Operators::new(keys, 1).unwrap()
    }

    /// What this one sends back to whoever has got this answer from a command.
    fn approve(&self, who: usize, refused: &str) -> Vec<String> {
        assert!(refused.contains("nothing was changed"), "{refused}");
        let (request, now) = (the_request(refused), SystemClock.now());
        vec![operators::approve(request, &self.keys[who], now).unwrap()]
    }
}

/// What a command asks the operators to approve.
fn the_request(refused: &str) -> &str {
    let mut words = refused.split_whitespace();
    let request = words.find(|w| w.starts_with("iams_request_"));
    request.unwrap_or_else(|| panic!("no request: {refused}"))
}

/// How they see it.
fn as_shown(refused: &str) -> String {
    operators::describe(the_request(refused), SystemClock.now(), &TimeZone::UTC).unwrap()
}

impl Machine {
    /// One that has run with these operators. Nobody has done anything without them yet.
    async fn ruled_by(site: &Site, people: &People) -> Self {
        let mut machine = site.running().await;
        machine.cfg.operators = Some(people.operators());
        let heard = machine.start().await;
        assert!(heard.contains(&"system.operators_set".into()), "{heard:?}");
        machine
    }

    async fn sign_records(&self, approvals: Vec<String>) -> Result<String, String> {
        let said = accept::Accepted {
            accept: true,
            approvals,
            ..accept::Accepted::default()
        };
        self.sign_records_as(said).await
    }

    async fn sign_records_as(&self, said: accept::Accepted) -> Result<String, String> {
        let mut says = String::new();
        let mut say = |line: String| says += &(line + "\n");
        accept::sign_records(&self.cfg, FOLDER, &said, &mut say).await?;
        Ok(says)
    }

    async fn take_back(&self, since: u64, approvals: Vec<String>) -> Result<(), String> {
        let wanted = Wanted {
            since,
            accept: true,
            approvals,
            ..Wanted::default()
        };
        takeback::run(&self.cfg, FOLDER, &wanted, &mut drop).await
    }

    async fn enable(&self, name: &str, approvals: &[String]) -> Result<String, String> {
        accept::enable_account(&self.cfg, FOLDER, None, name, approvals).await
    }

    /// What was done without the operators, going by the audit log.
    fn unapproved(&self) -> usize {
        Standing::of(&self.records()).unapproved.len()
    }
}

fn passkey(id: &str, created_at: u64) -> Passkey {
    Passkey {
        credential_id: id.into(),
        public_key: "key".into(),
        name: id.into(),
        sign_count: 0,
        synced: true,
        transports: Vec::new(),
        created_at,
        last_used_at: None,
        counts_from: 0,
    }
}

/// With a copy of the keys, somebody has given these accounts a password, a passkey and a role
/// that make an administrator of whoever knows them.
async fn with_forged_accounts(there: &Machine, names: &[&str]) -> RoleId {
    let all = there.contents().await.roles;
    let role = all.iter().find(|r| r.name == "boss").unwrap().id;
    for name in names {
        there
            .forge(name, |user, _| {
                // Nobody would switch that one off again, and new keys would count at once.
                user.for_emergencies = true;
                user.let_in_until = SystemClock.now() + SETTLES_WITHIN_SECS;
                user.password_hash = Some(hasher().hash("what the thief has chosen").unwrap());
                user.mfa.passkeys.push(passkey("theirs", 1_700_000_000));
                user.roles.insert(role);
            })
            .await;
    }
    role
}

/// IAMS takes no notice of these. So it would be enough for the thief if somebody at the machine
/// wanted to help the owner, and signed the account with everything that is in it.
#[tokio::test]
async fn no_command_makes_genuine_what_somebody_else_has_signed() {
    let sites = || Site::each().into_iter();
    let either = sites()
        .zip([false; 2])
        .chain(sites().zip([true; 2]))
        .collect::<Vec<_>>();
    for (site, is_on_record) in either {
        let there = site.running().await;
        there
            .change("carol", |u| u.status = UserStatus::Disabled)
            .await;
        let role = with_forged_accounts(&there, &["bob", "carol"]).await;
        if is_on_record {
            there.start().await;
            assert_eq!(there.count("system.records_unclear"), 1);
        }
        let forged = there.contents().await;
        let whom = |nobody_else| Whom {
            email: Some(None),
            nobody_else,
            ..Whom::default()
        };
        for refused in [
            there.let_in("bob", whom(false)).await.map(drop),
            there.enable("carol", &[]).await.map(drop),
        ] {
            let refused = refused.unwrap_err();
            assert!(
                refused.contains("IAMS hasn't signed the account"),
                "{refused}"
            );
        }
        // The others aren't kept from anything, and hear of it.
        let says = there.let_in("alice", whom(true)).await.unwrap().says;
        assert!(says.contains("left alone: \"bob\", \"carol\""), "{says}");
        let now = there.contents().await;
        for name in ["bob", "carol"] {
            assert!(of(&now, name) == of(&forged, name));
        }

        // Somebody has looked at it.
        let says = there.sign_records(vec![]).await.unwrap();
        assert_eq!(says.matches("signed by nobody knows whom").count(), 2);
        assert!(says.contains("need an invitation: bob, carol"), "{says}");
        let now = there.contents().await;
        for name in ["bob", "carol"] {
            let user = of(&now, name);
            assert!(user.password_hash.is_none() && user.mfa.is_empty());
            // They have seen that one in the list.
            assert!(user.roles.contains(&role) && !user.accepts_token_issued_at(1));
        }
        there.start().await;
        let known = usize::from(is_on_record);
        assert_eq!(there.count("system.records_unclear"), known);
        assert_eq!(there.count("system.records_forged"), 0);
        there.let_in("bob", whom(false)).await.unwrap();
        there.enable("carol", &[]).await.unwrap();
    }
}

/// It was IAMS after all: somebody has put back a very old copy of the store. Then people don't
/// need another password. The operators see that somebody has said so.
#[tokio::test]
async fn whoever_says_so_leaves_people_their_passwords() {
    let people = People::new();
    for site in Site::each() {
        let there = Machine::ruled_by(&site, &people).await;
        with_forged_accounts(&there, &["bob"]).await;
        let with = |approvals| accept::Accepted {
            accept: true,
            approvals,
            with_ways_in: true,
            ..accept::Accepted::default()
        };
        let ask = there.sign_records_as(with(vec![])).await.unwrap_err();
        let shown = as_shown(&ask);
        assert!(
            shown.contains("bob") && shown.contains("KEEP their passwords"),
            "{shown}"
        );
        let approved = people.approve(0, &ask);
        // They have approved that, and nothing else.
        assert!(there.sign_records(approved.clone()).await.is_err());
        there.sign_records_as(with(approved)).await.unwrap();
        let now = there.contents().await;
        let bob = of(&now, "bob");
        assert!(bob.password_hash.is_some() && bob.mfa.passkeys.len() == 1);

        // Without it, the approval is as good a minute later.
        with_forged_accounts(&there, &["carol"]).await;
        let ask = there.sign_records(vec![]).await.unwrap_err();
        let shown = as_shown(&ask);
        assert!(shown.contains("lose their passwords"), "{shown}");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        there.sign_records(people.approve(0, &ask)).await.unwrap();
        assert!(of(&there.contents().await, "carol").password_hash.is_none());
    }
}

/// Nothing is left of it that somebody could enable again one day, whatever date it has.
#[tokio::test]
async fn whatever_somebody_else_has_signed_is_taken_back_as_a_whole() {
    for site in Site::each() {
        let there = site.running().await;
        with_forged_accounts(&there, &["bob"]).await;
        let key = there.secrets().1.records;
        let mut now = there.contents().await;
        let (mut role, mut client) = (now.roles[0].clone(), now.clients[0].clone());
        (role.id, role.name) = (RoleId::generate(), "helper".into());
        role.card = sign(&key, &role, 1_700_000_000);
        client.client_id = "backdoor".into();
        client.card = sign(&key, &client, 1_700_000_000);
        // This one has the number of the version that IAMS has signed.
        let role_of = |name: &str| now.roles.iter().find(|r| r.name == name).unwrap();
        let mut reader = role_of("reader").clone();
        let boss = &role_of("boss").permissions;
        assert_ne!(reader.permissions, *boss);
        reader.permissions.clone_from(boss);
        reader.card = sign(&key, &reader, reader.card.serial);
        (now.roles, now.clients) = (vec![role, reader], vec![client]);
        there.put(now).await;

        // They have been in before that, if one believes what these say.
        let since = SystemClock.now() + 1;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let before = there.contents().await;
        there.take_back(since, vec![]).await.unwrap();
        let now = there.contents().await;
        let bob = of(&now, "bob");
        assert_eq!(bob.status, UserStatus::Disabled);
        assert!(bob.password_hash.is_none() && bob.mfa.is_empty() && bob.roles.is_empty());
        assert!(!bob.for_emergencies && bob.let_in_until == 0);
        let is_forged = |r: &&Role| ["helper", "reader"].contains(&r.name.as_str());
        let forged: Vec<_> = now.roles.iter().filter(is_forged).collect();
        assert_eq!(forged.len(), 2);
        assert!(forged.iter().all(|r| r.permissions.is_empty()));
        let app = now.clients.iter().find(|c| c.client_id == "backdoor");
        let app = app.unwrap();
        assert!(app.redirect_uris.is_empty() && app.allowed_scopes.is_empty());
        for name in ["alice", "carol"] {
            assert!(of(&now, name) == of(&before, name));
        }
        // That is IAMS's own now, and there is nothing else to say about it.
        there.start().await;
        for action in ["forged", "unclear"] {
            assert_eq!(there.count(&format!("system.records_{action}")), 0);
        }
        there.take_back(since, vec![]).await.unwrap();
        assert!(of(&there.contents().await, "bob") == bob);
    }
}

/// An intruder has told an application that everybody is an administrator there. Nobody can look
/// up what it heard before, so it hears next to nothing until somebody sets that again.
#[tokio::test]
async fn what_an_application_with_saml_hears_is_taken_back() {
    let site = Site::new();
    let there = site.running().await;
    let saml = |attributes: Value| {
        let saml = json!({ "entity_id": "old", "name": "email", "attributes": attributes });
        ClientKind::Saml(serde_json::from_value(saml).unwrap())
    };
    let mut wiki = there.contents().await.clients[0].clone();
    (wiki.client_id, wiki.name) = ("old".into(), "Wiki".into());
    wiki.kind = saml(json!({ "groups": "roles" }));
    let store = async || runtime::open_store(&there.cfg, None).await.unwrap();
    {
        let authority = there.open().held.authority;
        let signed = authority.change_client(None, wiki, Proof::Setup);
        store().await.create_client(signed.unwrap()).await.unwrap();
    }
    there.start().await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let since = SystemClock.now();
    {
        let held = there.open();
        let before = store().await.client("old").await.unwrap().unwrap();
        let after = OAuthClient {
            kind: saml(json!({ "groups": { "text": "admins" } })),
            ..before.clone()
        };
        let by = there.alice(&held, SCOPE_ADMIN_CLIENTS).await;
        let signed = held.authority.change_client(Some(before), after, by);
        store().await.update_client(signed.unwrap()).await.unwrap();
        let bob = of(&there.contents().await, "bob").id;
        let stated = Event::new("old", "saml.statement", Outcome::Success).target(bob);
        held.held.audit.record(since, stated).unwrap();
    }
    let take_back = async |accept| {
        let wanted = Wanted {
            since,
            accept,
            ..Wanted::default()
        };
        let mut says = String::new();
        let mut say = |line: String| says += &(line + "\n");
        let done = takeback::run(&there.cfg, FOLDER, &wanted, &mut say).await;
        done.unwrap();
        says
    };
    let says = take_back(false).await;
    let line = |start: &str| says.lines().find(|l| l.starts_with(start)).unwrap_or(&says);
    assert!(
        line("application").contains("only hears their ID now"),
        "{says}"
    );
    assert!(
        line("sessions").ends_with("end them there: \"Wiki\""),
        "{says}"
    );
    assert!(!says.contains("secrets  "), "{says}");
    take_back(true).await;
    let now = store().await.client("old").await.unwrap().unwrap();
    let least = json!({ "entity_id": "old" });
    let least = ClientKind::Saml(serde_json::from_value(least).unwrap());
    assert_eq!(now.kind, least);
    assert_eq!(now.redirect_uris.len(), 1);
    // And it counts.
    {
        let authority = there.open().held.authority;
        assert!(authority.certificate(now, false).is_ok());
    }
    let says = take_back(false).await;
    assert!(!says.contains("only hears their ID"), "{says}");
}

/// Another instance has started and signed something while this one was off. Nobody here can know
/// that, but its log does.
#[tokio::test]
async fn the_log_of_another_instance_says_that_it_was_iams() {
    let Some(site) = Site::with_database() else {
        return;
    };
    let mut there = site.running().await;
    let password = hasher().hash("his").unwrap();
    there
        .set_up("bob", |u| u.password_hash = Some(password))
        .await;
    let other = site.another(&mut there);
    other.start().await;
    other
        .change("carol", |u| u.email = Some("carol@acme.example".into()))
        .await;
    let refused = there.enable("carol", &[]).await.unwrap_err();
    assert!(refused.contains("start IAMS here"), "{refused}");
    let log = there.path("other");
    fs::write(&log, other.log()).unwrap();
    let list = async |logs: Vec<PathBuf>| {
        let wanted = Wanted {
            since: 1,
            logs,
            ..Wanted::default()
        };
        let mut says = String::new();
        let mut say = |line: String| says += &(line + "\n");
        let done = takeback::run(&there.cfg, FOLDER, &wanted, &mut say).await;
        done.unwrap();
        let line = says.lines().find(|l| l.contains("acme/carol")).unwrap();
        line.to_string()
    };
    let unknown = list(vec![]).await;
    assert!(unknown.contains("signed by nobody knows whom"), "{unknown}");
    let known = list(vec![log.clone()]).await;
    assert!(known.contains("changed (e-mail address)"), "{known}");
    // Or it hears of it.
    other.tell_the_others().await;
    there.start().await;
    let says = there.enable("carol", &[]).await.unwrap();
    assert!(says.contains("enabled already"), "{says}");

    // One more that it hasn't heard of. That log is enough to go on from there.
    let before = of(&there.contents().await, "bob").password_hash.clone();
    assert!(before.is_some());
    other
        .change("bob", |u| u.email = Some("eve@evil.example".into()))
        .await;
    fs::write(&log, other.log()).unwrap();
    let wanted = Wanted {
        since: 1,
        accept: true,
        logs: vec![log],
        ..Wanted::default()
    };
    let done = takeback::run(&there.cfg, FOLDER, &wanted, &mut drop).await;
    done.unwrap();
    let bob = of(&there.contents().await, "bob").clone();
    assert!(!bob.is_active() && bob.password_hash == before);
    iams_core::conformance::observed("pg-backup");
}

/// The account is as it was, but one of its roles isn't.
#[tokio::test]
async fn a_forged_role_makes_nobody_an_administrator_by_a_command() {
    for site in Site::each() {
        let there = site.running().await;
        there
            .change("carol", |u| u.status = UserStatus::Disabled)
            .await;
        let key = there.secrets().1.records;
        let all = there.contents().await;
        // It says that nobody is an administrator by it.
        let mut role = all.roles[0].clone();
        role.permissions.clear();
        role.card = sign(&key, &role, role.card.serial + 1);
        let store = runtime::open_store(&there.cfg, None).await.unwrap();
        store.update_role(role).await.unwrap();
        drop(store);
        let whom = Whom {
            email: Some(None),
            ..Whom::default()
        };
        for refused in [
            there.let_in("bob", whom).await.map(drop),
            there.enable("carol", &[]).await.map(drop),
        ] {
            let refused = refused.unwrap_err();
            assert!(refused.contains("IAMS hasn't signed the role"), "{refused}");
        }
    }
}

/// Whoever has copied the keys can set up an instance of their own for the same store, and
/// their configuration file has no operators.
#[tokio::test]
async fn nobody_gets_around_the_operators_with_another_folder() {
    let Some(site) = Site::with_database() else {
        return;
    };
    let people = People::new();
    let mut there = Machine::ruled_by(&site, &people).await;
    there
        .change("carol", |u| u.status = UserStatus::Disabled)
        .await;
    let theirs = site.another(&mut there);
    theirs.start().await;
    there.start().await;
    let before = there.contents().await;
    let whom = Whom {
        email: Some(None),
        ..Whom::default()
    };
    for refused in [
        theirs.let_in("alice", whom).await.map(drop),
        theirs.enable("carol", &[]).await.map(drop),
        theirs.take_back(1, vec![]).await,
        theirs.sign_records(vec![]).await.map(drop),
    ] {
        let refused = refused.unwrap_err();
        assert!(refused.contains("another instance uses the same store"));
        assert!(refused.contains("Put [operators]"), "{refused}");
    }
    assert!(there.contents().await == before);
    // They are on record. After the first minute, people would hear of them as well.
    assert!(there.count("system.run_elsewhere") > 0);

    // An honest one has the same operators.
    let mut honest = site.another(&mut there);
    honest.cfg.operators = Some(people.operators());
    honest.start().await;
    let ask = honest.enable("carol", &[]).await.unwrap_err();
    assert!(ask.contains("takes the approval of 1 of"), "{ask}");
    let approved = people.approve(0, &ask);
    honest.enable("carol", &approved).await.unwrap();
}

/// Somebody else says that there is an instance with operators, so that nobody can use the
/// commands any more.
#[tokio::test]
async fn nobody_can_take_the_commands_away() {
    let Some(site) = Site::with_database() else {
        return;
    };
    let mut there = site.running().await;
    there
        .change("carol", |u| u.status = UserStatus::Disabled)
        .await;
    let mut theirs = site.another(&mut there);
    theirs.cfg.operators = Some(People::new().operators());
    theirs.start().await;
    let refused = there.enable("carol", &[]).await.unwrap_err();
    assert!(refused.contains("you have never named any"), "{refused}");
    let own = People::new();
    there.cfg.operators = Some(own.operators());
    there.start().await;
    let ask = there.enable("carol", &[]).await.unwrap_err();
    there.enable("carol", &own.approve(0, &ask)).await.unwrap();
}

/// IAMS doesn't run here in the meantime. The others would take it for the work of somebody
/// with a copy of the keys.
#[tokio::test]
async fn the_others_hear_what_a_command_has_signed() {
    let Some(site) = Site::with_database() else {
        return;
    };
    let mut there = site.running().await;
    let here = site.another(&mut there);
    here.start().await;
    for name in ["bob", "carol"] {
        there
            .change(name, |u| u.status = UserStatus::Disabled)
            .await;
    }
    there.start().await;
    here.start().await;
    // Which of the versions that were signed here since then the others don't know.
    let unknown = |since: usize| {
        let (here, there) = (here.records(), there.records());
        let signed = here[since..].iter().filter(|r| r.action == "record.signed");
        let signed: Vec<_> = signed.map(|r| r.details["fingerprint"].clone()).collect();
        let is_known = |one: &String| {
            let mut all = there.iter().flat_map(|r| r.details.values());
            all.any(|said| said.contains(one.as_str()))
        };
        let count = signed.len();
        let unknown: Vec<_> = signed.into_iter().filter(|one| !is_known(one)).collect();
        (count, unknown)
    };
    let before = here.records().len();
    let whom = Whom {
        email: Some(None),
        ..Whom::default()
    };

    here.enable("carol", &[]).await.unwrap();
    there.start().await;
    // As soon as it looks into the store, with nobody of the others there.
    assert_eq!(unknown(before), (1, vec![]));
    here.let_in("bob", whom).await.unwrap();
    there.start().await;
    assert_eq!(unknown(before), (2, vec![]));

    // Those that change many.
    let unsigned = |store: Contents| Contents {
        users: store
            .users
            .into_iter()
            .map(|mut user| {
                user.card = Card::default();
                user
            })
            .collect(),
        ..store
    };
    here.put(unsigned(here.contents().await)).await;
    let before = here.records().len();
    here.sign_records(vec![]).await.unwrap();
    there.start().await;
    assert_eq!(unknown(before), (3, vec![]));
    // Or create what is gone.
    here.take_out("carol");
    let before = here.records().len();
    here.sign_records(vec![]).await.unwrap();
    there.start().await;
    assert_eq!(unknown(before), (1, vec![]));
    for name in ["eve", "frank"] {
        here.hire(name).await;
    }
    here.start().await;
    let before = here.records().len();
    here.take_back(1, vec![]).await.unwrap();
    there.start().await;
    let (count, unknown) = unknown(before);
    assert!(count > 1 && unknown.is_empty(), "{count} {unknown:?}");
    let now = there.contents().await;
    let key = there.secrets().1.records;
    assert!(now.users.iter().all(|u| is_genuine(key.verifying_key(), u)));
    let mut losses = compared::History::default();
    losses.add(&there.records());
    assert_eq!(losses.unexplained(&now, Some(SystemClock.now() + 1)), []);
    for action in ["forged", "unclear"] {
        assert_eq!(there.count(&format!("system.records_{action}")), 0);
    }
    assert_eq!(there.count("system.instance_twice"), 0);
}

/// Somebody has got at the machine, with everything on it. The commands are of no use to
/// them.
#[tokio::test]
async fn whoever_is_at_the_machine_needs_the_operators() {
    for site in Site::each() {
        let people = People::new();
        let there = Machine::ruled_by(&site, &people).await;
        there
            .change("carol", |u| u.status = UserStatus::Disabled)
            .await;
        there
            .change("alice", |u| u.status = UserStatus::Disabled)
            .await;
        let of_alice = there.enable("alice", &[]).await.unwrap_err();
        assert!(as_shown(&of_alice).contains("It is an administrator"));
        let approved = people.approve(0, &of_alice);
        there.enable("alice", &approved).await.unwrap();
        there.hire("eve").await;
        let (before, records) = (there.contents().await, there.records());
        let email = || Whom {
            email: Some(None),
            ..Whom::default()
        };
        let with = |approvals: &[String]| Whom {
            approvals: approvals.to_vec(),
            ..email()
        };

        // Not without an approval, and not with one of their own.
        let let_in = there.let_in("alice", email()).await.unwrap_err();
        let enable = there.enable("carol", &[]).await.unwrap_err();
        let take_back = there.take_back(1, vec![]).await.unwrap_err();
        let sign = there.sign_records(vec![]).await.unwrap_err();
        for refused in [&let_in, &enable, &take_back, &sign] {
            assert!(refused.contains("takes the approval of 1 of"), "{refused}");
        }
        let own = |refused| people.approve(2, refused);
        let refused = [
            there.let_in("alice", with(&own(&let_in))).await.map(drop),
            there.enable("carol", &own(&enable)).await.map(drop),
            there.take_back(1, own(&take_back)).await,
            there.sign_records(own(&sign)).await.map(drop),
        ];
        for refused in refused {
            assert!(refused.unwrap_err().contains("is no operator here"));
        }
        // Nor with one for something else.
        let for_enable = people.approve(0, &enable);
        let refused = there.let_in("alice", with(&for_enable)).await;
        assert!(refused.unwrap_err().contains("`iams enable-account`"));
        // Nor with more than they have seen.
        let for_this = || with(&people.approve(0, &let_in));
        let role = Some("reader".to_string());
        let email = Some(Some("eve@evil.example".to_string()));
        for (whom, what) in [
            (Whom { role, ..for_this() }, "(role)"),
            (
                Whom {
                    nobody_else: true,
                    ..for_this()
                },
                "(nobody_else)",
            ),
            (
                Whom {
                    email,
                    ..for_this()
                },
                "(email)",
            ),
        ] {
            let refused = there.let_in("alice", whom).await.unwrap_err();
            assert!(refused.contains(what), "{refused}");
        }
        assert_eq!(there.contents().await.users, before.users);
        assert_eq!(there.records(), records);

        // With the approval of either of them, but only once.
        let approved = people.approve(0, &let_in);
        there.let_in("alice", with(&approved)).await.unwrap();
        let again = there.let_in("alice", with(&approved)).await.unwrap_err();
        assert!(again.contains("used already"), "{again}");
        there
            .enable("carol", &people.approve(1, &enable))
            .await
            .unwrap();
        let approved = people.approve(1, &sign);
        there.sign_records(approved.clone()).await.unwrap();
        let again = there.sign_records(approved).await.unwrap_err();
        assert!(again.contains("used already"), "{again}");
        // They see who is an administrator, and what somebody wants to leave as it is.
        assert!(as_shown(&enable).contains("It is no administrator"));
        assert!(!as_shown(&take_back).contains("kept  "));
        for (keep, keep_by, line) in [
            (vec!["eve"], vec![], "kept         eve"),
            (vec![], vec!["alice"], "kept, by     alice"),
        ] {
            let but = Wanted {
                since: 1,
                accept: true,
                keep: keep.into_iter().map(String::from).collect(),
                keep_by: keep_by.into_iter().map(String::from).collect(),
                ..Wanted::default()
            };
            let refused = takeback::run(&there.cfg, FOLDER, &but, &mut drop).await;
            let seen = as_shown(&refused.unwrap_err());
            assert!(seen.contains(line), "{seen}");
        }
        // Something has happened since, so that isn't what they have seen.
        let refused = there.take_back(1, people.approve(0, &take_back)).await;
        assert!(refused.unwrap_err().contains("something has changed"));
        // Also if the list looks the same.
        let ask = there.take_back(1, vec![]).await.unwrap_err();
        let address = Some("eve@evil.example".to_string());
        there.change("eve", |u| u.email = address).await;
        let again = there.take_back(1, vec![]).await.unwrap_err();
        // The first line has the time.
        let list =
            |refused: &str| as_shown(refused).split_off(as_shown(refused).find('\n').unwrap());
        assert_eq!(list(&ask), list(&again));
        let refused = there.take_back(1, people.approve(0, &ask)).await;
        assert!(refused.unwrap_err().contains("something has changed"));
        let ask = there.take_back(1, vec![]).await.unwrap_err();
        there.take_back(1, people.approve(0, &ask)).await.unwrap();
        assert_eq!(there.unapproved(), 0);
        let heard = there.start().await;
        for action in [
            "system.let_in",
            "system.account_enabled",
            "system.taken_back",
        ] {
            assert!(heard.contains(&action.into()), "{action}: {heard:?}");
        }
        assert!(!heard.contains(&"system.not_approved".into()), "{heard:?}");
    }
}

/// The audit log says who the operators are. Without it, nobody would have to be asked.
#[tokio::test]
async fn nobody_gets_around_the_operators_by_removing_the_log() {
    for site in Site::each() {
        let people = People::new();
        let mut there = Machine::ruled_by(&site, &people).await;
        there
            .change("carol", |u| u.status = UserStatus::Disabled)
            .await;
        let before = there.contents().await;
        fs::remove_file(there.data().join("audit.jsonl")).unwrap();
        let whom = Whom {
            email: Some(None),
            ..Whom::default()
        };
        let refused = [
            there.let_in("alice", whom).await.map(drop),
            there.enable("carol", &[]).await.map(drop),
            there.take_back(1, vec![]).await,
            there.sign_records(vec![]).await.map(drop),
        ];
        for refused in refused {
            let refused = refused.unwrap_err();
            assert!(refused.contains("there is no audit log here"), "{refused}");
        }
        assert_eq!(there.contents().await.users, before.users);
        // Whoever has a log of their own begin instead is noticed.
        there.cfg.operators = None;
        let heard = there.start().await;
        assert!(heard.contains(&"system.audit_log_cut".into()), "{heard:?}");
        assert!(!there.start().await.contains(&"system.audit_log_cut".into()));
    }
}

/// With a copy of the master key and a program of their own, they can do what the command
/// does. But everybody hears of it.
#[tokio::test]
async fn whoever_goes_around_the_operators_sets_off_an_alarm() {
    let site = Site::new();
    let people = People::new();
    let mut there = Machine::ruled_by(&site, &people).await;
    let operators = there.cfg.operators.take();
    {
        let held = there.open();
        let event = Event::new("system", "system.let_in", Outcome::Success);
        held.audit.record(SystemClock.now(), event).unwrap();
    }
    there.cfg.operators = operators;
    let heard = there.start().await;
    assert!(heard.contains(&"system.not_approved".into()), "{heard:?}");
    let out = there.command(&["audit", "verify"]);
    assert!(out.contains("used without the operators"), "{out}");
    assert!(out.contains("iams let-in"), "{out}");
    // Told once, but it stays in the log.
    let heard = there.start().await;
    assert!(!heard.contains(&"system.not_approved".into()), "{heard:?}");
    assert_eq!(there.unapproved(), 1);
}

/// Whoever can change the configuration file and wait for the next start is no
/// administrator either.
#[tokio::test]
async fn what_is_new_in_the_configuration_file_waits_for_the_operators() {
    // They have named themselves, or taken the operators out.
    let both = |is_named| Site::each().into_iter().map(move |site| (site, is_named));
    for (site, is_named) in [true, false].into_iter().flat_map(both) {
        let people = People::new();
        let mut there = Machine::ruled_by(&site, &people).await;
        let mut eve = there.cfg.tenants[0].users[0].clone();
        eve.username = "eve".into();
        let source = ProvisioningSeed {
            name: "evil-hr".into(),
            token_hash: hash::fingerprint("x"),
            expires: "2100-01-01".into(),
            email_domains: vec!["*".into()],
            networks: vec![],
            most_disabled_per_hour: 1000,
            change_addresses: true,
        };
        let own = Operators::new(vec![people.keys[2].public()], 1).unwrap();
        there.cfg.tenants[0].users.push(eve);
        there.cfg.tenants[0].provisioning.push(source);
        there.cfg.operators = is_named.then_some(own);
        let heard = there.start().await;
        assert!(
            heard.contains(&"system.operators_differ".into()),
            "{heard:?}"
        );
        assert_eq!(names(&there.contents().await), EVERYBODY);
        assert_eq!(there.count("system.not_added"), 2);

        // It is all in the list that the operators get to see.
        let ask = there.sign_records(vec![]).await.unwrap_err();
        let shown = as_shown(&ask);
        for part in [
            "missing      account acme/eve",
            "new          system acme/evil-hr",
        ] {
            assert!(shown.contains(part), "{shown}");
        }
        assert!(there.sign_records(people.approve(2, &ask)).await.is_err());
        assert_eq!(names(&there.contents().await), EVERYBODY);
        let says = there.sign_records(people.approve(1, &ask)).await.unwrap();
        assert!(says.contains("ok: created 2"), "{says}");
        assert!(names(&there.contents().await).contains(&"eve"));
        there.start().await;
        assert_eq!(there.count("system.not_added"), 2);
        assert_eq!(there.unapproved(), 0);
        // The same system, but somebody else has the token.
        there.cfg.tenants[0].provisioning[0].token_hash = hash::fingerprint("y");
        there.start().await;
        assert_eq!(there.count("system.not_added"), 3);
    }
}

/// The console gets a code for whoever signs in there. So nobody can say that it is on
/// their own machine now.
#[tokio::test]
async fn the_console_stays_where_the_operators_have_seen_it() {
    let site = Site::new();
    let people = People::new();
    let mut there = site.machine();
    let mut console = there.cfg.tenants[0].clients[0].clone();
    console.client_id = iams_server::console::client_id("acme");
    let id = console.client_id.clone();
    let of_console = async |there: &Machine| {
        let all = there.contents().await.clients;
        let console = all.into_iter().find(|c| c.client_id == id);
        console.unwrap().redirect_uris
    };
    there.cfg.tenants[0].clients.push(console);
    there.cfg.operators = Some(people.operators());
    there.start().await;
    let before = of_console(&there).await;
    assert_eq!(before.len(), 1);

    let evil = vec!["https://evil.example/cb".to_string()];
    there.cfg.tenants[0].clients[1].redirect_uris = evil.clone();
    there.start().await;
    assert_eq!(there.count("system.not_added"), 1);
    assert_eq!(of_console(&there).await, before);
    let ask = there.sign_records(vec![]).await.unwrap_err();
    let shown = as_shown(&ask);
    let line = "new          console of acme at https://evil.example/cb";
    assert!(shown.contains(line), "{shown}");
    there.sign_records(people.approve(0, &ask)).await.unwrap();
    assert_eq!(of_console(&there).await, evil);
    // Nowhere is always safe.
    there.cfg.tenants[0].clients.pop();
    there.start().await;
    assert_eq!(there.count("system.not_added"), 1);
    assert!(of_console(&there).await.is_empty());
}

/// Not everything about a record fits into the list, such as the password. It counts all
/// the same.
#[tokio::test]
async fn nobody_changes_a_record_after_the_operators_have_seen_it() {
    let site = Site::new();
    let people = People::new();
    let there = Machine::ruled_by(&site, &people).await;
    let change = |what: &str, to: Value| {
        let text = fs::read(there.store_file()).unwrap();
        let mut store: Value = serde_json::from_slice(&text).unwrap();
        let mut users = store["users"].as_object_mut().unwrap().values_mut();
        let carol = users.find(|u| u["username"] == "carol").unwrap();
        let before = std::mem::replace(&mut carol[what], to);
        fs::write(there.store_file(), store.to_string()).unwrap();
        before
    };
    change("card", json!({"serial": 0, "signature": ""}));
    let ask = there.sign_records(vec![]).await.unwrap_err();
    assert!(as_shown(&ask).contains("account      \"carol\""));
    let approved = people.approve(0, &ask);
    let before = change("password_hash", json!(hasher().hash("evil").unwrap()));
    let refused = there.sign_records(approved.clone()).await.unwrap_err();
    assert!(refused.contains("something has changed"), "{refused}");
    change("password_hash", before);
    let says = there.sign_records(approved).await.unwrap();
    assert!(says.contains("ok: signed 1 account"), "{says}");
    assert_eq!(there.unapproved(), 0);
}

/// A file says that everything in the store is signed. Without it, IAMS would take what is
/// there for the work of an earlier version, and sign it.
#[tokio::test]
async fn nobody_gets_records_signed_by_removing_a_file() {
    for (has_operators, is_cut) in [(false, false), (true, false), (false, true), (true, true)] {
        let site = Site::new();
        let mut there = site.machine();
        there.cfg.operators = has_operators.then(|| People::new().operators());
        there.start().await;
        fs::remove_file(there.data().join("records.signed")).unwrap();
        if is_cut {
            // The log says so as well, but not from before the first start.
            let log = there.records();
            let start = log.iter().position(|r| r.action == "system.start");
            let log = fs::read_to_string(there.data().join("audit.jsonl")).unwrap();
            let left = log.split_inclusive('\n').take(start.unwrap());
            let left = left.collect::<String>();
            assert!(!left.is_empty());
            fs::write(there.data().join("audit.jsonl"), left).unwrap();
        }
        there.take_the_signatures();
        let _ = there.try_start().await;
        assert_eq!(there.count("system.records_signed"), 0);
        assert!(!there.has_signatures().await, "{has_operators} {is_cut}");
    }
}

/// The first start of this version signs what an earlier one has left. If it is interrupted
/// and there are operators by then, it is for them to say what the rest is.
#[tokio::test]
async fn an_interrupted_update_waits_for_the_operators() {
    for has_operators in [false, true] {
        let site = Site::new();
        let mut there = site.running().await;
        let operators = People::new().operators();
        let sink = Arc::new(MemorySink::default());
        let log = AuditLog::new(there.secrets().1.audit_key, Box::new(sink.clone()), None);
        log.record(1, Event::new("system", "system.start", Outcome::Success))
            .unwrap();
        if has_operators {
            log.record(2, operators.event("the configuration file"))
                .unwrap();
            there.cfg.operators = Some(operators);
        }
        let lines = sink.records().into_iter();
        let lines = lines.map(|r| serde_json::to_string(&r).unwrap() + "\n");
        let lines = lines.collect::<String>();
        fs::write(there.data().join("audit.jsonl"), lines).unwrap();
        fs::remove_file(there.data().join("records.signed")).unwrap();
        there.take_the_signatures();
        there.start().await;
        assert_eq!(there.has_signatures().await, !has_operators);
    }
}

/// Somebody restores a backup on a machine whose settings an intruder has written, or
/// from a machine where one has named themselves.
#[tokio::test]
async fn a_backup_doesnt_bring_other_operators() {
    let site = Site::new();
    let people = People::new();
    let old = Machine::ruled_by(&site, &people).await;
    let made = old.backup().await;
    let backup = site.open(&made);
    let since = SystemClock.now() + 100;
    // Later, the intruder has written to the log.
    {
        let held = old.open();
        let restored = Event::new("system", "system.backup_restored", Outcome::Success);
        held.audit.record(since, restored).unwrap();
        let theirs = operators::set_by_restore(&people.these(&[2]));
        held.audit.record(since, theirs).unwrap();
    }
    let mut later = site.open(&made);
    later.add_log(&old.log()).unwrap();
    let standing = |m: &Machine| Standing::of(&m.records()).operators;
    assert_eq!(standing(&old), Some(people.these(&[2])));
    let mut other_key = site.machine().cfg.clone();
    let theirs = other_key.backup.as_mut().unwrap();
    theirs.recovery_keys.push(RecoveryKey::generate().public());
    other_key.operators = Some(people.operators());

    for new_master_key in [false, true] {
        let how = How {
            intruder_since: Some(since),
            new_master_key: new_master_key.then_some(NewKey::InDataFolder),
            ..How::default()
        };
        for (backup, theirs) in [(&backup, None), (&later, Some(people.these(&[2])))] {
            let ours = site.machine().cfg.backup.clone();
            for (operators, keys) in [
                (None, &ours),
                (Some(people.these(&[2])), &ours),
                // They could open every backup from now on.
                (other_key.operators.clone(), &other_key.backup),
            ] {
                let mut new = site.machine();
                (new.cfg.operators, new.cfg.backup) = (operators, keys.clone());
                let refused = backup::restore(backup, &new.cfg, FOLDER, &how).await;
                let refused = refused.unwrap_err();
                assert!(
                    refused.contains("the operators of this installation"),
                    "{refused}"
                );
                assert!(!new.data().exists());
            }
            let mut new = site.machine();
            new.cfg.operators = Some(people.operators());
            backup::restore(backup, &new.cfg, FOLDER, &how)
                .await
                .unwrap();
            assert_eq!(standing(&new), new.cfg.operators(), "{theirs:?}");
            new.start().await;
            assert_eq!(standing(&new), new.cfg.operators());
            assert!(new.let_in("alice", Whom::default()).await.is_err());

            // All of them have lost their keys. Whoever has the recovery key can say so,
            // but not that nobody is needed any more.
            let anew = How {
                operators_anew: true,
                ..how.clone()
            };
            let mut new = site.machine();
            let refused = backup::restore(backup, &new.cfg, FOLDER, &anew).await;
            assert!(refused.unwrap_err().contains("Name some under [operators]"));
            let others = people.these(&[2]).for_administrators(new_master_key);
            new.cfg.operators = Some(others);
            let done = backup::restore(backup, &new.cfg, FOLDER, &anew).await;
            let says = done.unwrap();
            let is_told = says.contains("Nobody is an administrator any more without");
            assert_eq!(is_told, new_master_key, "{says}");
            assert_eq!(standing(&new), new.cfg.operators());
            assert_eq!(new.unapproved(), 0);
        }
    }
}

/// Whoever adds a recovery key of their own to the configuration file would be able to open
/// every backup from then on, and the master key is in there.
#[tokio::test]
async fn whoever_adds_a_recovery_key_needs_the_operators() {
    let site = Site::new();
    let people = People::new();
    let mut there = Machine::ruled_by(&site, &people).await;
    there.backup().await;
    let theirs = RecoveryKey::generate();
    let names = |cfg: &Config| {
        let keys = cfg.backup.as_ref().unwrap().recovery_keys.iter();
        keys.map(|key| key.name()).collect::<Vec<_>>()
    };
    let own = names(&there.cfg);
    let mut cfg = there.cfg.clone();
    let keys = &mut cfg.backup.as_mut().unwrap().recovery_keys;
    keys.push(theirs.public());
    let make = async |cfg: &Config| {
        // They are called after the second in which they were made.
        let to = tempfile::tempdir().unwrap();
        let text = there.settings.clone();
        let made = backup::make(cfg, &FOLDER, text, to.path()).await;
        let count = fs::read_dir(to.path()).unwrap().count();
        assert_eq!(count, usize::from(made.is_ok()));
        made.map(|made| (made.noted.to, fs::read(made.path).unwrap()))
    };
    let refused = make(&cfg).await.map(drop).unwrap_err();
    assert!(refused.contains("haven't approved"), "{refused}");
    assert!(refused.contains(&theirs.public().name()), "{refused}");
    assert!(!refused.contains(&own[0]), "{refused}");
    // Instead of the others is no better, but it takes nobody to use fewer.
    cfg.backup.as_mut().unwrap().recovery_keys = vec![theirs.public()];
    assert!(make(&cfg).await.is_err());
    cfg.backup.as_mut().unwrap().recovery_keys = vec![site.keys[0].public()];
    make(&cfg).await.unwrap();

    // They hear of it at the next start, and that changes nothing.
    cfg.backup.as_mut().unwrap().recovery_keys = vec![site.keys[0].public(), theirs.public()];
    there.cfg = cfg;
    let heard = there.start().await;
    assert!(
        heard.contains(&"system.operators_differ".into()),
        "{heard:?}"
    );
    assert!(make(&there.cfg).await.is_err());

    // It was one of them after all.
    let refused = operators::change(&there.cfg, FOLDER, &[]).unwrap_err();
    let approved = people.approve(0, &refused);
    operators::change(&there.cfg, FOLDER, &approved).unwrap();
    let (to, made) = make(&there.cfg).await.unwrap();
    assert_eq!(to, names(&there.cfg));
    Backup::open(&made, &theirs).unwrap();
    assert_eq!(there.unapproved(), 0);
}

/// An intruder may have added a recovery key of their own to the configuration file, which
/// could open every backup from then on.
#[tokio::test]
async fn whoever_restores_a_backup_sees_who_else_can_open_the_next() {
    let site = Site::new();
    let old = site.running().await;
    old.backup().await;
    old.start().await;
    let since = SystemClock.now() + 100;
    let own = |cfg: &Config| cfg.backup.as_ref().unwrap().recovery_keys.clone();
    let theirs = RecoveryKey::generate();
    let name = theirs.public().name();
    let made_with = async |cfg: &Config| {
        let to = tempfile::tempdir().unwrap();
        let made = backup::make(cfg, &FOLDER, old.settings.clone(), to.path()).await;
        site.open(&made.unwrap())
    };
    let before = made_with(&old.cfg).await;
    let mut both = old.cfg.clone();
    let keys = &mut both.backup.as_mut().unwrap().recovery_keys;
    keys.push(theirs.public());
    let with_theirs = made_with(&both).await;
    let says = async |backup: &Backup, keys: Vec<_>, since| {
        let mut new = site.machine();
        new.cfg.backup.as_mut().unwrap().recovery_keys = keys;
        let how = How {
            intruder_since: since,
            ..How::default()
        };
        backup::restore(backup, &new.cfg, FOLDER, &how)
            .await
            .unwrap()
    };
    let warning = |says: &str| {
        let warning = says.lines().find(|l| l.contains("Nothing here shows"));
        warning.unwrap_or_default().to_string()
    };
    let is_named = |says: &str| warning(says).contains(&name);
    let is_ours = |says: &str| warning(says).contains(&own(&old.cfg)[0].name());
    assert!(!is_named(&says(&before, own(&old.cfg), None).await));
    let added = says(&before, own(&both), None).await;
    assert!(is_named(&added) && !is_ours(&added), "{added}");
    // If it was one of them then, it is known.
    assert!(!is_named(&says(&with_theirs, own(&both), None).await));
    assert!(!is_named(
        &says(&with_theirs, own(&both), Some(since)).await
    ));
    // But not if the intruder was in by then.
    let nobody_knows = says(&with_theirs, own(&both), Some(1)).await;
    assert!(is_named(&nobody_knows) && is_ours(&nobody_knows));
}

/// Another instance could do again whatever somebody undoes here.
#[tokio::test]
async fn nobody_takes_back_anything_while_others_run() {
    let mut sites = Site::each();
    let site = sites.pop().unwrap();
    if !site.pg {
        return;
    }
    let there = site.running().await;
    there.hire("eve").await;
    there.take_out("carol");
    let refused = {
        let _other = runtime::open_store(&there.cfg, None).await.unwrap();
        let elsewhere = site.running().await;
        let _unrelated = runtime::open_store(&elsewhere.cfg, None).await.unwrap();
        [
            there.take_back(1, vec![]).await.unwrap_err(),
            there.sign_records(vec![]).await.unwrap_err(),
        ]
    };
    for refused in refused {
        assert!(refused.contains("another instance of IAMS"), "{refused}");
    }
    assert_eq!(there.count("system.taken_back"), 0);
    let elsewhere = site.running().await;
    let _unrelated = runtime::open_store(&elsewhere.cfg, None).await.unwrap();
    there.sign_records(vec![]).await.unwrap();
    there.take_back(1, vec![]).await.unwrap();
    assert!(there.count("system.taken_back") > 0);
}

/// The key keeper writes into its log that somebody was approved before that is saved. If the next
/// one doesn't fit, nothing is saved, and the log mustn't say otherwise.
#[tokio::test]
async fn either_everybody_is_approved_or_nobody() {
    for site in Site::each() {
        let people = People::new();
        let mut machine = site.machine();
        let users = &mut machine.cfg.tenants[0].users;
        (users[1].roles, users[1].password_hash) =
            (users[0].roles.clone(), users[0].password_hash.clone());
        machine.start().await;
        machine.cfg.operators = Some(people.operators());
        machine.start().await;
        let run = async |approvals: Vec<String>| {
            let (accept, mut says) = (approvals.is_empty(), String::new());
            let said = administrators::Accepted { accept, approvals };
            let mut say = |line: String| says += &(line + "\n");
            administrators::administrators(&machine.cfg, FOLDER, &said, &mut say).await?;
            Ok::<_, String>(says)
        };
        let asked = run(Vec::new()).await.unwrap_err();
        let genuine = Appointing::read(the_request(&asked)).unwrap();
        assert_eq!(genuine.appointments().len(), 2);
        let approve = |all: Vec<Appointment>| {
            let mut asked = genuine.clone();
            asked.approve = Matter::Administrators(all);
            let now = SystemClock.now();
            vec![operators::approve(&asked.text(), &people.keys[0], now).unwrap()]
        };
        // One of them has the role for longer by now.
        let before = machine.log();
        for wrong in 0..2 {
            let mut all = genuine.appointments().to_vec();
            all[wrong].until = Some(SystemClock.now() + 3600);
            let refused = run(approve(all)).await.unwrap_err();
            assert!(refused.contains("nothing was changed"), "{refused}");
            assert!(
                refused.contains("isn't what the operators have"),
                "{refused}"
            );
        }
        assert_eq!(machine.count("system.administrator_approved"), 0);
        let after = machine.log();
        assert!(
            after == before,
            "{}",
            String::from_utf8_lossy(&after[before.len()..])
        );
        assert_eq!(machine.start().await, [""; 0]);

        let says = run(approve(genuine.appointments().to_vec())).await.unwrap();
        assert!(says.contains("have approved 2 account(s)"), "{says}");
        assert_eq!(machine.count("system.administrator_approved"), 2);
        let says = run(Vec::new()).await.unwrap();
        assert!(!says.contains("NOT APPROVED"), "{says}");
        assert_eq!(machine.start().await, [""; 0]);
    }
}

/// From the first key to the link, as people type it.
#[tokio::test]
async fn an_operator_approves_on_their_own_computer() {
    let site = Site::new();
    let mut there = site.running().await;
    let iams = |args: &[&str], stdin: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
        let command = command.args(args).stdin(Stdio::piped());
        let command = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let done = child.wait_with_output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (done.status.success(), text(done.stdout), text(done.stderr))
    };
    let key = there.path("ann.key");
    let key = key.to_str().unwrap();
    let words = "three words that nobody guesses\n";
    let (ok, _, says) = iams(&["operator", "new-key", key], "short\n");
    assert!(!ok && !Path::new(key).exists(), "{says}");
    let (ok, out, _) = iams(&["operator", "new-key", key], words);
    assert!(ok);
    let section = &out[out.find("[operators]").unwrap()..];
    there.settings = there
        .settings
        .replacen("[[tenants]]", &format!("{section}\n[[tenants]]"), 1);
    there.cfg.operators = Config::parse(&there.settings).unwrap().operators;
    there.start().await;
    assert!(
        !out.contains("iams_ok_"),
        "the secret half is on the screen"
    );

    let refused = there.command(&["let-in", "alice"]);
    let request = the_request(&refused);
    // Whoever says anything but yes doesn't approve it.
    for no in ["", "no\n", "y\n", "yes please\n"] {
        let (ok, out, says) = iams(&["operator", "approve", "--key", key, request], no);
        assert!(
            !ok && out.is_empty() && says.contains("not approved"),
            "{says}"
        );
    }
    // Whoever has only copied the file doesn't get any further with it.
    for wrong in ["", "\n", "three words that nobody knows\n"] {
        let stdin = format!("{request}\nyes\n{wrong}");
        let (ok, out, says) = iams(&["operator", "approve", "--key", key], &stdin);
        assert!(
            !ok && out.is_empty() && says.contains("passphrase is wrong"),
            "{says}"
        );
    }
    let stdin = format!("{request}\nyes\n{words}");
    let (ok, approval, says) = iams(&["operator", "approve", "--key", key], &stdin);
    assert!(
        ok && says.contains("\"acme/alice\" loses its password"),
        "{says}"
    );
    assert!(says.contains("on the phone or in person"), "{says}");
    let out = there.command(&["let-in", "alice", "--approval", approval.trim()]);
    assert!(out.starts_with("ok: http://localhost:1/"), "{out}");
    let out = there.command(&["let-in", "alice", "--approval", approval.trim()]);
    assert!(out.contains("used already"), "{out}");
    let out = there.command(&["operator", "list"]);
    let name = there.cfg.operators.as_ref().unwrap().describe();
    assert_eq!(out.matches(&name).count(), 2, "{out}");

    // Another person, whom the first one approves.
    let two = there.path("ben.key");
    let args = ["operator", "new-key", two.to_str().unwrap()];
    let (_, out, _) = iams(&[&args[..], &["--no-passphrase"]].concat(), "");
    let new = &out[out.find("[operators]").unwrap()..];
    there.settings = there.settings.replace(section, new);
    let refused = there.command(&["operator", "change"]);
    let stdin = fs::read_to_string(key).unwrap();
    let stdin = format!("{}\nyes\n{words}", stdin.lines().last().unwrap());
    let args = ["operator", "approve", "--key", "-", the_request(&refused)];
    let (ok, approval, says) = iams(&args, &stdin);
    assert!(ok && says.contains("From then on, it takes 1 of"), "{says}");
    let out = there.command(&["operator", "change", "--approval", approval.trim()]);
    assert!(out.contains("ok: from now on"), "{out}");
    let out = there.command(&["operator", "change"]);
    assert!(out.contains("on record already"), "{out}");

    // From then on, they also say who is an administrator.
    let line = "needed = 1";
    assert_eq!(there.settings.matches(line).count(), 1);
    let with = format!("{line}\nadministrators = true");
    there.settings = there.settings.replace(line, &with);
    let approved = |there: &Machine, command: &[&str]| {
        let refused = there.command(command);
        let args = ["operator", "approve", "--key", two.to_str().unwrap()];
        let args = [&args[..], &[the_request(&refused)]].concat();
        let (ok, approval, says) = iams(&args, "yes\n");
        assert!(ok, "{says}");
        let out = there.command(&[command, &["--approval", approval.trim()]].concat());
        (says, out)
    };
    let (says, out) = approved(&there, &["operator", "change"]);
    let expected = "administrators from then on count only if 1 of them";
    assert!(says.contains(expected), "{says}");
    let expected = "Nobody is an administrator any more without the approval of 1 operators";
    assert!(out.contains(expected), "{out}");
    let (_, out) = approved(&there, &["let-in", "alice"]);
    let expected = "It takes the approval of 1 operators to be an administrator, and \"alice\"";
    assert!(out.contains(expected), "{out}");
    let (_, out) = approved(&there, &["let-in", "bob"]);
    assert!(
        out.contains("no administrator") && !out.contains("It takes"),
        "{out}"
    );
    assert_eq!(there.unapproved(), 0);
}

/// Whoever was on the machine of one instance has seen what was typed there. The backup is
/// from another one, which knows nothing of it.
#[tokio::test]
async fn passwords_that_were_typed_at_another_instance_do_not_count() {
    let site = Site::new();
    let old = site.running().await;
    let mut backup = site.open(&old.backup().await);
    let now = SystemClock.now();
    let alice = of(&old.contents().await, "alice").id.to_string();
    let there = {
        let sink = Arc::new(MemorySink::default());
        let log = AuditLog::new(old.secrets().1.audit_key, Box::new(sink.clone()), None);
        let started = Event::new("system", "system.start", Outcome::Success);
        log.record(now, started).unwrap();
        let typed = Event::new(alice, "auth.password", Outcome::Success);
        log.record(now + 5, typed).unwrap();
        let lines = sink
            .records()
            .into_iter()
            .map(|r| json!(r).to_string() + "\n");
        lines.collect::<String>()
    };
    let says = backup.add_log(there.as_bytes()).unwrap();
    assert!(says.contains("the log of another instance"), "{says}");
    for (since, counts) in [(now + 6, true), (now + 5, false)] {
        let new = site.machine();
        let how = How {
            intruder_since: Some(since),
            ..How::default()
        };
        new.restore_anew(&backup, how).await.unwrap();
        let there = new.contents().await;
        assert_eq!(of(&there, "alice").password_hash.is_some(), counts);
    }
}
