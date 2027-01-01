//! What the porter does for a server that may have been taken over, and what not.
//!
//! The server has to be able to use the store and to have mail sent, or nobody
//! could sign in. But there is a lot that it never does by itself, and that an
//! intruder would like to do. The porter tells one from the other with things
//! that the server can't make up: what the key keeper has signed, the time, and
//! a code that only the keeper and the porter can read.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use iams_core::model::{OAuthClient, Role, User, UserStatus};
use iams_core::permission::{Permission, builtin};
use iams_core::store::Store;
use iams_core::{Clock, SystemClock, TenantId, UserId, rbac};
use iams_crypto::{KeyRing, Retired, SealKey, SigningKey, VerifyingKey, jwt};
use iams_fault::Mutex;
use iams_oidc::SCOPE_ADMIN;
use iams_oidc::alert::{Alert, AlertKind};
use iams_oidc::authority::records::{Record, is_genuine};
use iams_oidc::authority::{browser_code_context, invitation_context, mail_code_context};
use iams_oidc::claims::AccessClaims;
use iams_oidc::discovery::ALERT_PATH;
use iams_oidc::unused::{Unused, WARNING_SECS};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::errands::arguments;
use crate::notices::{MOST_LINES, UnusedAccounts};

/// The server and the porter have the same clock. Something may have had to wait
/// for a busy store.
const LEEWAY_SECS: u64 = 5 * 60;
/// After a token of an administrator was shown, or until that expires.
const LISTS_FOR_SECS: u64 = 5 * 60;
/// The server takes a token for a few seconds longer, because of applications with
/// another clock, and then it still has to get to the list.
const LATE_SECS: u64 = 60;
/// Another instance may have changed the address of an account that long ago, while
/// this one was about to write to the old one.
const JUST_NOW_SECS: u64 = 60;
/// A month is the longest that anything counts once for, and a day more is
/// enough.
const LONGEST_ONCE_SECS: u64 = 32 * 24 * 60 * 60;
/// The former address of an account hears of what happens there for that long.
const FORMER_FOR_SECS: u64 = 60 * 60;
/// So many of them are remembered for one account.
const MOST_FORMER: usize = 5;

/// What somebody tried who is not the server's own code, in words for the
/// administrator.
type Attempt = &'static str;

/// What the porter goes by.
#[derive(Debug)]
pub struct Checks {
    records: VerifyingKey,
    tokens: KeyRing,
    issuer: String,
    /// The address of the administrator console, if there is one.
    console: Option<String>,
    codes: SealKey,
    /// Accounts that were used after this are of no interest to the search for
    /// unused ones.
    unused_after: Option<u64>,
    /// The server has started and listens to strangers now.
    is_open: AtomicBool,
    /// Until when an organisation's lists can be had.
    lists: Mutex<HashMap<TenantId, u64>>,
    /// Addresses that accounts had until recently, and when they got others.
    former: Mutex<HashMap<UserId, Vec<(String, u64)>>>,
    /// Other instances change accounts as well: after so many seconds, this one has
    /// certainly seen it.
    others: Option<u64>,
}

/// The public keys of the keeper, as the server passes them on at the start.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PublicKeys {
    /// For records.
    pub records: Value,
    /// For new tokens.
    pub tokens: Value,
    /// For older ones, and until when.
    pub retired: Vec<(Value, u64)>,
}

/// Retired keys for tokens, for another process.
pub(crate) fn pass_on(tokens: &KeyRing) -> Vec<(Value, u64)> {
    let old = tokens.retired().iter();
    old.map(|old| (old.key.jwk().clone(), old.until)).collect()
}

/// The same there.
pub(crate) fn take_on(retired: &[(Value, u64)]) -> Result<Vec<Retired>, String> {
    let old = retired.iter().map(|(jwk, until)| {
        let key = VerifyingKey::from_jwk(jwk).map_err(|e| format!("signing key: {e}"))?;
        Ok(Retired { key, until: *until })
    });
    old.collect()
}

impl PublicKeys {
    /// Those of `held`.
    pub fn of(records: &VerifyingKey, tokens: &KeyRing) -> Self {
        Self {
            records: records.jwk().clone(),
            tokens: tokens.active().verifying_key().jwk().clone(),
            retired: pass_on(tokens),
        }
    }
}

impl Checks {
    /// Go by these. Whoever has the key for `codes` can read them.
    pub fn new(
        keys: &PublicKeys,
        codes: SealKey,
        issuer: &str,
        unused_after: Option<u64>,
    ) -> Result<Self, String> {
        let public = |jwk: &Value| VerifyingKey::from_jwk(jwk).map_err(|e| e.to_string());
        let active = public(&keys.tokens)?;
        let retired = take_on(&keys.retired)?;
        Ok(Self {
            records: public(&keys.records)?,
            tokens: KeyRing::with_retired(SigningKey::held_elsewhere(active), retired),
            issuer: issuer.to_string(),
            console: None,
            codes,
            unused_after,
            is_open: AtomicBool::new(false),
            lists: Mutex::default(),
            former: Mutex::default(),
            others: None,
        })
    }

    /// Other instances have the same database.
    #[must_use]
    pub fn among_others(self) -> Self {
        Self {
            others: Some(JUST_NOW_SECS),
            ..self
        }
    }

    /// The administrator console is at this address.
    pub fn with_console(self, url: Option<String>) -> Self {
        let console = url;
        Self { console, ..self }
    }

    /// Belongs to whoever signs accounts and applications.
    pub fn records(&self) -> &VerifyingKey {
        &self.records
    }

    /// From now on, strangers can reach the server.
    pub fn open(&self) {
        self.is_open.store(true, Ordering::SeqCst);
    }

    /// Whether the server may have the function `name` of the store with these
    /// arguments. What makes no sense is for others to refuse.
    pub fn allow(&self, name: &str, json: &[u8]) -> Result<(), Attempt> {
        match name {
            "create_user" | "update_user" => self.signed::<User>(json),
            "create_role" | "update_role" => self.signed::<Role>(json),
            "create_client" | "update_client" => self.signed::<OAuthClient>(json),
            // Later, every token has expired and every pause is over.
            "purge_expired" => arguments(json).map_or(Ok(()), |(now,)| is_now(now)),
            "hold_back" | "revoke_family" => {
                arguments(json).map_or(Ok(()), |(_, now): (Value, _)| is_now(now))
            }
            "record_login_success" | "reserve_login_attempt" | "fail_login_attempt" => {
                let all: Option<Vec<Value>> = arguments(json);
                let now = all.and_then(|all| all.iter().find_map(Value::as_u64));
                now.map_or(Ok(()), is_now)
            }
            "first_time" => {
                let all = arguments(json).map(|(_, _, until, now): (Value, Value, u64, _)| {
                    is_now(now)?;
                    // Nothing has to be remembered for longer.
                    let is_soon = until <= SystemClock.now() + LONGEST_ONCE_SECS;
                    is_soon.then_some(()).ok_or("remember something for years")
                });
                all.unwrap_or(Ok(()))
            }
            "spend" => {
                let now = arguments(json).map(|(_, _, _, now): (Value, Value, Value, _)| now);
                now.map_or(Ok(()), is_now)
            }
            "tell_instances" => arguments(json).map_or(Ok(()), |(_, now): (Value, _)| is_now(now)),
            // The porter does this itself.
            "keep_audit_end" | "audit_ends" => Err("say where the audit log has ended"),
            "list_records" => Err("say what is in the store"),
            "tell_keepers" | "told_keepers" | "show_keeper" | "keepers" => {
                Err("come between the key keepers")
            }
            "give_order" | "orders" => Err("come between the operators and the key keeper"),
            _ if !self.is_open.load(Ordering::SeqCst) => Ok(()),
            "list_users" | "list_clients" | "list_change_requests" => {
                arguments(json).map_or(Ok(()), |(tenant,)| self.lists(tenant))
            }
            "find_users" => {
                let tenant = arguments(json).map(|(t, ..): (_, Value, Value, Value)| t);
                tenant.map_or(Ok(()), |tenant| self.lists(tenant))
            }
            "list_tenants" => Err("read which organisations there are"),
            "idle_users" => {
                let then = arguments(json).map(|(then, ..): (u64, Value, Value)| then);
                let now = SystemClock.now();
                let is_long_ago = |then| {
                    let since = self.unused_after.map(|after| now.saturating_sub(after));
                    since.is_some_and(|since| then <= since + LEEWAY_SECS)
                };
                if then.is_none_or(is_long_ago) {
                    Ok(())
                } else {
                    Err("read accounts that are in use")
                }
            }
            _ => Ok(()),
        }
    }

    fn signed<R: Record + DeserializeOwned>(&self, json: &[u8]) -> Result<(), Attempt> {
        match arguments::<(R,)>(json) {
            Some((record,)) if !is_genuine(&self.records, &record) => {
                Err("save what nobody has signed")
            }
            _ => Ok(()),
        }
    }

    fn lists(&self, tenant: TenantId) -> Result<(), Attempt> {
        let until = self.lists.lock().get(&tenant).copied();
        if until.is_some_and(|until| SystemClock.now() < until) {
            return Ok(());
        }
        Err("read a whole list without an administrator")
    }

    /// The server shows that an administrator wants something, for which it may
    /// need a list. Returns whether it can have one: they may have lost their role
    /// since it looked.
    pub async fn show(&self, store: &dyn Store, token: &str) -> Result<bool, Attempt> {
        const ATTEMPT: Attempt = "pretend that an administrator is there";
        let now = SystemClock.now();
        let expected = jwt::Validation {
            issuer: &self.issuer,
            audience: &self.issuer,
            typ: jwt::TYP_ACCESS_TOKEN,
            now,
            leeway: LEEWAY_SECS,
        };
        let claims: AccessClaims =
            jwt::decode(&self.tokens, token, &expected).map_err(|_| ATTEMPT)?;
        let is_for_admins = |scope: &str| {
            let area = scope.strip_prefix(SCOPE_ADMIN);
            area.is_some_and(|area| area.is_empty() || area.starts_with(':'))
        };
        if !claims.scope.split(' ').any(is_for_admins) {
            return Err(ATTEMPT);
        }
        // Applications can ask for these scopes for everybody. It takes a role
        // as well to be an administrator.
        let (Ok(Some(user)), Ok(mut roles)) = (
            store.user(claims.sub).await,
            store.list_roles(claims.tid).await,
        ) else {
            // The store is in trouble, not the server.
            return Ok(false);
        };
        roles.retain(|role| is_genuine(&self.records, role));
        let is_admin = |permission: &&str| {
            let permission = Permission::parse(permission).ok();
            permission
                .is_some_and(|p| rbac::authorize(&user, &roles, claims.tid, &p, now).is_allowed())
        };
        let is_their_own = (user.id, user.tenant_id) == (claims.sub, claims.tid);
        if !is_their_own || !is_genuine(&self.records, &user) {
            return Err(ATTEMPT);
        }
        let is_admin = builtin::ALL.iter().any(is_admin);
        if is_admin {
            let last = claims.exp.saturating_add(LATE_SECS);
            let mut lists = self.lists.lock();
            lists.retain(|_, until| now < *until);
            // Somebody else may be at work there for longer.
            let until = lists.entry(claims.tid).or_default();
            *until = last.min(now + LISTS_FOR_SECS).max(*until);
        }
        Ok(is_admin)
    }

    /// Make an alert what it says it is: about somebody who exists, and for them
    /// alone.
    pub async fn alert(
        &self,
        store: &dyn Store,
        mut alert: Alert,
    ) -> Result<Option<Alert>, Attempt> {
        let Ok(user) = store.user(alert.user).await else {
            // Whether it was an honest one, nobody can say now.
            return Ok(None);
        };
        let user = user.filter(|u| u.id == alert.user && is_genuine(&self.records, u));
        let user = user.ok_or("write to somebody who doesn't exist")?;
        let is_invitation = matches!(alert.kind, AlertKind::Invitation { .. });
        let is_former = !is_invitation && self.is_former(user.id, &alert.to);
        if user.email.as_ref() != Some(&alert.to) && !is_former {
            // The number is the time at which this version was signed, or more.
            let signed = user.card.serial;
            let is_new = |secs| SystemClock.now() <= signed.saturating_add(secs);
            if !self.others.is_some_and(is_new) {
                return Err("write to an address that nobody has");
            }
            // An honest server had the version before that. What it has to say goes
            // to the address that the account has now.
            let Some(email) = &user.email else {
                return Ok(None);
            };
            alert.to.clone_from(email);
        }
        if let AlertKind::Invitation { token } = &mut alert.kind {
            let opened = self.codes.open(&invitation_context(user.id), token).ok();
            let opened = opened.and_then(|t| std::str::from_utf8(&t).ok().map(Into::into));
            *token = opened.ok_or("send an invitation that it made up")?;
        }
        let tenant = store.tenant(user.tenant_id).await.ok().flatten();
        if let AlertKind::ConfirmBrowser { code, page } = &mut alert.kind {
            let own = self.console.as_ref().zip(tenant.as_ref());
            if own.is_none_or(|(url, t)| *page != format!("{url}/{}", t.slug)) {
                return Err("send a link that leads somewhere else");
            }
            let opened = self.codes.open(&browser_code_context(user.id), code).ok();
            let opened = opened.and_then(|c| std::str::from_utf8(&c).ok().map(Into::into));
            *code = opened.ok_or("send a code that it made up")?;
        }
        if let AlertKind::SignInCode { code } = &mut alert.kind {
            let context = mail_code_context(user.id);
            let opened = self.codes.open(&context, code).ok();
            let opened = opened.and_then(|c| std::str::from_utf8(&c).ok().map(Into::into));
            *code = opened.ok_or("send a code that it made up")?;
        }
        let token = alert.link.strip_prefix(&self.issuer);
        let token = token.and_then(|l| l.strip_prefix(ALERT_PATH)?.strip_prefix("?t="));
        let is_token = |t: &str| {
            let mut bytes = t.bytes();
            bytes.all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if !token.is_some_and(is_token) {
            return Err("send a link that leads somewhere else");
        }
        Ok(Some(Alert {
            tenant: user.tenant_id,
            username: user.username,
            organisation: tenant.map_or_else(|| "IAMS".into(), |t| t.name),
            ip: alert.ip.filter(|ip| ip.parse::<IpAddr>().is_ok()),
            at: alert.at.min(SystemClock.now()),
            ..alert
        }))
    }

    /// An account is about to be saved. If its address changes, the old one still
    /// hears of that, and of what else its owner should know. The server could
    /// name any address. Returns what was there, if it was genuine.
    pub async fn before_update(&self, store: &dyn Store, after: &User) -> Option<User> {
        let before = store.user(after.id).await.ok()??;
        if before.id != after.id || !is_genuine(&self.records, &before) {
            return None;
        }
        let is_other = |email: &&String| after.email.as_ref() != Some(*email);
        if let Some(email) = before.email.as_ref().filter(is_other) {
            let now = SystemClock.now();
            let mut former = self.former.lock();
            former.retain(|_, all| {
                all.retain(|(_, since)| now < since.saturating_add(FORMER_FOR_SECS));
                !all.is_empty()
            });
            let all = former.entry(before.id).or_default();
            all.retain(|(known, _)| known != email);
            all.truncate(MOST_FORMER - 1);
            all.insert(0, (email.clone(), now));
        }
        Some(before)
    }

    fn is_former(&self, user: UserId, email: &str) -> bool {
        let now = SystemClock.now();
        let former = self.former.lock();
        let mut all = former.get(&user).into_iter().flatten();
        all.any(|(known, since)| {
            known == email && now < since.saturating_add(FORMER_FOR_SECS + LEEWAY_SECS)
        })
    }

    /// Those of these accounts that really are unused, and how many more the
    /// server speaks of.
    pub async fn unused(
        &self,
        store: &dyn Store,
        accounts: UnusedAccounts,
    ) -> (Unused, (usize, usize)) {
        let now = SystemClock.now();
        let mut found = Unused::default();
        let (off, more_off) = accounts.switched_off;
        let (soon, more_soon) = accounts.warned;
        let off = off.into_iter().map(|id| (id, None));
        let soon = soon.into_iter().map(|(id, at)| (id, Some(at)));
        for (id, at) in off.chain(soon).take(2 * MOST_LINES) {
            let Ok(Some(user)) = store.user(id).await else {
                continue;
            };
            if !is_genuine(&self.records, &user) {
                continue;
            }
            match (user.status, at) {
                (UserStatus::Unused, None) => found.switched_off.push(user),
                (UserStatus::Active, Some(at)) => {
                    found.warned.push((user, at.clamp(now, now + WARNING_SECS)));
                }
                // Somebody has enabled or disabled it meanwhile.
                _ => {}
            }
        }
        (found, (more_off, more_soon))
    }
}

fn is_now(now: u64) -> Result<(), Attempt> {
    if now.abs_diff(SystemClock.now()) <= LEEWAY_SECS {
        return Ok(());
    }
    Err("pretend that it is another time")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroUsize;
    use std::sync::Arc;

    use iams_core::model::{Card, ClientKind, Tenant, UserStatus};
    use iams_core::{MemoryStore, RoleId};
    use iams_oidc::ProviderConfig;
    use iams_oidc::authority::Proof;
    use serde::Serialize;
    use serde_json::json;

    use crate::config::Config;
    use crate::keystore::MasterKeyFrom;
    use crate::runtime::{Held, KeySettings, open_keys};

    const ISSUER: &str = "https://id.example.com";
    const DAY: u64 = 24 * 60 * 60;

    /// A porter's rules, and everything that the keeper has.
    struct Site {
        checks: Checks,
        store: Arc<MemoryStore>,
        keeper: Held,
        codes: SealKey,
        tenant: Tenant,
        alice: User,
        now: u64,
        _folder: tempfile::TempDir,
    }

    fn keeper() -> (Held, tempfile::TempDir) {
        let folder = tempfile::tempdir().unwrap();
        let data = folder.path().join("data");
        let cfg = format!("[server]\nissuer = {ISSUER:?}\ndata_dir = {data:?}");
        let cfg = Config::parse(&cfg).unwrap();
        let settings = KeySettings::new(&cfg, MasterKeyFrom::Folder, NonZeroUsize::MIN);
        (open_keys(settings).unwrap().0, folder)
    }

    fn sign_user(keeper: &Held, user: User) -> User {
        let signed = keeper
            .authority
            .change_user(None, Box::new(user), Proof::Setup);
        *signed.unwrap()
    }

    fn sign_role(keeper: &Held, role: Role) -> Role {
        keeper.authority.sign_role(role, Proof::Setup).unwrap()
    }

    #[test]
    fn a_retired_key_is_trusted_for_as_long_as_the_keeper_does() {
        let key = |_| SigningKey::generate(iams_crypto::Algorithm::EdDSA);
        let [active, old, older] = [0, 1, 2].map(key);
        let retired = |key: &SigningKey, until| Retired {
            key: key.verifying_key().clone(),
            until,
        };
        let ring = vec![retired(&old, 500), retired(&older, 400)];
        let (records, ring) = (key(3), KeyRing::with_retired(active, ring));
        let keys = PublicKeys::of(records.verifying_key(), &ring);
        // As the server passes them on.
        let keys = serde_json::from_slice(&serde_json::to_vec(&keys).unwrap()).unwrap();
        let checks = Checks::new(&keys, SealKey::new(&[1; 32]), ISSUER, None).unwrap();
        let trusted = |key: &SigningKey, now| checks.tokens.find(key.kid(), now).is_some();
        assert!(trusted(&old, 499) && trusted(&older, 399));
        assert!(trusted(&old, 400) && !trusted(&older, 400));
        assert!(!trusted(&old, 500));
        assert!(trusted(ring.active(), 500) && !trusted(&records, 1));
    }

    async fn site() -> Site {
        let (keeper, folder) = keeper();
        let now = SystemClock.now();
        let tenant = Tenant {
            id: TenantId::generate(),
            slug: "acme".into(),
            name: "Acme".into(),
            created_at: 1,
        };
        let store = Arc::new(MemoryStore::new());
        store.create_tenant(tenant.clone()).await.unwrap();
        let mut alice = User::new(tenant.id, "alice".into(), 1);
        alice.email = Some("alice@acme.example".into());
        let alice = sign_user(&keeper, alice);
        store.create_user(alice.clone()).await.unwrap();
        let secret = [7; 32];
        let keys = PublicKeys::of(&keeper.records, &keeper.keys);
        Site {
            checks: Checks::new(&keys, SealKey::new(&secret), ISSUER, Some(38 * DAY)).unwrap(),
            store,
            keeper,
            codes: SealKey::new(&secret),
            tenant,
            alice,
            now,
            _folder: folder,
        }
    }

    impl Site {
        fn allows(&self, name: &str, arguments: &impl Serialize) -> bool {
            let json = serde_json::to_vec(arguments).unwrap();
            self.checks.allow(name, &json).is_ok()
        }

        fn token(&self, user: &User, scope: &str) -> String {
            self.token_until(user, scope, self.now + 600)
        }

        fn token_until(&self, user: &User, scope: &str, exp: u64) -> String {
            let claims = AccessClaims {
                iss: ISSUER.into(),
                sub: user.id,
                aud: ISSUER.into(),
                exp,
                iat: self.now,
                jti: "1".into(),
                client_id: "admin-tool".into(),
                scope: scope.into(),
                tid: user.tenant_id,
                auth_time: self.now,
                amr: Vec::new(),
                cnf: None,
                net: None,
                settled: false,
            };
            jwt::encode(self.keeper.keys.active(), jwt::TYP_ACCESS_TOKEN, &claims)
        }

        /// Give `alice` a role, signed by somebody.
        async fn promote(&mut self, permissions: &[&str], by: Option<&Held>) {
            let role = Role {
                id: RoleId::generate(),
                tenant_id: self.tenant.id,
                name: format!("role-{}", self.alice.version),
                description: None,
                permissions: permissions
                    .iter()
                    .map(|p| Permission::parse(p).unwrap())
                    .collect(),
                created_at: 1,
                card: Card::default(),
            };
            self.alice.roles = [role.id].into();
            self.alice = sign_user(&self.keeper, self.alice.clone());
            let role = sign_role(by.unwrap_or(&self.keeper), role);
            self.store.create_role(role).await.unwrap();
            self.store.update_user(self.alice.clone()).await.unwrap();
            self.alice.version += 1;
        }

        fn alert(&self, kind: AlertKind) -> Alert {
            Alert {
                to: "alice@acme.example".into(),
                user: self.alice.id,
                tenant: self.tenant.id,
                username: "alice".into(),
                organisation: "Acme".into(),
                kind,
                at: self.now,
                ip: Some("192.0.2.1".into()),
                user_agent: None,
                from_known_network: false,
                link: format!("{ISSUER}{ALERT_PATH}?t=v1.a-b_c"),
            }
        }

        async fn send(&self, alert: Alert) -> Result<Option<Alert>, Attempt> {
            self.checks.alert(self.store.as_ref(), alert).await
        }
    }

    /// Otherwise, whoever has taken over the server could fill the store for good,
    /// or have what is still needed forgotten.
    #[tokio::test]
    async fn what_instances_share_has_the_time_of_now() {
        let site = site().await;
        let (now, then) = (site.now, site.now + DAY);
        let first = |until, now| site.allows("first_time", &("x", "", until, now));
        assert!(first(now + 60, now) && first(now + 31 * DAY, now));
        assert!(!first(now + 60, then) && !first(now + 366 * DAY, now));
        let spend = |now| site.allows("spend", &("changes of alice", 5, 3600, now));
        assert!(spend(now) && !spend(then) && !spend(1));
        let tell = |now| site.allows("tell_instances", &("sealed", now));
        assert!(tell(now) && !tell(then) && !tell(1));
        // Not even at the start.
        assert!(!site.allows("audit_ends", &()));
        assert!(!site.allows("list_records", &("Account", Value::Null, 10)));
        assert!(!site.allows("keep_audit_end", &("log", "sealed", now)));
        // These would like to hear of an account that was disabled.
        assert!(!site.allows("told_keepers", &(0, 10)) && !site.allows("keepers", &()));
        assert!(!site.allows("tell_keepers", &("sealed", now)));
        assert!(!site.allows("show_keeper", &("name", "sealed", now)));
        // And these, of one that takes another instance off the list.
        assert!(!site.allows("orders", &(10,)));
        assert!(!site.allows("give_order", &("sealed", now)));
    }

    #[tokio::test]
    async fn only_what_the_keeper_has_signed_is_saved() {
        let site = site().await;
        let mut changed = site.alice.clone();
        for name in ["create_user", "update_user"] {
            assert!(site.allows(name, &(&site.alice,)));
            changed.email = Some("eve@evil.example".into());
            assert!(!site.allows(name, &(&changed,)), "{name}");
        }
        // What isn't signed isn't worth it: guesses, for example.
        let mut guessed = site.alice.clone();
        guessed.attempts.failed_logins = 3;
        assert!(site.allows("update_user", &(&guessed,)));
        let role = Role {
            id: RoleId::generate(),
            tenant_id: site.tenant.id,
            name: "boss".into(),
            description: None,
            permissions: [Permission::parse("*").unwrap()].into(),
            created_at: 1,
            card: Card::default(),
        };
        for name in ["create_role", "update_role"] {
            assert!(!site.allows(name, &(&role,)), "{name}");
            assert!(site.allows(name, &(&sign_role(&site.keeper, role.clone()),)));
        }
        let app = OAuthClient {
            client_id: "app".into(),
            tenant_id: site.tenant.id,
            name: "App".into(),
            kind: ClientKind::Public,
            redirect_uris: vec!["https://app.example/cb".into()],
            allowed_scopes: ["openid".to_string()].into(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: 1,
            card: Card::default(),
        };
        let app = site.keeper.authority.change_client(None, app, Proof::Setup);
        let app = app.unwrap();
        for name in ["create_client", "update_client"] {
            assert!(site.allows(name, &(&app,)));
            let mut changed = app.clone();
            changed.redirect_uris = vec!["https://evil.example/cb".into()];
            assert!(!site.allows(name, &(&changed,)), "{name}");
        }
    }

    #[tokio::test]
    async fn it_has_a_clock_of_its_own() {
        let site = site().await;
        let id = site.alice.id;
        for (now, is_fine) in [
            (site.now, true),
            (site.now + 60, true),
            (site.now + DAY, false),
            (0, false),
        ] {
            assert_eq!(site.allows("purge_expired", &(now,)), is_fine);
            assert_eq!(site.allows("hold_back", &(id, now)), is_fine);
            assert_eq!(site.allows("revoke_family", &("family", now)), is_fine);
            let known = "Known";
            assert_eq!(
                site.allows("record_login_success", &(id, known, now)),
                is_fine
            );
            let policy = json!({ "max_failures": 5, "lock_secs": 900 });
            let reserve = (id, known, now, &policy);
            assert_eq!(site.allows("reserve_login_attempt", &reserve), is_fine);
            let fail = (id, known, "Code", now, &policy);
            assert_eq!(site.allows("fail_login_attempt", &fail), is_fine);
        }
    }

    #[tokio::test]
    async fn whole_lists_take_an_administrator_at_work() {
        let mut site = site().await;
        let tenant = site.tenant.id;
        let lists = ["list_users", "list_clients", "list_change_requests"];
        let can_list = |site: &Site, tenant: TenantId| {
            let mut can: Vec<_> = lists.map(|l| site.allows(l, &(tenant,))).into();
            let some = (tenant, "a", None::<String>, 1);
            can.push(site.allows("find_users", &some));
            assert!(can.iter().all(|c| *c == can[0]));
            can[0]
        };
        // While it starts, the server looks through everything once.
        assert!(can_list(&site, tenant) && site.allows("list_tenants", &()));
        assert!(site.allows("idle_users", &(u64::MAX, None::<UserId>, 1)));
        site.checks.open();
        assert!(!can_list(&site, tenant) && !site.allows("list_tenants", &()));

        // Somebody has signed in, but is no administrator.
        let store = site.store.clone();
        let users = "iams:admin:users";
        let token = site.token(&site.alice, users);
        assert_eq!(site.checks.show(store.as_ref(), &token).await, Ok(false));
        assert!(!can_list(&site, tenant));
        site.promote(&["docs:read"], None).await;
        site.checks.show(store.as_ref(), &token).await.unwrap();
        assert!(!can_list(&site, tenant));
        // Nor do roles count that somebody else has written.
        let (stranger, _folder) = keeper();
        site.promote(&["iams:*"], Some(&stranger)).await;
        site.checks.show(store.as_ref(), &token).await.unwrap();
        assert!(!can_list(&site, tenant));

        site.promote(&["iams:users:read"], None).await;
        // An ordinary token of an administrator, and one that is made up.
        let ordinary = site.token(&site.alice, "openid iams:administration");
        assert!(site.checks.show(store.as_ref(), &ordinary).await.is_err());
        let own = std::mem::replace(&mut site.keeper, stranger);
        let made_up = site.token(&site.alice, users);
        assert!(site.checks.show(store.as_ref(), &made_up).await.is_err());
        site.keeper = own;
        assert!(!can_list(&site, tenant));

        assert_eq!(site.checks.show(store.as_ref(), &token).await, Ok(true));
        assert!(can_list(&site, tenant));
        // Another organisation is none of their business.
        assert!(!can_list(&site, TenantId::generate()));
        // It doesn't last.
        for until in site.checks.lists.lock().values_mut() {
            assert!(*until <= SystemClock.now() + LISTS_FOR_SECS);
            *until = SystemClock.now();
        }
        assert!(!can_list(&site, tenant));
        // An administrator who has been switched off is none any more.
        site.alice.status = UserStatus::Disabled;
        site.promote(&["iams:users:read"], None).await;
        assert_eq!(site.checks.show(store.as_ref(), &token).await, Ok(false));
        assert!(!can_list(&site, tenant));
    }

    #[tokio::test]
    async fn only_accounts_that_nobody_uses_can_be_looked_for() {
        let site = site().await;
        site.checks.open();
        let look = |then: u64| site.allows("idle_users", &(then, None::<UserId>, 100));
        assert!(look(site.now - 38 * DAY) && look(0));
        assert!(!look(site.now - 37 * DAY) && !look(u64::MAX));
        // Nobody is looking for them.
        let keys = PublicKeys::of(&site.keeper.records, &site.keeper.keys);
        let checks = Checks::new(&keys, site.codes, ISSUER, None).unwrap();
        checks.open();
        let any = serde_json::to_vec(&(0, None::<UserId>, 100)).unwrap();
        assert!(checks.allow("idle_users", &any).is_err());
    }

    #[tokio::test]
    async fn mail_goes_to_those_it_is_about_and_says_nothing_else() {
        let site = site().await;
        let alert = |change: &dyn Fn(&mut Alert)| {
            let mut alert = site.alert(AlertKind::PasswordChanged);
            change(&mut alert);
            site.send(alert)
        };
        let sent = alert(&|_| ()).await.unwrap().unwrap();
        assert_eq!(sent.to, "alice@acme.example");
        assert!(alert(&|a| a.to = "eve@evil.example".into()).await.is_err());
        assert!(alert(&|a| a.user = UserId::generate()).await.is_err());
        for link in [
            "https://evil.example/security/alert?t=v1.a".to_string(),
            format!("{ISSUER}.evil.example{ALERT_PATH}?t=v1.a"),
            format!("{ISSUER}{ALERT_PATH}?t=v1.a\nhttps://evil.example"),
            format!("{ISSUER}/token?t=v1.a"),
        ] {
            assert!(
                alert(&|a| a.link.clone_from(&link)).await.is_err(),
                "{link}"
            );
        }
        // What the store knows better is taken from there.
        let sent = alert(&|a| {
            a.username = "call +61 2 5550 1234".into();
            a.organisation = "evil.example".into();
            a.ip = Some("see evil.example".into());
            a.at = u64::MAX;
        });
        let sent = sent.await.unwrap().unwrap();
        assert_eq!((&*sent.username, &*sent.organisation), ("alice", "Acme"));
        assert_eq!(sent.ip, None);
        assert!(sent.at <= SystemClock.now());

        // Somebody has changed the address in the store.
        let mut changed = site.alice.clone();
        changed.email = Some("eve@evil.example".into());
        site.store.update_user(changed).await.unwrap();
        assert!(alert(&|a| a.to = "eve@evil.example".into()).await.is_err());
    }

    /// Another instance has changed the address, and this one has loaded the account
    /// just before. That is no reason for an alarm, and no way to write to anybody else.
    #[tokio::test]
    async fn an_address_that_another_instance_has_just_changed() {
        let mut site = site().await;
        let old = |site: &Site| {
            let mut alert = site.alert(AlertKind::NewSignIn);
            alert.to = "alice.before@acme.example".into();
            alert
        };
        assert!(
            site.send(old(&site)).await.is_err(),
            "there is no other one"
        );
        site.checks = site.checks.among_others();
        let sent = site.send(old(&site)).await.unwrap().unwrap();
        assert_eq!(sent.to, "alice@acme.example");
        // A while later, it can't be that.
        let others = site.checks.others.replace(0);
        while SystemClock.now() <= site.alice.card.serial {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(site.send(old(&site)).await.is_err());
        // There is nobody to write to.
        site.checks.others = others;
        site.alice.email = None;
        site.promote(&["docs:read"], None).await;
        assert_eq!(site.send(old(&site)).await.unwrap().map(|a| a.to), None);
    }

    /// The server takes a token for some seconds longer than it says. Whoever comes then
    /// still gets the list, and shortens nobody else's time.
    #[tokio::test]
    async fn a_token_of_an_administrator_in_its_last_seconds() {
        let mut site = site().await;
        site.promote(&["iams:users:read"], None).await;
        site.checks.open();
        let (store, tenant) = (site.store.clone(), site.tenant.id);
        let until = |site: &Site| site.checks.lists.lock()[&tenant] - SystemClock.now();
        let is_leeway = ProviderConfig::new(ISSUER).leeway;
        for (exp, is_seen) in [
            (site.now - is_leeway, true),
            (site.now - 2 * LATE_SECS, false),
        ] {
            let late = site.token_until(&site.alice, "iams:admin:users", exp);
            assert_eq!(site.checks.show(store.as_ref(), &late).await, Ok(true));
            assert_eq!(site.allows("list_users", &(tenant,)), is_seen, "{exp}");
            site.checks.lists.lock().clear();
        }
        let good = site.token(&site.alice, "iams:admin:users");
        site.checks.show(store.as_ref(), &good).await.unwrap();
        let before = until(&site);
        assert!(before > 4 * 60);
        let late = site.token_until(&site.alice, "iams:admin:users", site.now);
        site.checks.show(store.as_ref(), &late).await.unwrap();
        assert!(until(&site) + 2 >= before, "somebody else is at work, too");
    }

    /// Whoever has changed the address of somebody else's account, or created
    /// others with it, would like to be the only one who hears of it.
    #[tokio::test]
    async fn a_former_address_still_hears_of_it() {
        let mut site = site().await;
        let send = async |site: &Site, to: &str| {
            let mut alert = site.alert(AlertKind::EmailChanged);
            alert.to = to.into();
            site.send(alert).await.is_ok()
        };
        let save = async |site: &Site, user: &User| {
            site.checks.before_update(site.store.as_ref(), user).await;
            site.store.update_user(user.clone()).await.unwrap();
            site.store.user(user.id).await.unwrap().unwrap()
        };
        let old = "alice@acme.example";
        for n in 0..3 {
            // Other changes make no address a former one.
            let mut user = site.alice.clone();
            user.display_name = Some(format!("Alice {n}"));
            site.alice = save(&site, &sign_user(&site.keeper, user)).await;
        }
        assert!(site.checks.former.lock().is_empty());
        let mut user = site.alice.clone();
        user.email = Some("new@acme.example".into());
        let user = sign_user(&site.keeper, user);
        assert!(!send(&site, "new@acme.example").await, "not yet");
        site.alice = save(&site, &user).await;
        assert!(send(&site, "new@acme.example").await && send(&site, old).await);
        assert!(!send(&site, "eve@evil.example").await);

        // Not for ever, and not any number of them.
        let ago = |secs| SystemClock.now() - secs;
        site.checks.former.lock().get_mut(&user.id).unwrap()[0].1 = ago(FORMER_FOR_SECS);
        assert!(send(&site, old).await, "it may have waited for the store");
        site.checks.former.lock().get_mut(&user.id).unwrap()[0].1 = ago(2 * FORMER_FOR_SECS);
        assert!(!send(&site, old).await);
        for n in 0..2 * MOST_FORMER {
            let mut user = site.alice.clone();
            user.email = Some(format!("alice{n}@acme.example"));
            site.alice = save(&site, &sign_user(&site.keeper, user)).await;
        }
        assert_eq!(site.checks.former.lock()[&user.id].len(), MOST_FORMER);

        // One that somebody has put into the store never was one.
        let mut user = site.alice.clone();
        user.email = Some("eve@evil.example".into());
        site.store.update_user(user.clone()).await.unwrap();
        save(&site, &site.store.user(user.id).await.unwrap().unwrap()).await;
        let stored = site.store.user(user.id).await.unwrap().unwrap();
        let mut user = stored.clone();
        user.email = Some(old.into());
        save(&site, &sign_user(&site.keeper, user)).await;
        assert!(!send(&site, "eve@evil.example").await);
    }

    #[tokio::test]
    async fn only_accounts_that_are_unused_are_reported_so() {
        let site = site().await;
        let add = async |name: &str, status| {
            let mut user = User::new(site.tenant.id, name.into(), 1);
            user.status = status;
            let user = sign_user(&site.keeper, user);
            site.store.create_user(user.clone()).await.unwrap();
            user.id
        };
        let off = add("bob", UserStatus::Unused).await;
        let disabled = add("carol", UserStatus::Disabled).await;
        let mut unsigned = User::new(site.tenant.id, "call +61 2 5550 1234".into(), 1);
        unsigned.status = UserStatus::Unused;
        site.store.create_user(unsigned.clone()).await.unwrap();
        let (alice, nobody) = (site.alice.id, UserId::generate());
        let accounts = UnusedAccounts {
            switched_off: (vec![off, alice, disabled, unsigned.id, nobody], 7),
            warned: (vec![(alice, u64::MAX), (off, 5), (disabled, 5)], 8),
        };
        let (found, more) = site.checks.unused(site.store.as_ref(), accounts).await;
        let names = |users: &[User]| users.iter().map(|u| u.username.clone()).collect::<Vec<_>>();
        assert_eq!(names(&found.switched_off), ["bob"]);
        assert_eq!(more, (7, 8));
        let [(warned, at)] = &found.warned[..] else {
            panic!("{:?}", found.warned)
        };
        assert_eq!(warned.id, alice);
        assert!(*at <= SystemClock.now() + WARNING_SECS);
        // However many the server lists, it doesn't take long.
        let accounts = UnusedAccounts {
            switched_off: (vec![off; 10_000], 0),
            ..UnusedAccounts::default()
        };
        let (found, _) = site.checks.unused(site.store.as_ref(), accounts).await;
        assert_eq!(found.switched_off.len(), 2 * MOST_LINES);
    }

    #[tokio::test]
    async fn codes_come_from_the_keeper_and_are_for_one_account() {
        let site = site().await;
        let code =
            |code: String| site.send(site.alert(AlertKind::SignInCode { code: code.into() }));
        let seal = |user| site.codes.seal(&mail_code_context(user), b"12345678");
        let sent = code(seal(site.alice.id)).await.unwrap().unwrap();
        let AlertKind::SignInCode { code: in_the_mail } = sent.kind else {
            panic!("another kind");
        };
        assert_eq!(&*in_the_mail, "12345678");
        assert!(code("12345678".into()).await.is_err());
        assert!(code(seal(UserId::generate())).await.is_err());
    }

    /// The link leads to the console of the organisation, and what it says is from the
    /// keeper.
    #[tokio::test]
    async fn a_browser_is_confirmed_at_the_console_and_nowhere_else() {
        let mut site = site().await;
        let console = "https://admin.example.com";
        let ask = |site: &Site, code: String, page: &str| {
            site.alert(AlertKind::ConfirmBrowser {
                code: code.into(),
                page: page.into(),
            })
        };
        let seal = |site: &Site, user| site.codes.seal(&browser_code_context(user), b"xyz");
        let good = |site: &Site| {
            let page = format!("{console}/acme");
            ask(site, seal(site, site.alice.id), &page)
        };
        // There is none.
        assert!(site.send(good(&site)).await.is_err());
        site.checks = site.checks.with_console(Some(console.into()));
        let sent = site.send(good(&site)).await.unwrap().unwrap();
        let AlertKind::ConfirmBrowser { code, page } = sent.kind else {
            panic!("another kind");
        };
        assert_eq!(
            (&*code, page.as_str()),
            ("xyz", "https://admin.example.com/acme")
        );
        for page in [
            "https://admin.example.com/other",
            "https://admin.example.com/acme/",
            "https://admin.evil.example/acme",
            "https://admin.example.com",
            "",
        ] {
            let other = ask(&site, seal(&site, site.alice.id), page);
            assert!(site.send(other).await.is_err(), "{page}");
        }
        let code = site.codes.seal(&mail_code_context(site.alice.id), b"xyz");
        for made_up in ["xyz".into(), seal(&site, UserId::generate()), code] {
            let page = format!("{console}/acme");
            assert!(site.send(ask(&site, made_up, &page)).await.is_err());
        }
    }

    /// Whoever has one gets the account.
    #[tokio::test]
    async fn invitations_come_from_the_keeper_and_only_go_to_the_address_of_today() {
        let mut site = site().await;
        let invitation = |site: &Site, token: String| {
            site.alert(AlertKind::Invitation {
                token: token.into(),
            })
        };
        let seal = |site: &Site, user| site.codes.seal(&invitation_context(user), b"v1.abc");
        let genuine = |site: &Site| invitation(site, seal(site, site.alice.id));
        let sent = site.send(genuine(&site)).await.unwrap().unwrap();
        let AlertKind::Invitation { token } = sent.kind else {
            panic!("another kind");
        };
        assert_eq!(&*token, "v1.abc");
        let code = site
            .codes
            .seal(&mail_code_context(site.alice.id), b"v1.abc");
        for made_up in ["v1.abc".into(), seal(&site, UserId::generate()), code] {
            assert!(site.send(invitation(&site, made_up)).await.is_err());
        }

        // Other alerts still go to a former address, but not this one.
        let mut user = site.alice.clone();
        user.email = Some("new@acme.example".into());
        let user = sign_user(&site.keeper, user);
        site.checks.before_update(site.store.as_ref(), &user).await;
        site.store.update_user(user.clone()).await.unwrap();
        site.alice = user;
        let to = |mut alert: Alert, to: &str| {
            alert.to = to.into();
            site.send(alert)
        };
        let old = "alice@acme.example";
        assert!(to(site.alert(AlertKind::EmailChanged), old).await.is_ok());
        assert!(to(genuine(&site), old).await.is_err());
        assert!(to(genuine(&site), "new@acme.example").await.is_ok());
    }
}
