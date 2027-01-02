//! Shared test harness.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
use std::collections::BTreeSet;
use std::sync::Arc;

use iams_audit::{AuditLog, MemorySink, outside};
use iams_core::model::{ClientKind, OAuthClient, PendingAuthorization, Tenant, User};
use iams_core::password::PasswordHasher;
use iams_core::{Clock, ManualClock, MemoryStore, Store, TenantId};
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, b64, hash, hpke};
use iams_oidc::authority::{
    Authority, Configured, GuardedStore, Journal, Keys, LocalAuthority, Proof, Rules, Source,
    TYPED_PASSWORD, Typing,
};
use iams_oidc::authorize::{AuthorizeOutcome, AuthorizeParams};
use iams_oidc::defence::{NOTABLE, NewBrowserCode, kind_of};
use iams_oidc::login::{LoginOutcome, PasswordForm};
use iams_oidc::pages::Pages;
use iams_oidc::token::{BasicCredentials, TokenError, TokenRequest, TokenResponse};
use iams_oidc::{PasskeyPolicy, Provider, ProviderConfig};

pub const ISSUER: &str = "https://id.acme.example";
pub const PASSWORD: &str = "correct horse battery staple";
pub const START: u64 = 1_800_000_000;
/// What decoys are made from.
pub const DECOYS: [u8; 32] = [3; 32];
pub const WEB_REDIRECT: &str = "https://app.acme.example/callback";
pub const SPA_REDIRECT: &str = "http://localhost:5173/cb";

pub struct H {
    pub p: Provider,
    /// The one that `p` asks.
    pub authority: Arc<LocalAuthority>,
    /// The same, before the server listens: signs whatever a test needs.
    pub setup: Arc<LocalAuthority>,
    /// The store without a guard, for tests that tamper with it.
    pub raw: Arc<dyn Store>,
    pub clock: Arc<ManualClock>,
    pub audit: Arc<MemorySink>,
    pub user: User,
    pub web_secret: String,
    /// What the authority keeps for its next start.
    journal: tempfile::NamedTempFile,
}

pub async fn harness() -> H {
    harness_with(PasswordHasher::insecure_fast_for_tests()).await
}

/// Harness with a specific hasher. A slower hasher widens race windows so
/// concurrency tests are deterministic.
pub async fn harness_with(hasher: PasswordHasher) -> H {
    harness_with_arc(hasher, default_store().await).await
}

/// Harness over a specific in-memory store (e.g. with simulated latency).
pub async fn harness_with_store(hasher: PasswordHasher, store: MemoryStore) -> H {
    harness_with_arc(hasher, Arc::new(store)).await
}

impl H {
    /// What the first page brings back.
    fn brought_back(&self, page: &str) -> Option<PendingAuthorization> {
        self.p.pages.as_ref().and_then(|p| p.read(page))
    }

    /// The ID of the sign-in that this page belongs to.
    pub fn id_of(&self, page: &str) -> String {
        let first = self.brought_back(page);
        first.map_or_else(|| page.to_string(), |p| p.id)
    }

    /// That sign-in, if the store has it.
    pub async fn stored(&self, page: &str) -> Option<PendingAuthorization> {
        self.raw.pending(&self.id_of(page)).await.unwrap()
    }

    /// The same, or else what the page brings back.
    pub async fn flow(&self, page: &str) -> PendingAuthorization {
        let stored = self.stored(page).await;
        stored.or_else(|| self.brought_back(page)).unwrap()
    }

    /// Have the authority go by the settings of `p`, after changing them.
    pub fn apply_settings(&self) {
        let recheck = self.p.breached.is_some();
        let rules = Rules::new(&self.p.config, recheck, None);
        self.authority.set_rules(rules);
    }

    /// Sign an account as a test wants it.
    pub fn signed(&self, user: User) -> User {
        *ask(&self.setup)
            .change_user(None, Box::new(user), Proof::Setup)
            .unwrap()
    }

    /// Save an account as a test wants it.
    pub async fn put_user(&self, user: User) {
        let user = self.signed(user);
        self.p.store.update_user(user).await.unwrap();
    }

    /// The authority as it is after a restart: with the same keys and files, and
    /// nothing that it remembers.
    pub fn restarted(&self) -> LocalAuthority {
        self.restarted_with(|_| {})
    }

    /// The same, and `before` anybody can reach it.
    pub fn restarted_with(&self, before: impl FnOnce(&dyn Authority)) -> LocalAuthority {
        let authority = self.starting();
        before(ask(&authority));
        ask(&authority).open_for_business().unwrap();
        authority
    }

    /// The same before anybody can reach the server.
    pub fn starting(&self) -> LocalAuthority {
        let (keys, hasher) = (self.p.keys.clone(), self.p.hasher.clone());
        let rules = Rules::new(&self.p.config, false, None);
        let (clock, audit) = (self.clock.clone(), self.p.audit.clone());
        LocalAuthority::new(test_keys(keys), hasher, rules, clock, audit)
            .with_history(&self.audit.records())
            .with_journal(open_journal(&self.journal))
            .unwrap()
    }

    /// The one that goes on after somebody has got at all the keys: it has none of them.
    pub fn with_other_keys(&self) -> LocalAuthority {
        let keys = Keys {
            tokens: self.p.keys.clone(),
            records: SigningKey::from_secret_bytes(Algorithm::EdDSA, &[18; 32]).unwrap(),
            seal: SealKey::new(&[19; 32]),
            typing: [14; 32].into(),
            decoys: DECOYS.into(),
            saml: [15; 32].into(),
        };
        let rules = Rules::new(&self.p.config, false, None);
        let sink = Box::new(MemorySink::default());
        let log = Arc::new(AuditLog::new([17; 32], sink, None));
        LocalAuthority::new(keys, self.p.hasher.clone(), rules, self.clock.clone(), log)
    }

    /// Another start, with this list of what the configuration file has created.
    pub fn starting_with(&self, configured: Configured, before: impl FnOnce(&dyn Authority)) {
        let (keys, hasher) = (self.p.keys.clone(), self.p.hasher.clone());
        let rules = Rules::new(&self.p.config, false, None);
        let (clock, audit) = (self.clock.clone(), self.p.audit.clone());
        let authority = LocalAuthority::new(test_keys(keys), hasher, rules, clock, audit);
        before(ask(&authority.with_configured(configured)));
    }

    /// These two know from now on that the other one is there, as they do some seconds after
    /// a start.
    pub fn introduce(&self, other: &LocalAuthority) {
        let both = [ask(&self.authority), ask(other)];
        let [ours, theirs] = both.map(|a| a.tell_keepers(None, vec![]).unwrap().sign);
        let [us, them] = both;
        us.hear_keepers(vec![], Some(vec![theirs])).unwrap();
        them.hear_keepers(vec![], Some(vec![ours])).unwrap();
    }

    /// The authority of another instance, and its audit log. This one knows it.
    pub fn elsewhere(&self) -> (LocalAuthority, Arc<MemorySink>) {
        let (keys, hasher) = (self.p.keys.clone(), self.p.hasher.clone());
        let rules = Rules::new(&self.p.config, false, None);
        let sink = Arc::new(MemorySink::default());
        let log = Arc::new(AuditLog::new([7; 32], Box::new(sink.clone()), None));
        let clock = self.clock.clone();
        let authority = LocalAuthority::new(test_keys(keys), hasher, rules, clock, log);
        ask(&authority).open_for_business().unwrap();
        self.introduce(&authority);
        (authority, sink)
    }

    /// The authority of another instance that sends its audit log to a collector, which is
    /// `needed` for giving somebody powers or not.
    pub fn with_collector(&self, needed: bool) -> Sending {
        let file = || tempfile::tempfile().unwrap();
        let key = |n| SigningKey::from_secret_bytes(Algorithm::EdDSA, &[n; 32]).unwrap();
        let reader = hpke::PrivateKey::derive(&[42; 32]).public().to_vec();
        let files = outside::Files {
            // What is new is in memory as well.
            log: file(),
            tags: file(),
            key: file(),
        };
        let queue = Arc::new(outside::Queue::open(files, &reader, 0).unwrap());
        let sink = Arc::new(MemorySink::default());
        let both = outside::also(Box::new(sink.clone()), queue.clone());
        let settings = outside::SenderSettings {
            collector: outside::CollectorKey::of("log.example.org", &key(1)),
            name: "one".into(),
            key: key(2),
            reader,
            alarm_after: 60,
            alarms: iams_oidc::authority::URGENT,
        };
        let now = self.clock.now();
        let sender = outside::Sender::open(settings, queue, file(), None, now).unwrap();
        let (keys, hasher) = (self.p.keys.clone(), self.p.hasher.clone());
        let rules = Rules::new(&self.p.config, false, None);
        let log = Arc::new(AuditLog::new([7; 32], both, None));
        let clock = self.clock.clone();
        let authority = LocalAuthority::new(test_keys(keys), hasher, rules, clock, log);
        let authority = authority.with_collector(sender, needed);
        ask(&authority).open_for_business().unwrap();
        self.introduce(&authority);
        let folder = tempfile::tempdir().unwrap();
        let settings = outside::CollectorSettings {
            name: "log.example.org".into(),
            instances: [("one".into(), key(2).verifying_key().clone())].into(),
            silent_after: 60,
            most_per_day: u64::MAX,
            fsync: false,
        };
        let collector = outside::Collector::open(folder.path(), settings, key(1), now);
        Sending {
            authority,
            audit: sink,
            collector: collector.unwrap(),
            _folder: folder,
        }
    }

    /// The seed of an authenticator app, as it is stored.
    pub fn sealed_seed(&self, user: iams_core::UserId, seed: &[u8]) -> String {
        let seed = b64::encode(seed);
        self.p.authority.seal_totp(user, seed).unwrap()
    }
}

/// An authority and the collector that gets its audit log.
pub struct Sending {
    pub authority: LocalAuthority,
    pub audit: Arc<MemorySink>,
    pub collector: outside::Collector,
    _folder: tempfile::TempDir,
}

impl Sending {
    /// Carry the next parcel there, and the answer back. Says whether there was one.
    pub fn carry(&mut self, now: u64) -> bool {
        let Some(parcel) = ask(&self.authority).parcel().unwrap() else {
            return false;
        };
        let answer = self.collector.take(&parcel, now, &mut Vec::new()).unwrap();
        let answer = serde_json::to_string(&answer).unwrap();
        ask(&self.authority).parcel_answered(Ok(answer)).unwrap();
        true
    }

    /// Nobody gets through.
    pub fn fail(&self, why: &str) {
        ask(&self.authority).parcel().unwrap();
        ask(&self.authority)
            .parcel_answered(Err(why.into()))
            .unwrap();
    }

    pub fn count(&self, action: &str) -> usize {
        let records = self.audit.records();
        records.iter().filter(|r| r.action == action).count()
    }
}

pub fn ask(authority: &LocalAuthority) -> &dyn Authority {
    authority
}

fn open_journal(file: &tempfile::NamedTempFile) -> Journal {
    let mut options = std::fs::File::options();
    let file = options.read(true).write(true).open(file.path());
    Journal::read(file.unwrap()).unwrap()
}

pub fn test_keys(tokens: Arc<KeyRing>) -> Keys {
    Keys {
        tokens,
        records: SigningKey::from_secret_bytes(Algorithm::EdDSA, &[8; 32]).unwrap(),
        seal: SealKey::new(&[9; 32]),
        typing: [4; 32].into(),
        decoys: DECOYS.into(),
        saml: [6; 32].into(),
    }
}

/// Harness over any store.
pub async fn harness_with_arc(hasher: PasswordHasher, raw: Arc<dyn Store>) -> H {
    harness_with_sources(hasher, raw, |_| Vec::new()).await
}

/// Harness with systems that say who works at Acme.
pub async fn harness_with_sources(
    hasher: PasswordHasher,
    raw: Arc<dyn Store>,
    sources: impl FnOnce(TenantId) -> Vec<Source>,
) -> H {
    let add = |authority: &dyn Authority, user: &User| {
        for source in sources(user.tenant_id) {
            authority.add_source(source).unwrap();
        }
    };
    harness_before(hasher, raw, add).await
}

/// Harness with whatever the authority has to hear `before` anybody can reach it, from
/// somebody who knows Alice.
pub async fn harness_before(
    hasher: PasswordHasher,
    raw: Arc<dyn Store>,
    before: impl FnOnce(&dyn Authority, &User),
) -> H {
    let clock = Arc::new(ManualClock::new(START));
    let audit = Arc::new(MemorySink::default());
    let config = ProviderConfig {
        login_min_response: std::time::Duration::ZERO,
        // The passkey page would come before every redirect; its own
        // tests switch it on.
        passkeys: PasskeyPolicy::Off,
        // Its own tests switch this on, too.
        new_browser_code: NewBrowserCode::Never,
        ..ProviderConfig::new(ISSUER)
    };
    let keys = Arc::new(KeyRing::new(SigningKey::generate(Algorithm::EdDSA)));
    let log = Arc::new(
        AuditLog::new([7; 32], Box::new(audit.clone()), None)
            .watching(NOTABLE)
            .sorted_by(kind_of),
    );
    let authority = || {
        LocalAuthority::new(
            test_keys(keys.clone()),
            hasher.clone(),
            Rules::new(&config, false, None),
            clock.clone(),
            log.clone(),
        )
    };
    let journal = tempfile::NamedTempFile::new().unwrap();
    let (setup, authority) = (authority(), authority());
    let authority = authority.with_journal(open_journal(&journal));
    let (setup, authority) = (Arc::new(setup), Arc::new(authority.unwrap()));
    let store: Arc<dyn Store> = Arc::new(GuardedStore::new(
        raw.clone(),
        authority.records_key().clone(),
        log.clone(),
        clock.clone(),
    ));
    let sign_client = |client| {
        let signed = ask(&setup).change_client(None, client, Proof::Setup);
        signed.unwrap()
    };
    let tenant = Tenant {
        id: TenantId::generate(),
        slug: "acme".into(),
        name: "Acme".into(),
        created_at: START,
    };
    store.create_tenant(tenant.clone()).await.unwrap();
    let mut user = User::new(tenant.id, "alice".into(), START);
    user.email = Some("alice@acme.example".into());
    user.display_name = Some("Alice".into());
    user.password_hash = Some(hasher.hash(PASSWORD).unwrap());
    let user = *ask(&setup)
        .change_user(None, Box::new(user), Proof::Setup)
        .unwrap();
    store.create_user(user.clone()).await.unwrap();

    let scopes: BTreeSet<String> = ["openid", "profile", "email", "offline_access"]
        .into_iter()
        .map(String::from)
        .collect();
    let web_secret = iams_crypto::random::token();
    store
        .create_client(sign_client(OAuthClient {
            client_id: "web".into(),
            tenant_id: tenant.id,
            name: "Acme Web".into(),
            kind: ClientKind::Confidential {
                secret_hash: hasher.hash(&web_secret).unwrap(),
            },
            redirect_uris: vec![WEB_REDIRECT.into()],
            allowed_scopes: scopes.clone(),
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: START,
            card: Default::default(),
        }))
        .await
        .unwrap();
    store
        .create_client(sign_client(OAuthClient {
            client_id: "spa".into(),
            tenant_id: tenant.id,
            name: "Acme SPA".into(),
            kind: ClientKind::Public,
            redirect_uris: vec![SPA_REDIRECT.into()],
            allowed_scopes: scopes,
            backchannel_logout_uri: None,
            networks: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            own_sign_in: false,
            created_at: START,
            card: Default::default(),
        }))
        .await
        .unwrap();

    before(ask(&authority), &user);
    ask(&authority).open_for_business().unwrap();
    let p = Provider {
        watch: Arc::default(),
        pages: Some(Arc::new(Pages::new(&ask(&authority).watch_key().unwrap()))),
        store,
        authority: authority.clone(),
        keys,
        clock: clock.clone(),
        hasher,
        queues: Arc::default(),
        audit: log,
        breached: None,
        screened: Arc::default(),
        key_keepers: Arc::default(),
        alerts: None,
        config,
    };
    H {
        p,
        authority,
        setup,
        raw,
        clock,
        audit,
        user,
        web_secret,
        journal,
    }
}

pub fn pkce() -> (String, String) {
    let verifier = iams_crypto::random::token();
    let challenge = hash::pkce_s256(&verifier);
    (verifier, challenge)
}

pub fn params(client: &str, redirect: &str, scope: &str, challenge: &str) -> AuthorizeParams {
    AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(client.into()),
        redirect_uri: Some(redirect.into()),
        scope: Some(scope.into()),
        state: Some("st4te".into()),
        nonce: Some("n0nce".into()),
        code_challenge: Some(challenge.into()),
        code_challenge_method: Some("S256".into()),
        ..AuthorizeParams::default()
    }
}

/// Start a flow, returning (pending id, flow cookie).
pub async fn start(
    h: &H,
    client: &str,
    redirect: &str,
    scope: &str,
    challenge: &str,
) -> (String, String) {
    match h
        .p
        .authorize(params(client, redirect, scope, challenge))
        .await
        .unwrap()
    {
        AuthorizeOutcome::Login {
            page,
            flow_secret,
            client_name,
            ..
        } => {
            assert!(client_name.starts_with("Acme"));
            (page, flow_secret)
        }
        other => panic!("expected login, got {other:?}"),
    }
}

pub async fn password(h: &H, pending: &str, cookie: &str, pw: &str) -> LoginOutcome {
    h.p.submit_password(
        PasswordForm {
            pending: pending.into(),
            username: "Alice".into(),
            password: pw.into(),
            sealed: String::new(),
        },
        Some(cookie),
        Some("203.0.113.9".into()),
    )
    .await
    .unwrap()
}

pub fn query_param(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

pub fn code_from(outcome: LoginOutcome) -> String {
    match outcome {
        LoginOutcome::Redirect(url, _) => {
            assert!(url.starts_with(WEB_REDIRECT) || url.starts_with(SPA_REDIRECT));
            assert_eq!(query_param(&url, "state").as_deref(), Some("st4te"));
            assert_eq!(query_param(&url, "iss").as_deref(), Some(ISSUER));
            query_param(&url, "code").unwrap()
        }
        other => panic!("expected redirect, got {other:?}"),
    }
}

pub fn web_creds(h: &H) -> Option<BasicCredentials> {
    Some(BasicCredentials {
        client_id: "web".into(),
        client_secret: h.web_secret.as_str().into(),
    })
}

pub fn code_request(code: &str, verifier: &str, redirect: &str) -> TokenRequest {
    TokenRequest {
        grant_type: Some("authorization_code".into()),
        code: Some(code.into()),
        redirect_uri: Some(redirect.into()),
        code_verifier: Some(verifier.into()),
        ..TokenRequest::default()
    }
}

pub fn oauth_error(r: Result<TokenResponse, TokenError>) -> &'static str {
    match r {
        Err(TokenError::OAuth(e)) => e.error,
        Err(TokenError::Internal(e)) => panic!("internal error: {e}"),
        Ok(_) | Err(TokenError::Unconfirmed { .. }) => panic!("expected an OAuth error"),
    }
}

/// Full happy path for the confidential client; returns the token response.
pub async fn sign_in_web(h: &H, scope: &str) -> TokenResponse {
    let (verifier, challenge) = pkce();
    let (pending, cookie) = start(h, "web", WEB_REDIRECT, scope, &challenge).await;
    let code = code_from(password(h, &pending, &cookie, PASSWORD).await);
    h.p.token(
        code_request(&code, &verifier, WEB_REDIRECT),
        web_creds(h),
        None,
    )
    .await
    .unwrap()
}

/// Store for protocol tests: in-memory by default; a fresh PostgreSQL schema
/// when `IAMS_TEST_STORE=postgres` (and `IAMS_TEST_DATABASE_URL`) are set, so
/// every protocol and attack test can be run against both backends.
pub async fn default_store() -> std::sync::Arc<dyn iams_core::Store> {
    if std::env::var("IAMS_TEST_STORE").as_deref() == Ok("postgres") {
        let url = std::env::var("IAMS_TEST_DATABASE_URL")
            .expect("IAMS_TEST_STORE=postgres needs IAMS_TEST_DATABASE_URL");
        // Not the process ID: the system gives those out again.
        let schema = format!("p{}", iams_core::UserId::generate()).replace('-', "");
        let store = iams_store_postgres::PostgresStore::connect(
            &url,
            iams_store_postgres::PostgresOptions {
                max_connections: 4,
                // Some tests want far more at once, on a machine that may
                // be busy with others.
                acquire_timeout: std::time::Duration::from_secs(60),
                schema: Some(schema),
                ..Default::default()
            },
        )
        .await
        .expect("connect to test database");
        iams_core::conformance::observed("pg-oidc");
        std::sync::Arc::new(store)
    } else {
        std::sync::Arc::new(iams_core::MemoryStore::new())
    }
}

pub fn encrypt(typing: &Typing, password: &str) -> String {
    let key = b64::decode(&typing.key).unwrap();
    let text = serde_json::json!({ "password": password }).to_string();
    let challenge = typing.challenge.as_bytes();
    let sealed = hpke::testing::seal(&key, TYPED_PASSWORD, challenge, text.as_bytes());
    b64::encode(sealed)
}
