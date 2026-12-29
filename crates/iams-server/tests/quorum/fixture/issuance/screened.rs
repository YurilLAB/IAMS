//! Only this disposable realm has an in-process adapter for ordinary
//! authentication evidence. Every store call goes through a scanner child.
//! Never dispatch a credential write through the evidence adapter.
use super::super::ordering;
use super::*;
use iams_core::{
    Store, StoreError,
    model::{AuthCode, RefreshToken},
};
use iams_server::{
    checks::{Checks, PublicKeys},
    errands::{self, Errands},
    operators::quorum::order::tokens::Storage,
    porter::credentials::CredentialPorter,
};

struct Porter {
    checks: Checks,
    store: Arc<dyn Store>,
    credentials: CredentialPorter,
}

#[async_trait::async_trait]
impl Errands for Porter {
    async fn run(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        self.checks.allow(name, json).unwrap();
        match name {
            "put_code" | "put_refresh" => self.credentials.run(name, json).await,
            "user"
            | "tenant"
            | "user_by_username"
            | "client"
            | "tenant_by_slug"
            | "first_time"
            | "reserve_login_attempt"
            | "fail_login_attempt"
            | "release_login_attempt"
            | "count_for_nobody"
            | "hold_back"
            | "record_login_success"
            | "spend"
            | "create_pending"
            | "pending"
            | "update_pending"
            | "take_pending"
            | "redeem_code"
            | "refresh"
            | "consume_refresh"
            | "family_marked" => errands::use_store(&*self.store, name, json).await,
            "update_user" => {
                let (user,) = errands::arguments::<(User,)>(json)?;
                let mut before = self.store.user(user.id).await.unwrap().unwrap();
                // TOTP use can advance its replay watermark. Never admit a
                // grant or factor change on this internal route.
                if let (Some(old), Some(new)) = (&mut before.mfa.totp, &user.mfa.totp) {
                    assert!(new.last_used_step >= old.last_used_step);
                    old.last_used_step = new.last_used_step;
                }
                // This synthetic account has one in-flight password/TOTP
                // attempt and no failures or lockouts to clear.
                if before.attempts.pending_attempts == 1 {
                    before.attempts.pending_attempts = 0;
                    before.attempts.pending_since = None;
                }
                before.card = user.card.clone();
                before.last_use = user.last_use.clone();
                before.updated_at = user.updated_at;
                if before != user {
                    return errands::result(&Result::<(), _>::Err(StoreError::Invalid(
                        "unexpected authentication write".into(),
                    )));
                }
                errands::use_store(&*self.store, name, json).await
            }
            _ => {
                eprintln!("refused unexpected test method {name}");
                errands::result(&Result::<(), _>::Err(StoreError::Invalid(
                    "unsupported".into(),
                )))
            }
        }
    }
}
pub(super) async fn attach(
    split: bool,
    pool: &PgPool,
    schema: &str,
    view: &Issuance,
    prior: &T,
    keys: &KeyRing,
) -> (Arc<dyn Store>, ordering::SessionTask) {
    let public = PublicKeys::of(prior.setup.records_key(), keys);
    let checks = Checks::new(&public, SealKey::new(&[5; 32]), ISSUER, None).unwrap();
    checks.open();
    let writer = Storage::new(pool.clone(), schema.to_owned(), view.clone());
    let credentials = CredentialPorter::new(view.clone(), writer, |why| {
        assert_eq!(why, "different credential")
    });
    let porter = Arc::new(Porter {
        checks,
        store: prior.store.clone(),
        credentials,
    });
    let (client, task) = ordering::channel(split, porter).await;
    (Arc::new(client), task)
}
pub(super) async fn confirm_code(t: &T, pool: &PgPool, schema: &str) {
    let row = query(&format!(
        "SELECT data FROM {schema}.auth_codes WHERE NOT used"
    ))
    .fetch_one(pool)
    .await
    .unwrap();
    let code = row.get::<Json<AuthCode>, _>("data").0;
    let mut changed = code.clone();
    changed.expires_at += 1;
    assert!(t.store.put_code(changed).await.is_err());
    let mut changed = code.clone();
    changed.nonce = Some("changed".into());
    assert!(t.store.put_code(changed).await.is_err());
    // A previously authorized caller still needs the current bundle.
    let sql = format!("SELECT votes FROM {schema}.releases WHERE output=$1");
    let output = b64::decode(&code.code_hash).unwrap();
    let votes = query(&sql)
        .bind(&output)
        .fetch_one(pool)
        .await
        .unwrap()
        .get::<Json<Vec<Vote>>, _>("votes")
        .0;
    let sql = format!("UPDATE {schema}.releases SET votes=$2 WHERE output=$1");
    query(&sql)
        .bind(&output)
        .bind(Json(&votes[..2]))
        .execute(pool)
        .await
        .unwrap();
    assert!(t.store.put_code(code.clone()).await.is_err());
    query(&sql)
        .bind(&output)
        .bind(Json(&votes))
        .execute(pool)
        .await
        .unwrap();
    t.store.put_code(code).await.unwrap();
}
pub(super) async fn confirm_refresh(t: &T, pool: &PgPool, schema: &str) {
    let row = query(&format!(
        "SELECT data FROM {schema}.refresh_tokens WHERE NOT consumed"
    ))
    .fetch_one(pool)
    .await
    .unwrap();
    let token = row.get::<Json<RefreshToken>, _>("data").0;
    for change in [
        (|t: &mut RefreshToken| t.family_id.push('x')) as fn(&mut RefreshToken),
        |t| t.mark.push('x'),
        |t| t.grant.push('x'),
        |t| t.scopes.push("iams:admin".into()),
        |t| t.user_id = UserId::generate(),
        |t| t.issued_at += 1,
        |t| t.expires_at += 1,
        |t| t.consumed = true,
    ] {
        let mut changed = token.clone();
        change(&mut changed);
        assert!(t.store.put_refresh(changed).await.is_err());
    }
    t.store.put_refresh(token.clone()).await.unwrap();
    // A still-valid vote set and an exact row are insufficient after
    // fencing. This change occurs only in the disposable test schema.
    let sql = format!("UPDATE {schema}.epochs SET enabled=$1 WHERE epoch=1");
    query(&sql).bind(false).execute(pool).await.unwrap();
    assert!(t.store.put_refresh(token.clone()).await.is_err());
    query(&sql).bind(true).execute(pool).await.unwrap();
    t.store.put_refresh(token).await.unwrap();
}
