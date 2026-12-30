//! Login evidence for one pinned account and one personal client. Only the
//! credential verifier receives internal records. Releasing a login code or a
//! refresh credential is a different, independently screened operation.
mod policy;
use super::*;
use crate::{
    checks::{Checks, PublicKeys},
    errands::{self, Errands, arguments, result},
};
use iams_core::{
    Redemption, Store, StoreError, TenantId, UserId,
    model::{AuthCode, Browser, OAuthClient, PendingAuthorization, RefreshToken, User, Wrong},
    policy::LockoutPolicy,
};
use iams_crypto::{KeyRing, SigningKey, random};
use iams_store_postgres::PostgresStore;
use sqlx_core::query::query;
use std::sync::Arc;

enum Credential {
    Scoped,
    Missing,
}

pub(super) struct Reader {
    permit: Permit,
    subject: UserId,
    view: Issuance,
    checks: Checks,
    pool: PgPool,
    store: PostgresStore,
    writer: errands::Client,
    accepted: AtomicU64,
    refused: AtomicU64,
    alarms: Arc<AtomicU64>,
    reporter: family::Reporter,
}
impl Reader {
    pub(super) async fn open(
        (gate, permit): (Plan, Permit),
        view: Issuance,
        pool: PgPool,
        writer: UnixStream,
        exit: UnixStream,
        alarms: Arc<AtomicU64>,
        reporter: family::Reporter,
    ) -> io::Result<Self> {
        let subject = gate.subject.ok_or_else(invalid)?;
        let public =
            VerifyingKey::from_bytes(Algorithm::EdDSA, &gate.signer).map_err(|_| invalid())?;
        let jwt = KeyRing::new(SigningKey::held_elsewhere(public));
        let keys = PublicKeys::of(&view.records, &jwt);
        // The shared checks normally have a code-opening key for alert
        // delivery. This role has no delivery methods or deployed code key.
        let checks = Checks::new(
            &keys,
            SealKey::new(&random::bytes()),
            &view.policy.issuer,
            None,
        )
        .map_err(|_| invalid())?;
        checks.open();
        let store = PostgresStore::for_evidence(pool.clone(), &gate.database.schema)
            .await
            .map_err(|_| invalid())?;
        let writer = errands::Client::with_screening(
            tokio::net::UnixStream::from_std(writer)?,
            Some(errands::ONE_BY_ONE),
            move |_| {
                let _ = exit.shutdown(std::net::Shutdown::Both);
            },
        );
        let reader = Self {
            subject,
            permit,
            view,
            checks,
            pool,
            store,
            writer,
            alarms,
            reporter,
            accepted: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        };
        reader.account().await.ok_or_else(invalid)?;
        reader.client().await.ok_or_else(invalid)?;
        Ok(reader)
    }
    pub(super) fn counts(&self) -> (u64, u64) {
        (
            self.accepted.load(Ordering::Relaxed),
            self.refused.load(Ordering::Relaxed),
        )
    }
    async fn current(&self) -> bool {
        let Ok(Some(tx)) = self
            .permit
            .current(&self.pool, &self.view, self.permit.window.clone())
            .await
        else {
            return false;
        };
        tx.commit().await.is_ok()
    }
    async fn account(&self) -> Option<User> {
        let user = self.store.user(self.subject).await.ok()??;
        self.view.account(&user).then_some(user)
    }
    async fn client(&self) -> Option<OAuthClient> {
        let policy = &self.view.policy;
        let client = self.store.client(&policy.client).await.ok()??;
        self.view.client(&client).then_some(client)
    }

    async fn dispatch(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        if !self.current().await {
            return None;
        }
        match name {
            // The fenced transaction above already checked PostgreSQL
            // and all three logins. Do not read any account for health.
            "ping" => return result(&Ok::<_, StoreError>(())),
            "user" => {
                let (id,) = arguments::<(UserId,)>(json)?;
                if id != self.subject {
                    return None;
                }
                return result(&Ok::<_, StoreError>(Some(self.account().await?)));
            }
            "user_by_username" => {
                let (tenant, username) = arguments::<(TenantId, String)>(json)?;
                let user = self.account().await?;
                return result(&Ok::<_, StoreError>(
                    (user.tenant_id == tenant && user.username == username).then_some(user),
                ));
            }
            "client" => {
                let (id,) = arguments::<(String,)>(json)?;
                let client = self.client().await?;
                return result(&Ok::<_, StoreError>(
                    (client.client_id == id).then_some(client),
                ));
            }
            "update_user" => {
                let (user,) = arguments::<(User,)>(json)?;
                if !Self::watermark(self.account().await?, &user, SystemClock.now()) {
                    return None;
                }
                return result(&self.store.update_user(user).await);
            }
            "pending" | "take_pending" => {
                let (id,) = arguments::<(String,)>(json)?;
                let value = if name == "pending" {
                    self.store.pending(&id).await
                } else {
                    self.store.take_pending(&id).await
                };
                let now = SystemClock.now();
                match value {
                    // People leave the page open for longer. That is over, and no reason for
                    // an alarm.
                    Ok(Some(p)) if p.expires_at <= now && self.view.policy.was_pending(&p) => {
                        return result(&Ok::<Option<PendingAuthorization>, StoreError>(None));
                    }
                    Ok(Some(p)) if !self.view.policy.pending(&p, now) => return None,
                    value => return result(&value),
                }
            }
            "create_pending" | "update_pending" => {
                let (p,) = arguments::<(PendingAuthorization,)>(json)?;
                if !self.view.policy.pending(&p, SystemClock.now()) {
                    return None;
                }
            }
            "redeem_code" | "consume_refresh" => {
                let (hash,) = arguments::<(String,)>(json)?;
                if matches!(self.credential(name, &hash).await?, Credential::Missing) {
                    return if name == "redeem_code" {
                        result(&Ok::<_, StoreError>(Redemption::<AuthCode>::Missing))
                    } else {
                        result(&Ok::<_, StoreError>(Redemption::<RefreshToken>::Missing))
                    };
                }
                // Persist the refusal before returning a replay. The caller
                // may disappear without sending a follow-up revoke_family.
                if name == "redeem_code" {
                    let outcome = self.store.redeem_code(&hash).await;
                    if let Ok(Redemption::Replayed(c)) = &outcome {
                        self.alarms.fetch_add(1, Ordering::Relaxed);
                        self.reporter.refuse(&c.code_hash).ok()?;
                    }
                    return result(&outcome);
                }
                let outcome = self.store.consume_refresh(&hash).await;
                if let Ok(Redemption::Replayed(t)) = &outcome {
                    self.alarms.fetch_add(1, Ordering::Relaxed);
                    self.reporter.refuse(&t.family_id).ok()?;
                }
                return result(&outcome);
            }
            "family_marked" => {
                // A missing rotated token can still belong to a known
                // family. Preserve replay handling without releasing a
                // foreign credential or granting access to the full table.
                let (mark,) = arguments::<(String,)>(json)?;
                if !Policy::token(&mark) {
                    return None;
                }
                let family = self.store.family_marked(&mark).await;
                if let Ok(Some(t)) = &family {
                    if t.user_id != self.subject
                        || t.tenant_id != self.view.policy.tenant
                        || t.client_id != self.view.policy.client
                        || t.mark != mark
                    {
                        return None;
                    }
                    self.alarms.fetch_add(1, Ordering::Relaxed);
                    self.reporter.refuse(&t.family_id).ok()?;
                    // Never return the matching record to a caller who
                    // presented only a series fingerprint.
                    return result(&Err::<Option<RefreshToken>, _>(StoreError::Backend(
                        "local hold pending authorized family revocation".into(),
                    )));
                }
                return result(&family);
            }
            "revoke_family" => {
                let (family, _) = arguments::<(String, u64)>(json)?;
                if !matches!(
                    self.credential("redeem_code", &family).await?,
                    Credential::Scoped
                ) {
                    return None;
                }
                self.reporter.refuse(&family).ok()?;
                // A local hold cannot stand in for an authorized, committed
                // revocation. Never report a count or confirm shared success.
                return result(&Err::<usize, _>(StoreError::Backend(
                    "local hold pending authorized family revocation".into(),
                )));
            }
            "put_code" | "put_refresh" => {
                // Only the independently confined writer has insert rights.
                return errands::use_store(&self.writer, name, json).await;
            }
            _ if self.view.policy.attempt(name, json, SystemClock.now()) => {}
            _ => return None,
        }
        errands::use_store(&self.store, name, json).await
    }
}

#[async_trait::async_trait]
impl Errands for Reader {
    async fn run(&self, name: &str, json: &[u8]) -> Option<errands::Bytes> {
        if !crate::scanner::schema(name, json) || self.checks.allow(name, json).is_err() {
            self.alarms.fetch_add(1, Ordering::Relaxed);
            self.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let window = &self.permit.window;
        if let Some(reply) = self.dispatch(name, json).await
            && window.contains(&SystemClock.now())
        {
            self.accepted.fetch_add(1, Ordering::Relaxed);
            return Some(reply);
        }
        self.refused.fetch_add(1, Ordering::Relaxed);
        self.alarms.fetch_add(1, Ordering::Relaxed);
        result(&Err::<(), _>(StoreError::Invalid(
            "unsupported login evidence".into(),
        )))
    }
}
