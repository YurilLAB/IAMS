//! A store that is gone holds up nobody.
//!
//! Without this, everybody who needs the database while it is down waits for as long as it
//! takes to give up, and one that has stopped in the middle of an answer is waited for
//! for ever. The requests pile up, and with them everything that has nothing to do with the
//! database. Here,
//!
//! * every question has a time by which there is an answer, or it is over;
//! * after the first question that went wrong for a reason that has nothing to do with it,
//!   somebody looks whether the store is there. If not, everybody else hears that at once,
//!   and one question a second finds out whether it is back.
//!
//! Nobody gets anything without the store, whatever is wrong with it: whoever can keep IAMS
//! from its database would have a key to every account otherwise.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use iams_core::model::{
    AuthCode, Browser, ChangeRequest, OAuthClient, PendingAuthorization, RefreshToken, Role,
    Tenant, User, Wrong,
};
use iams_core::policy::LockoutPolicy;
use iams_core::store::InstanceMessage;
use iams_core::{
    FoundUsers, IdleUsers, Listed, LoginGate, RecordKind, Redemption, Store, StoreError, TenantId,
    UserId,
};
use iams_fault::Mutex;
use tokio::sync::Notify;
use tokio::time::Instant;

/// There is an answer within this time. It is more than anybody would wait for a page.
const ANSWERS_WITHIN: Duration = Duration::from_secs(10);
/// The same for whole lists, and for tidying up after a flood.
const LISTS_WITHIN: Duration = Duration::from_secs(60);
/// Whether it is there at all. It may have to be looked for on other hosts.
const FOUND_WITHIN: Duration = Duration::from_secs(8);
/// While it is gone, somebody looks this often.
const LOOK_EVERY: Duration = Duration::from_secs(1);

/// A store that answers in time or not at all.
#[derive(Debug, Clone)]
pub struct Patient(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    store: Arc<dyn Store>,
    /// Why it is gone, if it is, as far as anybody knows.
    gone: Mutex<Option<StoreError>>,
    /// Somebody is looking whether it is there.
    is_looking: AtomicBool,
    /// Told when it is back.
    back: Arc<Notify>,
}

fn time_for(name: &str) -> Duration {
    let is_long = name.starts_with("list_") || matches!(name, "purge_expired" | "idle_users");
    if is_long {
        LISTS_WITHIN
    } else {
        ANSWERS_WITHIN
    }
}

impl Inner {
    async fn look(&self) -> Result<(), StoreError> {
        let answer = tokio::time::timeout(FOUND_WITHIN, self.store.ping()).await;
        let answer = answer.unwrap_or_else(|_| Err(too_late(FOUND_WITHIN)));
        // A wrong password is no reason to answer differently in the meantime.
        answer.map_err(|e| match e.is_passing() {
            true => e,
            false => StoreError::Unavailable(e.to_string()),
        })
    }

    /// See whether it is there. If it isn't, wait until it is.
    async fn look_for_it(self: Arc<Self>) {
        let began = Instant::now();
        let mut was_gone = false;
        while let Err(why) = self.look().await {
            if !std::mem::replace(&mut was_gone, true) {
                tracing::error!(error = %why, "the store is gone; looking for it every second");
            }
            *self.gone.lock() = Some(why);
            tokio::time::sleep(LOOK_EVERY).await;
        }
        *self.gone.lock() = None;
        self.is_looking.store(false, Ordering::Release);
        if was_gone {
            let secs = began.elapsed().as_secs();
            tracing::warn!(after_secs = secs, "the store can be reached again");
            self.back.notify_one();
        }
    }
}

fn too_late(limit: Duration) -> StoreError {
    StoreError::Unavailable(format!("no answer within {} seconds", limit.as_secs()))
}

impl Patient {
    /// Use this one. When it comes back after it was gone, `back` hears that: it may not be
    /// what it was.
    pub fn new(store: Arc<dyn Store>, back: Arc<Notify>) -> Self {
        Self(Arc::new(Inner {
            store,
            gone: Mutex::default(),
            is_looking: AtomicBool::default(),
            back,
        }))
    }

    async fn ask<T>(
        &self,
        name: &str,
        question: impl Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        if let Some(why) = &*self.0.gone.lock() {
            return Err(why.clone());
        }
        let limit = time_for(name);
        let answer = tokio::time::timeout(limit, question).await;
        let answer = answer.unwrap_or_else(|_| Err(too_late(limit)));
        let is_suspicious = |e: &StoreError| e != &StoreError::Busy && e.is_passing();
        if let Err(e) = &answer
            && (is_suspicious(e) || matches!(e, StoreError::Backend(_)))
            && !self.0.is_looking.swap(true, Ordering::AcqRel)
        {
            // Nobody who asks something waits for that.
            tokio::spawn(self.0.clone().look_for_it());
        }
        answer
    }
}

macro_rules! patient {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty = [$($own:ty),*] ($($pass:expr),*);)*) => {
        #[async_trait]
        impl Store for Patient {
            $(async fn $name(&self, $($arg: $ty),*) -> Result<$out, StoreError> {
                self.ask(stringify!($name), self.0.store.$name($($arg),*)).await
            })*

            async fn others_here(&self) -> Result<Vec<String>, StoreError> {
                self.ask("others_here", self.0.store.others_here()).await
            }

            async fn send_letter(&self, body: &str, now: u64) -> Result<(), StoreError> {
                self.ask("send_letter", self.0.store.send_letter(body, now)).await
            }

            async fn letters(&self, most: u32) -> Result<Vec<String>, StoreError> {
                self.ask("letters", self.0.store.letters(most)).await
            }
        }
    };
}

crate::errands::store_functions!(patient);

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use iams_core::MemoryStore;

    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Mood {
        Fine,
        Refuses,
        /// It has the question, and there is no answer.
        Silent,
        /// Only this one gets no answer.
        SlowLists,
    }

    /// A store that can be broken.
    #[derive(Debug)]
    struct Moody {
        store: MemoryStore,
        mood: Mutex<Mood>,
        asked: AtomicUsize,
    }

    impl Moody {
        async fn think(&self, name: &str) -> Result<(), StoreError> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            let mood = *self.mood.lock();
            match mood {
                Mood::Refuses => Err(StoreError::Unavailable("refused".into())),
                Mood::Silent => std::future::pending().await,
                Mood::SlowLists if name.starts_with("list_") => std::future::pending().await,
                _ => Ok(()),
            }
        }

        fn asked(&self) -> usize {
            self.asked.swap(0, Ordering::Relaxed)
        }
    }

    macro_rules! moody {
        ($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty = [$($own:ty),*] ($($pass:expr),*);)*) => {
            #[async_trait]
            impl Store for Moody {
                $(async fn $name(&self, $($arg: $ty),*) -> Result<$out, StoreError> {
                    self.think(stringify!($name)).await?;
                    self.store.$name($($arg),*).await
                })*
            }
        };
    }
    crate::errands::store_functions!(moody);

    fn store() -> (Arc<Moody>, Patient, Arc<Notify>) {
        let moody = Arc::new(Moody {
            store: MemoryStore::new(),
            mood: Mutex::new(Mood::Fine),
            asked: AtomicUsize::default(),
        });
        let back = Arc::<Notify>::default();
        (moody.clone(), Patient::new(moody, back.clone()), back)
    }

    async fn secs(secs: f64) {
        tokio::time::sleep(Duration::from_secs_f64(secs)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_a_store_that_is_gone() {
        let (moody, store, back) = store();
        for mood in [Mood::Refuses, Mood::Silent] {
            assert_eq!(store.pending("x").await, Ok(None));
            *moody.mood.lock() = mood;
            // The first one can't know.
            let began = Instant::now();
            let answer = store.pending("x").await;
            assert!(
                matches!(answer, Err(StoreError::Unavailable(_))),
                "{answer:?}"
            );
            assert!(began.elapsed() <= ANSWERS_WITHIN);
            secs(FOUND_WITHIN.as_secs_f64() + 0.1).await;
            // From then on, everybody hears it at once, and a flood doesn't reach the store.
            moody.asked();
            for _ in 0..1000 {
                let began = Instant::now();
                let answer = store.pending("x").await;
                assert!(matches!(answer, Err(StoreError::Unavailable(_))));
                assert_eq!(began.elapsed(), Duration::ZERO);
                secs(0.01).await;
            }
            assert!((1..=11).contains(&moody.asked()), "in ten seconds");
            // It comes back by itself, and nobody has to ask for that.
            *moody.mood.lock() = Mood::Fine;
            let heard = tokio::time::timeout(FOUND_WITHIN + LOOK_EVERY, back.notified()).await;
            heard.expect("whoever has to know has heard of it");
            assert_eq!(store.pending("x").await, Ok(None));
            secs(5.0).await;
            assert_eq!(moody.asked(), 2, "and nobody goes on looking");
            // And so on, whenever it is gone again.
        }
    }

    /// One question that is too hard for the store is no reason to give up on it.
    #[tokio::test(start_paused = true)]
    async fn one_slow_question_doesnt_count_for_the_others() {
        let (moody, store, _) = store();
        *moody.mood.lock() = Mood::SlowLists;
        let began = Instant::now();
        let list = store.list_tenants().await;
        assert!(matches!(list, Err(StoreError::Unavailable(_))));
        assert_eq!(began.elapsed(), LISTS_WITHIN);
        for _ in 0..10 {
            assert_eq!(store.pending("x").await, Ok(None));
            secs(1.0).await;
        }
    }

    /// Or somebody who sends nonsense would switch IAMS off for everybody.
    #[tokio::test]
    async fn an_answer_that_nobody_likes_is_still_one() {
        let (moody, store, _) = store();
        for _ in 0..50 {
            let user = store.user(UserId::generate()).await;
            assert_eq!(user, Ok(None));
            let tenant = Tenant {
                id: TenantId::generate(),
                slug: "acme".into(),
                name: "Acme".into(),
                created_at: 0,
            };
            let _ = store.create_tenant(tenant).await;
        }
        assert_eq!(moody.asked(), 100, "and nobody has looked for it");
    }
}
