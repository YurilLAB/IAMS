//! Who gets to ask the store next.
//!
//! The store answers only so many questions at once. If all who want something stood in one
//! queue, whoever sends enough requests of the cheapest kind would keep everybody waiting: the
//! applications, the administrators, and what IAMS has to do for itself. So there is a queue for
//! each kind of request, and they take turns. As long as there is room, nobody waits.
//!
//! Within a queue, the oldest request goes first, with everything it asks. What has begun gets
//! done, and what can't be done in time is refused before it has cost anything.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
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
use iams_oidc::discovery::{
    AUTHORIZE_PATH, INTROSPECT_PATH, LOGIN_PATH, REVOKE_PATH, SAML_ANSWER_PATH, SESSION_BIND_PATH,
    SESSION_REFRESH_PATH, TOKEN_PATH, USERINFO_PATH,
};
use tokio::sync::oneshot;

/// Kinds of requests, by who can send how many of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// The first page and whatever else anybody can open.
    Opening,
    /// Somebody has entered something.
    SigningIn,
    /// Applications, for people who have signed in.
    Applications,
    /// Administrators, people with their own account, and the systems that manage accounts. All of
    /// them have to show something signed before the store is asked.
    Accounts,
}

/// All of them, as they are called in the metrics.
pub const LANES: [(Lane, &str); 4] = [
    (Lane::Opening, "opening"),
    (Lane::SigningIn, "signing_in"),
    (Lane::Applications, "applications"),
    (Lane::Accounts, "accounts"),
];

impl Lane {
    /// Where a request belongs. None is for what IAMS wants to know itself.
    fn of(path: &str) -> Option<Self> {
        let is_below = |above: &str| {
            let rest = path.strip_prefix(above);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        // Each application has one of its own.
        let is_one_of = |pattern: &str| {
            let (before, after) = pattern.split_once("{client_id}").unwrap_or_default();
            let id = path
                .strip_prefix(before)
                .and_then(|p| p.strip_suffix(after));
            id.is_some_and(|id| !id.is_empty() && !id.contains('/'))
        };
        match path {
            "/healthz" | "/readyz" => None,
            AUTHORIZE_PATH => Some(Self::Opening),
            TOKEN_PATH | REVOKE_PATH | INTROSPECT_PATH | USERINFO_PATH | SESSION_BIND_PATH
            | SESSION_REFRESH_PATH => Some(Self::Applications),
            _ if is_below(LOGIN_PATH) => Some(Self::SigningIn),
            // The last step for an application that only knows SAML. They have signed in.
            _ if is_one_of(SAML_ANSWER_PATH) => Some(Self::SigningIn),
            _ if is_below("/admin/v1") || is_below("/account/v1") => Some(Self::Accounts),
            _ if is_below(crate::scim::PATH) => Some(Self::Accounts),
            _ => Some(Self::Opening),
        }
    }
}

/// So long, a request waits for its first answer. Nobody looks at an empty page for longer, and
/// they can try again.
const FIRST_WITHIN: Duration = Duration::from_secs(3);
/// The same for the next ones. It is the first in its queue then, so this only happens if the
/// store hardly answers at all.
const NEXT_WITHIN: Duration = Duration::from_secs(10);

/// A request that asks the store.
struct Asks {
    lane: Lane,
    since: Instant,
    has_begun: Cell<bool>,
}

tokio::task_local! {
    static ASKS: Asks;
}

/// Middleware: what this request asks the store goes into its lane.
pub async fn keep(req: Request, next: Next) -> Response {
    match Lane::of(req.uri().path()) {
        Some(lane) => within(lane, next.run(req)).await,
        None => next.run(req).await,
    }
}

async fn within<T>(lane: Lane, work: impl Future<Output = T>) -> T {
    let asks = Asks {
        lane,
        since: Instant::now(),
        has_begun: Cell::new(false),
    };
    ASKS.scope(asks, work).await
}

/// Those who wait for one kind, the oldest request first. The number tells apart what one asks
/// at the same time.
#[derive(Debug, Default)]
struct Queue {
    waiting: BTreeMap<(Instant, u64), oneshot::Sender<Place>>,
    /// How many of them are asking the store now.
    asking: usize,
    /// When it was their turn the last time.
    turn: u64,
    refused: u64,
}

#[derive(Debug, Default)]
struct Queues {
    /// For what IAMS does for itself, which always goes first, and then one for each lane.
    all: [Queue; LANES.len() + 1],
    number: u64,
}

const OWN: usize = LANES.len();

impl Queues {
    fn asking(&self) -> usize {
        self.all.iter().map(|q| q.asking).sum()
    }

    fn next_number(&mut self) -> u64 {
        self.number += 1;
        self.number
    }
}

/// The places at the store.
#[derive(Debug)]
pub struct Places {
    queues: Mutex<Queues>,
    most: usize,
}

/// One of them, until it is dropped.
#[derive(Debug)]
struct Place(Option<(Arc<Places>, usize)>);

impl Drop for Place {
    fn drop(&mut self) {
        if let Some((places, queue)) = self.0.take() {
            places.give_back(queue);
        }
    }
}

/// Somebody who waits, and may give up.
struct Waiting<'a> {
    places: &'a Places,
    queue: usize,
    key: (Instant, u64),
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut queues = self.places.queues.lock();
        queues.all[self.queue].waiting.remove(&self.key);
    }
}

impl Places {
    /// For a store that answers so many questions at once.
    pub fn new(most: usize) -> Arc<Self> {
        Arc::new(Self {
            queues: Mutex::default(),
            most: most.max(1),
        })
    }

    /// A question can take long, so no lane gets all places if there is more than one.
    fn most_of(&self, queue: usize) -> usize {
        match queue {
            OWN => self.most,
            _ => (self.most - (self.most / 5).max(1)).max(1),
        }
    }

    fn has_room(&self, queues: &Queues, queue: usize) -> bool {
        queues.asking() < self.most && queues.all[queue].asking < self.most_of(queue)
    }

    /// Whose turn it is: of those who wait and may, the one that has the fewest places, and then
    /// the one that has waited longest for its turn.
    fn whose_turn(&self, queues: &Queues) -> Option<usize> {
        let may = |i: &usize| !queues.all[*i].waiting.is_empty() && self.has_room(queues, *i);
        if may(&OWN) {
            return Some(OWN);
        }
        let turn = |i: &usize| (queues.all[*i].asking, queues.all[*i].turn);
        (0..OWN).filter(may).min_by_key(turn)
    }

    async fn take(self: &Arc<Self>) -> Result<Place, StoreError> {
        let place = self.wait().await?;
        // Without a request, it is for IAMS itself.
        let _ = ASKS.try_with(|a| a.has_begun.set(true));
        Ok(place)
    }

    async fn wait(self: &Arc<Self>) -> Result<Place, StoreError> {
        let who = ASKS.try_with(|a| (a.lane as usize, a.since, a.has_begun.get()));
        let (queue, since, has_begun) = who.unwrap_or((OWN, Instant::now(), true));
        let (waiting, called) = {
            let queues = &mut *self.queues.lock();
            let number = queues.next_number();
            // Nobody waits while there is room, except those who may not have it.
            if self.has_room(queues, queue) {
                let mine = &mut queues.all[queue];
                (mine.asking, mine.turn) = (mine.asking + 1, number);
                return Ok(Place(Some((self.clone(), queue))));
            }
            let (call, called) = oneshot::channel();
            let key = (since, number);
            queues.all[queue].waiting.insert(key, call);
            let places = &**self;
            (Waiting { places, queue, key }, called)
        };
        let limit = if has_begun { NEXT_WITHIN } else { FIRST_WITHIN };
        let place = tokio::time::timeout(limit, called).await;
        drop(waiting);
        if let Ok(Ok(place)) = place {
            return Ok(place);
        }
        self.queues.lock().all[queue].refused += 1;
        Err(StoreError::Busy)
    }

    fn give_back(self: &Arc<Self>, queue: usize) {
        let mut free = vec![queue];
        // Whoever is called may have given up at this moment. Then it is somebody else's turn.
        while let Some(queue) = free.pop() {
            let mut calls = Vec::new();
            {
                let queues = &mut *self.queues.lock();
                queues.all[queue].asking -= 1;
                while let Some(next) = self.whose_turn(queues) {
                    let number = queues.next_number();
                    let theirs = &mut queues.all[next];
                    let Some((_, call)) = theirs.waiting.pop_first() else {
                        break;
                    };
                    (theirs.asking, theirs.turn) = (theirs.asking + 1, number);
                    calls.push((next, call));
                }
            }
            for (next, call) in calls {
                if let Err(mut place) = call.send(Place(Some((self.clone(), next)))) {
                    place.0 = None;
                    free.push(next);
                }
            }
        }
    }

    /// How many are waiting now, and how many have been refused since the start, for each lane.
    pub fn pressure(&self) -> [(&'static str, usize, u64); LANES.len()] {
        let queues = self.queues.lock();
        LANES.map(|(lane, name)| {
            let queue = &queues.all[lane as usize];
            (name, queue.waiting.len(), queue.refused)
        })
    }
}

/// A store with places.
#[derive(Debug)]
pub struct Lanes {
    store: Arc<dyn Store>,
    places: Arc<Places>,
}

impl Lanes {
    pub fn new(store: Arc<dyn Store>, places: Arc<Places>) -> Self {
        Self { store, places }
    }
}

macro_rules! lanes {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty = [$($own:ty),*] ($($pass:expr),*);)*) => {
        #[async_trait]
        impl Store for Lanes {
            $(async fn $name(&self, $($arg: $ty),*) -> Result<$out, StoreError> {
                let _place = self.places.take().await?;
                self.store.$name($($arg),*).await
            })*

            async fn others_here(&self) -> Result<Vec<String>, StoreError> {
                self.store.others_here().await
            }
        }
    };
}

crate::errands::store_functions!(lanes);

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use iams_core::MemoryStore;
    use tokio::task::JoinSet;

    use super::*;

    const LONGER: Duration = Duration::from_millis(20);

    /// Many who ask one question after the other, for as long as the set exists.
    fn flood(places: &Arc<Places>, lane: Lane, many: usize) -> (JoinSet<()>, Arc<AtomicUsize>) {
        let done = Arc::new(AtomicUsize::new(0));
        let mut all = JoinSet::new();
        for _ in 0..many {
            let (places, done) = (places.clone(), done.clone());
            all.spawn(async move {
                loop {
                    let place = within(lane, places.take()).await;
                    if place.is_ok() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
        (all, done)
    }

    #[test]
    fn every_request_has_its_lane() {
        for (path, lane) in [
            ("/healthz", None),
            ("/readyz", None),
            ("/authorize", Some(Lane::Opening)),
            ("/", Some(Lane::Opening)),
            ("/loginx", Some(Lane::Opening)),
            ("/security/alert", Some(Lane::Opening)),
            ("/invitation", Some(Lane::Opening)),
            ("/logout", Some(Lane::Opening)),
            ("/administrator", Some(Lane::Opening)),
            ("/login", Some(Lane::SigningIn)),
            ("/login/mfa", Some(Lane::SigningIn)),
            ("/login/passkey/register", Some(Lane::SigningIn)),
            ("/saml/wiki/answer", Some(Lane::SigningIn)),
            ("/saml/wiki/sso", Some(Lane::Opening)),
            ("/saml/wiki/metadata", Some(Lane::Opening)),
            ("/saml/answer", Some(Lane::Opening)),
            ("/saml//answer", Some(Lane::Opening)),
            ("/saml/wiki/more/answer", Some(Lane::Opening)),
            ("/token", Some(Lane::Applications)),
            ("/introspect", Some(Lane::Applications)),
            ("/session/refresh", Some(Lane::Applications)),
            ("/admin/v1/users", Some(Lane::Accounts)),
            ("/account/v1/me", Some(Lane::Accounts)),
            ("/scim/v2/Users", Some(Lane::Accounts)),
        ] {
            assert_eq!(Lane::of(path), lane, "{path}");
        }
        for (i, (lane, _)) in LANES.into_iter().enumerate() {
            assert_eq!(lane as usize, i);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_of_one_kind_does_not_hold_up_the_others() {
        let places = Places::new(10);
        let (_flood, done) = flood(&places, Lane::Opening, 5_000);
        tokio::time::sleep(LONGER).await;
        for (lane, _) in &LANES[1..] {
            let asked = tokio::time::Instant::now();
            for _ in 0..10 {
                drop(within(*lane, places.take()).await.unwrap());
            }
            assert!(asked.elapsed() < Duration::from_millis(1), "{lane:?}");
        }
        drop(places.take().await.unwrap());
        // It still gets what the others don't need.
        let before = done.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let within_a_second = done.load(Ordering::Relaxed) - before;
        assert!(within_a_second > 1_100, "{within_a_second}");
    }

    #[tokio::test(start_paused = true)]
    async fn floods_of_all_kinds_share_the_store() {
        let places = Places::new(10);
        // Some of them have come long before the others, and with more.
        let mut all = vec![flood(&places, Lane::Opening, 4_000)];
        tokio::time::sleep(LONGER).await;
        all.push(flood(&places, Lane::SigningIn, 300));
        all.push(flood(&places, Lane::Applications, 30));
        all.push(flood(&places, Lane::Accounts, 100));
        tokio::time::sleep(LONGER).await;
        let before: Vec<_> = all.iter().map(|f| f.1.load(Ordering::Relaxed)).collect();
        tokio::time::sleep(Duration::from_secs(2)).await;
        for (before, (_, done)) in before.iter().zip(&all) {
            let share = done.load(Ordering::Relaxed) - before;
            assert!((700..1_300).contains(&share), "{share} of 4000");
        }
        // Whatever IAMS has to do itself goes first.
        let asked = tokio::time::Instant::now();
        drop(places.take().await.unwrap());
        assert!(asked.elapsed() <= Duration::from_millis(5));
    }

    /// Without a place that they can't have, somebody who gets the store to think about something
    /// for long would keep out everybody else.
    #[tokio::test(start_paused = true)]
    async fn no_lane_gets_all_places() {
        for (most, of_one) in [(1, 1), (2, 1), (3, 2), (10, 8), (100, 80)] {
            let places = Places::new(most);
            let mut held = Vec::new();
            for n in 0..=of_one {
                let one = within(Lane::SigningIn, places.take()).await;
                assert_eq!(one.is_ok(), n < of_one, "{n} of {most}");
                held.extend(one);
            }
            assert_eq!(held.len(), of_one);
            if most > 1 {
                drop(within(Lane::Accounts, places.take()).await.unwrap());
                drop(places.take().await.unwrap());
            }
            assert_eq!(places.pressure()[1], ("signing_in", 0, 1));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_can_not_be_served_in_time_hears_so() {
        let places = Places::new(1);
        let held = places.take().await.unwrap();
        let asked = tokio::time::Instant::now();
        let mut all = JoinSet::new();
        for _ in 0..100 {
            let places = places.clone();
            all.spawn(async move { within(Lane::Opening, places.take()).await.map(drop) });
        }
        tokio::time::sleep(LONGER).await;
        assert_eq!(places.pressure()[0], ("opening", 100, 0));
        while let Some(one) = all.join_next().await {
            assert_eq!(one.unwrap(), Err(StoreError::Busy));
        }
        assert_eq!(asked.elapsed().as_secs(), FIRST_WITHIN.as_secs());
        assert_eq!(places.pressure()[0], ("opening", 0, 100));
        drop(held);
        drop(within(Lane::Opening, places.take()).await.unwrap());
        assert_eq!(places.queues.lock().asking(), 0);
    }

    /// Otherwise there would be one place less for ever, each time.
    #[tokio::test]
    async fn whoever_gives_up_when_it_is_their_turn_leaves_no_gap() {
        let places = Places::new(2);
        let held = [places.take().await.unwrap(), places.take().await.unwrap()];
        for number in 0..10 {
            let (call, _) = oneshot::channel();
            let waiting = &mut places.queues.lock().all[number % LANES.len()].waiting;
            waiting.insert((Instant::now(), u64::MAX), call);
        }
        drop(held);
        let queues = places.queues.lock();
        assert_eq!(queues.asking(), 0);
        assert!(queues.all.iter().all(|q| q.waiting.is_empty()));
    }

    /// Or its first answers were for nothing.
    #[tokio::test(start_paused = true)]
    async fn what_has_begun_goes_before_what_comes_later() {
        let places = Places::new(1);
        let order = Arc::new(Mutex::new(Vec::new()));
        let (begun, mut has_begun) = tokio::sync::mpsc::channel(1);
        let old = tokio::spawn({
            let (places, order) = (places.clone(), order.clone());
            within(Lane::SigningIn, async move {
                drop(places.take().await.unwrap());
                begun.send(()).await.unwrap();
                tokio::time::sleep(LONGER).await;
                // It has waited for less time than the others now.
                let place = places.take().await.unwrap();
                order.lock().push("old");
                drop(place);
            })
        });
        has_begun.recv().await.unwrap();
        let held = places.take().await.unwrap();
        let mut others = JoinSet::new();
        for _ in 0..5 {
            let (places, order) = (places.clone(), order.clone());
            others.spawn(within(Lane::SigningIn, async move {
                let place = places.take().await.unwrap();
                order.lock().push("new");
                drop(place);
            }));
        }
        tokio::time::sleep(LONGER * 3).await;
        drop(held);
        old.await.unwrap();
        others.join_all().await;
        assert_eq!(order.lock()[..2], ["old", "new"]);
        assert_eq!(order.lock().len(), 6);
    }

    /// People close the page, and the program that asks for them gives up.
    #[tokio::test]
    async fn no_place_gets_lost() {
        let places = Places::new(3);
        for round in 0..30 {
            let mut all = JoinSet::new();
            for n in 0..200_u64 {
                let places = places.clone();
                let lane = LANES[n as usize % LANES.len()].0;
                let gives_up = Duration::from_micros((n * 37 + round * 11) % 3_000);
                all.spawn(within(lane, async move {
                    let work = async {
                        let place = places.take().await;
                        tokio::time::sleep(Duration::from_micros(n % 90)).await;
                        drop(place);
                    };
                    let _ = tokio::time::timeout(gives_up, work).await;
                }));
            }
            all.join_all().await;
        }
        let queues = places.queues.lock();
        assert_eq!(queues.asking(), 0);
        assert!(queues.all.iter().all(|q| q.waiting.is_empty()));
    }

    /// As with every other store.
    #[tokio::test]
    async fn it_is_the_same_store() {
        iams_core::conformance::run(|| async {
            let store = Arc::new(MemoryStore::new());
            Arc::new(Lanes::new(store, Places::new(2))) as Arc<dyn Store>
        })
        .await;
    }
}
