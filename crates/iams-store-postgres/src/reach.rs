//! The connections to the database.
//!
//! The driver has a pool of its own, which works as long as connections do. If one goes
//! silent, because a machine or a firewall in between has forgotten it, that pool waits for
//! an answer without a limit when it takes the connection back, and has one place less from
//! then on. Here, a place is always free again after a moment.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use iams_core::StoreError;
use iams_fault::Mutex;
use sqlx_core::connection::Connection as _;
use sqlx_core::pool::PoolConnection;
use sqlx_core::query::query;
use sqlx_core::query_scalar::query_scalar;
use sqlx_postgres::{PgConnectOptions, PgConnection, PgPool, Postgres};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::hosts::{Hosts, IN_CHARGE};
use crate::{PostgresOptions, db};

/// A connection that nobody has used for this long is asked whether it still works.
const TRUSTED_FOR: Duration = Duration::from_secs(1);
/// The answer to that takes no longer, or the connection is thrown away.
const STILL_THERE_WITHIN: Duration = Duration::from_secs(2);
/// No connection is used for longer. Certificates and addresses change.
const LONGEST_LIFE: Duration = Duration::from_secs(30 * 60);
/// One that is needed only at busy times ends after this time.
const NEEDED_FOR: Duration = Duration::from_secs(10 * 60);
/// If the database can be reached and the connections to it don't work, all of them are
/// replaced, but no more often than this. The database may only be slow.
const ALL_ANEW_EVERY: Duration = Duration::from_secs(15);
/// If there are several hosts, see this often whether the one in use is still in charge. One
/// that was cut off from the others doesn't notice by itself that another has taken over.
const CHECK_HOSTS_EVERY: Duration = Duration::from_secs(20);

/// It may work in a moment.
pub(crate) fn retry_later(why: &str) -> StoreError {
    StoreError::Unavailable(why.into())
}

/// The way to the database.
#[derive(Debug)]
pub(crate) struct Reach {
    /// One for each connection that there may be.
    places: Arc<Semaphore>,
    connections: Mutex<Connections>,
    way: Way,
    /// What the connections are called there.
    pub(crate) own_name: String,
    pub(crate) options: PostgresOptions,
    /// Told when another host is in use.
    pub(crate) moved: Arc<Notify>,
}

#[derive(Debug)]
enum Way {
    /// To any of these, whenever that is necessary.
    Hosts(Hosts),
    /// There is one connection, which is not ours alone, and no other.
    This(PgPool),
}

/// The connections that nobody is using now.
#[derive(Debug)]
struct Connections {
    /// Those that were used last come last.
    free: Vec<Free>,
    to: Option<PgConnectOptions>,
    /// Those with another number are of no use any more.
    number: u64,
    since: Instant,
}

#[derive(Debug)]
struct Free {
    conn: PgConnection,
    opened: Instant,
    used: Instant,
}

/// A connection that somebody is using.
#[derive(Debug)]
pub(crate) struct Taken(Option<Whose>);

#[derive(Debug)]
enum Whose {
    Ours {
        conn: PgConnection,
        opened: Instant,
        number: u64,
        reach: Arc<Reach>,
        place: OwnedSemaphorePermit,
    },
    Shared(PoolConnection<Postgres>),
}

const IS_THERE: &str = "there is one until it is dropped";

impl Deref for Taken {
    type Target = PgConnection;

    #[expect(clippy::expect_used)]
    fn deref(&self) -> &PgConnection {
        match self.0.as_ref().expect(IS_THERE) {
            Whose::Ours { conn, .. } => conn,
            Whose::Shared(conn) => conn,
        }
    }
}

impl DerefMut for Taken {
    #[expect(clippy::expect_used)]
    fn deref_mut(&mut self) -> &mut PgConnection {
        match self.0.as_mut().expect(IS_THERE) {
            Whose::Ours { conn, .. } => conn,
            Whose::Shared(conn) => conn,
        }
    }
}

impl Drop for Taken {
    /// Whoever had it may have given up in the middle of something. It is only good for
    /// somebody else if the database has said that it is done with that.
    fn drop(&mut self) {
        let Some(Whose::Ours {
            mut conn,
            opened,
            number,
            reach,
            place,
        }) = self.0.take()
        else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        runtime.spawn(async move {
            if still_answers(&mut conn).await {
                reach.put_back(conn, opened, number);
            }
            drop(place);
        });
    }
}

/// Where these options lead to.
fn place(to: &PgConnectOptions) -> (String, u16) {
    let host = match to.get_socket() {
        Some(folder) => folder.display().to_string(),
        None => to.get_host().to_string(),
    };
    (host, to.get_port())
}

/// Whether there is still somebody at the other end.
async fn still_answers(conn: &mut PgConnection) -> bool {
    let answer = tokio::time::timeout(STILL_THERE_WITHIN, conn.ping()).await;
    matches!(answer, Ok(Ok(())))
}

impl Reach {
    /// The answer to `find` was `found`.
    pub(crate) fn new(
        hosts: Hosts,
        found: PgConnectOptions,
        own_name: String,
        options: PostgresOptions,
    ) -> Arc<Self> {
        let several = hosts.all().len() > 1;
        let reach = Self::with(Way::Hosts(hosts), Some(found), own_name, options);
        if several {
            tokio::spawn(keep_to_the_right_one(Arc::downgrade(&reach)));
        }
        reach
    }

    pub(crate) fn this(pool: PgPool, own_name: String, options: PostgresOptions) -> Arc<Self> {
        Self::with(Way::This(pool), None, own_name, options)
    }

    fn with(
        way: Way,
        to: Option<PgConnectOptions>,
        own_name: String,
        options: PostgresOptions,
    ) -> Arc<Self> {
        let most = usize::try_from(options.max_connections).unwrap_or(1);
        Arc::new(Self {
            places: Arc::new(Semaphore::new(most.min(Semaphore::MAX_PERMITS))),
            connections: Mutex::new(Connections {
                free: Vec::new(),
                to,
                number: 0,
                since: Instant::now(),
            }),
            way,
            own_name,
            options,
            moved: Arc::default(),
        })
    }

    /// One that works, as far as anybody can know.
    pub(crate) async fn take(self: &Arc<Self>) -> Result<Taken, StoreError> {
        let limit = self.options.acquire_timeout;
        let taken = tokio::time::timeout(limit, self.take_one()).await;
        taken.unwrap_or_else(|_| Err(retry_later("there is no free connection to the database")))
    }

    async fn take_one(self: &Arc<Self>) -> Result<Taken, StoreError> {
        if let Way::This(pool) = &self.way {
            let conn = pool.acquire().await.map_err(db)?;
            return Ok(Taken(Some(Whose::Shared(conn))));
        }
        let place = self.places.clone().acquire_owned().await;
        let place = place.map_err(|_| retry_later("the store is closed"))?;
        let (free, number, to) = {
            let connections = &mut *self.connections.lock();
            let free = connections.free.pop();
            (free, connections.number, connections.to.clone())
        };
        let is_of_use = |mut free: Free| async {
            let is = free.used.elapsed() < TRUSTED_FOR || still_answers(&mut free.conn).await;
            is.then_some(free)
        };
        let was_free = free.is_some();
        let free = match free {
            Some(free) => is_of_use(free).await,
            None => None,
        };
        let (conn, opened) = match free {
            Some(free) => (free.conn, free.opened),
            None => {
                if was_free {
                    // All others have been waiting for longer than this one.
                    let connections = &mut *self.connections.lock();
                    if connections.number == number {
                        connections.free.retain(|f| f.used.elapsed() < TRUSTED_FOR);
                    }
                }
                let to = to.ok_or_else(|| retry_later("there is no host"))?;
                (self.connect(&to).await?, Instant::now())
            }
        };
        Ok(Taken(Some(Whose::Ours {
            conn,
            opened,
            number,
            reach: self.clone(),
            place,
        })))
    }

    fn put_back(&self, conn: PgConnection, opened: Instant, number: u64) {
        let now = Instant::now();
        let mut unneeded = Vec::new();
        {
            let connections = &mut *self.connections.lock();
            let is_good = connections.number == number
                && !self.places.is_closed()
                && now.duration_since(opened) < LONGEST_LIFE;
            let returned = Free {
                conn,
                opened,
                used: now,
            };
            match is_good {
                true => connections.free.push(returned),
                false => unneeded.push(returned),
            }
            let is_needed = |f: &Free| now.duration_since(f.used) < NEEDED_FOR;
            let old = connections
                .free
                .iter()
                .take_while(|f| !is_needed(f))
                .count();
            unneeded.extend(connections.free.drain(..old));
        }
        for old in unneeded {
            tokio::spawn(end(old.conn));
        }
    }

    async fn connect(&self, to: &PgConnectOptions) -> Result<PgConnection, StoreError> {
        let mut conn = PgConnection::connect_with(to).await.map_err(db)?;
        query("SELECT set_config('application_name', $1, false)")
            .bind(&self.own_name)
            .execute(&mut conn)
            .await
            .map_err(db)?;
        if let Some(schema) = &self.options.schema {
            let set = format!("SET search_path TO {schema}");
            query(&set).execute(&mut conn).await.map_err(db)?;
        }
        if let Some(patience) = self.options.patience {
            let ms = |time: Duration| time.as_millis().to_string();
            query(
                "SELECT set_config('idle_in_transaction_session_timeout', $1, false),
                        set_config('lock_timeout', $2, false),
                        set_config('statement_timeout', $3, false)",
            )
            .bind(ms(patience))
            .bind(ms(patience / 2))
            .bind(ms(patience * 3))
            .execute(&mut conn)
            .await
            .map_err(db)?;
        }
        Ok(conn)
    }

    /// Open others from now on, to this host. Whether that is so.
    fn begin_anew(&self, to: PgConnectOptions) -> bool {
        let connections = &mut *self.connections.lock();
        let (before, now) = (connections.to.as_ref().map(place), place(&to));
        let is_new = before.as_ref() != Some(&now);
        if !is_new && connections.since.elapsed() < ALL_ANEW_EVERY {
            return false;
        }
        if is_new {
            tracing::warn!(?before, ?now, "another database is in charge now");
            self.moved.notify_one();
        }
        *connections = Connections {
            free: Vec::new(),
            to: Some(to),
            number: connections.number + 1,
            since: Instant::now(),
        };
        true
    }

    fn leads_to(&self, to: &PgConnectOptions) -> bool {
        self.connections.lock().to.as_ref().map(place) == Some(place(to))
    }

    /// Whether the database answers and takes changes. If it does, and only the connections
    /// to it are of no use, there are new ones afterwards.
    pub(crate) async fn is_there(self: &Arc<Self>) -> Result<(), StoreError> {
        let through_these = async {
            let mut conn = self.take().await?;
            let in_charge = query_scalar(IN_CHARGE).fetch_one(&mut *conn).await;
            let in_charge: bool = in_charge.map_err(db)?;
            in_charge.then_some(()).ok_or(StoreError::ReadOnly)
        };
        let answer = tokio::time::timeout(STILL_THERE_WITHIN, through_these).await;
        let all_in_use = self.places.available_permits() == 0;
        let Err(why) = answer.unwrap_or_else(|_| Err(retry_later("no answer"))) else {
            return Ok(());
        };
        let Way::Hosts(hosts) = &self.way else {
            return Err(why);
        };
        let found = hosts.find().await?;
        if self.leads_to(&found) && all_in_use && why != StoreError::ReadOnly {
            // It is only busy. Those that don't answer any more go one by one.
            return Ok(());
        }
        self.begin_anew(found).then_some(()).ok_or(why)
    }

    /// If nobody is in charge, whoever asks something finds out by themselves.
    async fn go_where_it_is(&self) {
        if let Way::Hosts(hosts) = &self.way
            && let Ok(found) = hosts.find().await
            && !self.leads_to(&found)
        {
            self.begin_anew(found);
        }
    }

    pub(crate) async fn close(&self) {
        if let Way::This(pool) = &self.way {
            return pool.close().await;
        }
        self.places.close();
        let free = std::mem::take(&mut self.connections.lock().free);
        for old in free {
            end(old.conn).await;
        }
    }
}

/// Say goodbye, if there is somebody to say it to.
async fn end(conn: PgConnection) {
    let _ = tokio::time::timeout(STILL_THERE_WITHIN, conn.close()).await;
}

/// See now and then whether another host has taken over. Ends with the store.
async fn keep_to_the_right_one(reach: Weak<Reach>) {
    loop {
        tokio::time::sleep(CHECK_HOSTS_EVERY).await;
        let Some(reach) = reach.upgrade() else {
            return;
        };
        reach.go_where_it_is().await;
    }
}

#[cfg(test)]
#[expect(dead_code, reason = "other tests need the rest")]
#[path = "../tests/common/line.rs"]
mod line;

#[cfg(test)]
mod tests {
    use iams_core::{Store, UserId};

    use super::*;
    use crate::PostgresStore;
    use crate::tests::open;

    #[tokio::test]
    async fn only_connections_that_are_of_no_use_are_replaced() {
        let options = PostgresOptions {
            schema: Some(format!("t_{}", UserId::generate()).replace('-', "")),
            max_connections: 1,
            ..PostgresOptions::default()
        };
        let Some(store) = open(options).await else {
            return;
        };
        let since = || store.reach.connections.lock().since;
        let was_long_ago = || {
            let long_ago = Instant::now().checked_sub(ALL_ANEW_EVERY).unwrap();
            store.reach.connections.lock().since = long_ago;
            long_ago
        };
        // Somebody has the only one. That is no outage.
        let long_ago = was_long_ago();
        let busy = store.conn().await.unwrap();
        assert_eq!(store.ping().await, Ok(()));
        assert_eq!(since(), long_ago);
        drop(busy);
        // This one leads to a database that takes no changes, and the address doesn't.
        let read_only = "SET default_transaction_read_only = on";
        query(read_only)
            .execute(&mut *store.conn().await.unwrap())
            .await
            .unwrap();
        assert_eq!(store.ping().await, Ok(()));
        assert_ne!(since(), long_ago);
        // Not again and again, if it is no better with new ones.
        query(read_only)
            .execute(&mut *store.conn().await.unwrap())
            .await
            .unwrap();
        assert_eq!(store.ping().await, Err(StoreError::ReadOnly));
        let tenant = store.purge_expired(0).await;
        assert_eq!(tenant, Err(StoreError::ReadOnly));
    }

    /// One that was cut off from the others goes on as if nothing had happened, and nobody
    /// gets an error from it.
    #[tokio::test]
    async fn it_looks_for_the_right_host_even_if_the_other_one_works() {
        let Ok(url) = std::env::var("IAMS_TEST_DATABASE_URL") else {
            eprintln!("skipped: IAMS_TEST_DATABASE_URL not set");
            return;
        };
        let (first, second) = (line::Line::to(&url), line::Line::to(&url));
        let port = |line: &line::Line| url::Url::parse(&line.url).unwrap().port().unwrap();
        let mut both = first.url.clone();
        let after_the_host = both.rfind('/').unwrap();
        both.insert_str(after_the_host, &format!(",127.0.0.1:{}", port(&second)));
        first.refuse();
        let options = PostgresOptions {
            schema: Some(format!("t_{}", UserId::generate()).replace('-', "")),
            ..PostgresOptions::default()
        };
        let store = PostgresStore::connect(&both, options).await.unwrap();
        let used = || store.reach.connections.lock().to.as_ref().map(place);
        assert_eq!(used().unwrap().1, port(&second));
        first.mend();
        while std::net::TcpStream::connect(("127.0.0.1", port(&first))).is_err() {}
        // To IAMS, they are equally good, and the first one comes first.
        let in_use = store.conn().await.unwrap();
        store.reach.go_where_it_is().await;
        assert_eq!(used().unwrap().1, port(&first));
        // Whoever is in the middle of something finishes it. Nobody else gets that one.
        drop(in_use);
        while store.reach.places.available_permits() < 10 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(store.reach.connections.lock().free.is_empty());
        assert_eq!(store.pending("x").await, Ok(None));
    }
}
