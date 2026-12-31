//! Where the database may be, and where it is.
//!
//! A database that has to survive the loss of its machine has copies on others, and one
//! of them takes over. `postgres://user@one,two/iams` names all of them, as in PostgreSQL's
//! own programs. IAMS goes to the one that takes changes.
//!
//! The machine that was lost may come back and still think that it is in charge, with
//! everything missing that has happened since: whose account was disabled, which codes were
//! used. So of two that take changes, IAMS takes the one that was put in charge last, and
//! never goes back to an earlier one.

use std::time::Duration;

use iams_core::StoreError;
use iams_fault::Mutex;
use sqlx_core::connection::Connection as _;
use sqlx_core::query::query;
use sqlx_core::row::Row;
use sqlx_postgres::{PgConnectOptions, PgConnection};
use tokio::task::JoinSet;

use crate::db;
use crate::reach::retry_later;

/// Whether it takes changes.
pub(crate) const IN_CHARGE: &str = "SELECT NOT pg_is_in_recovery()
    AND current_setting('default_transaction_read_only') = 'off' AS yes";
/// One host has this long to answer. They are asked at the same time.
const ANSWERS_WITHIN: Duration = Duration::from_secs(3);

/// What a host says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Host {
    /// Its place in the address.
    at: usize,
    /// It takes changes.
    in_charge: bool,
    /// Which database this is a copy of. The same for all copies.
    system: Option<i64>,
    /// How often a copy has taken over so far.
    timeline: Option<i64>,
}

/// The one that was used last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Known {
    system: Option<i64>,
    timeline: Option<i64>,
}

#[derive(Debug)]
pub(crate) struct Hosts {
    all: Vec<PgConnectOptions>,
    known: Mutex<Known>,
}

/// The addresses of single hosts that `url` stands for.
pub(crate) fn single(url: &str) -> Vec<String> {
    let whole = || vec![url.to_string()];
    let Some((scheme, rest)) = url.split_once("://") else {
        return whole();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    let (user, hosts) = match authority.rsplit_once('@') {
        Some((user, hosts)) => (format!("{user}@"), hosts),
        None => (String::new(), authority),
    };
    if !hosts.contains(',') {
        return whole();
    }
    let hosts = hosts.split(',').map(str::trim);
    hosts
        .filter(|h| !h.is_empty())
        .map(|host| format!("{scheme}://{user}{host}{rest}"))
        .collect()
}

/// Ask whether it takes changes, and with several hosts whether it may be the right one.
async fn ask(at: usize, options: PgConnectOptions, among_others: bool) -> Result<Host, StoreError> {
    let mut host = PgConnection::connect_with(&options).await.map_err(db)?;
    let row = query(IN_CHARGE).fetch_one(&mut host).await.map_err(db)?;
    let in_charge: bool = row.try_get("yes").map_err(db)?;
    let mut said = Host {
        at,
        in_charge,
        system: None,
        timeline: None,
    };
    if among_others && in_charge {
        // Some providers of databases don't let everybody ask.
        let which = "SELECT system_identifier AS system,
                            ('x' || lpad(left(pg_walfile_name(pg_current_wal_lsn()), 8), 16, '0'))
                                ::bit(64)::bigint AS timeline
                     FROM pg_control_system()";
        match query(which).fetch_one(&mut host).await {
            Ok(row) => {
                said.system = row.try_get("system").ok();
                said.timeline = row.try_get("timeline").ok();
            }
            Err(e) => tracing::debug!(error = %e, "a database doesn't say which one it is"),
        }
    }
    let _ = host.close().await;
    Ok(said)
}

/// The one to use, or why it can't be any of them.
fn choose(mut hosts: Vec<Host>, known: Known) -> Result<Host, StoreError> {
    hosts.retain(|h| h.in_charge);
    if hosts.is_empty() {
        return Err(StoreError::ReadOnly);
    }
    if known.system.is_some() {
        hosts.retain(|h| h.system.is_none() || h.system == known.system);
    }
    if hosts.is_empty() {
        return Err(retry_later(
            "the only one that takes changes is another database",
        ));
    }
    if known.timeline.is_some() {
        hosts.retain(|h| h.timeline.is_none() || h.timeline >= known.timeline);
    }
    // In the order of the address, if they are equally good.
    hosts.sort_by_key(|h| (std::cmp::Reverse(h.timeline), h.at));
    if let [first, second, ..] = &hosts[..] {
        tracing::error!(
            using = first.at + 1,
            other = second.at + 1,
            "two databases think that they are in charge. What the other one is told is lost: stop it"
        );
    }
    hosts.into_iter().next().ok_or_else(|| {
        retry_later(
            "the only one that takes changes was in charge before another one took over, and \
             doesn't know what has happened since",
        )
    })
}

impl Hosts {
    pub(crate) fn new(url: &str) -> Result<Self, StoreError> {
        let all = single(url).into_iter().map(|url| url.parse().map_err(db));
        Ok(Self {
            all: all.collect::<Result<_, _>>()?,
            known: Mutex::default(),
        })
    }

    pub(crate) fn all(&self) -> &[PgConnectOptions] {
        &self.all
    }

    /// Ask all of them, and return the one to use.
    pub(crate) async fn find(&self) -> Result<PgConnectOptions, StoreError> {
        let mut asked = JoinSet::new();
        for (at, options) in self.all.iter().cloned().enumerate() {
            let among_others = self.all.len() > 1;
            asked.spawn(async move {
                let said = tokio::time::timeout(ANSWERS_WITHIN, ask(at, options, among_others));
                said.await.unwrap_or_else(|_| {
                    Err(retry_later(&format!(
                        "no answer within {} seconds",
                        ANSWERS_WITHIN.as_secs()
                    )))
                })
            });
        }
        let (mut there, mut why) = (Vec::new(), None);
        while let Some(said) = asked.join_next().await {
            match said {
                Ok(Ok(host)) => there.push(host),
                // A wrong password is worth more than a host that is down.
                Ok(Err(e)) if why.is_none() || !e.is_passing() => why = Some(e),
                Ok(Err(_)) => {}
                Err(e) => why = Some(StoreError::Backend(e.to_string())),
            }
        }
        if there.is_empty() {
            return Err(why.unwrap_or_else(|| retry_later("there is no host in its address")));
        }
        let known = &mut *self.known.lock();
        let found = choose(there, *known)?;
        *known = Known {
            system: found.system.or(known.system),
            timeline: found.timeline.or(known.timeline),
        };
        Ok(self.all[found.at].clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_can_name_several_hosts() {
        let one = "postgres://u:p@db.internal:6432/iams?sslmode=verify-full";
        assert_eq!(single(one), [one]);
        assert_eq!(
            single("postgres://u:p,1@one,two:6432,[2001:db8::1]:5433/iams?sslmode=verify-full"),
            [
                "postgres://u:p,1@one/iams?sslmode=verify-full",
                "postgres://u:p,1@two:6432/iams?sslmode=verify-full",
                "postgres://u:p,1@[2001:db8::1]:5433/iams?sslmode=verify-full",
            ]
        );
        assert_eq!(
            single("postgres://one,two"),
            ["postgres://one", "postgres://two"]
        );
        // A comma somewhere else is no other host.
        for one in [
            "postgres://u:a,b@db/iams",
            "postgres://db/iams?options=-c%20a,b",
            "x",
        ] {
            assert_eq!(single(one), [one]);
        }
        assert_eq!(Hosts::new("postgres://one,two/x").unwrap().all().len(), 2);
        assert!(Hosts::new("postgres://one,two:x/x").is_err());
    }

    #[test]
    fn the_one_that_was_put_in_charge_last_counts() {
        let host = |at, in_charge, system, timeline| Host {
            at,
            in_charge,
            system,
            timeline,
        };
        let new = Known::default();
        let known = |timeline| Known {
            system: Some(7),
            timeline: Some(timeline),
        };
        let at = |hosts: &[Host], known| choose(hosts.to_vec(), known).map(|h| h.at);
        let (old, copy) = (
            host(0, true, Some(7), Some(1)),
            host(1, false, Some(7), None),
        );
        assert_eq!(at(&[copy.clone(), old.clone()], new), Ok(0));
        // The copy takes over, and the other one comes back.
        let took_over = host(1, true, Some(7), Some(2));
        for hosts in [
            [old.clone(), took_over.clone()],
            [took_over.clone(), old.clone()],
        ] {
            assert_eq!(at(&hosts, known(1)), Ok(1));
            assert_eq!(at(&hosts, new), Ok(1), "after a restart as well");
        }
        let gone_back = at(std::slice::from_ref(&old), known(2));
        assert!(matches!(gone_back, Err(StoreError::Unavailable(why)) if why.contains("before")));
        // Whoever puts something else in its place gets nothing.
        let other = at(&[host(0, true, Some(8), Some(9))], known(1));
        assert!(matches!(other, Err(StoreError::Unavailable(why)) if why.contains("another")));
        assert_eq!(at(&[copy], known(1)), Err(StoreError::ReadOnly));
        // Those that don't say more are taken in the order of the address.
        let silent = [host(1, true, None, None), host(0, true, None, None)];
        assert_eq!(at(&silent, new), Ok(0));
        assert_eq!(at(&silent, known(3)), Ok(0));
    }
}
