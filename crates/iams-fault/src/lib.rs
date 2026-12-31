//! What a bug takes with it.
//!
//! Rust notices most mistakes before they do any harm, and panics: a list was shorter than
//! somebody thought, for example. If that ended the process, whoever finds such a mistake
//! could keep everybody else out with one request a second. If it never did, IAMS could go on
//! with something that was only half changed, and nobody knows what it lets through then.
//!
//! So this is the rule, in every process of IAMS that has called [`install`]:
//!
//! * If it happens while somebody is being answered ([`contained`], [`here`], [`blocking`]),
//!   only that answer is lost. Everything that belongs to it is cleared away.
//! * If a lock was held at that moment ([`Mutex`], [`RwLock`]), or something else that must
//!   not stay as it is ([`Critical`]), the process ends, and is started again.
//! * The same goes for everything that nobody is waiting for: a task that looks after
//!   something must not end without anybody noticing.
//!
//! What a panic has to say is not repeated anywhere. It can have parts of a request in it,
//! and so a password. The place in the program is enough to find the mistake.

mod lock;

use std::cell::Cell;
use std::fmt;
use std::future::Future;
use std::io::Write;
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, PanicHookInfo, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

pub use lock::{Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

thread_local! {
    /// Whether this thread is answering somebody.
    static ANSWERING: Cell<bool> = const { Cell::new(false) };
    /// How many things there are at the moment that must not stay as they are.
    static CRITICAL: Cell<u32> = const { Cell::new(0) };
}

/// Where it happened, and how often. Only the first places: more than that is one mistake
/// after another, and they are found one after another, too.
static FOUND: parking_lot::Mutex<Vec<Found>> = parking_lot::Mutex::new(Vec::new());
const MOST_PLACES: usize = 64;
/// All of them.
static TIMES: AtomicU64 = AtomicU64::new(0);

/// Only the answer to one question was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault;

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IAMS has run into a mistake of its own")
    }
}

impl std::error::Error for Fault {}

/// A place in the program with a mistake in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The file, the line and the column.
    pub at: String,
    /// Since the process has started.
    pub times: u64,
}

/// As long as this is there, a panic ends the process. For somebody who has taken something
/// away and is going to put it back.
#[derive(Debug)]
pub struct Critical(PhantomData<*const ()>);

impl Critical {
    /// From now on.
    #[must_use]
    pub fn new() -> Self {
        CRITICAL.with(|c| c.set(c.get() + 1));
        Self(PhantomData)
    }
}

impl Default for Critical {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Critical {
    fn drop(&mut self) {
        CRITICAL.with(|c| c.set(c.get() - 1));
    }
}

/// Whether a panic would end the process now, whoever is being answered.
#[must_use]
pub fn is_critical() -> bool {
    CRITICAL.with(Cell::get) > 0
}

/// Whether a panic here would cost one answer, and not the whole process.
#[must_use]
pub fn is_contained() -> bool {
    ANSWERING.with(Cell::get) && !is_critical()
}

/// See to it that this process keeps to the rule. Call it before anything else.
pub fn install() {
    std::panic::set_hook(Box::new(happened));
}

fn happened(panic: &PanicHookInfo<'_>) {
    let at = panic
        .location()
        .map_or_else(String::new, ToString::to_string);
    if is_contained() {
        TIMES.fetch_add(1, Ordering::Relaxed);
        note(&mut FOUND.lock(), at);
        return;
    }
    // Not with the log: that may be what doesn't work.
    let _ = writeln!(
        std::io::stderr(),
        "a mistake in IAMS itself, at {at}; this process ends, because it can't be sure what is \
         left of it"
    );
    std::process::abort();
}

fn note(found: &mut Vec<Found>, at: String) {
    if let Some(known) = found.iter_mut().find(|f| f.at == at) {
        known.times += 1;
    } else if found.len() < MOST_PLACES {
        found.push(Found { at, times: 1 });
    }
}

/// What this process has run into since it has started and gone on after that.
#[must_use]
pub fn found() -> Vec<Found> {
    FOUND.lock().clone()
}

/// How often altogether.
#[must_use]
pub fn times() -> u64 {
    TIMES.load(Ordering::Relaxed)
}

/// Do this to answer somebody. If there is a mistake in it, only the answer is lost.
pub fn here<T>(work: impl FnOnce() -> T) -> Result<T, Fault> {
    struct Before(bool);
    impl Drop for Before {
        fn drop(&mut self) {
            ANSWERING.with(|a| a.set(self.0));
        }
    }
    let _before = Before(ANSWERING.with(|a| a.replace(true)));
    // Whatever this could have left half changed is behind a lock, and then nobody gets here.
    catch_unwind(AssertUnwindSafe(work)).map_err(|_| Fault)
}

/// The same for something that waits in between.
pub fn contained<F: Future>(work: F) -> Contained<F> {
    Contained(Some(Box::pin(work)))
}

/// See [`contained`].
#[derive(Debug)]
pub struct Contained<F>(Option<Pin<Box<F>>>);

impl<F: Future> Future for Contained<F> {
    type Output = Result<F::Output, Fault>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(work) = &mut self.0 else {
            return Poll::Ready(Err(Fault));
        };
        match here(|| work.as_mut().poll(cx)) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(done)) => Poll::Ready(self.clear_away().map(|()| done)),
            Err(fault) => {
                let _ = self.clear_away();
                Poll::Ready(Err(fault))
            }
        }
    }
}

impl<F> Contained<F> {
    fn clear_away(&mut self) -> Result<(), Fault> {
        let work = self.0.take();
        here(|| drop(work))
    }
}

/// Whoever asked may have hung up.
impl<F> Drop for Contained<F> {
    fn drop(&mut self) {
        let _ = self.clear_away();
    }
}

/// Do this to answer somebody, where it holds up nobody else. An `Err` also if the process is
/// about to end.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Fault> {
    let done = tokio::task::spawn_blocking(|| here(work)).await;
    done.unwrap_or(Err(Fault))
}

/// Finish this by itself. Nobody waits for it, and nobody misses it.
pub fn spawn(work: impl Future<Output = ()> + Send + 'static) {
    tokio::spawn(async {
        let _ = contained(work).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const HERE: &str = "IAMS_TEST_FAULT";

    /// Do this in a process of its own, which starts the test with this name again. Whether it
    /// got to the end, and what it said.
    fn on_its_own(test: &str, what: impl FnOnce()) -> (bool, String) {
        if std::env::var_os(HERE).is_some() {
            install();
            what();
            println!("got to the end");
            std::process::exit(0);
        }
        let mut again = std::process::Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", "--nocapture", &format!("tests::{test}")]);
        let output = again.env(HERE, "1").output().unwrap();
        let said = [output.stdout, output.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        (said.contains("got to the end"), said)
    }

    fn mistake() {
        panic!("with the password in it");
    }

    fn runtime() -> tokio::runtime::Runtime {
        let mut runtime = tokio::runtime::Builder::new_multi_thread();
        runtime.worker_threads(1).enable_all().build().unwrap()
    }

    #[test]
    fn only_the_answer_is_lost() {
        let (is_there, said) = on_its_own("only_the_answer_is_lost", || {
            assert_eq!(here(mistake), Err(Fault));
            assert_eq!(here(|| 1), Ok(1));
            assert_eq!(here(|| here(mistake)), Ok(Err(Fault)));
            runtime().block_on(async {
                let later = contained(async {
                    tokio::task::yield_now().await;
                    mistake();
                });
                assert_eq!(later.await, Err(Fault));
                assert_eq!(contained(async { 2 }).await, Ok(2));
                assert_eq!(blocking(mistake).await, Err(Fault));
                assert_eq!(blocking(|| 3).await, Ok(3));
                spawn(async { mistake() });
                while times() < 5 {
                    tokio::task::yield_now().await;
                }
            });
            // All in the same place.
            let found = found();
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].times, 5);
            assert!(found[0].at.contains("lib.rs:"), "{found:?}");
        });
        assert!(is_there, "{said}");
        assert!(!said.contains("password"), "{said}");
    }

    #[test]
    fn whoever_nobody_waits_for_must_not_be_missing() {
        let (is_there, said) = on_its_own("whoever_nobody_waits_for_must_not_be_missing", || {
            runtime().block_on(async {
                // The same thread has answered somebody before.
                let _ = tokio::spawn(contained(async { assert!(is_contained()) })).await;
                let _ = tokio::spawn(async { mistake() }).await;
            });
        });
        assert!(!is_there && said.contains("lib.rs:"), "{said}");
        assert!(!said.contains("password"), "{said}");
    }

    #[test]
    fn nobody_goes_on_with_something_half_changed() {
        let (is_there, said) = on_its_own("nobody_goes_on_with_something_half_changed", || {
            let half = Mutex::new(());
            let _ = here(|| {
                let _half = half.lock();
                mistake();
            });
        });
        assert!(!is_there && said.contains("this process ends"), "{said}");
    }

    #[test]
    fn the_same_for_what_others_can_read() {
        let (is_there, said) = on_its_own("the_same_for_what_others_can_read", || {
            let half = RwLock::new(());
            let _ = here(|| {
                let _half = half.write();
                mistake();
            });
        });
        assert!(!is_there && said.contains("this process ends"), "{said}");
    }

    #[test]
    fn the_same_for_what_somebody_has_taken_away() {
        let (is_there, said) = on_its_own("the_same_for_what_somebody_has_taken_away", || {
            let _ = here(|| {
                let _taken = Critical::new();
                mistake();
            });
        });
        assert!(!is_there && said.contains("this process ends"), "{said}");
    }

    #[test]
    fn whoever_has_only_looked_has_changed_nothing() {
        let (is_there, said) = on_its_own("whoever_has_only_looked_has_changed_nothing", || {
            let looked = RwLock::new(());
            let _ = here(|| {
                let _looked = looked.read();
                mistake();
            });
            // Neither has whoever has finished.
            let _ = here(|| {
                drop(looked.write());
                drop(Critical::new());
                mistake();
            });
            assert_eq!(times(), 2);
        });
        assert!(is_there, "{said}");
    }

    /// The same mistake can be in whatever clears away.
    #[test]
    fn clearing_away_is_part_of_it() {
        struct Untidy;
        impl Drop for Untidy {
            fn drop(&mut self) {
                mistake();
            }
        }
        let (is_there, said) = on_its_own("clearing_away_is_part_of_it", || {
            runtime().block_on(async {
                let untidy = Untidy;
                let hung_up = contained(async move {
                    let _untidy = untidy;
                    std::future::pending::<()>().await;
                });
                let in_time = tokio::time::timeout(std::time::Duration::from_millis(10), hung_up);
                assert!(in_time.await.is_err());
                let untidy = Untidy;
                assert_eq!(contained(async move { drop(untidy) }).await, Err(Fault));
            });
            assert_eq!(times(), 2);
        });
        assert!(is_there, "{said}");
    }

    #[test]
    fn what_was_taken_is_given_back() {
        // Without the hook, which is for the whole process.
        let given_back = Arc::new(());
        let taken = given_back.clone();
        drop(contained(async move { drop(taken) }));
        assert_eq!(Arc::strong_count(&given_back), 1);
    }

    #[test]
    fn there_is_no_end_of_places() {
        let mut found = Vec::new();
        for n in 0..MOST_PLACES * 2 {
            note(&mut found, n.to_string());
            note(&mut found, "0".into());
        }
        assert_eq!(found.len(), MOST_PLACES);
        assert_eq!(found[0].times, 1 + 2 * MOST_PLACES as u64);
    }
}
