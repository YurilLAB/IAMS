//! A process that has come to a halt is worse than none.
//!
//! One that ends is started again at once. One that is still there and does nothing, because
//! two of its threads wait for each other, say, or because somebody has stopped it, holds up
//! everybody for as long as nobody looks. So each process of IAMS says that it is alive, to
//! itself and to the others, and whoever doesn't hear anything for [`SILENCE`] does something
//! about it: the server ends if there is nothing from the key keeper or the porter, the keeper
//! ends the server if there is nothing from that, and each ends itself if its own work stands
//! still.
//!
//! Nobody goes by a clock. If the whole machine was paused, everybody was, and nobody is to
//! blame.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// Everybody says this often that they are alive.
pub const BEAT_EVERY: Duration = Duration::from_secs(5);
/// They are given up if there was nothing for so many seconds in which whoever listens was
/// at work. Even a machine that is far too busy lets everybody have a turn before that.
pub const SILENCE: u32 = 30;

const LISTEN_EVERY: Duration = Duration::from_secs(1);

/// Somebody's signs of life.
#[derive(Debug, Clone, Default)]
pub struct Pulse(Arc<AtomicU64>);

/// Counts for how long there was nothing.
#[derive(Debug)]
struct Listener {
    pulse: Weak<AtomicU64>,
    /// Nobody has to say anything before they are ready. From the first time on, they have to
    /// go on with it.
    heard: u64,
    silent: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum Heard {
    Something,
    Nothing,
    /// Nobody could say anything any more.
    Gone,
}

impl Listener {
    fn new(pulse: &Pulse) -> Self {
        Self {
            pulse: Arc::downgrade(&pulse.0),
            heard: 0,
            silent: 0,
        }
    }

    /// Call it once a second.
    fn listen(&mut self) -> Heard {
        let Some(pulse) = self.pulse.upgrade() else {
            return Heard::Gone;
        };
        let now = pulse.load(Ordering::Relaxed);
        if now != self.heard || now == 0 {
            (self.heard, self.silent) = (now, 0);
            return Heard::Something;
        }
        self.silent += 1;
        match self.silent >= SILENCE {
            true => Heard::Nothing,
            false => Heard::Something,
        }
    }
}

impl Pulse {
    /// Still here.
    pub fn beat(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// From now on, call `stopped` if there is nothing for [`SILENCE`], once. That ends with
    /// the pulse. It takes a thread, which has nothing to wait for but the time.
    pub fn watch(&self, stopped: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let mut listener = Listener::new(self);
        let listen = move || {
            loop {
                std::thread::sleep(LISTEN_EVERY);
                match listener.listen() {
                    Heard::Something => {}
                    Heard::Nothing => return stopped(),
                    Heard::Gone => return,
                }
            }
        };
        let thread = std::thread::Builder::new().name("pulse".into());
        thread.spawn(listen).map(drop)
    }
}

#[cfg(target_os = "linux")]
/// End this process if its async runtime, on which this is called, comes to a halt. Whoever
/// has started it starts it again.
pub fn of_this_process(whose: &'static str) -> io::Result<()> {
    let pulse = Pulse::default();
    pulse.watch(move || {
        crate::keeper::lost(whose, "it has come to a halt");
    })?;
    tokio::spawn(async move {
        loop {
            pulse.beat();
            tokio::time::sleep(LISTEN_EVERY).await;
        }
    });
    Ok(())
}

/// This process has little left to do but to end. If something holds that up, such as a disk
/// that doesn't answer or somebody who should have ended, too, it does so anyway after `limit`:
/// as long as it is there, the next one can't start.
#[cfg(target_os = "linux")]
pub fn ends_within(limit: Duration, whose: &'static str) {
    let end = move || {
        std::thread::sleep(limit);
        crate::keeper::lost(whose, "it took too long to end");
    };
    let thread = std::thread::Builder::new().name("end".into());
    if let Err(e) = thread.spawn(end) {
        tracing::warn!(error = %e, "nobody sees to it that {whose} ends");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_long_silence_counts() {
        let pulse = Pulse::default();
        let mut listener = Listener::new(&pulse);
        for _ in 0..SILENCE * 2 {
            assert_eq!(listener.listen(), Heard::Something, "it hasn't begun yet");
        }
        pulse.beat();
        assert_eq!(listener.listen(), Heard::Something);
        for _ in 0..3 {
            for _ in 1..SILENCE {
                assert_eq!(listener.listen(), Heard::Something);
            }
            pulse.beat();
            assert_eq!(listener.listen(), Heard::Something);
        }
        for _ in 1..SILENCE {
            assert_eq!(listener.listen(), Heard::Something);
        }
        assert_eq!(listener.listen(), Heard::Nothing);
        // Whoever has gone as they should is no reason for anything.
        let mut listener = Listener::new(&pulse);
        drop(pulse);
        assert_eq!(listener.listen(), Heard::Gone);
    }

    /// Do this in a process of its own, which starts the test with this name again. How that
    /// has ended.
    #[cfg(target_os = "linux")]
    fn on_its_own(test: &str, what: impl FnOnce()) -> Option<i32> {
        const HERE: &str = "IAMS_TEST_ON_ITS_OWN";
        if std::env::var_os(HERE).is_some() {
            what();
            return Some(0);
        }
        let mut again = std::process::Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", &format!("pulse::tests::{test}")]);
        again.env(HERE, "1").output().unwrap().status.code()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_whose_work_stands_still_ends() {
        let ended = on_its_own("a_process_whose_work_stands_still_ends", || {
            let mut runtime = tokio::runtime::Builder::new_current_thread();
            runtime.enable_all().build().unwrap().block_on(async {
                of_this_process("this one").unwrap();
                tokio::time::sleep(LISTEN_EVERY).await;
                std::thread::sleep(LISTEN_EVERY * SILENCE * 2);
            });
            std::process::exit(0);
        });
        assert_eq!(ended, Some(3), "it is to be started again");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_holds_up_an_end() {
        let ended = on_its_own("nothing_holds_up_an_end", || {
            ends_within(LISTEN_EVERY, "this one");
            std::thread::sleep(LISTEN_EVERY * 20);
            std::process::exit(0);
        });
        assert_eq!(ended, Some(3));
    }

    /// Or a machine that is busy for a moment would lose IAMS for longer.
    #[test]
    fn there_are_several_beats_before_anybody_is_given_up() {
        assert!(BEAT_EVERY * 5 < LISTEN_EVERY * SILENCE);
    }
}
