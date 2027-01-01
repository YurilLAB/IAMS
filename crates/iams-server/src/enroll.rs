//! Which instances there are: `iams instance`, and how a new one waits for its approval.
//!
//! An instance has everything that it takes to be one with the `master.key` and the password
//! of the database, and so has whoever has stolen them. With `instances = true` in
//! `[operators]`, that isn't enough. Each instance has a key of its own, which never leaves its
//! machine, and the operators say which of them count. They say it once, at any instance
//! that counts already, and all of them go by it within seconds (see [`crate::orders`]).
//!
//! The first instance of all is the first on the list. Every other one waits at its start,
//! before it opens any keys or listens to anybody, until there is an order with its name.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use iams_audit::Record;
use iams_core::{Clock, Store, SystemClock};
use iams_crypto::keeper::KeeperKey;
use iams_oidc::authority::orders::{are_others, how_many_are_there, opened, sealed, who_is_there};
use jiff::tz::TimeZone;

use crate::config::{Backend, Config};
use crate::keystore::{self, MasterKeyFrom, Secrets};
use crate::operators::{Gate, Operators, Standing};
use crate::orders::{Left, Site};
use crate::others::orders_in;
use crate::{runtime, when};

/// How often a new instance looks whether it is approved.
const LOOKS_EVERY: Duration = Duration::from_secs(5);
/// And how often it says what it waits for.
const SAYS_EVERY: Duration = Duration::from_secs(10 * 60);
/// The other instances hear of an order within some seconds, and say so.
const FOLLOWED_WITHIN: Duration = Duration::from_secs(30);
/// One that says nothing at all for so long is off. A new one may still have to start.
const SHOWS_UP_WITHIN: Duration = Duration::from_secs(20);

fn text(e: &dyn std::fmt::Display) -> String {
    e.to_string()
}

/// Whether the operators approve each instance, going by the settings.
pub fn is_needed(cfg: &Config) -> bool {
    let operators = cfg.operators.as_ref();
    operators.is_some_and(Operators::approve_instances)
}

/// Who this instance is. It gets an identity if it has none.
pub fn identity(cfg: &Config) -> Result<KeeperKey, String> {
    let secret = match keystore::keeper_key(&cfg.server) {
        Some(path) => keystore::keeper_identity(&path),
        None => keystore::own_identity(&cfg.server.data_dir, true)
            .map(|key| key.expect("it has just been made")),
    };
    Ok(secret.map_err(|e| text(&e))?.public())
}

/// What this instance knows by itself. IAMS may be running here in the meantime.
struct Here {
    secrets: Secrets,
    log: Vec<Record>,
    operators: Option<Operators>,
    site: Site,
    me: KeeperKey,
}

impl Here {
    fn read(cfg: &Config, from: &MasterKeyFrom) -> Result<Self, String> {
        let data = &cfg.server.data_dir;
        let secrets = keystore::load_existing_secrets(data, from).map_err(|e| text(&e))?;
        let path = runtime::audit_path(data);
        let log = match path.exists() {
            true => {
                let read = secrets
                    .audit_key
                    .with(|key| iams_audit::verify_jsonl(key, &path));
                read.map_err(|e| format!("{}: {e}", path.display()))?.0
            }
            false => Vec::new(),
        };
        Ok(Self {
            operators: Standing::of(&log).operators,
            site: Site {
                issuer: cfg.server.issuer.clone(),
                installation: secrets.installation(),
            },
            me: identity(cfg)?,
            secrets,
            log,
        })
    }

    /// The newest order in the store that comes after what `operators` go by: what they want
    /// from then on, and the order itself.
    async fn newest(
        &self,
        store: &dyn Store,
        operators: &Operators,
    ) -> Result<Option<(Operators, String)>, String> {
        let orders = orders_in(store).await.map_err(|e| text(&e))?;
        let orders = opened(&self.secrets.seal, &orders);
        let Site {
            issuer,
            installation,
        } = &self.site;
        let found = operators.follow(&orders, issuer, installation);
        Ok(found.and_then(|(new, pass)| Some((new, pass.order()?))))
    }
}

/// What a start should do.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// Go on, with this for the key keeper.
    Start(Option<Left>),
    /// The operators haven't approved this one.
    Wait,
}

async fn look(cfg: &Config, here: &Here, store: &dyn Store) -> Result<Next, String> {
    let is_listed = |all: &Operators| all.keepers().contains(&here.me);
    // A new instance only has the settings to go by. Its own administrator has written them.
    let there = match (&here.operators, cfg.operators()) {
        (Some(there), _) => there.clone(),
        (None, Some(configured)) => configured.beside(None),
        (None, None) => return Ok(Next::Start(None)),
    };
    if let Some((new, order)) = here.newest(store, &there).await? {
        return Ok(match is_listed(&new) {
            true => Next::Start(Some(Left::Order(order))),
            false => Next::Wait,
        });
    }
    if !there.keepers().is_empty() {
        return Ok(match is_listed(&there) {
            true => Next::Start(None),
            false => Next::Wait,
        });
    }
    if here.log.is_empty() {
        return Ok(Next::Wait);
    }
    // It was there before the operators were to approve instances.
    if here.operators.is_none() {
        let kept = store.audit_ends().await.map_err(|e| text(&e))?;
        if !are_others(&here.secrets.seal, &here.log, &kept) {
            return Ok(Next::Start(Some(Left::First)));
        }
    }
    tracing::warn!(
        "operators.instances = true has no effect yet: the operators haven't said which \
         instances there are. Once all of them have this setting, run `iams instance add` with \
         their keys. This one is {}",
        here.me
    );
    Ok(Next::Start(None))
}

/// Before the start of an instance: wait until the operators have approved it, if they haven't
/// yet. Leaves the order for the key keeper, which checks it again.
pub async fn enter(cfg: &Config, from: &MasterKeyFrom) -> Result<(), String> {
    let data = &cfg.server.data_dir;
    keystore::ensure_private_dir(data).map_err(|e| text(&e))?;
    let me = identity(cfg)?;
    let (store, _) = runtime::open_to_serve(cfg, None)
        .await
        .map_err(|e| text(&e))?;
    let leave = |left: Option<Left>| Left::leave(left.as_ref(), data).map_err(|e| text(&e));
    let is_new = !runtime::audit_path(data).exists();
    let is_used = runtime::is_in_use(store.as_ref());
    if is_new && !is_used.await.map_err(|e| text(&e))? {
        // The first one of all.
        return leave(Some(Left::First));
    }
    let here = Here::read(cfg, from).map_err(|e| match is_new {
        true => format!(
            "other instances use this database, so this one needs the same keys: copies of \
             master.key and the folder signing. {e}"
        ),
        false => e,
    })?;
    let mut said = None::<Instant>;
    loop {
        match look(cfg, &here, store.as_ref()).await {
            Ok(Next::Start(left)) => {
                if said.is_some() {
                    tracing::info!("the operators have approved this instance");
                }
                return leave(left);
            }
            Ok(Next::Wait) => {
                if said.is_none_or(|at| at.elapsed() >= SAYS_EVERY) {
                    tracing::warn!(
                        "waiting for the operators to approve this instance. At one that they \
                         have approved, run `iams instance add {me}`. Then IAMS goes on here by \
                         itself"
                    );
                    said = Some(Instant::now());
                }
            }
            Err(e) => tracing::warn!("cannot look for orders of the operators: {e}"),
        }
        tokio::time::sleep(LOOKS_EVERY).await;
    }
}

/// Have another process do that, which ends with everything that it knows: this one goes on as
/// something else.
pub fn wait(config: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let program = "/proc/self/exe";
    #[cfg(not(target_os = "linux"))]
    let program = std::env::current_exe().map_err(|e| text(&e))?;
    let mut command = std::process::Command::new(program);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut command, "iams");
    let ended = command.arg("enter").arg("--config").arg(config).status();
    match ended.map_err(|e| text(&e))?.success() {
        true => Ok(()),
        false => Err("this instance can't start without its approval, see above".into()),
    }
}

/// Nobody waits for the approval any more if whoever has started this is gone.
#[cfg(target_os = "linux")]
pub fn end_with_the_parent() -> Result<(), String> {
    use rustix::process::{Signal, getppid, set_parent_process_death_signal};
    let parent = getppid();
    set_parent_process_death_signal(Some(Signal::TERM)).map_err(|e| text(&e))?;
    match getppid() == parent {
        true => Ok(()),
        false => Err("whoever has started this is gone".into()),
    }
}

/// What somebody wants to change.
#[derive(Debug, Clone, Default)]
pub struct Change {
    /// These are instances from now on.
    pub add: BTreeSet<KeeperKey>,
    /// And these aren't any more.
    pub remove: BTreeSet<KeeperKey>,
    /// What the operators have sent back.
    pub approvals: Vec<String>,
}

/// What the operators say now, at an instance that counts.
async fn current(here: &Here, store: &dyn Store) -> Result<Operators, String> {
    let there = here.operators.as_ref().ok_or(
        "there are no operators on record here yet: name them in the configuration file, and start \
         IAMS once",
    )?;
    // This instance may be off, and not have heard of the last ones.
    let newest = here.newest(store, there).await?;
    let now = newest.map_or_else(|| there.clone(), |(new, _)| new);
    if !now.keepers().is_empty() && !now.keepers().contains(&here.me) {
        return Err(format!(
            "the operators haven't approved this instance itself ({}): run this at one that they \
             have",
            here.me
        ));
    }
    Ok(now)
}

async fn open(cfg: &Config) -> Result<std::sync::Arc<dyn Store>, String> {
    if cfg.storage.backend != Backend::Postgres || !is_needed(cfg) {
        return Err(
            "here, nobody has to approve an instance: set instances = true under [operators] in \
             the configuration file, at each of them"
                .into(),
        );
    }
    runtime::open_store(cfg, None).await.map_err(|e| text(&e))
}

/// `iams instance add` and `iams instance remove`. `say` gets what somebody should read, line by
/// line.
pub async fn change(
    cfg: &Config,
    from: &MasterKeyFrom,
    change: &Change,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let store = open(cfg).await?;
    let here = Here::read(cfg, from)?;
    let before = current(&here, store.as_ref()).await?;
    let is_first = before.keepers().is_empty();
    let mut list = before.keepers().clone();
    list.insert(here.me.clone());
    for key in &change.remove {
        if *key == here.me {
            return Err("this is the key of this very instance: run this at another one".into());
        }
        if !list.remove(key) {
            return Err(format!("{key} is no instance, so nothing was changed"));
        }
    }
    list.extend(change.add.iter().cloned());
    if list == *before.keepers() {
        return Err("these are instances already, so nothing was changed".into());
    }
    let Site { installation, .. } = &here.site;
    if is_first {
        // Those that aren't on it end.
        let signs = store.keepers().await.map_err(|e| text(&e))?;
        let there = how_many_are_there(&here.secrets.seal, &signs, SystemClock.now());
        if there > list.len() {
            say(format!(
                "note: {there} instances are there at the moment, and {} would be on the list. All \
                 others end. Their keys: `iams instance key` at each of them",
                list.len()
            ));
        }
    }
    let act = before.act_on_instances(list, installation)?;
    let gate = Gate::new(&here.log, &here.site.issuer);
    let now = SystemClock.now();
    let pass = gate.pass(act, &change.approvals, now)?;
    let order = pass.order().ok_or("nobody has approved it")?;
    let order = sealed(&here.secrets.seal, &order);
    store.give_order(&order, now).await.map_err(|e| text(&e))?;
    // It goes by the same rules as all others.
    let (new, _) = here
        .newest(store.as_ref(), &before)
        .await?
        .ok_or("the store doesn't have the order that it has just got")?;
    if new.keepers() != &expected(&before, change, &here.me) {
        return Err(
            "somebody else has given another order at the same moment, and that one counts. Look at \
             `iams instance list`, and run this again"
                .into(),
        );
    }
    say(format!(
        "ok: order number {} of the operators. There are {} instance(s) now",
        new.order().number,
        new.keepers().len()
    ));
    if is_first {
        say(
            "The list counts from the next start of each instance on. Start all of them again, soon \
             after one another: those with the list and those without it don't understand each \
             other. Everybody has to sign in again"
                .into(),
        );
        return Ok(());
    }
    if !change.remove.is_empty() {
        say(
            "Whoever has the machine of an instance that was removed still has the master key and \
             the password of the database. Change that password. If it was taken over, all others \
             need a new master key, too: see \"After a break-in\" in docs/RECOVERY.md"
                .into(),
        );
    }
    confirm(&here, store.as_ref(), &new, say).await
}

fn expected(before: &Operators, change: &Change, me: &KeeperKey) -> BTreeSet<KeeperKey> {
    let all = before.keepers().iter().chain([me]).chain(&change.add);
    all.filter(|key| !change.remove.contains(*key))
        .cloned()
        .collect()
}

/// Say which of the instances go by this. They are asked by way of the store, and answer with
/// their own signature.
async fn confirm(
    here: &Here,
    store: &dyn Store,
    new: &Operators,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let began = Instant::now();
    let mut told = BTreeSet::new();
    loop {
        let signs = store.keepers().await.map_err(|e| text(&e))?;
        let now = SystemClock.now();
        let there = who_is_there(&here.secrets.seal, new.keepers(), &signs, now);
        let (follow, late): (Vec<_>, Vec<_>) = there
            .into_iter()
            .partition(|t| t.order >= new.order().number);
        for one in follow {
            if told.insert(one.keeper.clone()) {
                say(format!("{} goes by it", one.keeper));
            }
        }
        let patience = match late.is_empty() {
            true => SHOWS_UP_WITHIN,
            false => FOLLOWED_WITHIN,
        };
        if told.len() == new.keepers().len() || began.elapsed() >= patience {
            for one in &late {
                say(format!(
                    "{} is there and DOESN'T go by it yet. If it still doesn't in a minute \
                     (`iams instance list`), look at its log, or stop it",
                    one.keeper
                ));
            }
            let is_off = |key: &&KeeperKey| {
                !told.contains(*key) && late.iter().all(|one| one.keeper != **key)
            };
            for key in new.keepers().iter().filter(is_off) {
                say(format!(
                    "{key} isn't there at the moment, and hears of it at its start"
                ));
            }
            return match late.is_empty() {
                true => Ok(()),
                false => Err("not every instance goes by the order yet".into()),
            };
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// `iams instance list`
pub async fn list(cfg: &Config, from: &MasterKeyFrom) -> Result<String, String> {
    let store = open(cfg).await?;
    let here = Here::read(cfg, from)?;
    let Some(there) = &here.operators else {
        return Err("there are no operators on record here yet: start IAMS once".into());
    };
    let newest = here.newest(store.as_ref(), there).await?;
    let now = newest.map_or_else(|| there.clone(), |(new, _)| new);
    if now.keepers().is_empty() {
        return Ok(format!(
            "the operators haven't approved any instances yet, so whoever has the master key and \
             the password of the database can be one. This one is {}",
            here.me
        ));
    }
    let signs = store.keepers().await.map_err(|e| text(&e))?;
    let clock = SystemClock.now();
    let there = who_is_there(&here.secrets.seal, now.keepers(), &signs, clock);
    let number = now.order().number;
    let mut says = match number {
        0 => "the first instance, and no order of the operators yet:".to_string(),
        number => format!("order number {number} of the operators:"),
    };
    let zone = TimeZone::system();
    for key in now.keepers() {
        let _ = write!(says, "\n  {key}");
        let _ = match there.iter().find(|one| one.keeper == *key) {
            Some(one) if one.order >= number => write!(
                says,
                " goes by it (heard {})",
                when::describe(one.at, &zone)
            ),
            Some(one) => write!(says, " goes by order number {} only", one.order),
            None => write!(says, " isn't there at the moment"),
        };
        if *key == here.me {
            says.push_str(", and is this one");
        }
    }
    if !now.keepers().contains(&here.me) {
        let _ = write!(says, "\nThis one isn't among them: {}", here.me);
    }
    Ok(says)
}
