//! Which instances there are: `iams instance`, and how a new one waits for its approval.
//!
//! An instance has everything that it takes to be one with the `master.key` and the password
//! of the database, and so has whoever has stolen them. With `instances = true` in
//! `[operators]`, that isn't enough. Each instance has a key of its own, which never leaves its
//! machine, and the operators say which of them count. They say it once, at any instance
//! that counts already, and all of them go by it within seconds (see [`crate::orders`]).
//!
//! The first instance of all is the first on the list. Every other one waits at its start,
//! before it opens any keys or listens to anybody, until there is an order with its name. If
//! nobody has copied the keys to its machine, it gets them then (see [`crate::letters`]).
//!
//! If the operators have replaced the master key (`iams replace-master-key`), an instance puts
//! everything away that belongs to the old one, and waits like a new one.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use iams_audit::Record;
use iams_core::{Clock, Store, SystemClock};
use iams_crypto::keeper::{KeeperKey, KeeperSecret};
use iams_oidc::authority::orders::{are_others, how_many_are_there, opened, sealed, who_is_there};
use jiff::tz::TimeZone;

use crate::backup::{MASTER_KEY, signing_keys};
use crate::config::{Backend, Config};
use crate::keystore::{self, MasterKeyFrom, Secrets};
use crate::letters::{Asking, Keys, MOST_LETTERS};
use crate::operators::{Gate, Operators, Standing};
use crate::orders::{Left, Site, is_revoked};
use crate::others::orders_in;
use crate::{put_away, runtime, when};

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
    Ok(own_secret(cfg)?.public())
}

fn own_secret(cfg: &Config) -> Result<KeeperSecret, String> {
    let secret = match keystore::keeper_key(&cfg.server) {
        Some(path) => keystore::keeper_identity(&path),
        None => keystore::own_identity(&cfg.server.data_dir, true)
            .map(|key| key.expect("it has just been made")),
    };
    secret.map_err(|e| text(&e))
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
                read.map_err(|e| {
                    format!(
                        "{}: {e}. If there is a new master key here, this log and everything else \
                         in this folder belongs to the old one: move all of it somewhere else, and \
                         start IAMS again. Then this is a new instance",
                        path.display()
                    )
                })?
                .0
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
        let orders = self.orders(store).await?;
        Ok(newest(operators, &orders, &self.site))
    }

    async fn orders(&self, store: &dyn Store) -> Result<Vec<String>, String> {
        let orders = orders_in(store).await.map_err(|e| text(&e))?;
        Ok(opened(&self.secrets.seal, &orders))
    }
}

fn newest(operators: &Operators, orders: &[String], site: &Site) -> Option<(Operators, String)> {
    let (new, pass) = operators.follow(orders, &site.issuer, &site.installation)?;
    Some((new, pass.order()?))
}

/// What a start should do.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// Go on, with this for the key keeper.
    Start(Option<Left>),
    /// The operators haven't approved this one.
    Wait,
    /// The master key that is here doesn't count any more.
    PutAway,
}

async fn look(cfg: &Config, here: &Here, store: &dyn Store) -> Result<Next, String> {
    if is_revoked(&here.log) {
        return Ok(Next::PutAway);
    }
    let is_listed = |all: &Operators| all.keepers().contains(&here.me);
    // A new instance only has the settings to go by. Its own administrator has written them.
    let there = match (&here.operators, cfg.operators()) {
        (Some(there), _) => there.clone(),
        (None, Some(configured)) => configured.beside(None),
        (None, None) => return Ok(Next::Start(None)),
    };
    let orders = here.orders(store).await?;
    let site = &here.site;
    let revoked = there.has_revoked(&orders, &site.issuer, &site.installation);
    if revoked.is_some() {
        return Ok(Next::PutAway);
    }
    if let Some((new, order)) = newest(&there, &orders, site) {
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
    if put_away::is_half_done(data) {
        // The start says what to do.
        return Ok(());
    }
    keystore::ensure_private_dir(data).map_err(|e| text(&e))?;
    let me = identity(cfg)?;
    let store = runtime::open_to_wait(cfg).await.map_err(|e| text(&e))?;
    let is_new = !runtime::audit_path(data).exists();
    let is_used = runtime::is_in_use(store.as_ref());
    let left = if is_new && !is_used.await.map_err(|e| text(&e))? {
        // The first one of all.
        Some(Left::First)
    } else if has_keys(cfg, from)? {
        wait_for_approval(cfg, from, store.as_ref(), &me).await?
    } else {
        Some(wait_for_keys(cfg, from, store.as_ref()).await?)
    };
    Left::leave(left.as_ref(), data).map_err(|e| text(&e))
}

/// Whether there is everything here that the instances have in common. Somebody may have
/// copied it from another one.
fn has_keys(cfg: &Config, from: &MasterKeyFrom) -> Result<bool, String> {
    let data = &cfg.server.data_dir;
    if runtime::audit_path(data).exists() {
        return Ok(true);
    }
    let has_master = match from {
        MasterKeyFrom::Folder => data.join(MASTER_KEY).exists(),
        // It may be there, or the old one.
        _ => true,
    };
    let has_signing = data.join("signing").exists() && !signing_keys(data)?.is_empty();
    Ok(has_master && has_signing)
}

/// What to say while an instance waits, now and then.
#[derive(Default)]
struct Says(Option<Instant>);

impl Says {
    fn now(&mut self) -> bool {
        let is_time = self.0.is_none_or(|at| at.elapsed() >= SAYS_EVERY);
        if is_time {
            self.0 = Some(Instant::now());
        }
        is_time
    }
}

async fn wait_for_approval(
    cfg: &Config,
    from: &MasterKeyFrom,
    store: &dyn Store,
    me: &KeeperKey,
) -> Result<Option<Left>, String> {
    let here = Here::read(cfg, from)?;
    let mut says = Says::default();
    loop {
        match look(cfg, &here, store).await {
            Ok(Next::Start(left)) => {
                if says.0.is_some() {
                    tracing::info!("the operators have approved this instance");
                }
                return Ok(left);
            }
            Ok(Next::PutAway) => {
                let (data, name) = (&cfg.server.data_dir, put_away::name(SystemClock.now()));
                // Nobody can do anything with it any more, here or elsewhere.
                drop(here);
                let to = put_away::put_away(data, &name)?;
                tracing::warn!(
                    "the operators have replaced the master key. Everything that belongs to the \
                     old one is in {} now, also the audit log. This instance has to be approved \
                     again, like a new one",
                    to.display()
                );
                return wait_for_keys(cfg, from, store).await.map(Some);
            }
            Ok(Next::Wait) if says.now() => {
                tracing::warn!(
                    "waiting for the operators to approve this instance. At one that they have \
                     approved, run `iams instance add {me}`. Then IAMS goes on here by itself"
                );
            }
            Ok(Next::Wait) => {}
            Err(e) => tracing::warn!("cannot look for orders of the operators: {e}"),
        }
        tokio::time::sleep(LOOKS_EVERY).await;
    }
}

/// The same for one that has no keys yet. It asks for them, and gets them from wherever
/// somebody adds it.
async fn wait_for_keys(
    cfg: &Config,
    from: &MasterKeyFrom,
    store: &dyn Store,
) -> Result<Left, String> {
    let data = &cfg.server.data_dir;
    let me = own_secret(cfg)?;
    let asking = Asking::new(data)?;
    let mut says = Says::default();
    loop {
        match hear(cfg, &asking, &me, store).await {
            Ok(Some((keys, order))) => {
                keys.keep(data, from)?;
                asking.is_done()?;
                tracing::info!("the operators have approved this instance, and it has the keys");
                return Ok(Left::Order(order));
            }
            Ok(None) if says.now() => {
                let me = me.public();
                tracing::warn!(
                    "waiting for the operators to approve this instance, which has no keys yet. At \
                     one that they have approved, run `iams instance add {me}`. Then this one gets \
                     the keys, and goes on by itself"
                );
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("cannot ask for the keys: {e}"),
        }
        tokio::time::sleep(LOOKS_EVERY).await;
    }
}

/// Ask for the keys, unless that was done already. What has come, if the operators have said
/// that this one is an instance, with that master key and no other.
async fn hear(
    cfg: &Config,
    asking: &Asking,
    me: &KeeperSecret,
    store: &dyn Store,
) -> Result<Option<(Keys, String)>, String> {
    let (issuer, now) = (&cfg.server.issuer, SystemClock.now());
    let letters = store.letters(MOST_LETTERS).await.map_err(|e| text(&e))?;
    if let Some(letter) = asking.letter(&letters, issuer, me, now) {
        let sent = store.send_letter(&letter, now).await;
        sent.map_err(|e| text(&e))?;
    }
    let operators = cfg
        .operators()
        .ok_or("there are no operators")?
        .beside(None);
    let answers = asking.answers(&letters);
    if answers.is_empty() {
        return Ok(None);
    }
    let sealed = orders_in(store).await.map_err(|e| text(&e))?;
    for keys in answers {
        let secrets = keys.secrets()?;
        let orders = opened(&secrets.seal, &sealed);
        let site = Site {
            issuer: issuer.clone(),
            installation: secrets.installation(),
        };
        let revoked = operators.has_revoked(&orders, issuer, &site.installation);
        if revoked.is_none()
            && let Some((new, order)) = newest(&operators, &orders, &site)
            && new.keepers().contains(&me.public())
        {
            return Ok(Some((keys, order)));
        }
    }
    Ok(None)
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
        false => Err("this instance can't start yet, see above".into()),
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

/// Fails if the operators haven't approved this very instance, or not any more.
pub(crate) async fn counts(
    cfg: &Config,
    from: &MasterKeyFrom,
    store: &dyn Store,
) -> Result<(), String> {
    let here = Here::read(cfg, from)?;
    match here.operators {
        Some(_) => current(&here, store).await.map(drop),
        // Nobody could have.
        None => Ok(()),
    }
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
        // The answer may have got lost, or it has come too late.
        return match answer(&here, cfg, from, store.as_ref(), change, say).await? {
            0 => Err("these are instances already, so nothing was changed".into()),
            _ => Ok(()),
        };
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
    answer(&here, cfg, from, store.as_ref(), change, say).await?;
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
             the password of the database. Change that password. If it was taken over, have all \
             others stop trusting that key, too: see \"A stolen master key\" in docs/RECOVERY.md"
                .into(),
        );
    }
    confirm(&here, store.as_ref(), &new, say).await
}

/// Those that were added and have no keys yet get them. They were approved as what they are, so
/// nobody else can open what they get. Says how many that were.
async fn answer(
    here: &Here,
    cfg: &Config,
    from: &MasterKeyFrom,
    store: &dyn Store,
    change: &Change,
    say: &mut dyn FnMut(String),
) -> Result<usize, String> {
    let letters = store.letters(MOST_LETTERS).await.map_err(|e| text(&e))?;
    let (keys, now) = (Keys::read(&cfg.server.data_dir, from)?, SystemClock.now());
    let mut count = 0;
    for key in &change.add {
        if let Some(letter) = keys.answer(&letters, &here.site.issuer, key, now) {
            store
                .send_letter(&letter, now)
                .await
                .map_err(|e| text(&e))?;
            say(format!(
                "{key} has asked for the keys, and gets them, locked for that instance"
            ));
            count += 1;
        }
    }
    Ok(count)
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

#[cfg(test)]
mod tests {
    use std::fs;

    use iams_core::memory::MemoryStore;
    use iams_crypto::operator::OperatorSecret;
    use iams_oidc::defence::MASTER_KEY_REVOKED;

    use super::*;
    use crate::operators::{Act, OrderId, Pass, approve};

    const ISSUER: &str = "https://id.example.com";

    struct Waiting {
        store: MemoryStore,
        cfg: Config,
        operator: OperatorSecret,
        me: KeeperSecret,
        asking: Asking,
        folder: tempfile::TempDir,
    }

    /// An installation that somebody has.
    struct Other {
        keys: Keys,
        secrets: Secrets,
    }

    impl Waiting {
        fn new() -> Self {
            let folder = tempfile::tempdir().unwrap();
            let operator = OperatorSecret::generate();
            let data = folder.path().join("data");
            keystore::ensure_private_dir(&data).unwrap();
            let cfg = Config::parse(&format!(
                "[server]\nissuer = '{ISSUER}'\ndata_dir = {data:?}\n[storage]\nbackend = \
                 'postgres'\n[operators]\nkeys = ['{}']\ninstances = true\n",
                operator.public()
            ));
            Self {
                store: MemoryStore::new(),
                cfg: cfg.unwrap(),
                operator,
                me: KeeperSecret::generate(),
                asking: Asking::new(&data).unwrap(),
                folder,
            }
        }

        fn other(&self, name: &str) -> Other {
            let (data, from) = (self.folder.path().join(name), MasterKeyFrom::Folder);
            let secrets = keystore::load_secrets(&data, &from).unwrap();
            keystore::ensure_private_dir(&data.join("signing")).unwrap();
            fs::write(data.join("signing/one.json"), "sealed").unwrap();
            Other {
                keys: Keys::read(&data, &from).unwrap(),
                secrets,
            }
        }

        /// What this one hears now: for which installation it would get the keys.
        async fn hears(&self) -> Option<String> {
            let heard = hear(&self.cfg, &self.asking, &self.me, &self.store).await;
            let (keys, _) = heard.unwrap()?;
            Some(keys.secrets().unwrap().installation())
        }

        async fn answers(&self, by: &Other) {
            let letters = self.store.letters(MOST_LETTERS).await.unwrap();
            let now = SystemClock.now();
            let answer = by.keys.answer(&letters, ISSUER, &self.me.public(), now);
            self.store.send_letter(&answer.unwrap(), now).await.unwrap();
        }

        /// The approval of this operator for that.
        fn pass(act: &Act, of: &Operators, by: &OperatorSecret) -> Pass {
            let (audit, now) = (audit_with(of), SystemClock.now());
            let gate = Gate::new(&audit, ISSUER);
            let asked = gate.pass(act.clone(), &[], now).unwrap_err();
            let request = asked
                .split_whitespace()
                .find(|w| w.starts_with("iams_request_"));
            let approval = approve(request.unwrap(), by, now).unwrap();
            gate.pass(act.clone(), &[approval], now).unwrap()
        }

        async fn order(&self, at: &Other, pass: &Pass) {
            let order = sealed(&at.secrets.seal, &pass.order().unwrap());
            self.store.give_order(&order, 1).await.unwrap();
        }

        /// This operator says that there is this instance besides the first one.
        async fn adds(&self, at: &Other, key: &KeeperSecret, by: &OperatorSecret, number: u64) {
            let first = KeeperSecret::generate().public();
            let before = Operators::new([by.public()].into(), 1).unwrap();
            let id = OrderId {
                number: number - 1,
                ..OrderId::default()
            };
            let before = before.with_instances([first.clone()].into(), id);
            let list = [first, key.public()].into();
            let act = before.act_on_instances(list, &at.secrets.installation());
            self.order(at, &Self::pass(&act.unwrap(), &before, by))
                .await;
        }
    }

    fn audit_with(operators: &Operators) -> Vec<Record> {
        let sink = std::sync::Arc::new(iams_audit::MemorySink::default());
        let audit = iams_audit::AuditLog::new([7; 32], Box::new(sink.clone()), None);
        let wanted = (Some(operators), "one");
        crate::operators::at_start(&audit, &mut vec![], wanted, 1).unwrap();
        sink.records()
    }

    /// Nobody who only has the store may make it forget that, for example with an old copy of it.
    #[tokio::test]
    async fn what_was_replaced_never_starts_again() {
        let waiting = Waiting::new();
        let (by, me) = (waiting.operator.public(), waiting.me.public());
        let operators = Operators::new([by].into(), 1).unwrap();
        let operators = operators.with_instances([me.clone()].into(), OrderId::default());
        let secrets = waiting.other("here").secrets;
        let mut here = Here {
            log: audit_with(&operators),
            operators: Some(operators),
            site: Site {
                issuer: ISSUER.into(),
                installation: secrets.installation(),
            },
            me,
            secrets,
        };
        let next = look(&waiting.cfg, &here, &waiting.store).await;
        assert_eq!(next, Ok(Next::Start(None)));
        let mut revoked = here.log.last().unwrap().clone();
        revoked.action = MASTER_KEY_REVOKED.into();
        here.log.push(revoked);
        let next = look(&waiting.cfg, &here, &waiting.store).await;
        assert_eq!(next, Ok(Next::PutAway));
    }

    /// Whoever can write to the store would like to give it a master key of their own, and
    /// whoever has stolen the one that there was would like to have it back in use.
    #[tokio::test]
    async fn a_new_instance_takes_only_the_keys_that_the_operators_have_approved_it_for() {
        let new = Waiting::new();
        let (real, thiefs) = (new.other("real"), new.other("thiefs"));
        // It asks once.
        assert_eq!((new.hears().await, new.hears().await), (None, None));
        assert_eq!(new.store.letters(9).await.unwrap().len(), 1);

        // Nobody has approved these, or only the thief.
        new.answers(&thiefs).await;
        assert_eq!(new.hears().await, None);
        let eve = OperatorSecret::generate();
        new.adds(&thiefs, &new.me, &eve, 1).await;
        assert_eq!(new.hears().await, None);
        // The right keys, and an approval for another one.
        new.answers(&real).await;
        assert_eq!(new.hears().await, None);
        let somebody = KeeperSecret::generate();
        new.adds(&real, &somebody, &new.operator, 1).await;
        assert_eq!(new.hears().await, None);

        new.adds(&real, &new.me, &new.operator, 2).await;
        assert_eq!(new.hears().await, Some(real.secrets.installation()));
        // It doesn't matter who was faster.
        new.answers(&thiefs).await;
        assert_eq!(new.hears().await, Some(real.secrets.installation()));

        // By now, that key is worth nothing any more.
        let people = Operators::new([new.operator.public()].into(), 1).unwrap();
        let act = Act::of_new_key(&real.secrets.installation(), "the new one", None);
        new.order(&real, &Waiting::pass(&act, &people, &new.operator))
            .await;
        assert_eq!(new.hears().await, None);
    }
}
