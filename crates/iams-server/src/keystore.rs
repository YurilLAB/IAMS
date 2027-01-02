//! On-disk key material under `data_dir`:
//!
//! ```text
//! data/                 (0700)
//!   master.key          (0600) 32 random bytes; every other key derives from it
//!   signing/*.json      (0600) signing keys, sealed with a key derived from master
//!   records.signed      (0600) says that the records in the store are signed
//!   config.created      (0600) what the configuration file has created
//!   unused.since        (0600) since when unused days are counted
//!   guesses             (0600) recent wrong passwords and used codes, for a restart
//!   backups.made        (0600) backups that the audit log is to have, if it doesn't yet
//!   keeper.key          (0600) who this instance is among the others, if operators approve
//!                              each of them. No other instance and no backup has it
//!   instances.order     (0600) what the operators have said about them last
//! ```
//!
//! The newest signing key is active. As soon as it is, older ones lose the half
//! that signs. The other one stays trusted for [`TRUSTED_SECS`], for what was
//! signed before, and then its file is deleted.
//!
//! The master key can also come from the service manager, as the systemd
//! credential [`CREDENTIAL`]. On disk it is then encrypted with a key that never
//! leaves the TPM chip of this machine, so a stolen disk or backup is no use. Or a
//! command gets it from a KMS, an HSM or a vault (see [`crate::fetch`]).
//!
//! The key that signs tokens can also stay in an HSM for good (see
//! [`crate::signing`]). Its file here then has only the public half.

use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use iams_crypto::hash::derive_key;
use iams_crypto::keeper::KeeperSecret;
use iams_crypto::{
    Algorithm, KeyRing, Retired, SealKey, Shielded, SigningKey, VerifyingKey, b64, random,
};
use iams_oidc::authority::{Configured, Counting, Journal, Mark, Noted};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{MasterKey, ServerConfig};
use crate::fetch;

/// Derived keys for a deployment.
#[derive(Debug)]
pub struct Secrets {
    /// Encrypts secrets at rest.
    pub seal: SealKey,
    /// Signs the records in the store.
    pub records: SigningKey,
    /// Seed of the keys that browsers encrypt passwords for.
    pub typing: Shielded,
    /// Seed that decoys are made from.
    pub decoys: Shielded,
    /// See [`Keys::saml`](iams_oidc::authority::Keys::saml).
    pub saml: Shielded,
    /// Audit log MAC key.
    pub audit_key: Shielded,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyFile {
    alg: Algorithm,
    kid: String,
    created_at: u64,
    /// Since when another one signs instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaced_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_secret: Option<String>,
    /// Instead of that, if an agent has the key. It is sealed as well, or whoever can
    /// write here could add a key of their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed_public: Option<String>,
}

/// Where the master key comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MasterKeyFrom {
    /// From `master.key` in the data folder.
    #[default]
    Folder,
    /// From another file, that of [`credential`].
    File(PathBuf),
    /// This command prints it.
    Command(Vec<String>),
}

impl MasterKeyFrom {
    /// As configured. Fails if it should come from the service manager and doesn't.
    pub fn configured(server: &ServerConfig) -> Result<Self, KeystoreError> {
        if let Some(command) = &server.master_key_command {
            return Ok(Self::Command(command.clone()));
        }
        let file = credential(server.master_key == MasterKey::Credential)?;
        Ok(file.map_or(Self::Folder, Self::File))
    }

    /// Get it from there, unless it is in the data folder.
    pub(crate) fn get(&self) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
        match self {
            Self::Folder => Ok(None),
            Self::File(path) => read_master_key(path).map(Some),
            Self::Command(command) => fetch::master_key(command)
                .map(Some)
                .map_err(KeystoreError::Invalid),
        }
    }
}

impl fmt::Display for MasterKeyFrom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Folder => f.write_str("master.key in the data folder"),
            Self::File(_) => write!(f, "the credential {CREDENTIAL}"),
            Self::Command(_) => f.write_str("server.master_key_command"),
        }
    }
}

/// Which key signs tokens.
#[derive(Debug)]
pub enum Signs {
    /// The newest one here, or a new one if there is none.
    Ours,
    /// This one, which an agent has.
    Agents(Box<SigningKey>),
    /// None: a command of an administrator makes no tokens.
    Nobody,
}

/// Key store errors.
#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    /// Filesystem error.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Corrupt or tampered key material.
    #[error("{0}")]
    Invalid(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> KeystoreError + '_ {
    move |source| KeystoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

const SIGNING_CONTEXT: &[u8] = b"iams/signing-key/v1";
const PUBLIC_CONTEXT: &[u8] = b"iams/signing-key-of-an-agent/v1";
const SENDER_CONTEXT: &[u8] = b"iams/key-of-a-sender/v1";

/// Create `dir` (mode 0700 on Unix) if needed.
pub fn ensure_private_dir(dir: &Path) -> Result<(), KeystoreError> {
    fs::create_dir_all(dir).map_err(io(dir))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io(dir))?;
    }
    Ok(())
}

/// Write a file that is new, and that nobody else can read.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), KeystoreError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(io(path))?;
    f.write_all(bytes).map_err(io(path))?;
    f.sync_all().map_err(io(path))?;
    Ok(())
}

/// Whether nobody else can read a file with this owner, group and mode. What systemd passes on
/// belongs to root, and the service may read it thanks to an ACL. With one, the bits of the group
/// say what any entry allows at most.
#[cfg(unix)]
fn is_private(uid: u32, gid: u32, mode: u32, own: u32) -> bool {
    match mode & 0o777 {
        0o440 => (uid, gid) == (0, 0),
        mode => mode & 0o077 == 0 && (uid == own || uid == 0),
    }
}

/// Open a small file with a key and read it, unless it is a link, or somebody else could read it.
#[cfg(unix)]
pub(crate) fn read_key_file(
    path: &Path,
    longest: usize,
) -> Result<(fs::File, Zeroizing<Vec<u8>>), KeystoreError> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let not_one = |why: &str| KeystoreError::Invalid(format!("{} {why}", path.display()));
    let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32;
    let mut options = fs::OpenOptions::new();
    let file = options.read(true).custom_flags(flags).open(path);
    let mut file = file.map_err(io(path))?;
    let meta = file.metadata().map_err(io(path))?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > longest as u64 {
        return Err(not_one("is not a key file"));
    }
    let own = rustix::process::geteuid().as_raw();
    if !is_private(meta.uid(), meta.gid(), meta.mode(), own) {
        return Err(not_one(
            "must be private to the service user or root (0600)",
        ));
    }
    let mut key = Zeroizing::new(Vec::with_capacity(longest + 1));
    let most = longest as u64 + 1;
    let read = (&mut file).take(most).read_to_end(&mut key);
    read.map_err(io(path))?;
    match key.len() <= longest {
        true => Ok((file, key)),
        false => Err(not_one("is not a key file")),
    }
}

/// The same where files have no owners.
#[cfg(not(unix))]
pub(crate) fn read_key_file(
    path: &Path,
    longest: usize,
) -> Result<(fs::File, Zeroizing<Vec<u8>>), KeystoreError> {
    let mut file = fs::File::open(path).map_err(io(path))?;
    let mut key = Zeroizing::new(Vec::with_capacity(longest + 1));
    let most = longest as u64 + 1;
    let read = (&mut file).take(most).read_to_end(&mut key);
    read.map_err(io(path))?;
    match key.len() <= longest {
        true => Ok((file, key)),
        false => Err(KeystoreError::Invalid(format!(
            "{} is not a key file",
            path.display()
        ))),
    }
}

/// Whoever this file belongs to, whether anybody has approved them or not.
pub fn keeper_identity(path: &Path) -> Result<KeeperSecret, KeystoreError> {
    if path == Path::new(FROM_MANAGER) {
        return Err(no_keeper_credential());
    }
    let (_, text) = read_key_file(path, 128)?;
    let secret = str::from_utf8(&text).ok().map(str::trim);
    secret
        .and_then(KeeperSecret::from_text)
        .ok_or_else(|| KeystoreError::Invalid("expected a private key from iams keeper-key".into()))
}

/// Read the per-machine identity once, before confinement. Never generate a
/// replacement on startup or include the file contents in an error.
pub fn keeper_secret(
    path: &Path,
    operators: Option<&crate::operators::Operators>,
) -> Result<KeeperSecret, KeystoreError> {
    let secret = keeper_identity(path)?;
    if !operators.is_some_and(|o| o.keepers().contains(&secret.public())) {
        return Err(KeystoreError::Invalid(
            "server.keeper_key is absent from the proposed operators.keepers".into(),
        ));
    }
    Ok(secret)
}

/// The identity of this instance, if the settings don't say where it is. `make` one if there
/// is none.
pub fn own_identity(data_dir: &Path, make: bool) -> Result<Option<KeeperSecret>, KeystoreError> {
    let path = data_dir.join("keeper.key");
    if !path.try_exists().map_err(io(&path))? {
        if !make {
            return Ok(None);
        }
        ensure_private_dir(data_dir)?;
        write_private(&path, KeeperSecret::generate().to_text().as_bytes())?;
    }
    keeper_identity(&path).map(Some)
}

/// Take this file away, if it is there.
pub(crate) fn remove_private(path: &Path) -> Result<(), KeystoreError> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(path)(e)),
        _ => Ok(()),
    }
}

/// Where an instance that waits for its approval leaves the order with it for the key keeper.
pub fn order_path(data_dir: &Path) -> PathBuf {
    data_dir.join("instances.order")
}

/// Name of the systemd credential that holds the master key, in the same form
/// as `master.key`.
pub const CREDENTIAL: &str = "iams.master-key";

/// The same for `server.keeper_key`, if that is [`FROM_MANAGER`].
pub const KEEPER_CREDENTIAL: &str = "iams.keeper-key";

/// Instead of the name of a file: the service manager passes it on.
pub const FROM_MANAGER: &str = "credential";

/// Where the identity of this key keeper is, if it has one. If the service manager was to pass
/// it on and hasn't, [`keeper_secret`] says so.
pub fn keeper_key(server: &ServerConfig) -> Option<PathBuf> {
    let folder = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    keeper_key_in(folder.as_deref(), server.keeper_key.as_deref()?)
}

fn keeper_key_in(folder: Option<&Path>, configured: &Path) -> Option<PathBuf> {
    let from_manager = match configured == Path::new(FROM_MANAGER) {
        true => folder.map(|f| f.join(KEEPER_CREDENTIAL)),
        false => None,
    };
    Some(from_manager.unwrap_or_else(|| configured.into()))
}

fn no_keeper_credential() -> KeystoreError {
    KeystoreError::Invalid(format!(
        "server.keeper_key is \"{FROM_MANAGER}\", but there is no credential \
         {KEEPER_CREDENTIAL}. The service gets it with LoadCredentialEncrypted= (see \
         deploy/iams.service); for a command, use systemd-run with the same option"
    ))
}

/// The file of a credential with this name, if there is one.
fn passed_on(folder: Option<&Path>, name: &str) -> Result<Option<PathBuf>, KeystoreError> {
    let Some(path) = folder.map(|f| f.join(name)) else {
        return Ok(None);
    };
    // Being refused is something else than having none.
    let is_there = path.try_exists().map_err(io(&path))?;
    Ok(is_there.then_some(path))
}

/// Find the master key among the credentials that the service manager passed
/// on, if any. `required` makes it an error if it isn't there.
pub fn credential(required: bool) -> Result<Option<PathBuf>, KeystoreError> {
    let folder = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    credential_in(folder.as_deref(), required)
}

fn credential_in(folder: Option<&Path>, required: bool) -> Result<Option<PathBuf>, KeystoreError> {
    let path = passed_on(folder, CREDENTIAL)?;
    if required && path.is_none() {
        return Err(KeystoreError::Invalid(format!(
            "server.master_key is \"credential\", but there is no credential {CREDENTIAL}. The \
             service gets it with LoadCredentialEncrypted= (see deploy/iams.service); for a \
             command, use systemd-run with the same option"
        )));
    }
    Ok(path)
}

/// The 32 bytes in a file such as `master.key`.
pub(crate) fn read_master_key(path: &Path) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let text = Zeroizing::new(fs::read_to_string(path).map_err(io(path))?);
    parse_master_key(&text)
        .ok_or_else(|| KeystoreError::Invalid(format!("{} is corrupt", path.display())))
}

/// The key in the form that `master.key` has it in.
pub fn parse_master_key(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let key = b64::decode(text.trim()).map(Zeroizing::new);
    key.filter(|k| k.len() == 32)
}

/// The other way round.
pub fn print_master_key(key: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(format!("{}\n", b64::encode(key)))
}

/// What the master key has been used for, if anything. Without that key, all of
/// it is lost.
fn depends_on_master_key(data_dir: &Path) -> Option<PathBuf> {
    let signing = fs::read_dir(data_dir.join("signing")).into_iter().flatten();
    let mut used = signing.flatten().map(|e| e.path());
    let log = data_dir.join("audit.jsonl");
    used.find(|p| p.extension().is_some_and(|e| e == "json"))
        .or_else(|| fs::metadata(&log).is_ok_and(|m| m.len() > 0).then_some(log))
}

/// Load the master key, or `make` one if there has never been one.
fn master_key(
    data_dir: &Path,
    from: &MasterKeyFrom,
    make: bool,
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let path = data_dir.join("master.key");
    let on_disk = match read_master_key(&path) {
        Err(KeystoreError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => None,
        other => Some(other?),
    };
    match (from.get()?, on_disk) {
        (Some(key), None) => Ok(key),
        (Some(key), Some(same)) if key == same => {
            tracing::warn!(
                "the master key comes from {from}, but a copy is still in {}; keep one \
                 somewhere safe that is not this machine, and delete this one",
                path.display()
            );
            Ok(key)
        }
        (Some(_), Some(_)) => Err(KeystoreError::Invalid(format!(
            "{from} and {} are different keys; find out which one the data in this folder \
             belongs to, and take the other one away",
            path.display()
        ))),
        (None, Some(key)) => Ok(key),
        (None, None) => {
            // A new key would make a loss look like a fresh start.
            if let Some(used) = depends_on_master_key(data_dir) {
                return Err(KeystoreError::Invalid(format!(
                    "the master key is missing, and {} needs it: restore {}, or pass the key on \
                     as the credential {CREDENTIAL} or with server.master_key_command",
                    used.display(),
                    path.display()
                )));
            }
            if !make {
                return Err(not_started_yet(data_dir));
            }
            let key = random::bytes::<32>();
            write_private(&path, print_master_key(&*key).as_bytes())?;
            tracing::warn!(path = %path.display(), "generated a new master key - back it up securely");
            Ok(Zeroizing::new(key.to_vec()))
        }
    }
}

/// Whoever sees this may just have the wrong folder.
fn not_started_yet(data_dir: &Path) -> KeystoreError {
    KeystoreError::Invalid(format!(
        "there are no keys in {} yet; the server makes them when it is started for the first time",
        data_dir.display()
    ))
}

/// Load (or create) the master key and derive the deployment's secrets.
pub fn load_secrets(data_dir: &Path, from: &MasterKeyFrom) -> Result<Secrets, KeystoreError> {
    ensure_private_dir(data_dir)?;
    Secrets::derive(&master_key(data_dir, from, true)?)
}

/// Load the master key of a server that has been started before, and derive its
/// secrets. Changes nothing.
pub fn load_existing_secrets(
    data_dir: &Path,
    from: &MasterKeyFrom,
) -> Result<Secrets, KeystoreError> {
    Secrets::derive(&existing_master_key(data_dir, from)?)
}

/// The master key itself, of a server that has been started before. Changes nothing.
pub fn existing_master_key(
    data_dir: &Path,
    from: &MasterKeyFrom,
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    if !data_dir.try_exists().map_err(io(data_dir))? {
        return Err(KeystoreError::Invalid(format!(
            "there is no data folder at {}; the server makes it when it is started for the first \
             time. If it has been, it uses another configuration file, or another data_dir",
            data_dir.display()
        )));
    }
    let master = master_key(data_dir, from, false)?;
    // It may be passed on to a server that has never used it.
    if !data_dir
        .join("signing")
        .try_exists()
        .map_err(io(data_dir))?
    {
        return Err(not_started_yet(data_dir));
    }
    Ok(master)
}

impl Secrets {
    /// What the installation is called that has this master key, for orders of the operators.
    pub fn installation(&self) -> String {
        installation(self.records.verifying_key())
    }

    /// All keys that come from this master key.
    pub fn derive(master: &[u8]) -> Result<Self, KeystoreError> {
        let records = derive_key(master, "iams/records/v1");
        Ok(Self {
            seal: SealKey::new(&derive_key(master, "iams/seal/v1")),
            records: SigningKey::from_secret_bytes(Algorithm::EdDSA, &*records)
                .map_err(|e| KeystoreError::Invalid(e.to_string()))?,
            typing: derive_key(master, "iams/typing/v1").into(),
            decoys: derive_key(master, "iams/decoys/v1").into(),
            saml: derive_key(master, "iams/saml/v1").into(),
            audit_key: derive_key(master, "iams/audit/v1").into(),
        })
    }
}

/// See [`Secrets::installation`].
pub fn installation(records: &VerifyingKey) -> String {
    let key = [&b"iams: installation\0"[..], &records.to_bytes()].concat();
    b64::encode(&iams_crypto::hash::sha256(&key)[..16])
}

/// Open the file that says whether the records in the store have been signed
/// yet.
pub fn open_mark(data_dir: &Path) -> Result<Mark, KeystoreError> {
    let path = data_dir.join("records.signed");
    let file = open_own(&path)?;
    Mark::read(file).map_err(io(&path))
}

/// Open the list of what the configuration file has created.
pub fn open_configured(data_dir: &Path) -> Result<Configured, KeystoreError> {
    let path = data_dir.join("config.created");
    let file = open_own(&path)?;
    Configured::read(file).map_err(io(&path))
}

/// Open the file that remembers recent wrong passwords and used codes, but not
/// what they were.
pub fn open_journal(data_dir: &Path) -> Result<Journal, KeystoreError> {
    let path = data_dir.join("guesses");
    let mut opts = fs::OpenOptions::new();
    let file = open_private(&path, opts.write(true).truncate(false))?;
    Journal::read(file).map_err(io(&path))
}

/// Where `iams backup create` leaves a line for each backup.
pub fn noted_path(data_dir: &Path) -> PathBuf {
    data_dir.join("backups.made")
}

/// Open the file with those lines.
pub fn open_noted(data_dir: &Path) -> Result<Noted, KeystoreError> {
    open_own(&noted_path(data_dir)).map(Noted::new)
}

/// Add one.
pub fn note_backup(data_dir: &Path, line: &str) -> Result<(), KeystoreError> {
    let path = noted_path(data_dir);
    let mut file = open_own(&path)?;
    file.write_all(line.as_bytes()).map_err(io(&path))?;
    file.sync_all().map_err(io(&path))
}

/// Open a file that only grows, or create it.
fn open_own(path: &Path) -> Result<fs::File, KeystoreError> {
    open_private(path, fs::OpenOptions::new().append(true))
}

/// Open or create a file that nobody else can read.
fn open_private(path: &Path, opts: &mut fs::OpenOptions) -> Result<fs::File, KeystoreError> {
    opts.read(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(io(path))
}

/// Open the file that says since when it has been counted how long accounts are
/// unused. IAMS was last running at `awake`, if that is known.
pub fn open_counting(
    data_dir: &Path,
    unused_after: u64,
    awake: Option<u64>,
    now: u64,
) -> Result<Counting, KeystoreError> {
    let path = data_dir.join("unused.since");
    let file = open_own(&path)?;
    Counting::read(file, unused_after, awake, now).map_err(io(&path))
}

/// Write a newly generated signing key, which is newer than all others. Returns its `kid`.
pub fn generate_signing_key(
    data_dir: &Path,
    secrets: &Secrets,
    alg: Algorithm,
    now: u64,
) -> Result<String, KeystoreError> {
    write_key(data_dir, secrets, &SigningKey::generate(alg), now)
}

fn write_key(
    data_dir: &Path,
    secrets: &Secrets,
    key: &SigningKey,
    now: u64,
) -> Result<String, KeystoreError> {
    let dir = data_dir.join("signing");
    ensure_private_dir(&dir)?;
    // The clock may have been ahead when the last one was made.
    let last = read_keys(&dir, secrets)?.pop();
    let now = last.map_or(now, |last| now.max(last.created_at.saturating_add(1)));
    let seal = |context, content: &[u8]| Some(secrets.seal.seal(context, content));
    let (sealed_secret, sealed_public) = match key.secret_bytes() {
        Some(secret) => (seal(SIGNING_CONTEXT, &secret), None),
        None => (None, seal(PUBLIC_CONTEXT, &key.verifying_key().to_bytes())),
    };
    let file = KeyFile {
        alg: key.alg(),
        kid: key.kid().to_string(),
        created_at: now,
        replaced_at: None,
        sealed_secret,
        sealed_public,
    };
    let name = format!("{now:012}-{}.json", &file.kid[..12]);
    write_private(&dir.join(name), &file.print()?)?;
    Ok(file.kid)
}

impl KeyFile {
    fn print(&self) -> Result<Vec<u8>, KeystoreError> {
        serde_json::to_vec_pretty(self).map_err(|e| KeystoreError::Invalid(e.to_string()))
    }
}

/// So long, a key for tokens stays trusted after another one has begun to sign. Tokens don't live
/// that long, but other instances may be restarted, and get the new key, some days later.
pub const TRUSTED_SECS: u64 = 7 * 24 * 3600;

/// One of the signing keys.
struct OnDisk {
    path: PathBuf,
    created_at: u64,
    replaced_at: Option<u64>,
    key: SigningKey,
}

impl OnDisk {
    /// Another key signs now. Nobody needs the half of this one that signs ever again, except
    /// a thief, so it goes. Returns until when the other half is trusted.
    fn retire(&self, secrets: &Secrets, now: u64) -> u64 {
        let is_public = self.key.secret_bytes().is_none();
        let since = self.replaced_at.unwrap_or(now);
        let until = since.saturating_add(TRUSTED_SECS);
        let done = if until <= now {
            fs::remove_file(&self.path).map_err(io(&self.path))
        } else if is_public && self.replaced_at.is_some() {
            return until;
        } else {
            self.keep_public_half(secrets, Some(since))
        };
        let (kid, file) = (self.key.kid(), self.path.display());
        match done {
            Ok(()) if until <= now => tracing::info!(%kid, "a former signing key is forgotten"),
            Ok(()) => tracing::info!(%kid, "another key signs tokens now; the secret half of this \
                                            one is deleted, and the rest will be in a week"),
            Err(e) => tracing::warn!(%file, error = %e, "cannot clear away a former signing key"),
        }
        until
    }

    fn keep_public_half(
        &self,
        secrets: &Secrets,
        replaced_at: Option<u64>,
    ) -> Result<(), KeystoreError> {
        let public = self.key.verifying_key().to_bytes();
        let file = KeyFile {
            alg: self.key.alg(),
            kid: self.key.kid().to_string(),
            created_at: self.created_at,
            replaced_at,
            sealed_secret: None,
            sealed_public: Some(secrets.seal.seal(PUBLIC_CONTEXT, &public)),
        };
        // Whatever happens in between, there is one that can be read.
        let new = self.path.with_extension("new");
        if let Err(source) = fs::remove_file(&new)
            && source.kind() != ErrorKind::NotFound
        {
            return Err(io(&new)(source));
        }
        write_private(&new, &file.print()?)?;
        fs::rename(&new, &self.path).map_err(io(&self.path))
    }
}

/// Make sure that nobody trusts any signing key but this one from the next start on, because
/// somebody may have a copy. Returns how many there were.
pub fn forget_other_signing_keys(
    data_dir: &Path,
    secrets: &Secrets,
    kid: &str,
) -> Result<usize, KeystoreError> {
    let mut keys = read_keys(&data_dir.join("signing"), secrets)?;
    keys.retain(|other| other.key.kid() != kid);
    for old in &keys {
        fs::remove_file(&old.path).map_err(io(&old.path))?;
    }
    Ok(keys.len())
}

/// What belongs to sending the audit log to a collector.
#[derive(Debug)]
pub struct SenderFiles {
    /// What this instance signs with there. No other has the same.
    pub key: SigningKey,
    /// What is waiting.
    pub queue: iams_audit::outside::Files,
    /// What the collector has confirmed.
    pub confirmed: fs::File,
}

/// Open the files for that, or make them.
pub fn open_sender(data_dir: &Path, secrets: &Secrets) -> Result<SenderFiles, KeystoreError> {
    let key = sender_key(data_dir, secrets)?;
    let own = |name| {
        let mut opts = fs::OpenOptions::new();
        let path = data_dir.join("outside").join(name);
        open_private(&path, opts.write(true).truncate(false))
    };
    let log = data_dir.join("audit.jsonl");
    Ok(SenderFiles {
        key,
        queue: iams_audit::outside::Files {
            log: fs::File::open(&log).map_err(io(&log))?,
            tags: own("tags")?,
            key: own("next")?,
        },
        confirmed: own("confirmed")?,
    })
}

/// The key of this instance for its collector. It is made when somebody asks for it first.
pub fn sender_key(data_dir: &Path, secrets: &Secrets) -> Result<SigningKey, KeystoreError> {
    let dir = data_dir.join("outside");
    ensure_private_dir(&dir)?;
    let path = dir.join("key");
    if !path.exists() {
        let key = SigningKey::generate(Algorithm::EdDSA);
        let secret = key.secret_bytes().expect("it was made here");
        let sealed = secrets.seal.seal(SENDER_CONTEXT, &secret);
        // Whole, or not at all.
        let new = dir.join(format!("key.{}", std::process::id()));
        write_private(&new, sealed.as_bytes())?;
        fs::rename(&new, &path).map_err(io(&path))?;
    }
    let sealed = fs::read_to_string(&path).map_err(io(&path))?;
    let bad = || KeystoreError::Invalid(format!("{}: wrong master key?", path.display()));
    let secret = secrets.seal.open(SENDER_CONTEXT, sealed.trim());
    let secret = secret.map_err(|_| bad())?;
    SigningKey::from_secret_bytes(Algorithm::EdDSA, &secret).map_err(|_| bad())
}

/// Load every signing key. Unless an agent has the one that `signs`, the newest one
/// does, and a new one is made if there is none. All others stay trusted for a while.
pub fn load_key_ring(
    data_dir: &Path,
    secrets: &Secrets,
    alg: Algorithm,
    now: u64,
    signs: Signs,
) -> Result<KeyRing, KeystoreError> {
    let dir = data_dir.join("signing");
    ensure_private_dir(&dir)?;
    let mut keys = read_keys(&dir, secrets)?;
    let is_start = !matches!(signs, Signs::Nobody);
    let is_ours = |key: &SigningKey| key.secret_bytes().is_some();
    let active = match signs {
        Signs::Agents(key) => {
            match keys.iter().find(|k| k.key.kid() == key.kid()) {
                None => {
                    let kid = write_key(data_dir, secrets, &key, now)?;
                    tracing::info!(%kid, alg = %key.alg(), "tokens are signed with a new key, which is in the signing agent");
                }
                // It was replaced once, and signs again. Its week begins when that is over.
                Some(again) if again.replaced_at.is_some() => {
                    again.keep_public_half(secrets, None)?;
                }
                Some(_) => {}
            }
            *key
        }
        Signs::Ours => {
            if !keys.iter().any(|k| is_ours(&k.key)) {
                let kid = generate_signing_key(data_dir, secrets, alg, now)?;
                tracing::info!(%kid, %alg, "generated initial signing key");
                keys = read_keys(&dir, secrets)?;
            }
            let newest = keys.iter().rposition(|k| is_ours(&k.key));
            let newest = newest.map(|at| keys.remove(at).key);
            let active =
                newest.ok_or_else(|| KeystoreError::Invalid("no signing key available".into()))?;
            if active.alg() != alg {
                tracing::warn!(active = %active.alg(), configured = %alg,
                    "active signing key differs from server.signing_alg; run `iams keys rotate` to switch");
            }
            active
        }
        Signs::Nobody => {
            let signs = keys.iter().rfind(|k| k.replaced_at.is_none());
            let signs = signs.or(keys.last());
            let signs = signs.ok_or_else(|| not_started_yet(data_dir))?;
            SigningKey::held_elsewhere(signs.key.verifying_key().clone())
        }
    };
    keys.retain(|old| old.key.kid() != active.kid());
    let retired = keys.iter().map(|old| Retired {
        key: old.key.verifying_key().clone(),
        until: match is_start {
            true => old.retire(secrets, now),
            false => old.replaced_at.unwrap_or(now).saturating_add(TRUSTED_SECS),
        },
    });
    let retired = retired.filter(|old| now < old.until).collect();
    Ok(KeyRing::with_retired(active, retired))
}

/// All of them, the newest one last.
fn read_keys(dir: &Path, secrets: &Secrets) -> Result<Vec<OnDisk>, KeystoreError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read(&path).map_err(io(&path))?;
        let read = read_file(&text, secrets);
        let (file, key) =
            read.map_err(|e| KeystoreError::Invalid(format!("{}: {e}", path.display())))?;
        out.push(OnDisk {
            path,
            created_at: file.created_at,
            replaced_at: file.replaced_at,
            key,
        });
    }
    out.sort_by_key(|key| key.created_at);
    Ok(out)
}

/// One of the files in the folder `signing`: when the key was made, and the key.
pub fn read_key(file: &[u8], secrets: &Secrets) -> Result<(u64, SigningKey), &'static str> {
    read_file(file, secrets).map(|(file, key)| (file.created_at, key))
}

fn read_file(file: &[u8], secrets: &Secrets) -> Result<(KeyFile, SigningKey), &'static str> {
    let file: KeyFile = serde_json::from_slice(file).map_err(|_| "not a key file")?;
    let open = |context, sealed: &str| {
        let opened = secrets.seal.open(context, sealed);
        opened.map_err(|_| "cannot decrypt (wrong master key?)")
    };
    let key = match (&file.sealed_secret, &file.sealed_public) {
        (Some(sealed), None) => {
            SigningKey::from_secret_bytes(file.alg, &open(SIGNING_CONTEXT, sealed)?)
        }
        (None, Some(sealed)) => VerifyingKey::from_bytes(file.alg, &open(PUBLIC_CONTEXT, sealed)?)
            .map(SigningKey::held_elsewhere),
        _ => return Err("not a key file"),
    };
    let key = key.map_err(|_| "invalid key")?;
    if key.kid() != file.kid {
        return Err("kid does not match key material");
    }
    Ok((file, key))
}

#[cfg(test)]
mod tests {
    use super::MasterKeyFrom::{Command, File, Folder};
    use super::*;

    /// Whoever updates IAMS has stores that were sealed and signed with these, and applications
    /// that have such a certificate.
    #[test]
    fn an_update_changes_no_key() {
        let secrets = Secrets::derive(&[7; 32]).unwrap();
        let short = |bytes: &[u8]| b64::encode(&iams_crypto::hash::sha256(bytes)[..6]);
        let seeds = [
            &secrets.typing,
            &secrets.decoys,
            &secrets.saml,
            &secrets.audit_key,
        ];
        let seeds = seeds.map(|seed| seed.with(|seed| short(seed)));
        assert_eq!(seeds, ["li7ML78E", "w2wI5-yb", "DvC-4hI-", "7oyrEXq_"]);
        assert_eq!(secrets.installation(), "O0ptt94lFm0TeLZCWD3neg");
    }

    #[test]
    fn keys_persist_rotate_and_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        let ring1 = load_key_ring(&data, &secrets, Algorithm::EdDSA, 100, Signs::Ours).unwrap();
        let first = ring1.active().kid().to_string();

        // Reload with the same master key: same key.
        let secrets = load_secrets(&data, &Folder).unwrap();
        let ring2 = load_key_ring(&data, &secrets, Algorithm::EdDSA, 200, Signs::Ours).unwrap();
        assert_eq!(ring2.active().kid(), first);

        // Rotate to ES256: new key active, old key still trusted.
        let new = generate_signing_key(&data, &secrets, Algorithm::ES256, 300).unwrap();
        let ring3 = load_key_ring(&data, &secrets, Algorithm::ES256, 400, Signs::Ours).unwrap();
        assert_eq!(ring3.active().kid(), new);
        assert_eq!(ring3.active().alg(), Algorithm::ES256);
        assert!(ring3.find(&first, 400).is_some());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&data), 0o700);
            assert_eq!(mode(&data.join("master.key")), 0o600);
            for f in fs::read_dir(data.join("signing")).unwrap() {
                assert_eq!(mode(&f.unwrap().path()), 0o600);
            }
        }
        // Key files never contain the raw secret, and only one has any.
        let mut sealed = [0, 0];
        for f in fs::read_dir(data.join("signing")).unwrap() {
            let text = fs::read_to_string(f.unwrap().path()).unwrap();
            let which = text.contains("\"sealed_secret\": \"v1.");
            assert!(which != text.contains("\"sealed_public\": \"v1."));
            assert_eq!(which, text.contains(&new));
            sealed[usize::from(which)] += 1;
        }
        assert_eq!(sealed, [1, 1]);
    }

    /// Nobody but a thief needs it any more.
    #[test]
    fn a_replaced_key_loses_its_secret_half_and_after_a_week_all_trust() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        let load = |now, signs| load_key_ring(&data, &secrets, Algorithm::EdDSA, now, signs);
        let all = || -> String {
            let files = fs::read_dir(data.join("signing")).unwrap();
            let files = files.map(|f| fs::read_to_string(f.unwrap().path()).unwrap());
            files.collect()
        };
        let count = |what: &str| all().matches(what).count();
        let first = load(100, Signs::Ours).unwrap().active().kid().to_string();
        let second = generate_signing_key(&data, &secrets, Algorithm::EdDSA, 200).unwrap();
        // It still signs until the restart. A command in between doesn't change that.
        let ring = load(300, Signs::Nobody).unwrap();
        assert_eq!(ring.active().kid(), second);
        assert_eq!((count("sealed_secret"), count("replaced_at")), (2, 0));
        // Left over from a loss of power in the middle of it.
        let old = fs::read_dir(data.join("signing")).unwrap();
        let old = old.map(|f| f.unwrap().path()).min().unwrap();
        fs::write(old.with_extension("new"), "half").unwrap();

        let ring = load(1000, Signs::Ours).unwrap();
        let until = 1000 + TRUSTED_SECS;
        assert_eq!((count("sealed_secret"), count("sealed_public")), (1, 1));
        assert_eq!(count("\"replaced_at\": 1000"), 1);
        assert_eq!(fs::read_dir(data.join("signing")).unwrap().count(), 2);
        assert!(ring.find(&first, until - 1).is_some() && ring.find(&first, until).is_none());
        // Later starts don't make it longer, and neither do commands.
        for signs in [Signs::Ours, Signs::Nobody] {
            let ring = load(until - 1, signs).unwrap();
            assert_eq!(ring.retired()[0].until, until);
        }
        assert!(load(until, Signs::Nobody).unwrap().retired().is_empty());
        assert_eq!(count("kid"), 2);
        assert!(load(until, Signs::Ours).unwrap().retired().is_empty());
        assert_eq!((count("kid"), count("sealed_secret")), (1, 1));
    }

    #[test]
    fn a_copied_key_can_be_forgotten_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        let load = |now| load_key_ring(&data, &secrets, Algorithm::EdDSA, now, Signs::Ours);
        let first = load(1).unwrap().active().kid().to_string();
        generate_signing_key(&data, &secrets, Algorithm::EdDSA, 2).unwrap();
        let newest = generate_signing_key(&data, &secrets, Algorithm::EdDSA, 3).unwrap();
        let forget = || forget_other_signing_keys(&data, &secrets, &newest).unwrap();
        assert_eq!(forget(), 2);
        let ring = load(4).unwrap();
        assert_eq!(ring.active().kid(), newest);
        assert!(ring.retired().is_empty() && ring.find(&first, 4).is_none());
        assert_eq!(forget(), 0);
        assert_eq!(load(5).unwrap().active().kid(), newest);
    }

    /// Or the one that somebody has a copy of would go on signing.
    #[test]
    fn a_new_key_replaces_the_last_one_whatever_the_clock_says() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        let load = |now| load_key_ring(&data, &secrets, Algorithm::EdDSA, now, Signs::Ours);
        // The clock was ahead at the first start.
        load(9000).unwrap();
        for now in [100, 100, 9000, 9002] {
            let newest = generate_signing_key(&data, &secrets, Algorithm::EdDSA, now).unwrap();
            assert_eq!(load(now).unwrap().active().kid(), newest);
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_files_belong_to_one_and_what_systemd_passes_on_is_one() {
        for (uid, gid, mode, is_fine) in [
            (7, 7, 0o600, true),
            (7, 7, 0o400, true),
            (0, 0, 0o600, true),
            (0, 9, 0o400, true),
            // From root, with an ACL for the service.
            (0, 0, 0o440, true),
            (0, 0, 0o100440, true),
            (0, 9, 0o440, false),
            (7, 0, 0o440, false),
            (7, 7, 0o440, false),
            (0, 0, 0o640, false),
            (0, 0, 0o460, false),
            (0, 0, 0o444, false),
            (0, 0, 0o441, false),
            (7, 7, 0o604, false),
            (7, 7, 0o602, false),
            (8, 7, 0o600, false),
            (8, 0, 0o400, false),
        ] {
            assert_eq!(
                is_private(uid, gid, mode, 7),
                is_fine,
                "{uid} {gid} {mode:o}"
            );
        }
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        write_private(&path, b"123456").unwrap();
        assert_eq!(&*read_key_file(&path, 6).unwrap().1, b"123456");
        assert!(read_key_file(&path, 5).is_err());
        let (link, hard) = (dir.path().join("link"), dir.path().join("hard"));
        symlink(&path, &link).unwrap();
        assert!(read_key_file(&link, 6).is_err());
        fs::hard_link(&path, &hard).unwrap();
        assert!(read_key_file(&path, 6).is_err());
        fs::remove_file(hard).unwrap();
        assert!(read_key_file(&path, 6).is_ok());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let e = read_key_file(&path, 6).unwrap_err().to_string();
        assert!(e.contains("must be private"), "{e}");
        assert!(read_key_file(dir.path(), 6).is_err());
    }

    #[test]
    fn the_identity_can_come_from_the_service_manager() {
        let folder = Path::new("/run/credentials/iams.service");
        let there = |folder, name: &str| keeper_key_in(folder, Path::new(name)).unwrap();
        for f in [None, Some(folder)] {
            assert_eq!(there(f, "/etc/k"), Path::new("/etc/k"));
        }
        assert_eq!(
            there(Some(folder), FROM_MANAGER),
            folder.join("iams.keeper-key")
        );
        // Nobody has passed anything on. It says so, and doesn't look for a file with that name.
        let nowhere = there(None, FROM_MANAGER);
        let e = keeper_secret(&nowhere, None).unwrap_err().to_string();
        assert!(e.contains("no credential iams.keeper-key"), "{e}");
    }

    #[test]
    fn wrong_master_key_cannot_load_signing_keys() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        load_key_ring(&data, &secrets, Algorithm::EdDSA, 1, Signs::Ours).unwrap();
        let elsewhere = load_secrets(&dir.path().join("another"), &Folder).unwrap();
        assert!(matches!(
            load_key_ring(&data, &elsewhere, Algorithm::EdDSA, 2, Signs::Ours),
            Err(KeystoreError::Invalid(_))
        ));
    }

    /// Moving to an HSM, to another key in it, and back.
    #[test]
    fn a_key_that_an_agent_has_signs_as_long_as_the_settings_say_so() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        let load = |now, signs| load_key_ring(&data, &secrets, Algorithm::EdDSA, now, signs);
        let ours = load(100, Signs::Ours).unwrap().active().kid().to_string();
        let hsm = [Algorithm::ES256, Algorithm::EdDSA].map(SigningKey::generate);
        let with = |n: usize| {
            let public = hsm[n].verifying_key().clone();
            Signs::Agents(Box::new(SigningKey::held_elsewhere(public)))
        };
        for (now, n) in [(200, 0), (300, 0), (400, 1), (500, 0)] {
            let ring = load(now, with(n)).unwrap();
            assert_eq!(ring.active().kid(), hsm[n].kid());
            assert!(ring.find(&ours, now).is_some());
            assert_eq!(ring.find(hsm[1].kid(), now).is_some(), now >= 400);
            assert_eq!(ring.retired().len(), if now >= 400 { 2 } else { 1 });
        }
        let files = || fs::read_dir(data.join("signing")).unwrap().count();
        assert_eq!(files(), 3);
        // A command shows the same keys and makes none.
        let ring = load(600, Signs::Nobody).unwrap();
        assert!(ring.active().try_sign(b"x").is_err());
        assert_eq!(ring.retired().len(), 2);
        // The half of ours that signs is gone since the HSM has taken over.
        let ring = load(700, Signs::Ours).unwrap();
        assert_ne!(ring.active().kid(), ours);
        assert!(ring.active().try_sign(b"x").is_ok());
        assert!(ring.find(&ours, 700).is_some());
        assert!(hsm.iter().all(|k| ring.find(k.kid(), 700).is_some()));
        assert_eq!(files(), 4);

        // Nobody without the master key adds one.
        let all = fs::read_dir(data.join("signing")).unwrap();
        let all: Vec<_> = all.map(|f| f.unwrap().path()).collect();
        let public = all
            .iter()
            .find(|p| fs::read_to_string(p).unwrap().contains("sealed_public"));
        let text = fs::read_to_string(public.unwrap()).unwrap();
        let theirs = load_secrets(&dir.path().join("theirs"), &Folder).unwrap();
        let mut file: KeyFile = serde_json::from_str(&text).unwrap();
        let key = SigningKey::generate(file.alg);
        let bytes = key.verifying_key().to_bytes();
        file.kid = key.kid().into();
        let plain = b64::encode(&bytes);
        let context = [PUBLIC_CONTEXT, SIGNING_CONTEXT];
        for sealed in context
            .map(|c| theirs.seal.seal(c, &bytes))
            .into_iter()
            .chain([plain])
        {
            file.sealed_public = Some(sealed);
            let made_up = data.join("signing/made-up.json");
            fs::write(&made_up, serde_json::to_vec(&file).unwrap()).unwrap();
            assert!(load(800, Signs::Ours).is_err());
            fs::remove_file(made_up).unwrap();
        }
        // Nor does a file count that says two things at once, or nothing.
        let mut text = all.iter().map(|p| fs::read_to_string(p).unwrap());
        let ours = text.find(|t| t.contains("sealed_secret")).unwrap();
        let mut both: KeyFile = serde_json::from_str(&ours).unwrap();
        both.sealed_public = Some(secrets.seal.seal(PUBLIC_CONTEXT, &bytes));
        let nothing = KeyFile {
            sealed_secret: None,
            sealed_public: None,
            ..serde_json::from_str(&ours).unwrap()
        };
        let renamed = KeyFile {
            kid: key.kid().into(),
            ..serde_json::from_str(&ours).unwrap()
        };
        for (file, why) in [
            (both, "not a key file"),
            (nothing, "not a key file"),
            (renamed, "kid does not match"),
        ] {
            let odd = data.join("signing/odd.json");
            fs::write(&odd, serde_json::to_vec(&file).unwrap()).unwrap();
            let e = load(800, Signs::Ours).unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
            fs::remove_file(odd).unwrap();
        }
        // Without any key of its own, it makes one when it has to sign itself.
        for path in all {
            let text = fs::read_to_string(&path).unwrap();
            if text.contains("sealed_secret") {
                fs::remove_file(path).unwrap();
            }
        }
        let ring = load(900, Signs::Ours).unwrap();
        assert!(ring.active().try_sign(b"x").is_ok());
        assert_eq!(ring.retired().len(), 3);
        for file in fs::read_dir(data.join("signing")).unwrap() {
            fs::remove_file(file.unwrap().path()).unwrap();
        }
        let nothing = load(1000, Signs::Nobody).unwrap_err().to_string();
        assert!(nothing.contains("there are no keys"), "{nothing}");
        assert_eq!(files(), 0);
    }

    /// The week begins when it is replaced the last time, not the first time.
    #[test]
    fn an_agents_key_that_signs_again_stays_trusted_for_a_whole_week_after_that() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        let hsm = [(); 2].map(|()| SigningKey::generate(Algorithm::EdDSA));
        let load = |now, n: Option<usize>| {
            let signs = n.map_or(Signs::Nobody, |n: usize| {
                let public = hsm[n].verifying_key().clone();
                Signs::Agents(Box::new(SigningKey::held_elsewhere(public)))
            });
            load_key_ring(&data, &secrets, Algorithm::EdDSA, now, signs).unwrap()
        };
        load(100, Some(0));
        load(200, Some(1));
        load(300, Some(0));
        // It is the one that signs, also for a command, and however long that lasts.
        let late = 300 + 2 * TRUSTED_SECS;
        for (now, others) in [(400, 1), (late, 0)] {
            let ring = load(now, None);
            assert_eq!(ring.active().kid(), hsm[0].kid());
            assert_eq!(ring.retired().len(), others);
        }
        load(late, Some(0));
        // Tokens that it has just signed are still good.
        let until = late + 10 + TRUSTED_SECS;
        for (now, signs) in [
            (late + 10, Some(1)),
            (late + 20, None),
            (until - 1, Some(1)),
        ] {
            let ring = load(now, signs);
            assert_eq!(ring.active().kid(), hsm[1].kid());
            assert_eq!(ring.retired().len(), 1);
            assert_eq!(ring.retired()[0].until, until);
            assert!(ring.find(hsm[0].kid(), until - 1).is_some());
        }
        assert!(load(until, Some(1)).retired().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_command_can_get_the_master_key() {
        let _turn = crate::turns::programs_start();
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        let ring = load_key_ring(&data, &secrets, Algorithm::EdDSA, 1, Signs::Ours).unwrap();
        let file = data.join("master.key");
        let vault = dir.path().join("vault");
        fs::copy(&file, &vault).unwrap();
        let command = |path: &Path| {
            Command(
                ["/bin/cat", path.to_str().unwrap()]
                    .map(String::from)
                    .to_vec(),
            )
        };
        for file_is_gone in [false, true] {
            if file_is_gone {
                fs::remove_file(&file).unwrap();
            }
            for load in [load_secrets, load_existing_secrets] {
                let secrets = load(&data, &command(&vault)).unwrap();
                let same = load_key_ring(&data, &secrets, Algorithm::EdDSA, 2, Signs::Ours);
                assert_eq!(same.unwrap().active().kid(), ring.active().kid());
            }
            assert_eq!(file.exists(), !file_is_gone);
        }
        // When the vault doesn't answer, nobody makes a new one, also not at first.
        for data in [&data, &dir.path().join("new")] {
            let refused = why(load_secrets(data, &command(&dir.path().join("nothing"))));
            assert!(refused.contains("has failed"), "{refused}");
            assert!(!data.join("master.key").exists());
        }
        load_secrets(&dir.path().join("another"), &Folder).unwrap();
        fs::copy(dir.path().join("another/master.key"), &file).unwrap();
        let two = why(load_secrets(&data, &command(&vault)));
        assert!(two.contains("master_key_command and"), "{two}");
        assert!(two.contains("different keys"), "{two}");
    }

    fn why(result: Result<Secrets, KeystoreError>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn a_lost_master_key_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data, &Folder).unwrap();
        fs::remove_file(data.join("master.key")).unwrap();
        // Nothing depends on it yet.
        load_secrets(&data, &Folder).unwrap();
        fs::remove_file(data.join("master.key")).unwrap();
        for used in ["audit.jsonl", "signing/1.json"] {
            let used = data.join(used);
            ensure_private_dir(used.parent().unwrap()).unwrap();
            fs::write(&used, "{}\n").unwrap();
            assert!(why(load_secrets(&data, &Folder)).contains("the master key is missing"));
            assert!(!data.join("master.key").exists());
            fs::remove_file(used).unwrap();
        }
        load_key_ring(&data, &secrets, Algorithm::EdDSA, 1, Signs::Ours).unwrap();
        assert!(why(load_secrets(&data, &Folder)).contains("the master key is missing"));
    }

    #[test]
    fn the_service_manager_can_keep_the_master_key() {
        let dir = tempfile::tempdir().unwrap();
        let (data, given) = (dir.path().join("data"), dir.path().join("credentials"));
        fs::create_dir(&given).unwrap();
        let passed_on = given.join(CREDENTIAL);
        // Asked for and not there: never go on with another key.
        assert_eq!(credential_in(None, false).unwrap(), None);
        assert_eq!(credential_in(Some(&given), false).unwrap(), None);
        for nothing in [None, Some(&*given)] {
            let refused = credential_in(nothing, true).unwrap_err().to_string();
            assert!(refused.contains("there is no credential"), "{refused}");
        }
        // Out of reach (here a link to itself) isn't the same as not there.
        std::os::unix::fs::symlink(&passed_on, &passed_on).unwrap();
        for required in [false, true] {
            let refused = credential_in(Some(&given), required).unwrap_err();
            assert!(matches!(refused, KeystoreError::Io { .. }), "{refused}");
        }
        fs::remove_file(&passed_on).unwrap();

        // Moving there from a file.
        let secrets = load_secrets(&data, &Folder).unwrap();
        let ring = load_key_ring(&data, &secrets, Algorithm::EdDSA, 1, Signs::Ours).unwrap();
        let file = data.join("master.key");
        fs::copy(&file, &passed_on).unwrap();
        let found = credential_in(Some(&given), true).unwrap();
        assert_eq!(found.as_ref(), Some(&passed_on));
        for file_is_gone in [false, true] {
            if file_is_gone {
                fs::remove_file(&file).unwrap();
            }
            let secrets = load_secrets(&data, &File(passed_on.clone())).unwrap();
            let same = load_key_ring(&data, &secrets, Algorithm::EdDSA, 2, Signs::Ours).unwrap();
            assert_eq!(same.active().kid(), ring.active().kid());
            assert_eq!(file.exists(), !file_is_gone);
        }

        // Two keys, a damaged one, or none any more.
        load_secrets(&dir.path().join("another"), &Folder).unwrap();
        fs::copy(dir.path().join("another/master.key"), &file).unwrap();
        assert!(why(load_secrets(&data, &File(passed_on.clone()))).contains("different keys"));
        fs::remove_file(&file).unwrap();
        fs::write(&passed_on, "too short").unwrap();
        assert!(why(load_secrets(&data, &File(passed_on.clone()))).contains("is corrupt"));
        fs::remove_file(&passed_on).unwrap();
        assert!(load_secrets(&data, &File(passed_on.clone())).is_err());
        assert!(!file.exists());
    }
}
