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
//! ```
//!
//! The newest signing key is active; older ones stay trusted for verification
//! until you delete their files (after the longest token lifetime has passed).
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
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, VerifyingKey, b64, random};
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
    pub typing: Zeroizing<[u8; 32]>,
    /// Seed that decoys are made from.
    pub decoys: Zeroizing<[u8; 32]>,
    /// Audit log MAC key.
    pub audit_key: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyFile {
    alg: Algorithm,
    kid: String,
    created_at: u64,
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

/// Read the per-machine identity once, before confinement. Never generate a
/// replacement on startup or include the file contents in an error.
pub fn keeper_secret(
    path: &Path,
    operators: Option<&crate::operators::Operators>,
) -> Result<KeeperSecret, KeystoreError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path).map_err(io(path))?;
    let meta = file.metadata().map_err(io(path))?;
    if !meta.is_file() || meta.len() > 128 {
        return Err(KeystoreError::Invalid("expected a keeper key file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0
            || (meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw())
        {
            return Err(KeystoreError::Invalid(
                "server.keeper_key must be private to the service user or root (0600)".into(),
            ));
        }
    }
    let mut text = Zeroizing::new(String::with_capacity(129));
    file.take(129).read_to_string(&mut text).map_err(io(path))?;
    let secret = KeeperSecret::from_text(text.trim()).ok_or_else(|| {
        KeystoreError::Invalid("expected a private key from iams keeper-key".into())
    })?;
    if !operators.is_some_and(|o| o.keepers().contains(&secret.public())) {
        return Err(KeystoreError::Invalid(
            "server.keeper_key is absent from the proposed operators.keepers".into(),
        ));
    }
    Ok(secret)
}

/// Name of the systemd credential that holds the master key, in the same form
/// as `master.key`.
pub const CREDENTIAL: &str = "iams.master-key";

/// Find the master key among the credentials that the service manager passed
/// on, if any. `required` makes it an error if it isn't there.
pub fn credential(required: bool) -> Result<Option<PathBuf>, KeystoreError> {
    let folder = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    credential_in(folder.as_deref(), required)
}

fn credential_in(folder: Option<&Path>, required: bool) -> Result<Option<PathBuf>, KeystoreError> {
    let mut path = folder.map(|f| f.join(CREDENTIAL));
    // Being refused is something else than having none.
    if let Some(p) = &path
        && !p.try_exists().map_err(io(p))?
    {
        path = None;
    }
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
    /// All keys that come from this master key.
    pub fn derive(master: &[u8]) -> Result<Self, KeystoreError> {
        let records = derive_key(master, "iams/records/v1");
        Ok(Self {
            seal: SealKey::new(&derive_key(master, "iams/seal/v1")),
            records: SigningKey::from_secret_bytes(Algorithm::EdDSA, &*records)
                .map_err(|e| KeystoreError::Invalid(e.to_string()))?,
            typing: derive_key(master, "iams/typing/v1"),
            decoys: derive_key(master, "iams/decoys/v1"),
            audit_key: *derive_key(master, "iams/audit/v1"),
        })
    }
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

/// Write a newly generated signing key. Returns its `kid`.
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
    let seal = |context, content: &[u8]| Some(secrets.seal.seal(context, content));
    let (sealed_secret, sealed_public) = match key.secret_bytes() {
        Some(secret) => (seal(SIGNING_CONTEXT, &secret), None),
        None => (None, seal(PUBLIC_CONTEXT, &key.verifying_key().to_bytes())),
    };
    let file = KeyFile {
        alg: key.alg(),
        kid: key.kid().to_string(),
        created_at: now,
        sealed_secret,
        sealed_public,
    };
    let name = format!("{now:012}-{}.json", &file.kid[..12]);
    let json =
        serde_json::to_vec_pretty(&file).map_err(|e| KeystoreError::Invalid(e.to_string()))?;
    write_private(&dir.join(name), &json)?;
    Ok(file.kid)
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
/// does, and a new one is made if there is none. All others stay trusted.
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
    keys.sort_by_key(|(created, _)| *created);
    let is_ours = |key: &SigningKey| key.secret_bytes().is_some();
    let active = match signs {
        Signs::Agents(key) => {
            if !keys.iter().any(|(_, k)| k.kid() == key.kid()) {
                let kid = write_key(data_dir, secrets, &key, now)?;
                tracing::info!(%kid, alg = %key.alg(), "tokens are signed with a new key, which is in the signing agent");
            }
            *key
        }
        Signs::Ours => {
            if !keys.iter().any(|(_, k)| is_ours(k)) {
                let kid = generate_signing_key(data_dir, secrets, alg, now)?;
                tracing::info!(%kid, %alg, "generated initial signing key");
                keys = read_keys(&dir, secrets)?;
                keys.sort_by_key(|(created, _)| *created);
            }
            let newest = keys.iter().rposition(|(_, k)| is_ours(k));
            let newest = newest.map(|at| keys.remove(at).1);
            let active =
                newest.ok_or_else(|| KeystoreError::Invalid("no signing key available".into()))?;
            if active.alg() != alg {
                tracing::warn!(active = %active.alg(), configured = %alg,
                    "active signing key differs from server.signing_alg; run `iams keys rotate` to switch");
            }
            active
        }
        Signs::Nobody => {
            let newest = keys.pop().ok_or_else(|| not_started_yet(data_dir))?;
            SigningKey::held_elsewhere(newest.1.verifying_key().clone())
        }
    };
    let retired = keys
        .iter()
        .map(|(_, k)| k.verifying_key().clone())
        .collect();
    Ok(KeyRing::with_retired(active, retired))
}

fn read_keys(dir: &Path, secrets: &Secrets) -> Result<Vec<(u64, SigningKey)>, KeystoreError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(io(dir))? {
        let path = entry.map_err(io(dir))?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read(&path).map_err(io(&path))?;
        let key = read_key(&text, secrets);
        let key = key.map_err(|e| KeystoreError::Invalid(format!("{}: {e}", path.display())))?;
        out.push(key);
    }
    Ok(out)
}

/// One of the files in the folder `signing`: when the key was made, and the key.
pub fn read_key(file: &[u8], secrets: &Secrets) -> Result<(u64, SigningKey), &'static str> {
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
    Ok((file.created_at, key))
}

#[cfg(test)]
mod tests {
    use super::MasterKeyFrom::{Command, File, Folder};
    use super::*;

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
        assert!(ring3.find(&first).is_some());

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
        // Key files never contain the raw secret.
        for f in fs::read_dir(data.join("signing")).unwrap() {
            let text = fs::read_to_string(f.unwrap().path()).unwrap();
            assert!(text.contains("\"sealed_secret\": \"v1."));
        }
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
            assert!(ring.find(&ours).is_some());
            assert_eq!(ring.find(hsm[1].kid()).is_some(), now >= 400);
            assert_eq!(ring.retired().len(), if now >= 400 { 2 } else { 1 });
        }
        let files = || fs::read_dir(data.join("signing")).unwrap().count();
        assert_eq!(files(), 3);
        // A command shows the same keys and makes none.
        let ring = load(600, Signs::Nobody).unwrap();
        assert!(ring.active().try_sign(b"x").is_err());
        assert_eq!(ring.retired().len(), 2);
        let ring = load(700, Signs::Ours).unwrap();
        assert_eq!(ring.active().kid(), ours);
        assert!(hsm.iter().all(|k| ring.find(k.kid()).is_some()));
        assert_eq!(files(), 3);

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
        assert_eq!(ring.retired().len(), 2);
        for file in fs::read_dir(data.join("signing")).unwrap() {
            fs::remove_file(file.unwrap().path()).unwrap();
        }
        let nothing = load(1000, Signs::Nobody).unwrap_err().to_string();
        assert!(nothing.contains("there are no keys"), "{nothing}");
        assert_eq!(files(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_command_can_get_the_master_key() {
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
