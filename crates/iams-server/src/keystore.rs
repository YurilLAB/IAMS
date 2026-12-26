//! On-disk key material under `data_dir`:
//!
//! ```text
//! data/                 (0700)
//!   master.key          (0600) 32 random bytes; every other key derives from it
//!   signing/*.json      (0600) signing keys, sealed with a key derived from master
//!   records.signed      (0600) says that the records in the store are signed
//! ```
//!
//! The newest signing key is active; older ones stay trusted for verification
//! until you delete their files (after the longest token lifetime has passed).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use iams_crypto::hash::derive_key;
use iams_crypto::{Algorithm, KeyRing, SealKey, SigningKey, b64, random};
use iams_oidc::authority::Mark;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Derived keys for a deployment.
#[derive(Debug)]
pub struct Secrets {
    /// Encrypts secrets at rest.
    pub seal: SealKey,
    /// Signs the records in the store.
    pub records: SigningKey,
    /// Audit log MAC key.
    pub audit_key: [u8; 32],
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyFile {
    alg: Algorithm,
    kid: String,
    created_at: u64,
    sealed_secret: String,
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

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), KeystoreError> {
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

/// Load the master key, creating it on first run.
fn master_key(data_dir: &Path) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let path = data_dir.join("master.key");
    match fs::read_to_string(&path) {
        Ok(text) => {
            let key = b64::decode(text.trim())
                .filter(|k| k.len() == 32)
                .ok_or_else(|| KeystoreError::Invalid(format!("{} is corrupt", path.display())))?;
            Ok(Zeroizing::new(key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = random::bytes::<32>();
            write_private(&path, format!("{}\n", b64::encode(*key)).as_bytes())?;
            tracing::warn!(path = %path.display(), "generated a new master key - back it up securely");
            Ok(Zeroizing::new(key.to_vec()))
        }
        Err(e) => Err(io(&path)(e)),
    }
}

/// Load (or create) the master key and derive the deployment's secrets.
pub fn load_secrets(data_dir: &Path) -> Result<Secrets, KeystoreError> {
    ensure_private_dir(data_dir)?;
    let master = master_key(data_dir)?;
    let records = derive_key(&master, "iams/records/v1");
    Ok(Secrets {
        seal: SealKey::new(&derive_key(&master, "iams/seal/v1")),
        records: SigningKey::from_secret_bytes(Algorithm::EdDSA, &*records)
            .map_err(|e| KeystoreError::Invalid(e.to_string()))?,
        audit_key: *derive_key(&master, "iams/audit/v1"),
    })
}

/// Open the file that says whether the records in the store have been signed
/// yet.
pub fn open_mark(data_dir: &Path) -> Result<Mark, KeystoreError> {
    let path = data_dir.join("records.signed");
    let mut opts = fs::OpenOptions::new();
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&path).map_err(io(&path))?;
    Mark::read(file).map_err(io(&path))
}

/// Write a newly generated signing key. Returns its `kid`.
pub fn generate_signing_key(
    data_dir: &Path,
    secrets: &Secrets,
    alg: Algorithm,
    now: u64,
) -> Result<String, KeystoreError> {
    let dir = data_dir.join("signing");
    ensure_private_dir(&dir)?;
    let key = SigningKey::generate(alg);
    let secret = key
        .secret_bytes()
        .ok_or_else(|| KeystoreError::Invalid("the new key has no secret".into()))?;
    let file = KeyFile {
        alg,
        kid: key.kid().to_string(),
        created_at: now,
        sealed_secret: secrets.seal.seal(SIGNING_CONTEXT, &secret),
    };
    let name = format!("{now:012}-{}.json", &file.kid[..12]);
    let json =
        serde_json::to_vec_pretty(&file).map_err(|e| KeystoreError::Invalid(e.to_string()))?;
    write_private(&dir.join(name), &json)?;
    Ok(file.kid)
}

/// Load every signing key; generate one if there are none.
pub fn load_key_ring(
    data_dir: &Path,
    secrets: &Secrets,
    alg: Algorithm,
    now: u64,
) -> Result<KeyRing, KeystoreError> {
    let dir = data_dir.join("signing");
    ensure_private_dir(&dir)?;
    let mut keys = read_keys(&dir, secrets)?;
    if keys.is_empty() {
        let kid = generate_signing_key(data_dir, secrets, alg, now)?;
        tracing::info!(%kid, %alg, "generated initial signing key");
        keys = read_keys(&dir, secrets)?;
    }
    keys.sort_by_key(|(created, _)| *created);
    let (_, active) = keys
        .pop()
        .ok_or_else(|| KeystoreError::Invalid("no signing key available".into()))?;
    if active.alg() != alg {
        tracing::warn!(active = %active.alg(), configured = %alg,
            "active signing key differs from server.signing_alg; run `iams keys rotate` to switch");
    }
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
        let bad = |why: &str| KeystoreError::Invalid(format!("{}: {why}", path.display()));
        let text = fs::read(&path).map_err(io(&path))?;
        let file: KeyFile = serde_json::from_slice(&text).map_err(|_| bad("not a key file"))?;
        let secret = secrets
            .seal
            .open(SIGNING_CONTEXT, &file.sealed_secret)
            .map_err(|_| bad("cannot decrypt (wrong master key?)"))?;
        let key =
            SigningKey::from_secret_bytes(file.alg, &secret).map_err(|_| bad("invalid key"))?;
        if key.kid() != file.kid {
            return Err(bad("kid does not match key material"));
        }
        out.push((file.created_at, key));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_persist_rotate_and_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let secrets = load_secrets(&data).unwrap();
        let ring1 = load_key_ring(&data, &secrets, Algorithm::EdDSA, 100).unwrap();
        let first = ring1.active().kid().to_string();

        // Reload with the same master key: same key.
        let secrets = load_secrets(&data).unwrap();
        let ring2 = load_key_ring(&data, &secrets, Algorithm::EdDSA, 200).unwrap();
        assert_eq!(ring2.active().kid(), first);

        // Rotate to ES256: new key active, old key still trusted.
        let new = generate_signing_key(&data, &secrets, Algorithm::ES256, 300).unwrap();
        let ring3 = load_key_ring(&data, &secrets, Algorithm::ES256, 400).unwrap();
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
        let secrets = load_secrets(&data).unwrap();
        load_key_ring(&data, &secrets, Algorithm::EdDSA, 1).unwrap();
        fs::remove_file(data.join("master.key")).unwrap();
        let other = load_secrets(&data).unwrap();
        assert!(matches!(
            load_key_ring(&data, &other, Algorithm::EdDSA, 2),
            Err(KeystoreError::Invalid(_))
        ));
    }
}
