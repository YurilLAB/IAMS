//! `iams collector`: keeps the audit logs of other machines, where nobody can change them
//! who takes those over (see [`iams_audit::outside`]).
//!
//! It is a program of its own, for a machine that somebody else looks after. It needs
//! nothing of an IAMS server: no database, no master key, and not even the key to read
//! what it keeps.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use iams_audit::outside::{CollectorKey, CollectorSettings, is_name};
use iams_crypto::{Algorithm, SigningKey, VerifyingKey, b64};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::config::EmailConfig;
use crate::keystore::{ensure_private_dir, write_private};

mod commands;
mod server;
mod tls;
mod told;

pub use commands::{Command, instance_entry, run};
pub use server::Opened;

/// Its configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorConfig {
    /// What it is called, e.g. `audit.example.net`. Part of its published key, and of
    /// everything that it signs: it can't be changed later.
    pub name: String,
    /// Listen here.
    pub bind: SocketAddr,
    /// Where it keeps everything.
    pub data_dir: PathBuf,
    /// Its certificate, and those that lead to one that others know (PEM).
    pub certificate: Option<PathBuf>,
    /// The private key for that (PEM).
    pub certificate_key: Option<PathBuf>,
    /// If nothing comes from an instance for so many seconds, somebody hears of it.
    #[serde(default = "a_minute")]
    pub silent_after_secs: u64,
    /// An instance can't send more than that in a day, or somebody who has taken it over
    /// could fill the disk.
    #[serde(default = "a_gibibyte")]
    pub most_mib_per_day: u64,
    /// Whose audit logs it keeps.
    #[serde(default)]
    pub instances: Vec<InstanceEntry>,
    /// How to tell somebody that something is wrong: `security_contacts`.
    pub email: Option<EmailConfig>,
}

/// `[[instances]]`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceEntry {
    /// What it is called here.
    pub name: String,
    /// Its public key, as `iams collector instance` shows it there.
    pub key: String,
}

fn a_minute() -> u64 {
    60
}

fn a_gibibyte() -> u64 {
    1024
}

/// The public key of an instance.
fn instance_key(text: &str) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(Algorithm::EdDSA, &b64::decode(text)?).ok()
}

impl CollectorConfig {
    /// Read and check a file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Check what is in one.
    pub fn parse(text: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        match cfg.problem() {
            Some(problem) => Err(problem),
            None => Ok(cfg),
        }
    }

    fn problem(&self) -> Option<String> {
        if !is_name(&self.name) {
            return Some("name: up to 100 letters, digits and signs, no spaces and no '+'".into());
        }
        if self.certificate.is_some() != self.certificate_key.is_some() {
            return Some("certificate and certificate_key belong together".into());
        }
        if self.certificate.is_none() && !self.bind.ip().is_loopback() {
            return Some(
                "others can reach bind, so it needs a certificate and certificate_key".into(),
            );
        }
        if !(20..=24 * 60 * 60).contains(&self.silent_after_secs) {
            return Some("silent_after_secs must be from 20 to 86400".into());
        }
        if !(1..=1 << 30).contains(&self.most_mib_per_day) {
            return Some("most_mib_per_day must be at least 1".into());
        }
        let mut seen = BTreeMap::new();
        for InstanceEntry { name, key } in &self.instances {
            if !is_name(name) {
                return Some(format!("instance {name:?}: that can't be a name"));
            }
            if instance_key(key).is_none() {
                return Some(format!(
                    "instance {name:?}: key is not what `iams collector instance` shows there"
                ));
            }
            // Each has one of its own. Whoever takes over one machine is not another then.
            if let Some(other) = seen.insert(key, name) {
                return Some(format!(
                    "instances {other:?} and {name:?} have the same key"
                ));
            }
            if self.instances.iter().filter(|i| i.name == *name).count() > 1 {
                return Some(format!("there are two instances {name:?}"));
            }
        }
        None
    }

    fn settings(&self) -> CollectorSettings {
        let instances = self.instances.iter();
        let instances = instances.filter_map(|i| Some((i.name.clone(), instance_key(&i.key)?)));
        CollectorSettings {
            name: self.name.clone(),
            instances: instances.collect(),
            silent_after: self.silent_after_secs,
            most_per_day: self.most_mib_per_day * 1024 * 1024,
            fsync: true,
        }
    }

    /// Where the entries are, and what goes with them. Not next to the key.
    pub fn log_dir(&self) -> PathBuf {
        self.data_dir.join("log")
    }

    /// Its key. It is made when somebody asks for it first.
    pub fn signing_key(&self) -> Result<SigningKey, String> {
        ensure_private_dir(&self.data_dir).map_err(|e| e.to_string())?;
        let path = self.data_dir.join("key");
        let bad = |e: &str| format!("{}: {e}", path.display());
        if !path.exists() {
            if self.log_dir().join("signed/checkpoint").exists() {
                return Err(bad(
                    "it is gone, but the log that was signed with it is still there",
                ));
            }
            let key = SigningKey::generate(Algorithm::EdDSA);
            let secret = key.secret_bytes().ok_or_else(|| bad("cannot make one"))?;
            // Whole, or not at all.
            let new = self.data_dir.join(format!("key.{}", std::process::id()));
            let text = Zeroizing::new(b64::encode(&*secret));
            write_private(&new, text.as_bytes()).map_err(|e| e.to_string())?;
            fs::rename(&new, &path).map_err(|e| bad(&e.to_string()))?;
        }
        let text = fs::read_to_string(&path).map_err(|e| bad(&e.to_string()))?;
        let text = Zeroizing::new(text);
        let secret = b64::decode(text.trim()).map(Zeroizing::new);
        let key = secret.and_then(|s| SigningKey::from_secret_bytes(Algorithm::EdDSA, &s).ok());
        key.ok_or_else(|| bad("that is not a key of a collector"))
    }

    /// The part of it that everybody can know.
    pub fn public_key(&self) -> Result<CollectorKey, String> {
        Ok(CollectorKey::of(&self.name, &self.signing_key()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: [&str; 2] = [
        "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw",
    ];

    fn config(rest: &str) -> String {
        format!("name = \"log.example.org\"\nbind = \"127.0.0.1:0\"\ndata_dir = \"d\"\n{rest}")
    }

    #[test]
    fn settings_that_cannot_work_are_noticed() {
        let [a, b] = KEYS;
        let one =
            |name: &str, key: &str| format!("[[instances]]\nname = {name:?}\nkey = {key:?}\n");
        let cfg = CollectorConfig::parse(&config("")).unwrap();
        assert_eq!((cfg.silent_after_secs, cfg.most_mib_per_day), (60, 1024));
        let cfg = CollectorConfig::parse(&config(&(one("one", a) + &one("two", b)))).unwrap();
        assert_eq!(cfg.settings().instances.len(), 2);
        assert_eq!(cfg.settings().most_per_day, 1 << 30);
        let elsewhere = config("").replace("127.0.0.1", "192.0.2.1");
        let certificate = "certificate = \"c\"\ncertificate_key = \"k\"\n";
        CollectorConfig::parse(&(elsewhere.clone() + certificate)).unwrap();
        for (text, about) in [
            // Anybody on the way could change what it says, or keep it.
            (elsewhere, "needs a certificate"),
            (config("certificate = \"c\""), "belong together"),
            (config("certificate_key = \"k\""), "belong together"),
            (config("silent_after_secs = 19"), "silent_after_secs"),
            (config("silent_after_secs = 86401"), "silent_after_secs"),
            (config("most_mib_per_day = 0"), "most_mib_per_day"),
            (
                config("most_mib_per_day = 9223372036854775807"),
                "most_mib_per_day",
            ),
            (config("silent_after = 60"), "silent_after"),
            (config("").replace("log.example.org", "a+b"), "name"),
            (config("").replace("log.example.org", ""), "name"),
            (config(&one("a b", a)), "can't be a name"),
            (config(&one("one", "no")), "is not what"),
            (config(&(one("one", a) + &one("two", a))), "the same key"),
            (config(&(one("one", a) + &one("one", b))), "two instances"),
        ] {
            let said = CollectorConfig::parse(&text).unwrap_err();
            assert!(said.contains(about), "{about}: {said}");
        }
    }

    #[test]
    fn the_example_is_right() {
        let example = include_str!("../../../config/collector.example.toml");
        let cfg = CollectorConfig::parse(example).unwrap();
        assert!(cfg.instances.is_empty() && cfg.certificate.is_some());
        let email = cfg.email.unwrap();
        assert_eq!(email.security_contacts, ["security@example.net"]);
        // What is commented out there has to work as well.
        let (_, entry) = example.split_once("\n# [[instances]]\n").unwrap();
        let entry = entry.replace("\n# ", "\n").replace("# name", "name");
        let entry = entry.replace("...", KEYS[0]);
        let cfg = CollectorConfig::parse(&format!("{example}\n[[instances]]\n{entry}"));
        assert_eq!(cfg.unwrap().instances.len(), 1);
    }

    /// Everything that it has signed is worth nothing without it.
    #[test]
    fn a_key_is_made_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = CollectorConfig::parse(&config("")).unwrap();
        cfg.data_dir = dir.path().join("data");
        let key = cfg.public_key().unwrap().to_string();
        assert_eq!(cfg.public_key().unwrap().to_string(), key);
        let path = cfg.data_dir.join("key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&cfg.data_dir), mode(&path)), (0o700, 0o600));
        }
        fs::create_dir_all(cfg.log_dir().join("signed")).unwrap();
        let checkpoint = cfg.log_dir().join("signed/checkpoint");
        fs::write(&checkpoint, "").unwrap();
        assert_eq!(cfg.public_key().unwrap().to_string(), key);
        fs::rename(&path, path.with_extension("away")).unwrap();
        // Another one would say that the old log is somebody else's.
        assert!(cfg.public_key().unwrap_err().contains("it is gone"));
        assert!(!path.exists());
        fs::write(&path, "no key").unwrap();
        assert!(cfg.public_key().unwrap_err().contains("not a key"));
        fs::remove_file(checkpoint).unwrap();
        fs::remove_file(&path).unwrap();
        assert_ne!(cfg.public_key().unwrap().to_string(), key);
    }
}
