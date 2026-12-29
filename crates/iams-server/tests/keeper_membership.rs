//! The private key stays local. The list of public keys follows the operator
//! approval process through a stop, a configuration change and a restart.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::Command;

use iams_core::{Clock, SystemClock};
use iams_crypto::keeper::{KeeperKey, KeeperSecret};
use iams_crypto::operator::OperatorSecret;
use iams_server::config::Config;
use iams_server::keystore::{self, MasterKeyFrom};
use iams_server::operators;
use iams_server::runtime::{self, KeySettings};

fn make(path: &Path) -> KeeperKey {
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_iams"))
            .arg("keeper-key")
            .arg(path)
            .output()
            .unwrap()
    };
    let made = run();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let text = fs::read_to_string(path).unwrap();
    let key = KeeperSecret::from_text(&text).unwrap();
    let output = String::from_utf8(made.stdout).unwrap();
    assert_eq!(output.trim(), key.public().to_string());
    assert!(!String::from_utf8_lossy(&made.stderr).contains(&text));
    assert!(!run().status.success());
    assert!(fs::read_to_string(path).unwrap() == text);
    key.public()
}

#[test]
fn admission_and_removal_require_the_recorded_operators() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private.key");
    let public = make(&path);
    let peer = KeeperSecret::generate().public();
    let operator = OperatorSecret::generate();
    let data = dir.path().join("data");
    let config = |list: &str| {
        let file = if list.is_empty() {
            String::new()
        } else {
            format!("keeper_key = {path:?}")
        };
        Config::parse(&format!(
            "[server]\nissuer = 'https://id.example.com'\ndata_dir = {data:?}\n{file}\n\
             [storage]\nbackend = 'postgres'\n[operators]\nkeys = ['{}']\n{list}",
            operator.public()
        ))
        .unwrap()
    };
    let start = |cfg: &Config| {
        runtime::open_keys(KeySettings::new(
            cfg,
            MasterKeyFrom::Folder,
            NonZeroUsize::MIN,
        ))
        .map(drop)
    };
    let change = |cfg: &Config| {
        let prompt = operators::change(cfg, MasterKeyFrom::Folder, &[]).unwrap_err();
        let request = prompt.lines().last().unwrap();
        let approval = operators::approve(request, &operator, SystemClock.now()).unwrap();
        operators::change(cfg, MasterKeyFrom::Folder, &[approval]).unwrap();
        start(cfg).unwrap();
    };
    let single = config(&format!("keepers = ['{public}']"));
    let both = config(&format!("keepers = ['{public}', '{peer}']"));
    let legacy = config("");
    let wrong = config(&format!("keepers = ['{peer}']"));
    assert!(start(&wrong).is_err());
    assert!(!data.exists());
    start(&legacy).unwrap();
    assert!(start(&single).is_err());
    change(&single);
    assert!(start(&both).is_err());
    change(&both);
    assert!(start(&single).is_err());
    change(&single);
    assert!(start(&legacy).is_err());
    assert!(start(&both).is_err());
    start(&single).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(start(&single).is_err());
    assert!(!path.exists());
}

#[test]
fn partial_settings_and_incompatible_storage_are_rejected() {
    let operator = OperatorSecret::generate().public();
    let keeper = KeeperSecret::generate().public();
    let list = format!("keepers = ['{keeper}']");
    let file = "keeper_key = '/private/keeper.key'";
    for (key, storage, keys) in [
        ("", "backend = 'postgres'", list.as_str()),
        (file, "backend = 'postgres'", ""),
        ("keeper_key = 'relative'", "backend = 'postgres'", &list),
        (file, "backend = 'file'", &list),
        (file, "backend = 'postgres'\nonly_instance = true", &list),
    ] {
        let text = format!(
            "[server]\nissuer = 'https://id.example.com'\n{key}\n[storage]\n{storage}\n\
             [operators]\nkeys = ['{operator}']\n{keys}"
        );
        assert!(
            Config::parse(&text)
                .unwrap_err()
                .to_string()
                .contains("keeper")
        );
    }
}

#[cfg(unix)]
#[test]
fn keeper_files_must_be_private_regular_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    let link = dir.path().join("link");
    let public = make(&file);
    let operator = OperatorSecret::generate().public();
    let cfg = Config::parse(&format!(
        "[server]\nissuer = 'https://id.example.com'\nkeeper_key = {file:?}\n[storage]\nbackend = 'postgres'\n\
         [operators]\nkeys = ['{operator}']\nkeepers = ['{public}']"
    )).unwrap();
    let read = |path: &Path| keystore::keeper_secret(path, cfg.operators.as_ref());
    assert!(read(&file).is_ok());
    symlink(&file, &link).unwrap();
    assert!(read(&link).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read(&file).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&file, "not a private key").unwrap();
    assert!(read(&file).is_err());
}
