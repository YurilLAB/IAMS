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

/// Where the operators approve each instance, the identity comes by itself, and the list is on
/// record. The store is for somebody else to ask before the start, who leaves a note.
#[test]
fn an_instance_opens_its_keys_only_if_it_is_on_the_list() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let operator = OperatorSecret::generate().public();
    let with = |more: &str| {
        Config::parse(&format!(
            "[server]\nissuer = 'https://id.example.com'\ndata_dir = {data:?}\n[storage]\n\
             backend = 'postgres'\n[operators]\nkeys = ['{operator}']\n{more}"
        ))
        .unwrap()
    };
    let start = |cfg: &Config| {
        let settings = KeySettings::new(cfg, MasterKeyFrom::Folder, NonZeroUsize::MIN);
        runtime::open_keys(settings)
            .map(drop)
            .map_err(|e| e.to_string())
    };
    let cfg = with("instances = true");
    keystore::ensure_private_dir(&data).unwrap();
    keystore::write_private(&data.join("instances.order"), b"the first instance").unwrap();
    start(&cfg).unwrap();
    let list = || {
        let log = fs::read_to_string(data.join("audit.jsonl")).unwrap();
        let mut sets = log.lines().filter(|l| l.contains("system.operators_set"));
        let set: serde_json::Value = serde_json::from_str(sets.next_back().unwrap()).unwrap();
        set["details"]["keepers"].as_str().map(String::from)
    };
    let me = keystore::own_identity(&data, false).unwrap().unwrap();
    assert_eq!(list(), Some(me.public().to_string()));
    start(&cfg).unwrap();

    // Somebody takes the setting out, or has copied everything but the identity. The note is
    // still there, and there are operators already.
    let refused = start(&with("")).unwrap_err();
    assert!(refused.contains("instances = true"), "{refused}");
    fs::rename(data.join("keeper.key"), dir.path().join("kept")).unwrap();
    let refused = start(&cfg).unwrap_err();
    assert!(
        refused.contains("haven't approved this instance"),
        "{refused}"
    );
    let other = keystore::own_identity(&data, false).unwrap().unwrap();
    assert!(refused.contains(&other.public().to_string()), "{refused}");
    assert_eq!(list(), Some(me.public().to_string()));
    let log = fs::read_to_string(data.join("audit.jsonl")).unwrap();
    // Only once, when somebody took the setting out.
    assert_eq!(log.matches("system.operators_differ").count(), 1, "{log}");
    // What nobody has signed is no order.
    let order = data.join("instances.order");
    fs::remove_file(&order).unwrap();
    keystore::write_private(&order, other.public().to_string().as_bytes()).unwrap();
    assert!(start(&cfg).is_err());
    fs::remove_file(data.join("keeper.key")).unwrap();
    fs::rename(dir.path().join("kept"), data.join("keeper.key")).unwrap();
    start(&cfg).unwrap();
}

#[test]
fn partial_settings_and_incompatible_storage_are_rejected() {
    let operator = OperatorSecret::generate().public();
    let keeper = KeeperSecret::generate().public();
    let list = format!("keepers = ['{keeper}']");
    let file = "keeper_key = '/private/keeper.key'";
    let approves = "instances = true";
    let both = format!("{list}\n{approves}");
    for (key, storage, keys) in [
        ("", "backend = 'postgres'", list.as_str()),
        (file, "backend = 'postgres'", ""),
        ("keeper_key = 'relative'", "backend = 'postgres'", &list),
        (file, "backend = 'file'", &list),
        (file, "backend = 'postgres'\nonly_instance = true", &list),
        ("", "backend = 'postgres'\nonly_instance = true", approves),
        ("", "backend = 'file'", approves),
        ("keeper_key = 'relative'", "backend = 'postgres'", approves),
        (file, "backend = 'postgres'", &both),
    ] {
        let text = format!(
            "[server]\nissuer = 'https://id.example.com'\n{key}\n[storage]\n{storage}\n\
             [operators]\nkeys = ['{operator}']\n{keys}"
        );
        let why = Config::parse(&text).unwrap_err().to_string();
        let about = match keys {
            "instances = true" if key.is_empty() => "instances",
            _ => "keeper",
        };
        assert!(why.contains(about), "{why}");
    }
    // Whoever doesn't ask for it hears what that means.
    let weak = |storage: &str, more: &str| {
        let text = format!(
            "[server]\nissuer = 'https://id.example.com'\n{}\n[storage]\nbackend = \
             'postgres'\n{storage}\n[operators]\nkeys = ['{operator}']\n{more}",
            if more == list { file } else { "" }
        );
        let weaknesses = Config::parse(&text).unwrap().weaknesses();
        weaknesses.iter().any(|w| w.contains("instances = true"))
    };
    assert!(weak("", ""));
    assert!(!weak("", approves) && !weak("", &list));
    assert!(!weak("only_instance = true", ""));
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
