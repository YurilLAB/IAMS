//! `iams find-secrets`, the real program.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use iams_crypto::issued::Kind;

fn find_secrets(place: &str, input: Stdio) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
    let Output {
        status,
        stdout,
        stderr,
    } = command
        .args(["find-secrets", place])
        .stdin(input)
        .output()
        .unwrap();
    let said = [stdout, stderr].concat();
    (status.success(), String::from_utf8(said).unwrap())
}

/// Somebody has deleted a key from a repository, and even from its history. AI
/// agents look for it all the same, and so do we.
#[test]
fn what_git_has_kept_is_pointed_out_and_found() {
    let folder = tempfile::tempdir().unwrap();
    let place = folder.path();
    let git = |args: &[&str], to: Stdio| {
        let mut command = Command::new("git");
        command
            .current_dir(place)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "user.name=somebody", "-c", "user.email=somebody"])
            .args(args);
        command.stdout(to).stderr(Stdio::null()).status()
    };
    let done = |args: &[&str]| assert!(git(args, Stdio::null()).unwrap().success(), "{args:?}");
    if git(&["--version"], Stdio::null()).is_err() {
        eprintln!("note: skipped, there is no git");
        return;
    }
    let write = |name: &str, text: &str| fs::write(place.join(name), text).unwrap();
    done(&["init"]);
    write("script.sh", &Kind::ClientSecret.generate());
    done(&["add", "."]);
    done(&["commit", "-m", "first"]);
    fs::remove_file(place.join("script.sh")).unwrap();
    write("readme", "nothing to see here");
    done(&["checkout", "--orphan", "clean"]);
    done(&["add", "--all"]);
    done(&["commit", "-m", "first"]);

    let named = |at: &Path| at.display().to_string();
    let (ok, said) = find_secrets(&named(place), Stdio::null());
    assert!(ok && said.contains("no secrets found in"), "{said}");
    let command = "git cat-file --batch-all-objects --batch | iams find-secrets -";
    assert!(said.contains(command), "{said}");
    assert!(said.contains(&named(&place.join(".git"))), "{said}");
    let readme = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    assert!(fs::read_to_string(readme).unwrap().contains(command));

    let everything = place.join("everything");
    let to = File::create(&everything).unwrap().into();
    let mut words = command.split(" | ").next().unwrap().split(' ');
    assert_eq!(words.next(), Some("git"));
    assert!(
        git(&words.collect::<Vec<_>>(), to).unwrap().success(),
        "{command}"
    );
    let (ok, said) = find_secrets("-", File::open(&everything).unwrap().into());
    assert!(!ok && said.contains("IAMS client secret"), "{said}");

    // A folder without a history gets no advice about one.
    fs::remove_file(everything).unwrap();
    fs::remove_dir_all(place.join(".git")).unwrap();
    let (ok, said) = find_secrets(&named(place), Stdio::null());
    assert!(ok && !said.contains("git"), "{said}");
}
