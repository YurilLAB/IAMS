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
    let guide = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/MONITORING.md");
    assert!(fs::read_to_string(guide).unwrap().contains(command));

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
    iams_core::conformance::observed("git-history");
}

/// Where the application runs. Only the public part leaves the place.
#[cfg(unix)]
#[test]
fn a_key_for_an_application_stays_where_it_is_made() {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("app.pem");
    let new_key = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_iams"));
        command.arg("new-client-key").arg(&file).output().unwrap()
    };
    let made = new_key();
    let said = String::from_utf8(made.stdout).unwrap();
    assert!(made.status.success(), "{said}");
    let private = fs::read_to_string(&file).unwrap();
    assert!(private.starts_with("-----BEGIN PRIVATE KEY-----\n"));
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    for line in private.lines().filter(|l| !l.starts_with('-')) {
        assert!(!said.contains(line), "{said}");
    }
    assert!(!said.contains("\"d\"") && !said.contains(" d ="), "{said}");

    // Both forms are the same key, and the configuration takes it as it is.
    let found = |start: &str| said.lines().find(|l| l.starts_with(start)).unwrap();
    let json: serde_json::Value = serde_json::from_str(found("{\"keys\"")).unwrap();
    let hash = "$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b7dWRWJTmaaJObG";
    let config = |more: &str| {
        let text = format!(
            "[server]\nissuer = \"https://id.example.com\"\n[[tenants]]\nslug = \"acme\"\n\
             name = \"Acme\"\n[[tenants.clients]]\nclient_id = \"app\"\nname = \"App\"\n\
             redirect_uris = [\"https://app.example.com/cb\"]\nscopes = [\"openid\"]\n{more}\n"
        );
        iams_server::config::Config::parse(&text).map_err(|e| e.to_string())
    };
    let read = config(found("keys = ")).unwrap();
    assert_eq!(read.tenants[0].clients[0].keys[0], json["keys"][0]);
    let within = |networks: &str| format!("{}\nnetworks = {networks}", found("keys = "));
    config(&within("[\"192.0.2.9\", \"2001:db8::/32\"]")).unwrap();
    config(&within("[]")).unwrap();
    let both = format!("{}\nsecret_hash = \"{hash}\"", found("keys = "));
    for (wrong, why) in [
        (both.as_str(), "not both"),
        ("keys = [{ kty = \"EC\" }]", "not a public key"),
        ("keys = [{ kty = \"oct\", k = \"AAAA\" }]", "private part"),
        (&within("[\"0.0.0.0/0\"]"), "most of the internet"),
        (
            &within("[\"192.0.2.9/24\"]"),
            "write 192.0.2.9 or 192.0.2.0/24",
        ),
        ("networks = [\"192.0.2.9\"]", "need a secret_hash or keys"),
    ] {
        let refused = config(wrong).unwrap_err();
        assert!(
            refused.contains(why) && refused.contains("app"),
            "{refused}"
        );
    }

    // It might be in use.
    let again = new_key();
    assert!(!again.status.success());
    assert_eq!(fs::read_to_string(&file).unwrap(), private);
}
