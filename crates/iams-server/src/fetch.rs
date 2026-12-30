//! The master key from somewhere else: a command gets it from a KMS, an HSM or a vault
//! at each start, and it is only ever in the memory of the key keeper.
//!
//! IAMS speaks to none of these itself. Each has a program of its own, which knows how
//! to sign in there, and the key keeper has no connections. It runs that program
//! before it is locked in, when nobody can have reached any part of IAMS yet.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use iams_crypto::b64;
use zeroize::Zeroizing;

/// A KMS answers within a second. Some programs take that long to start.
const WITHIN: Duration = Duration::from_secs(60);

/// More than any form that a key can have.
const LONGEST: usize = 4096;

/// Where programs usually are, for scripts that don't say. IAMS's own environment may
/// have passwords in it.
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Run `command`, and read the master key that it prints.
pub fn master_key(command: &[String]) -> Result<Zeroizing<Vec<u8>>, String> {
    let Some((program, arguments)) = command.split_first() else {
        return Err("server.master_key_command is empty".into());
    };
    let wrong = |what: String| format!("server.master_key_command ({program}) {what}");
    let printed = output(program, arguments, WITHIN).map_err(wrong)?;
    read(&printed).ok_or_else(|| {
        wrong(
            "has printed something else than a master key, which is 32 bytes, as they are or in \
             base64"
                .into(),
        )
    })
}

fn output(
    program: &str,
    arguments: &[String],
    within: Duration,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut child = Command::new(program)
        .args(arguments)
        .env_clear()
        .env("PATH", PATH)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        // What it has to say goes to the log, next to what IAMS says.
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("can't be started: {e}"))?;
    let stdout = child.stdout.take();
    let (done, printed) = mpsc::channel();
    std::thread::spawn(move || {
        // All at once, or copies of the key would stay behind while this grows.
        let mut all = Zeroizing::new(Vec::with_capacity(LONGEST + 1));
        let limit = LONGEST as u64 + 1;
        let read = stdout.map(|out| out.take(limit).read_to_end(&mut all));
        let _ = done.send(read.unwrap_or(Ok(0)).map(|_| all));
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if started.elapsed() >= within => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("takes longer than {} s", within.as_secs()));
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    if !status.success() {
        return Err(format!("has failed: {status}"));
    }
    // It may have left something behind that keeps the line open.
    let left = within.saturating_sub(started.elapsed());
    let printed = printed.recv_timeout(left.max(Duration::from_secs(1)));
    let printed = printed.map_err(|_| "has ended, but its output has not".to_string())?;
    printed.map_err(|e| e.to_string())
}

/// The key, in one of the forms that such programs print: as it is, in base64, or as a
/// copy of `master.key`, which may be in base64 once more.
fn read(printed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let decode = |text: &[u8]| {
        let text = std::str::from_utf8(text).ok()?.trim().trim_end_matches('=');
        let text = Zeroizing::new(text.replace('+', "-").replace('/', "_"));
        b64::decode(&text).map(Zeroizing::new)
    };
    // Something that can be read is a message, which others know as well. No key made by
    // chance looks like that.
    let is_text = |bytes: &[u8]| {
        bytes
            .iter()
            .all(|b| matches!(b, b'\t'..=b'\r' | b' '..=b'~'))
    };
    let whole = |key: &Zeroizing<Vec<u8>>| key.len() == 32 && !is_text(key);
    let key = Some(Zeroizing::new(printed.to_vec()))
        .filter(whole)
        .or_else(|| {
            let once = decode(printed)?;
            match whole(&once) {
                true => Some(once),
                false => decode(&once).filter(whole),
            }
        })?;
    // A disk that has been wiped, or a field that nobody has filled in.
    let is_a_key = key.iter().any(|b| *b != key[0]);
    is_a_key.then_some(key)
}

#[cfg(all(test, unix))]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    use super::*;

    fn sh(script: &str) -> Vec<String> {
        ["/bin/sh", "-c", script].map(String::from).to_vec()
    }

    #[test]
    fn a_key_can_come_in_several_forms() {
        // With all of the characters that differ between the two alphabets.
        let key: Vec<u8> = (0..32).map(|n| 255 - n * 7 % 97).collect();
        let file = format!("{}\n", b64::encode(&key));
        let other = STANDARD.encode(&key);
        assert!(
            other.contains(['+', '/']) && other.ends_with('='),
            "{other}"
        );
        for form in [
            key.clone(),
            file.clone().into_bytes(),
            other.clone().into_bytes(),
            format!("  {other}\r\n").into_bytes(),
            STANDARD.encode(&file).into_bytes(),
            STANDARD.encode(&other).into_bytes(),
        ] {
            assert_eq!(read(&form).as_deref(), Some(&key), "{form:?}");
        }
        let short = STANDARD.encode(&key[1..]);
        let message = b"AccessDenied: ask somebody else\n";
        let odd = [b"".as_slice(), b"no", short.as_bytes(), &[0; 32], &key[1..]];
        let encoded = [&[0; 32], message].map(|odd| STANDARD.encode(odd));
        let encoded = encoded.iter().map(|odd| odd.as_bytes());
        for odd in odd.into_iter().chain(encoded).chain([&message[..]]) {
            assert_eq!(read(odd), None, "{odd:?}");
        }
    }

    #[test]
    fn a_command_prints_the_key() {
        let _turn = crate::turns::programs_start();
        let key = STANDARD.encode((0..32).collect::<Vec<u8>>());
        let printed = master_key(&sh(&format!("echo {key}"))).unwrap();
        assert_eq!(printed[..3], [0, 1, 2]);
        for (script, says) in [
            ("echo oops; exit 3", "has failed: exit status: 3"),
            ("echo oops", "printed something else"),
            ("exit 0", "printed something else"),
            // In one piece: nobody reads all of it, and a second one could fail.
            (
                "dd if=/dev/zero bs=9000 count=1 2>/dev/null",
                "printed something else",
            ),
        ] {
            let e = master_key(&sh(script)).unwrap_err();
            assert!(e.contains(says) && e.contains("/bin/sh"), "{e}");
            assert!(!e.contains("oops"), "{e}");
        }
        let e = master_key(&["/no/such/program".into()]).unwrap_err();
        assert!(e.contains("can't be started"), "{e}");
        assert!(master_key(&[]).is_err());
    }

    #[test]
    fn nobody_waits_for_it_for_ever() {
        let _turn = crate::turns::programs_start();
        let started = Instant::now();
        let sleep = sh("sleep 60");
        let e = output(&sleep[0], &sleep[1..], Duration::from_secs(1)).unwrap_err();
        assert!(e.contains("longer than 1 s"), "{e}");
        // It has ended, but somebody else has its output.
        let left = sh("sleep 60 & exit 0");
        let e = output(&left[0], &left[1..], Duration::from_secs(1)).unwrap_err();
        assert!(e.contains("its output has not"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn it_does_not_see_the_environment() {
        let _turn = crate::turns::programs_start();
        let shown = sh("env | cut -d= -f1 | sort | tr '\\n' ' '; pwd");
        let shown = output(&shown[0], &shown[1..], WITHIN).unwrap();
        let shown = String::from_utf8_lossy(&shown);
        // The shell adds some of its own.
        let ours = shown
            .split_whitespace()
            .filter(|name| !["PWD", "SHLVL", "_", "OLDPWD"].contains(name));
        assert_eq!(ours.collect::<Vec<_>>(), ["PATH", "/"]);
    }
}
