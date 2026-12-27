//! Looks for secrets where they don't belong: logs, backups, source code,
//! shared folders.
//!
//! People who break in do this first: a password database is hard to use, an
//! API key in a script is not. So it pays to look before they do. Everything
//! here has a form that can be recognised without guessing, so that a finding
//! is worth looking at. Secrets are never printed.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use iams_crypto::{b64, issued};
use serde_json::Value;

/// Read this much at a time...
const CHUNK: usize = 1 << 20;
/// ...and look at this much of it again, in case something was cut in two.
const OVERLAP: usize = 16 * 1024;

/// Something that somebody else could use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Line, starting at 1.
    pub line: u64,
    /// What it is, in words.
    pub what: &'static str,
    /// How it begins; never more than says what it is.
    pub begins: String,
}

/// A form that a provider has documented.
struct Format {
    prefix: &'static str,
    what: &'static str,
    /// Characters after the prefix, besides letters and digits.
    also: &'static str,
    /// How many of them.
    length: std::ops::RangeInclusive<usize>,
}

const fn format(
    prefix: &'static str,
    what: &'static str,
    also: &'static str,
    length: std::ops::RangeInclusive<usize>,
) -> Format {
    Format {
        prefix,
        what,
        also,
        length,
    }
}

const FORMATS: [Format; 20] = [
    format("AKIA", "AWS access key", "", 16..=16),
    format("ASIA", "AWS access key (temporary)", "", 16..=16),
    format("ghp_", "GitHub token", "", 36..=255),
    format("gho_", "GitHub token", "", 36..=255),
    format("ghu_", "GitHub token", "", 36..=255),
    format("ghs_", "GitHub token", "", 36..=255),
    format("ghr_", "GitHub token", "", 36..=255),
    format("github_pat_", "GitHub token", "_", 80..=255),
    format("glpat-", "GitLab token", "-_.", 20..=300),
    format("xoxb-", "Slack token", "-", 20..=300),
    format("xoxp-", "Slack token", "-", 20..=300),
    format("xoxa-", "Slack token", "-", 20..=300),
    format("xoxs-", "Slack token", "-", 20..=300),
    format("AIza", "Google API key", "-_", 35..=35),
    format("sk_live_", "Stripe key", "", 24..=255),
    format("rk_live_", "Stripe key", "", 24..=255),
    format("npm_", "npm token", "", 36..=36),
    format("hf_", "Hugging Face token", "", 34..=34),
    format("sk-proj-", "AI service key", "-_", 40..=300),
    format("sk-ant-", "AI service key", "-_", 40..=300),
];

/// Whether anything that is looked for starts like this. Nearly everything can
/// be passed over after one look.
fn may_start(text: &[u8]) -> bool {
    matches!(
        text,
        [b'A', b'K' | b'S' | b'I', ..]
            | [b'g', b'h' | b'i' | b'l', ..]
            | [b's' | b'r', b'k', ..]
            | [b'x', b'o', ..]
            | [b'n', b'p', ..]
            | [b'h', b'f', ..]
            | [b'i', b'a', ..]
            | [b'e', b'y', ..]
            | [b'-', b'-', ..]
    )
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// What begins right at the start of `text`, and how long it is.
fn at_start(text: &[u8], now: u64) -> Option<(&'static str, String, usize)> {
    if let Some((kind, range)) = issued::at_start(text) {
        let shown = kind.prefix().to_string();
        return Some((kind.describe(), shown, range.end));
    }
    for f in &FORMATS {
        let Some(rest) = text.strip_prefix(f.prefix.as_bytes()) else {
            continue;
        };
        let part = |b: &&u8| b.is_ascii_alphanumeric() || f.also.as_bytes().contains(b);
        let length = rest.iter().take_while(part).count();
        // Words like AKIAEXAMPLE... are for documentation.
        let example = rest[..length].windows(7).any(|w| w == b"EXAMPLE");
        if f.length.contains(&length) && !example {
            return Some((f.what, f.prefix.into(), f.prefix.len() + length));
        }
    }
    if text.starts_with(b"-----BEGIN ") {
        let line = text.split(|b| *b == b'\n' || *b == b'\\').next()?;
        let line = std::str::from_utf8(line).ok()?.trim_end();
        let kind = line.strip_prefix("-----BEGIN ")?.split("-----").next()?;
        if kind.ends_with("PRIVATE KEY") && !kind.starts_with("ENCRYPTED") {
            return Some(("private key", format!("-----BEGIN {kind}"), line.len()));
        }
    }
    if text.starts_with(b"eyJ") {
        return token(text, now);
    }
    None
}

/// A signed token that still works.
fn token(text: &[u8], now: u64) -> Option<(&'static str, String, usize)> {
    let part = |b: &&u8| b.is_ascii_alphanumeric() || b"-_.".contains(b);
    let length = text.iter().take_while(part).count();
    let mut parts = std::str::from_utf8(&text[..length]).ok()?.split('.');
    let object = |part: Option<&str>| -> Option<Value> {
        serde_json::from_slice(&b64::decode(part?)?)
            .ok()
            .filter(Value::is_object)
    };
    let (header, claims) = (object(parts.next())?, object(parts.next())?);
    parts.next().filter(|signature| !signature.is_empty())?;
    header.get("alg")?;
    let expires = claims.get("exp").and_then(Value::as_f64);
    let works = expires.is_none_or(|at| at > now as f64);
    works.then(|| ("signed token (JWT)", "eyJ".into(), length))
}

/// `postgres://user:password@host`, going by the `://`. `before` and `after`
/// are what is around it.
fn in_url(before: &[u8], after: &[u8]) -> Option<String> {
    let scheme = before.iter().rev();
    let scheme = scheme.take_while(|b| b.is_ascii_alphanumeric() || **b == b'+');
    let scheme = &before[before.len() - scheme.count()..];
    let authority = after
        .iter()
        .take(512)
        .take_while(|b| b.is_ascii_graphic() && !b"/?#\"'`<>\\".contains(b))
        .count();
    let authority = std::str::from_utf8(&after[..authority]).ok()?;
    let (login, host) = authority.rsplit_once('@')?;
    let (_, password) = login.split_once(':')?;
    let is_placeholder = password.starts_with(['$', '{', '%', '*', '['])
        || password.len() < 4
        || ["password", "pass", "secret", "changeme", "xxxx"]
            .iter()
            .any(|p| password.eq_ignore_ascii_case(p));
    let host = host.split(':').next().unwrap_or_default();
    // Reserved for documentation (RFC 2606).
    let is_example = [
        "example",
        "example.com",
        "example.net",
        "example.org",
        "test",
        "invalid",
    ]
    .iter()
    .any(|d| {
        host.strip_suffix(d)
            .is_some_and(|h| h.is_empty() || h.ends_with('.'))
    });
    let ok = !scheme.is_empty() && !host.is_empty() && !is_placeholder && !is_example;
    ok.then(|| format!("{}://\u{2026}", String::from_utf8_lossy(scheme)))
}

/// Everything in `input`.
pub fn search(input: impl Read, now: u64) -> io::Result<Vec<Finding>> {
    search_by(CHUNK, input, now)
}

fn search_by(chunk: usize, mut input: impl Read, now: u64) -> io::Result<Vec<Finding>> {
    let mut found = Vec::new();
    let mut buffer: Vec<u8> = Vec::new();
    let (mut line, mut start, mut before) = (1, 0, 0);
    loop {
        let old = buffer.len();
        let read = input.by_ref().take(chunk as u64).read_to_end(&mut buffer)?;
        let last = read < chunk;
        let end = if last {
            buffer.len()
        } else {
            buffer.len().saturating_sub(OVERLAP).max(old.min(start))
        };
        let mut i = start;
        while i < end {
            let byte = buffer[i];
            let previous = if i > 0 { buffer[i - 1] } else { before };
            let mut next = i + 1;
            if byte == b'\n' {
                line += 1;
            } else if byte == b':' && buffer[i..].starts_with(b"://") {
                if let Some(begins) = in_url(&buffer[i.saturating_sub(32)..i], &buffer[i + 3..]) {
                    let what = "password in an address";
                    found.push(Finding { line, what, begins });
                }
            } else if may_start(&buffer[i..])
                && !is_word(previous)
                && let Some((what, begins, length)) = at_start(&buffer[i..], now)
            {
                found.push(Finding { line, what, begins });
                next = i + length;
            }
            i = next;
        }
        if last {
            return Ok(found);
        }
        // Keep a little of what came before, for addresses.
        let keep = i.saturating_sub(64);
        before = keep.checked_sub(1).map_or(before, |j| buffer[j]);
        buffer.drain(..keep);
        start = i - keep;
    }
}

/// Files under `paths` that can be searched, and what can't be, with why.
/// Doesn't follow links.
#[derive(Debug, Default)]
pub struct Files {
    /// In order.
    pub files: Vec<PathBuf>,
    /// For example folders without permission.
    pub skipped: Vec<(PathBuf, String)>,
    /// What git has kept, compressed: everything that ever was in there, and
    /// often what was deleted from the history as well.
    pub histories: Vec<PathBuf>,
}

impl Files {
    /// Find them.
    pub fn under(paths: &[PathBuf]) -> Self {
        let mut all = Self::default();
        for path in paths {
            all.add(path, true);
        }
        all
    }

    fn add(&mut self, path: &Path, named: bool) {
        // What was named is followed, what is found on the way isn't.
        let meta = if named {
            fs::metadata(path)
        } else {
            fs::symlink_metadata(path)
        };
        let result = meta.and_then(|meta| {
            if meta.is_file() {
                self.files.push(path.to_path_buf());
            } else if meta.is_dir() {
                if is_history(path) {
                    self.histories.push(path.to_path_buf());
                }
                let mut entries: Vec<PathBuf> = fs::read_dir(path)?
                    .map(|entry| entry.map(|e| e.path()))
                    .collect::<io::Result<_>>()?;
                entries.sort();
                for entry in entries {
                    self.add(&entry, false);
                }
            }
            Ok(())
        });
        if let Err(e) = result {
            self.skipped.push((path.to_path_buf(), e.to_string()));
        }
    }
}

/// Whether git keeps its objects there: `.git`, or a repository on a server.
fn is_history(folder: &Path) -> bool {
    folder.join("HEAD").is_file() && folder.join("objects").is_dir()
}

/// Search one file.
pub fn search_file(path: &Path, now: u64) -> io::Result<Vec<Finding>> {
    search(File::open(path)?, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iams_crypto::issued::Kind;
    use serde_json::json;

    const NOW: u64 = 1_800_000_000;

    fn all(text: &str) -> Vec<(u64, &'static str)> {
        let found = search(text.as_bytes(), NOW).unwrap();
        for f in &found {
            assert!(f.begins.len() < 45, "{f:?}");
        }
        found.into_iter().map(|f| (f.line, f.what)).collect()
    }

    fn x(n: usize) -> String {
        "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7"
            .chars()
            .cycle()
            .take(n)
            .collect()
    }

    fn jwt(claims: &Value) -> String {
        let part = |v: &Value| b64::encode(v.to_string());
        format!("{}.{}.c2ln", part(&json!({ "alg": "ES256" })), part(claims))
    }

    #[test]
    fn finds_what_intruders_look_for() {
        let upper = "Q3EGRIJ7XYZ2BC5D";
        for (secret, what) in [
            (Kind::ClientSecret.generate(), "IAMS client secret"),
            (Kind::RefreshToken.generate(), "IAMS refresh token"),
            (format!("AKIA{upper}"), "AWS access key"),
            (format!("ghp_{}", x(36)), "GitHub token"),
            (format!("github_pat_{}_{}", x(22), x(59)), "GitHub token"),
            (format!("glpat-{}", x(20)), "GitLab token"),
            (format!("xoxb-123456789012-{}", x(24)), "Slack token"),
            (format!("AIza{}", x(35)), "Google API key"),
            (format!("sk_live_{}", x(24)), "Stripe key"),
            (format!("npm_{}", x(36)), "npm token"),
            ("-----BEGIN PRIVATE KEY-----".into(), "private key"),
            ("-----BEGIN RSA PRIVATE KEY-----".into(), "private key"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----".into(), "private key"),
            (jwt(&json!({ "exp": NOW + 1 })), "signed token (JWT)"),
            (jwt(&json!({ "sub": "x" })), "signed token (JWT)"),
            (
                "postgres://iams:hunter22@db.acme.internal/iams".into(),
                "password in an address",
            ),
        ] {
            for text in [
                secret.clone(),
                format!("first\nkey = \"{secret}\"\n"),
                format!("\n{{\"a\":\"{secret}\",\"b\":1}}"),
                format!("\nAuthorization: Bearer {secret} 200"),
                format!("\nkey={secret}\r\n"),
            ] {
                let line = if text == secret { 1 } else { 2 };
                assert_eq!(all(&text), [(line, what)], "{text}");
                let found = &search(text.as_bytes(), NOW).unwrap()[0];
                let end = &secret[secret.len() / 2..];
                assert!(
                    what == "private key" || !found.begins.contains(end),
                    "{found:?}"
                );
            }
        }
    }

    #[test]
    fn a_quick_look_misses_nothing() {
        let prefixes = FORMATS.iter().map(|f| f.prefix);
        let own = Kind::ALL.map(Kind::prefix);
        for prefix in prefixes.chain(own).chain(["-----BEGIN ", "eyJ"]) {
            assert!(may_start(prefix.as_bytes()), "{prefix}");
        }
    }

    #[test]
    fn leaves_everything_else_alone() {
        let mut damaged = Kind::ClientSecret.generate();
        damaged.replace_range(20..21, if &damaged[20..21] == "a" { "b" } else { "a" });
        for text in [
            "",
            "AKIAIOSFODNN7EXAMPLE",
            "AKIAQ3EGRIJ7XYZ2BC5DEF",
            "XAKIAQ3EGRIJ7XYZ2BC5D",
            "ghp_short",
            "npm_config_registry=https://registry.npmjs.org",
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "eyJhbGciOiJub25lIn0",
            "https://user@example.com/a:b@c",
            "https://example.com:8443/x@y",
            "postgres://iams:$PASSWORD@db/iams",
            "postgres://iams:password@db/iams",
            "postgres://iams:${DB_PASSWORD}@db/iams",
            "postgres://iams:hunter22@db.example.com/iams",
            "ftp://me:hunter22@example.org:21/x",
            "http://localhost:8080",
            &damaged,
            &jwt(&json!({ "exp": NOW })),
        ] {
            assert_eq!(all(text), [], "{text}");
        }
    }

    #[test]
    fn nothing_is_lost_or_found_twice_between_two_chunks() {
        const SMALL: usize = 4 * OVERLAP;
        let secret = Kind::RefreshToken.generate();
        let url = "postgres://iams:hunter22@db.acme.internal/iams";
        let begins = SMALL - OVERLAP;
        for at in [
            0,
            begins - 60,
            begins - 20,
            begins - 1,
            begins,
            begins + 1,
            SMALL - 30,
            SMALL,
            2 * begins - 10,
            2 * SMALL - 10,
        ] {
            for (what, text) in [
                ("IAMS refresh token", &secret[..]),
                ("password in an address", url),
            ] {
                let mut input = vec![b'\n'; at];
                input.extend_from_slice(text.as_bytes());
                input.extend_from_slice(&vec![b' '; SMALL]);
                let found = search_by(SMALL, &input[..], NOW).unwrap();
                assert_eq!(found.len(), 1, "{what} at {at}");
                assert_eq!((found[0].line, found[0].what), (at as u64 + 1, what));
            }
        }
        // Joined to something that ends just before.
        let mut input = vec![b'x'; begins];
        input.extend_from_slice(secret.as_bytes());
        input.extend_from_slice(&vec![b' '; SMALL]);
        assert_eq!(search_by(SMALL, &input[..], NOW).unwrap(), []);
    }

    #[test]
    fn binary_files_are_fine() {
        let secret = Kind::ClientSecret.generate();
        let mut input: Vec<u8> = (0..=255).cycle().take(5000).collect();
        input.push(0);
        input.extend_from_slice(secret.as_bytes());
        input.push(0xFF);
        assert_eq!(search(&input[..], NOW).unwrap().len(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn folders_are_searched_and_links_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let at = |p: &str| dir.path().join(p);
        fs::create_dir_all(at("a/b")).unwrap();
        fs::write(at("a/b/.env"), "x").unwrap();
        fs::write(at("a/z"), "x").unwrap();
        std::os::unix::fs::symlink(dir.path(), at("a/loop")).unwrap();
        let files = Files::under(&[at("a"), at("missing")]);
        assert_eq!(files.files, [at("a/b/.env"), at("a/z")]);
        assert_eq!(files.skipped.len(), 1);
        std::os::unix::fs::symlink(at("a"), at("link")).unwrap();
        assert_eq!(Files::under(&[at("link")]).files.len(), 2, "named");
    }
}
