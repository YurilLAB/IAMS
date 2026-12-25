//! Offline breached-password screening.
//!
//! Credential stuffing works because people reuse passwords that have already
//! leaked. This looks a password up in a local file, so neither it nor any
//! part of its hash is ever sent to a third party.
//!
//! The file is the one the official Have I Been Pwned downloader writes
//! (`haveibeenpwned-downloader pwnedpasswords --single`): one `SHA1:COUNT`
//! per line, sorted by hash. It is far too big to load, so lookups are a
//! binary search on disk, a few dozen small reads. The hash is only a lookup
//! key; stored passwords are always Argon2id.

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

type Hash = [u8; 20];

/// Longest line accepted: 40 hex digits, `:`, a count and a line ending.
const MAX_LINE: u64 = 64;
/// Positions compared at start-up to make sure the file really is sorted.
const ORDER_SAMPLES: u64 = 512;

/// What screening a password found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screening {
    /// Not on the list.
    NotFound,
    /// Attackers have it.
    Breached,
    /// An online list could not be reached just now. Unlike a local file that
    /// can't be read, which is a fault to fix and is reported as an error,
    /// this happens in normal operation and must not stop people changing a
    /// password.
    Unavailable,
}

/// Somewhere to look passwords up. Implementations may block: call them off
/// the async runtime.
pub trait PasswordScreen: Send + Sync + std::fmt::Debug {
    /// Look up one password.
    fn screen(&self, password: &str) -> io::Result<Screening>;
}

impl PasswordScreen for BreachedPasswords {
    fn screen(&self, password: &str) -> io::Result<Screening> {
        Ok(if self.contains(password)? {
            Screening::Breached
        } else {
            Screening::NotFound
        })
    }
}

/// A breached-password file.
#[derive(Debug, Clone)]
pub struct BreachedPasswords {
    path: PathBuf,
}

/// Outcome of [`import`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Imported {
    /// Distinct passwords written.
    pub passwords: usize,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn sha1(password: &[u8]) -> Hash {
    Sha1::digest(password).into()
}

/// Upper-case hex SHA-1, the form every breached-password list uses.
pub fn sha1_hex(password: &str) -> String {
    use std::fmt::Write as _;
    sha1(password.as_bytes())
        .iter()
        .fold(String::with_capacity(40), |mut out, b| {
            let _ = write!(out, "{b:02X}");
            out
        })
}

/// Number of five-digit hash prefixes, the unit in which Have I Been Pwned
/// serves its list.
pub const PREFIXES: u32 = 1 << 20;

/// Where to carry on with an interrupted download into `file`, whose lines
/// were written in hash order: the first prefix that may be incomplete, and
/// the length to cut the file to before writing that prefix again.
pub fn resume_point<R: Read + Seek>(file: &mut R) -> io::Result<(u32, u64)> {
    let len = file.seek(SeekFrom::End(0))?;
    // The last line may have been cut short, so go by the last whole one.
    let mut tail = Vec::new();
    let from = len.saturating_sub(4 * MAX_LINE);
    file.seek(SeekFrom::Start(from))?;
    file.read_to_end(&mut tail)?;
    let mut whole: Vec<&[u8]> = tail.split_inclusive(|b| *b == b'\n').collect();
    if whole.last().is_some_and(|l| !l.ends_with(b"\n")) {
        whole.pop();
    }
    if from > 0 && !whole.is_empty() {
        whole.remove(0);
    }
    let Some(last) = whole.last() else {
        return Ok((0, 0));
    };
    let hash = parse_line(last)?;
    let prefix = u32::from_be_bytes([0, hash[0], hash[1], hash[2]]) >> 4;
    // First line of that prefix.
    let mut first = [0; 20];
    first[..3].copy_from_slice(&(prefix << 4).to_be_bytes()[1..]);
    let (mut lo, mut hi) = (0, len);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match line_from(file, mid) {
            Ok(Some((start, end, hash))) if start < hi && hash < first => lo = end,
            _ => hi = mid,
        }
    }
    Ok((prefix, lo))
}

fn parse_line(line: &[u8]) -> io::Result<Hash> {
    let bad = || invalid("expected lines of the form SHA1:COUNT (is this an NTLM list?)");
    let line = line.trim_ascii_end();
    let (hex, rest) = line.split_at_checked(40).ok_or_else(bad)?;
    let count_ok = match rest {
        [] => true,
        [b':', digits @ ..] => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if !count_ok {
        return Err(bad());
    }
    let mut out = [0; 20];
    for (byte, [hi, lo]) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        let digit = |c: &u8| char::from(*c).to_digit(16).ok_or_else(bad);
        *byte = u8::try_from(digit(hi)? * 16 + digit(lo)?).map_err(|_| bad())?;
    }
    Ok(out)
}

/// The first line that *starts* at or after `offset`: its start, its end and
/// its hash. `None` when there is no such line.
fn line_from<R: Read + Seek>(file: &mut R, offset: u64) -> io::Result<Option<(u64, u64, Hash)>> {
    // Start one byte early: if that byte is a newline, `offset` is itself the
    // start of a line.
    let from = offset.saturating_sub(1);
    file.seek(SeekFrom::Start(from))?;
    let mut buf = Vec::with_capacity(2 * 64);
    file.take(2 * MAX_LINE).read_to_end(&mut buf)?;
    let start = if offset == 0 {
        0
    } else {
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => i + 1,
            None if buf.len() as u64 >= MAX_LINE => return Err(invalid("line too long")),
            None => return Ok(None),
        }
    };
    let rest = &buf[start..];
    if rest.trim_ascii().is_empty() {
        return Ok(None);
    }
    let len = rest
        .iter()
        .position(|b| *b == b'\n')
        .map_or(rest.len(), |i| i + 1);
    let start_at = from + start as u64;
    Ok(Some((
        start_at,
        start_at + len as u64,
        parse_line(&rest[..len])?,
    )))
}

fn search<R: Read + Seek>(file: &mut R, len: u64, wanted: &Hash) -> io::Result<bool> {
    // Invariant: if present, the line starts in [lo, hi).
    let (mut lo, mut hi) = (0, len);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match line_from(file, mid)? {
            Some((start, end, hash)) if start < hi => match hash.cmp(wanted) {
                std::cmp::Ordering::Equal => return Ok(true),
                std::cmp::Ordering::Less => lo = end,
                // Lines starting in [mid, start) don't exist.
                std::cmp::Ordering::Greater => hi = mid,
            },
            // No line starts in [mid, hi).
            _ => hi = mid,
        }
    }
    Ok(false)
}

impl BreachedPasswords {
    /// Use the file at `path`, after checking its format and spot-checking
    /// that it is sorted by hash. In a list sorted any other way (such as
    /// HIBP's "by prevalence") lookups would quietly find nothing.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let mut previous: Option<(u64, Hash)> = None;
        for i in 0..ORDER_SAMPLES {
            let offset = u64::try_from(u128::from(len) * u128::from(i) / u128::from(ORDER_SAMPLES))
                .unwrap_or(u64::MAX);
            let Some((start, _, hash)) = line_from(&mut file, offset)? else {
                break;
            };
            if previous.is_some_and(|(at, h)| at != start && h >= hash) {
                return Err(invalid("the list is not sorted by hash"));
            }
            previous = Some((start, hash));
        }
        if previous.is_none() {
            return Err(invalid("the list is empty"));
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Whether `password` is on the list. Reads the disk: call it off the
    /// async runtime. The file is reopened every time, so an updated list can
    /// be moved into place without a restart.
    pub fn contains(&self, password: &str) -> io::Result<bool> {
        let mut file = File::open(&self.path)?;
        let len = file.metadata()?.len();
        search(&mut file, len, &sha1(password.as_bytes()))
    }
}

/// Turn a plain list of passwords, one per line, into a file that
/// [`BreachedPasswords::open`] accepts.
pub fn import(input: impl Read, output: impl Write) -> io::Result<Imported> {
    let mut hashes: Vec<Hash> = Vec::new();
    let mut input = BufReader::new(input);
    let mut line = Vec::new();
    // Bytes, not strings: real lists contain passwords in assorted encodings.
    while {
        line.clear();
        input.read_until(b'\n', &mut line)? != 0
    } {
        // Only the line ending is dropped; spaces can be part of a password.
        let password = line.strip_suffix(b"\n").unwrap_or(&line);
        let password = password.strip_suffix(b"\r").unwrap_or(password);
        if !password.is_empty() {
            hashes.push(sha1(password));
        }
    }
    hashes.sort_unstable();
    hashes.dedup();
    let mut output = BufWriter::new(output);
    for h in &hashes {
        for b in h {
            write!(output, "{b:02X}")?;
        }
        output.write_all(b":1\n")?;
    }
    output.flush()?;
    Ok(Imported {
        passwords: hashes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn write(dir: &tempfile::TempDir, content: &[u8]) -> PathBuf {
        let path = dir.path().join("list.txt");
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn reads_the_hibp_format() {
        // Known SHA-1 values, counts of different widths, CRLF line endings.
        let dir = tempfile::tempdir().unwrap();
        let list = "0000000A1D4B746FAA3FD526FF6D5BC8052FDB38:16\r\n\
                    5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n\
                    7C4A8D09CA3762AF61E59520943DC26494F8941B:209972844\r\n\
                    F7C3BC1D808E04732ADF679965CCC34CA7AE3441:3\r\n";
        let b = BreachedPasswords::open(&write(&dir, list.as_bytes())).unwrap();
        assert!(b.contains("password").unwrap());
        assert!(b.contains("123456").unwrap());
        assert!(b.contains("123456789").unwrap());
        assert!(!b.contains("Password").unwrap());
        assert!(!b.contains("").unwrap());
    }

    #[test]
    fn refuses_lists_that_would_silently_never_match() {
        let dir = tempfile::tempdir().unwrap();
        for (bad, why) in [
            (&b""[..], "empty"),
            (b"password\n123456\n", "plain text"),
            (b"8846F7EAEE8FB117AD06BDD830B7586C:3\n", "NTLM"),
            (
                b"7C4A8D09CA3762AF61E59520943DC26494F8941B:9\n5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:5\n",
                "sorted by count",
            ),
            (b"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8;5\n", "separator"),
            (b"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FXX:5\n", "not hex"),
        ] {
            let e = BreachedPasswords::open(&write(&dir, bad)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{why}");
        }
        assert!(BreachedPasswords::open(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_file_that_disappears_is_an_error_not_a_pass() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(&dir, b"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:5\n");
        let b = BreachedPasswords::open(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(b.contains("password").is_err());
    }

    #[test]
    fn import_keeps_passwords_exactly() {
        let mut out = Vec::new();
        let list = b" leading space\r\ntab\t\nhunter2\nhunter2\n\ncaf\xe9\nlast";
        assert_eq!(import(&list[..], &mut out).unwrap().passwords, 5);
        let dir = tempfile::tempdir().unwrap();
        let b = BreachedPasswords::open(&write(&dir, &out)).unwrap();
        for p in [" leading space", "tab\t", "hunter2", "last"] {
            assert!(b.contains(p).unwrap(), "{p:?}");
        }
        for p in ["leading space", "tab", "", "last\n"] {
            assert!(!b.contains(p).unwrap(), "{p:?}");
        }
    }

    #[test]
    fn hashes_are_in_list_form() {
        assert_eq!(
            sha1_hex("password"),
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        );
    }

    #[test]
    fn an_interrupted_download_resumes_at_the_right_place() {
        // Prefixes 00000, 00001, 00001, 0000F, FFFFF, with counts of
        // different lengths.
        let line = |prefix: &str, rest: char, n: u32| {
            format!("{prefix}{}:{n}\n", rest.to_string().repeat(35))
        };
        let lines = [
            line("00000", '1', 7),
            line("00001", '0', 1),
            line("00001", 'A', 123_456),
            line("0000F", '3', 12),
            line("FFFFF", 'F', 9_999_999),
        ];
        let full = lines.concat();
        let at = |n: usize| lines[..n].concat().len() as u64;
        // Whatever the cut, writing resumes at the start of the last prefix
        // that has a whole line.
        for cut in 0..=full.len() as u64 {
            let mut c = io::Cursor::new(&full.as_bytes()[..cut as usize]);
            let expected = match cut {
                c if c < at(1) => (0, 0),
                c if c < at(2) => (0, 0),
                c if c < at(4) => (1, at(1)),
                c if c < at(5) => (0xF, at(3)),
                _ => (0xF_FFFF, at(4)),
            };
            assert_eq!(resume_point(&mut c).unwrap(), expected, "cut at {cut}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// The on-disk search agrees with a set, whatever the line lengths.
        #[test]
        fn search_matches_a_set(
            listed in prop::collection::btree_map("[a-z]{1,6}", 0u64..10_000_000_000, 1..80),
            others in prop::collection::vec("[a-z]{1,6}", 0..40),
            crlf in any::<bool>(),
            final_newline in any::<bool>(),
        ) {
            let mut lines: Vec<(Hash, u64)> = listed.iter().map(|(p, n)| (sha1(p.as_bytes()), *n)).collect();
            lines.sort_unstable();
            let end = if crlf { "\r\n" } else { "\n" };
            let mut text: String = lines
                .iter()
                .map(|(h, n)| {
                    let hex: String = h.iter().map(|b| format!("{b:02X}")).collect();
                    format!("{hex}:{n}{end}")
                })
                .collect();
            if !final_newline {
                text.truncate(text.len() - end.len());
            }
            let dir = tempfile::tempdir().unwrap();
            let b = BreachedPasswords::open(&write(&dir, text.as_bytes())).unwrap();
            for p in listed.keys().chain(&others) {
                prop_assert_eq!(b.contains(p).unwrap(), listed.contains_key(p), "{}", p);
            }
        }

        /// Arbitrary files are refused or searched, never a panic or a hang.
        #[test]
        fn arbitrary_files_are_safe(content in prop::collection::vec(any::<u8>(), 0..400)) {
            let mut c = io::Cursor::new(&content);
            let _ = search(&mut c, content.len() as u64, &sha1(b"x"));
        }
    }
}
