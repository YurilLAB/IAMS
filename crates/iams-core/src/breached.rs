//! Offline breached-password screening.
//!
//! Credential stuffing works because people reuse passwords that have already
//! leaked. This looks a password up in a local file, so neither it nor any
//! part of its hash is ever sent to a third party.
//!
//! The file is best a compact list (see `compact.rs`), which takes one read
//! per lookup. The text file that the official Have I Been Pwned downloader
//! writes (`haveibeenpwned-downloader pwnedpasswords --single`), with one
//! `SHA1:COUNT` per line, sorted by hash, works as it is, but it is seven times
//! as big and takes a few dozen reads to search. [`import`] turns one into the
//! other. Either way the hash is only a lookup key; stored passwords are always
//! Argon2id.

mod compact;

use std::fs::{self, File, Metadata};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use parking_lot::Mutex;
use sha1::{Digest, Sha1};

use compact::{CompactList, Sorted, bits_for};
pub use compact::{Entry, ListWriter};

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

    /// Names what answers are based on right now. An answer about the same
    /// password can be reused for as long as this stays the same; `None`
    /// means never.
    fn edition(&self) -> io::Result<Option<String>> {
        Ok(None)
    }
}

impl PasswordScreen for BreachedPasswords {
    fn screen(&self, password: &str) -> io::Result<Screening> {
        Ok(if self.contains(password)? {
            Screening::Breached
        } else {
            Screening::NotFound
        })
    }

    fn edition(&self) -> io::Result<Option<String>> {
        Ok(Some(format!("{:?}", self.current()?.version)))
    }
}

/// A breached-password file.
#[derive(Debug)]
pub struct BreachedPasswords {
    path: PathBuf,
    loaded: Mutex<Loaded>,
}

/// What was at the path when it was last opened.
#[derive(Debug, Clone)]
struct Loaded {
    version: Version,
    list: Arc<List>,
}

#[derive(Debug)]
enum List {
    Compact(CompactList),
    Text,
}

/// Tells one file from another that replaced it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    len: u64,
    modified: Option<SystemTime>,
    /// Device and inode, where there are such things.
    id: (u64, u64),
}

impl Version {
    fn of(meta: &Metadata) -> Self {
        #[cfg(unix)]
        let id = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let id = (0, 0);
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            id,
        }
    }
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

/// Check that a text list has the right format, and spot-check that it is sorted
/// by hash. In a list sorted any other way (such as HIBP's "by prevalence")
/// lookups would quietly find nothing.
fn check_text(file: &mut File, len: u64) -> io::Result<()> {
    let mut previous: Option<(u64, Hash)> = None;
    for i in 0..ORDER_SAMPLES {
        let offset = u64::try_from(u128::from(len) * u128::from(i) / u128::from(ORDER_SAMPLES))
            .unwrap_or(u64::MAX);
        let Some((start, _, hash)) = line_from(file, offset)? else {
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
    Ok(())
}

fn load(path: &Path) -> io::Result<Loaded> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    let mut start = Vec::new();
    (&mut file)
        .take(compact::MAGIC.len() as u64)
        .read_to_end(&mut start)?;
    let list = if start == compact::MAGIC {
        let list = CompactList::open(file)?;
        if list.passwords() == 0 {
            return Err(invalid("the list is empty"));
        }
        List::Compact(list)
    } else {
        check_text(&mut file, meta.len())?;
        List::Text
    };
    Ok(Loaded {
        version: Version::of(&meta),
        list: Arc::new(list),
    })
}

impl BreachedPasswords {
    /// Use the file at `path`, compact or text, after checking it.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            loaded: Mutex::new(load(path)?),
        })
    }

    /// The list as it is now. The path is looked at every time (which takes no
    /// disk access), so an updated list can be moved into place without a
    /// restart, and one that disappears is an error.
    fn current(&self) -> io::Result<Loaded> {
        let mut loaded = self.loaded.lock();
        if loaded.version != Version::of(&fs::metadata(&self.path)?) {
            *loaded = load(&self.path)?;
        }
        Ok(loaded.clone())
    }

    /// Whether `password` is on the list. Reads the disk: call it off the
    /// async runtime.
    pub fn contains(&self, password: &str) -> io::Result<bool> {
        let hash = sha1(password.as_bytes());
        let current = self.current()?;
        match &*current.list {
            List::Compact(list) => list.contains(&hash),
            List::Text => {
                let mut file = File::open(&self.path)?;
                let len = file.metadata()?.len();
                search(&mut file, len, &hash)
            }
        }
    }

    /// For people: what kind of list this is.
    pub fn describe(&self) -> io::Result<String> {
        Ok(match &*self.current()?.list {
            List::Compact(l) if l.is_old() => format!(
                "{} passwords, made by an earlier version; downloading it again makes it more \
                 exact",
                l.passwords()
            ),
            List::Compact(l) if l.min_count() > 1 => format!(
                "{} passwords seen at least {} times",
                l.passwords(),
                l.min_count()
            ),
            List::Compact(l) => format!("{} passwords", l.passwords()),
            List::Text => "text list, slow to search: `iams import-breached-passwords` makes a \
                           faster and much smaller copy"
                .into(),
        })
    }
}

/// Turn a list into the compact form. `input` holds `len` bytes: either one
/// plain password per line, or `SHA1:COUNT` lines sorted by hash. Returns the
/// number of distinct passwords.
pub fn import(input: impl Read, len: u64, output: impl Write) -> io::Result<u64> {
    let mut input = BufReader::with_capacity(1 << 20, input);
    let output = BufWriter::with_capacity(1 << 20, output);
    let mut line = Vec::new();
    input.read_until(b'\n', &mut line)?;
    // A password list could conceivably start with something that looks like
    // this; its other lines will not, which is an error below.
    let hashed = line.get(40) == Some(&b':') && parse_line(&line).is_ok();
    let done = if hashed {
        // About how many there are decides nothing but the size of blocks.
        let bits = bits_for(len / line.len() as u64);
        let mut sorted = Sorted::new(ListWriter::new(output, bits, 1)?);
        while !line.trim_ascii().is_empty() {
            sorted.add(parse_line(&line)?)?;
            line.clear();
            input.read_until(b'\n', &mut line)?;
        }
        if input.read(&mut [0])? != 0 {
            return Err(invalid("empty line in the middle of the list"));
        }
        sorted.finish()?.0
    } else {
        let mut hashes: Vec<Hash> = Vec::new();
        // Bytes, not strings: real lists contain passwords in assorted
        // encodings.
        while !line.is_empty() {
            // Only the line ending is dropped; spaces can be part of a
            // password.
            let password = line.strip_suffix(b"\n").unwrap_or(&line);
            let password = password.strip_suffix(b"\r").unwrap_or(password);
            if !password.is_empty() {
                hashes.push(sha1(password));
            }
            line.clear();
            input.read_until(b'\n', &mut line)?;
        }
        hashes.sort_unstable();
        hashes.dedup();
        let bits = bits_for(hashes.len() as u64);
        let mut sorted = Sorted::new(ListWriter::new(output, bits, 1)?);
        for h in hashes {
            sorted.add(h)?;
        }
        sorted.finish()?.0
    };
    if done == 0 {
        return Err(invalid("the list is empty"));
    }
    Ok(done)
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
        let b = BreachedPasswords::open(&write(&dir, HIBP.as_bytes())).unwrap();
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
        for list in [HIBP.as_bytes(), &imported(b"password").unwrap().1] {
            fs::write(&path, list).unwrap();
            let b = BreachedPasswords::open(&path).unwrap();
            assert!(b.contains("password").unwrap());
            fs::remove_file(&path).unwrap();
            assert!(b.contains("password").is_err() && b.edition().is_err());
        }
    }

    #[test]
    fn import_keeps_passwords_exactly() {
        let list = b" leading space\r\ntab\t\nhunter2\nhunter2\n\ncaf\xe9\nlast";
        let (n, out) = imported(list).unwrap();
        assert_eq!(n, 5);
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

    const HIBP: &str = "0000000A1D4B746FAA3FD526FF6D5BC8052FDB38:16\r\n\
                        5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n\
                        7C4A8D09CA3762AF61E59520943DC26494F8941B:209972844\r\n\
                        F7C3BC1D808E04732ADF679965CCC34CA7AE3441:3\r\n";

    fn imported(list: &[u8]) -> io::Result<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        Ok((import(list, list.len() as u64, &mut out)?, out))
    }

    #[test]
    fn a_text_list_can_be_made_compact() {
        let dir = tempfile::tempdir().unwrap();
        for list in [HIBP, HIBP.trim_end()] {
            let (n, out) = imported(list.as_bytes()).unwrap();
            assert_eq!(n, 4);
            let b = BreachedPasswords::open(&write(&dir, &out)).unwrap();
            for p in ["password", "123456", "123456789"] {
                assert!(b.contains(p).unwrap(), "{p}");
            }
            assert!(!b.contains("Password").unwrap());
            assert_eq!(b.describe().unwrap(), "4 passwords");
        }
        // Losing part of a list must not go unnoticed.
        let lines: Vec<&str> = HIBP.split_inclusive('\n').collect();
        for bad in [
            [lines[1], lines[0]].concat(),
            [lines[0], "hunter2\n"].concat(),
            [lines[0], "\n", lines[1]].concat(),
            [lines[0], &lines[1][..30]].concat(),
            String::new(),
            "\n\n".into(),
        ] {
            assert!(imported(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_list_can_be_replaced_while_running() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(&dir, &imported(b"hunter2\n").unwrap().1);
        let b = BreachedPasswords::open(&path).unwrap();
        let first = b.edition().unwrap();
        assert!(b.contains("hunter2").unwrap() && !b.contains("password").unwrap());
        assert_eq!(b.edition().unwrap(), first);
        for new in [&imported(b"password\n").unwrap().1[..], HIBP.as_bytes()] {
            let other = dir.path().join("new");
            fs::write(&other, new).unwrap();
            fs::rename(&other, &path).unwrap();
            assert!(!b.contains("hunter2").unwrap() && b.contains("password").unwrap());
            assert_ne!(b.edition().unwrap(), first);
        }
        // Half a list, as while copying over it.
        let new = imported(b"password\n").unwrap().1;
        fs::write(&path, &new[..new.len() / 2]).unwrap();
        assert!(b.contains("password").is_err() && b.edition().is_err());
        fs::write(&path, &new).unwrap();
        assert!(b.contains("password").unwrap());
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
            let compact = imported(text.as_bytes()).unwrap().1;
            let c = BreachedPasswords::open(&write(&dir, &compact)).unwrap();
            for p in listed.keys().chain(&others) {
                prop_assert_eq!(c.contains(p).unwrap(), listed.contains_key(p), "{}", p);
            }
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
