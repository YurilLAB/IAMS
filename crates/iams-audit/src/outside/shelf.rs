//! The files of a collector. It only ever adds to them.
//!
//! * `entries.jsonl`: what it has written down, see [`Entry`](super::Entry). The Merkle tree
//!   is made of these lines, so nobody needs anything else to check it.
//! * `sealed.jsonl`: the records themselves, encrypted for the reader, one line for each
//!   entry that has some.
//! * `signed/checkpoint`: the last state that was signed.
//! * `signed/numbers`: the number of the last parcel of each instance.
//!
//! The last two have a folder of their own, because a process that may replace one file in
//! a folder may replace all of them. The first two stay open, and are only open for adding:
//! not even whoever takes over the running collector can change what is there.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Where the entries are.
pub(super) const ENTRIES: &str = "entries.jsonl";
/// Where the encrypted records are.
pub(super) const SEALED: &str = "sealed.jsonl";
/// The folder with what is replaced now and then.
pub(super) const SIGNED: &str = "signed";
/// Where the last signed state is, in that folder.
pub(super) const CHECKPOINT: &str = "checkpoint";
const NUMBERS: &str = "numbers";
/// Comes after a line that could not be written completely. No entry ends with it.
const CUT_OFF: &str = " (cut off)\n";

fn options() -> OpenOptions {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts
}

/// A file that only gets longer, one line at a time.
#[derive(Debug)]
struct Lines {
    file: File,
    /// The last line has no end: the disk was full, or the power has failed. Nobody has got
    /// a receipt for it.
    is_cut: bool,
    /// How much still fits on the disk.
    #[cfg(test)]
    room: Option<usize>,
}

impl Lines {
    fn open(path: &Path) -> io::Result<Self> {
        let mut opts = options();
        let file = opts.create(true).append(true).read(true).open(path)?;
        Ok(Self {
            is_cut: !ends_with_a_line(&file)?,
            file,
            #[cfg(test)]
            room: None,
        })
    }

    fn write(&mut self, text: &str) -> io::Result<()> {
        #[cfg(test)]
        if let Some(room) = &mut self.room {
            let fits = text.len().min(*room);
            *room -= fits;
            self.file.write_all(&text.as_bytes()[..fits])?;
            return match fits < text.len() {
                true => Err(io::ErrorKind::StorageFull.into()),
                false => Ok(()),
            };
        }
        self.file.write_all(text.as_bytes())
    }

    /// Says where it begins.
    fn add(&mut self, line: &str) -> io::Result<u64> {
        if self.is_cut {
            self.write(CUT_OFF)?;
        }
        self.is_cut = true;
        self.write(&format!("{line}\n"))?;
        self.is_cut = false;
        Ok(self.file.stream_position()? - line.len() as u64 - 1)
    }
}

/// The files, open.
#[derive(Debug)]
pub(super) struct Shelf {
    /// The folder with what is replaced.
    signed: PathBuf,
    entries: Lines,
    sealed: Lines,
    /// Where each entry begins, and how long it is.
    places: Vec<(u64, u32)>,
    fsync: bool,
    /// Why nothing can be added any more.
    closed: Option<&'static str>,
    /// The disk says once that something didn't get there.
    #[cfg(test)]
    breaks: bool,
}

impl Shelf {
    /// Open or create them in `dir`, and show each line to `is_entry`. One that isn't is
    /// skipped: it could not be written completely. If somebody has changed one, the
    /// others are not what was signed.
    pub(super) fn open(
        dir: &Path,
        fsync: bool,
        mut is_entry: impl FnMut(&str) -> io::Result<bool>,
    ) -> io::Result<Self> {
        let open = |name| Lines::open(&dir.join(name));
        let (entries, sealed) = (open(ENTRIES)?, open(SEALED)?);
        entries.file.try_lock().map_err(|_| {
            io::Error::new(io::ErrorKind::ResourceBusy, "another collector is using it")
        })?;
        let signed = dir.join(SIGNED);
        let mut folder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
        folder.recursive(true).create(&signed)?;
        let mut places = Vec::new();
        each_line(&entries.file, |begin, line| {
            if is_entry(line)? {
                places.push((begin, u32::try_from(line.len()).map_err(io::Error::other)?));
            }
            Ok(())
        })?;
        Ok(Self {
            signed,
            entries,
            sealed,
            places,
            fsync,
            closed: None,
            #[cfg(test)]
            breaks: false,
        })
    }

    /// Add an entry, and what belongs to it. It is on the disk after that.
    pub(super) fn add(&mut self, entry: &str, sealed: Option<&str>) -> io::Result<()> {
        if let Some(why) = self.closed {
            return Err(io::Error::other(why));
        }
        let len = u32::try_from(entry.len()).map_err(io::Error::other)?;
        if let Some(sealed) = sealed {
            self.sealed.add(sealed)?;
            self.sync()?;
        }
        let begin = self.entries.add(entry)?;
        self.sync()?;
        self.places.push((begin, len));
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        if !self.fsync {
            return Ok(());
        }
        let synced = self.sealed.file.sync_data();
        let synced = synced.and_then(|()| self.entries.file.sync_data());
        #[cfg(test)]
        let synced = match std::mem::take(&mut self.breaks) {
            true => Err(io::Error::other("a bad sector")),
            false => synced,
        };
        // Nobody knows what is on the disk after that, and asking again doesn't help.
        self.closed = synced.is_err().then_some("the disk has failed");
        synced
    }

    /// The files have to be opened again before anything can be added.
    pub(super) fn has_failed(&self) -> bool {
        self.closed.is_some()
    }

    /// Add nothing any more, and let somebody else have the files.
    pub(super) fn close(&mut self) -> io::Result<()> {
        self.closed.get_or_insert("the collector is stopping");
        self.entries.file.unlock()
    }

    /// Entry `n`, as it is there.
    pub(super) fn entry(&self, n: u64) -> io::Result<String> {
        let n = usize::try_from(n).map_err(io::Error::other)?;
        let (begin, len) = *self.places.get(n).ok_or(io::ErrorKind::NotFound)?;
        let mut file = &self.entries.file;
        file.seek(SeekFrom::Start(begin))?;
        let mut line = String::new();
        file.take(len.into()).read_to_string(&mut line)?;
        Ok(line)
    }

    /// Nothing more than that fits on the disk.
    #[cfg(test)]
    pub(super) fn has_room_for(&mut self, entries: Option<usize>, sealed: Option<usize>) {
        (self.entries.room, self.sealed.room) = (entries, sealed);
    }

    /// The next time that something has to be on the disk, it says no, and yes after that.
    #[cfg(test)]
    pub(super) fn breaks_once(&mut self) {
        (self.fsync, self.breaks) = (true, true);
    }

    /// Put a file in the place of the one before, all or nothing.
    fn replace(&self, name: &str, contents: &str, sync: bool) -> io::Result<()> {
        let new = self.signed.join(format!("{name}.new"));
        let mut file = options()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&new)?;
        file.write_all(contents.as_bytes())?;
        if sync {
            file.sync_all()?;
        }
        fs::rename(&new, self.signed.join(name))
    }

    pub(super) fn keep_checkpoint(&self, note: &str) -> io::Result<()> {
        self.replace(CHECKPOINT, note, self.fsync)
    }

    pub(super) fn checkpoint(&self) -> io::Result<Option<String>> {
        read(&self.signed.join(CHECKPOINT))
    }

    /// With when that was, by the clock of the collector, under a name that nobody has.
    pub(super) fn keep_numbers(&self, numbers: &BTreeMap<&str, u64>) -> io::Result<()> {
        self.replace(NUMBERS, &serde_json::to_string(numbers)?, false)
    }

    pub(super) fn numbers(&self) -> io::Result<BTreeMap<String, u64>> {
        let numbers = read(&self.signed.join(NUMBERS))?;
        // After a power failure it may be empty.
        Ok(numbers
            .and_then(|n| serde_json::from_str(&n).ok())
            .unwrap_or_default())
    }
}

fn read(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether this line is no entry because it could not be written completely, and not because
/// a later version has written it.
pub(super) fn is_cut_off(line: &str) -> bool {
    line.ends_with(CUT_OFF.trim_end()) || serde_json::from_str::<serde_json::Value>(line).is_err()
}

/// Show each whole line of a file, and where it begins.
pub(super) fn each_line(
    file: &File,
    mut see: impl FnMut(u64, &str) -> io::Result<()>,
) -> io::Result<()> {
    let mut lines = BufReader::new(file);
    let (mut line, mut begin) = (Vec::new(), 0);
    loop {
        line.clear();
        let len = lines.read_until(b'\n', &mut line)?;
        if line.pop_if(|b| *b == b'\n').is_none() {
            return Ok(());
        }
        // One with something else in it is no entry.
        if let Ok(text) = std::str::from_utf8(&line) {
            see(begin, text)?;
        }
        begin += len as u64;
    }
}

fn ends_with_a_line(mut file: &File) -> io::Result<bool> {
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    let mut last = [0];
    file.seek(SeekFrom::End(-1))?;
    file.read_exact(&mut last)?;
    file.rewind()?;
    Ok(last == *b"\n")
}
