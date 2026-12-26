//! The compact form of a breached-password list: one read per lookup.
//!
//! SHA-1 values are evenly spread, so their first digits say where in a sorted
//! list they are. A table of where each block starts is small enough to keep
//! in memory, and a lookup then reads exactly one block. What is left of a hash
//! is cut to 48 bits, a seventh of its size as text.
//!
//! ```text
//! header   magic, bits, smallest count kept
//! blocks   2^bits times: length, checksum, sorted 48-bit entries
//! index    the length of every block
//! seal     SHA-1 of header and index
//! ```
//!
//! A hash belongs to the block numbered by its first `bits` bits (20, or five
//! hex digits, in a full list), as the 48 bits that follow. A password that is
//! not on the list could only be taken for one that is by agreeing with one of
//! the 2,000 entries of its block in all 48 bits: a chance of about one in 140
//! billion. The opposite cannot happen: every listed password is found, and a
//! damaged block is an error.
//!
//! The first version of this format kept 32 bits, which made that one in two
//! million. Such lists can still be read.
//!
//! The checksums are there to notice damage, not tampering: whoever can write
//! the file could as well write a valid one.
//!
//! Blocks can be told apart without the index, so an interrupted download can
//! carry on from the last whole one.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};

use sha1::{Digest, Sha1};

use super::{Hash, Near, PREFIX_BITS, invalid};

/// What every version starts with; the version is the digit that follows.
pub(super) const MAGIC: [u8; 7] = *b"IAMSPWL";
/// Bytes per entry in version 1 and in the one written now, version 2.
const OLD_ENTRY_LEN: usize = 4;
const ENTRY_LEN: usize = 6;

/// What a list stores of a hash: the bits after those that pick the block.
pub type Entry = [u8; ENTRY_LEN];

const HEADER_LEN: usize = 20;
const BLOCK_HEAD_LEN: usize = 8;
const SEAL_LEN: usize = 20;
/// A full list has one block for each range Have I Been Pwned serves.
pub(super) const MAX_BITS: u32 = 20;
/// Smaller lists get as many blocks as keeps them about this long, which is
/// one read of a few kilobytes.
const BLOCK_ENTRIES: u64 = 1024;

/// Block number and entry of a hash.
fn split(hash: &Hash, bits: u32) -> (usize, Entry) {
    let [a, b, c, d, e, f, g, h, i, ..] = *hash;
    let top = u128::from_be_bytes([0, 0, 0, 0, 0, 0, 0, a, b, c, d, e, f, g, h, i]);
    // 72 bits, of which the first `bits`, at most 20, are the block.
    let block = (top >> (72 - bits)) as usize;
    let [.., e0, e1, e2, e3, e4, e5, _, _, _] = (top << bits).to_be_bytes();
    (block, [e0, e1, e2, e3, e4, e5])
}

/// How many bits a list of about `passwords` should be divided by.
pub(super) fn bits_for(passwords: u64) -> u32 {
    (0..MAX_BITS)
        .find(|bits| passwords >> bits <= BLOCK_ENTRIES)
        .unwrap_or(MAX_BITS)
}

fn header(bits: u32, min_count: u64) -> [u8; HEADER_LEN] {
    let mut out = [0; HEADER_LEN];
    out[..7].copy_from_slice(&MAGIC);
    out[7] = b'2';
    out[8..12].copy_from_slice(&bits.to_le_bytes());
    out[12..].copy_from_slice(&min_count.to_le_bytes());
    out
}

/// Read a header back: bytes per entry, bits and smallest count.
fn parse_header(raw: &[u8; HEADER_LEN]) -> io::Result<(usize, u32, u64)> {
    let [magic @ .., b0, b1, b2, b3, _, _, _, _, _, _, _, _] = raw;
    let [.., c0, c1, c2, c3, c4, c5, c6, c7] = *raw;
    let bits = u32::from_le_bytes([*b0, *b1, *b2, *b3]);
    let entry_len = match magic.strip_prefix(&MAGIC) {
        Some(b"1") => OLD_ENTRY_LEN,
        Some(b"2") => ENTRY_LEN,
        _ => 0,
    };
    if entry_len == 0 || bits > MAX_BITS {
        return Err(invalid("not a compact list that this version can read"));
    }
    let min_count = u64::from_le_bytes([c0, c1, c2, c3, c4, c5, c6, c7]);
    Ok((entry_len, bits, min_count))
}

/// Covers the block's number as well, so a block in the wrong place is noticed.
fn checksum(number: usize, entries: &[u8]) -> [u8; 4] {
    let mut h = Sha1::new();
    h.update((number as u64).to_le_bytes());
    h.update(entries);
    let [a, b, c, d, ..]: Hash = h.finalize().into();
    [a, b, c, d]
}

fn seal(header: &[u8], index: &[u8]) -> [u8; SEAL_LEN] {
    let mut h = Sha1::new();
    h.update(header);
    h.update(index);
    h.finalize().into()
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

/// `File` has one position for all its users, so take a handle of our own.
#[cfg(not(unix))]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    static ONE_AT_A_TIME: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock();
    let mut file = file;
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

/// An open list.
pub(super) struct CompactList {
    file: File,
    entry_len: usize,
    bits: u32,
    min_count: u64,
    /// Where each block starts, and where the last one ends.
    starts: Vec<u64>,
}

impl std::fmt::Debug for CompactList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompactList")
            .field("passwords", &self.passwords())
            .finish_non_exhaustive()
    }
}

impl CompactList {
    pub(super) fn open(mut file: File) -> io::Result<Self> {
        let damaged = || invalid("the list is incomplete or damaged; create it again");
        let len = file.metadata()?.len();
        let mut head = [0; HEADER_LEN];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut head).map_err(|_| damaged())?;
        let (entry_len, bits, min_count) = parse_header(&head)?;

        let blocks = 1usize << bits;
        let mut tail = vec![0; blocks * 4 + SEAL_LEN];
        let data_end = len
            .checked_sub(tail.len() as u64)
            .filter(|end| *end >= HEADER_LEN as u64)
            .ok_or_else(damaged)?;
        read_at(&file, &mut tail, data_end)?;
        let (index, stored_seal) = tail.split_at(blocks * 4);
        if seal(&head, index) != stored_seal {
            return Err(damaged());
        }
        let mut starts = Vec::with_capacity(blocks + 1);
        let mut at = HEADER_LEN as u64;
        starts.push(at);
        for entries in index.as_chunks::<4>().0 {
            let entries = u64::from(u32::from_le_bytes(*entries));
            at += BLOCK_HEAD_LEN as u64 + entry_len as u64 * entries;
            starts.push(at);
        }
        if at != data_end {
            return Err(damaged());
        }
        Ok(Self {
            file,
            entry_len,
            bits,
            min_count,
            starts,
        })
    }

    pub(super) fn passwords(&self) -> u64 {
        let blocks = self.starts.len() as u64 - 1;
        let data = self.starts[self.starts.len() - 1] - HEADER_LEN as u64;
        (data - blocks * BLOCK_HEAD_LEN as u64) / self.entry_len as u64
    }

    pub(super) fn min_count(&self) -> u64 {
        self.min_count
    }

    /// Whether this is the first version, which is a little less exact.
    pub(super) fn is_old(&self) -> bool {
        self.entry_len == OLD_ENTRY_LEN
    }

    /// Everything that begins with `prefix`. One read, however long the list is.
    pub(super) fn near(&self, prefix: u32) -> io::Result<Near> {
        // Fewer blocks than prefixes: some entries begin with the rest of it.
        let rest = PREFIX_BITS - self.bits;
        let number = (prefix >> rest) as usize;
        let range = self.starts.get(number..number + 2);
        let &[start, end] = range.ok_or_else(|| invalid("no such prefix"))? else {
            unreachable!("two were asked for");
        };
        let (start, end) = (start, end);
        let mut block = vec![0; usize::try_from(end - start).map_err(io::Error::other)?];
        read_at(&self.file, &mut block, start)?;
        let (head, entries) = block.split_at(BLOCK_HEAD_LEN);
        if head[4..] != checksum(number, entries) {
            return Err(invalid("a block of the list is damaged; create it again"));
        }
        let bits = self.entry_len as u32 * 8 - rest;
        let wanted = u64::from(prefix) & ((1 << rest) - 1);
        let entries = entries.chunks_exact(self.entry_len);
        let entries = entries.map(|e| e.iter().fold(0, |n, b| n << 8 | u64::from(*b)));
        let values = entries
            .filter(|e| e >> bits == wanted)
            .map(|e| e & ((1 << bits) - 1));
        Ok(Near {
            bits,
            values: values.collect(),
        })
    }
}

/// Writes a compact list block by block, in hash order.
#[derive(Debug)]
pub struct ListWriter<W: Write> {
    out: W,
    bits: u32,
    min_count: u64,
    lens: Vec<u32>,
}

impl<W: Write> ListWriter<W> {
    /// Start a list divided by `bits`. `min_count` is only a note of how the
    /// list was filtered.
    pub(super) fn new(mut out: W, bits: u32, min_count: u64) -> io::Result<Self> {
        out.write_all(&header(bits, min_count))?;
        Ok(Self {
            out,
            bits,
            min_count,
            lens: Vec::new(),
        })
    }

    /// Number of the block that comes next. In a full list this is the first
    /// five digits of its hashes.
    pub fn next_block(&self) -> u32 {
        // At most 2^20.
        self.lens.len() as u32
    }

    /// Passwords written so far.
    pub fn passwords(&self) -> u64 {
        self.lens.iter().map(|n| u64::from(*n)).sum()
    }

    /// Write the next block. The order of `entries` doesn't matter.
    pub fn push(&mut self, mut entries: Vec<Entry>) -> io::Result<()> {
        if self.lens.len() >> self.bits != 0 {
            return Err(invalid("more blocks than the list has room for"));
        }
        entries.sort_unstable();
        entries.dedup();
        let bytes = entries.as_flattened();
        let len = u32::try_from(entries.len()).map_err(io::Error::other)?;
        self.out.write_all(&len.to_le_bytes())?;
        self.out.write_all(&checksum(self.lens.len(), bytes))?;
        self.out.write_all(bytes)?;
        self.lens.push(len);
        Ok(())
    }

    /// Hand buffered blocks to the operating system.
    pub fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }

    /// Add empty blocks for whatever is missing, then the index.
    pub fn finish(mut self) -> io::Result<W> {
        while self.lens.len() >> self.bits == 0 {
            self.push(Vec::new())?;
        }
        let index: Vec<u8> = self.lens.iter().flat_map(|n| n.to_le_bytes()).collect();
        self.out.write_all(&index)?;
        self.out
            .write_all(&seal(&header(self.bits, self.min_count), &index))?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl ListWriter<BufWriter<File>> {
    /// Write a full list to `file`, one block for each five-digit prefix,
    /// carrying on after the last whole block if some are there already.
    pub fn resume(file: File, min_count: u64) -> io::Result<Self> {
        Self::resume_divided(file, MAX_BITS, min_count)
    }

    fn resume_divided(mut file: File, bits: u32, min_count: u64) -> io::Result<Self> {
        let len = file.metadata()?.len();
        let mut lens = Vec::new();
        let mut keep = 0;
        file.seek(SeekFrom::Start(0))?;
        if len >= HEADER_LEN as u64 {
            let mut input = BufReader::with_capacity(1 << 20, &file);
            let mut head = [0; HEADER_LEN];
            input.read_exact(&mut head)?;
            let refuse = |why| io::Error::new(io::ErrorKind::InvalidInput, why);
            let (entry_len, found, started_with) = parse_header(&head)
                .ok()
                .filter(|(entry_len, ..)| *entry_len == ENTRY_LEN)
                .ok_or_else(|| {
                    refuse("another version of IAMS started this download; delete it".to_string())
                })?;
            if (found, started_with) != (bits, min_count) {
                return Err(refuse(format!(
                    "this download was started with --min-count {started_with}; use the same \
                     again, or delete it to start over"
                )));
            }
            keep = head.len() as u64;
            // A power cut can leave anything at the end, so believe nothing.
            while lens.len() < 1 << bits {
                let left = len - keep;
                let mut head = [0; BLOCK_HEAD_LEN];
                if left < head.len() as u64 {
                    break;
                }
                input.read_exact(&mut head)?;
                let [n0, n1, n2, n3, check @ ..] = head;
                let entries = u32::from_le_bytes([n0, n1, n2, n3]);
                let size = entry_len as u64 * u64::from(entries);
                if left - (head.len() as u64) < size {
                    break;
                }
                let mut block = vec![0; usize::try_from(size).map_err(io::Error::other)?];
                input.read_exact(&mut block)?;
                if check != checksum(lens.len(), &block) {
                    break;
                }
                lens.push(entries);
                keep += head.len() as u64 + size;
            }
        }
        file.set_len(keep)?;
        file.seek(SeekFrom::Start(keep))?;
        let out = BufWriter::with_capacity(1 << 20, file);
        if keep == 0 {
            return Self::new(out, bits, min_count);
        }
        Ok(Self {
            out,
            bits,
            min_count,
            lens,
        })
    }
}

/// Collects hashes that come in order into blocks.
pub(super) struct Sorted<W: Write> {
    list: ListWriter<W>,
    block: Vec<Entry>,
    previous: Option<Hash>,
}

impl<W: Write> Sorted<W> {
    pub(super) fn new(list: ListWriter<W>) -> Self {
        Self {
            list,
            block: Vec::new(),
            previous: None,
        }
    }

    pub(super) fn add(&mut self, hash: Hash) -> io::Result<()> {
        if self.previous.is_some_and(|p| p > hash) {
            return Err(invalid("the list is not sorted by hash"));
        }
        self.previous = Some(hash);
        let (number, entry) = split(&hash, self.list.bits);
        while self.list.lens.len() < number {
            self.list.push(std::mem::take(&mut self.block))?;
        }
        self.block.push(entry);
        Ok(())
    }

    /// Returns the number of passwords and the finished output.
    pub(super) fn finish(mut self) -> io::Result<(u64, W)> {
        self.list.push(self.block)?;
        Ok((self.list.passwords(), self.list.finish()?))
    }
}

#[cfg(test)]
mod tests {
    use super::super::LookupHash;
    use super::*;

    impl CompactList {
        fn contains(&self, hash: &Hash) -> io::Result<bool> {
            let hash = LookupHash(zeroize::Zeroizing::new(*hash));
            Ok(hash.is_in(&self.near(hash.prefix())?))
        }
    }
    use proptest::prelude::*;

    fn hash(first: [u8; 8]) -> Hash {
        let mut h = [0; 20];
        h[..8].copy_from_slice(&first);
        h
    }

    fn list(hashes: &[Hash], bits: u32) -> tempfile::NamedTempFile {
        let mut hashes = hashes.to_vec();
        hashes.sort_unstable();
        let file = tempfile::NamedTempFile::new().unwrap();
        let out = BufWriter::new(file.reopen().unwrap());
        let mut s = Sorted::new(ListWriter::new(out, bits, 1).unwrap());
        for h in hashes {
            s.add(h).unwrap();
        }
        s.finish().unwrap();
        file
    }

    #[test]
    fn hashes_are_split_after_the_first_bits() {
        let h = hash([0x5B, 0xAA, 0x61, 0xE4, 0xC9, 0xB9, 0x3F, 0x3F]);
        // The range Have I Been Pwned calls 5BAA6, and what follows.
        let entry = [0x1E, 0x4C, 0x9B, 0x93, 0xF3, 0xF0];
        assert_eq!(split(&h, 20), (0x5BAA6, entry));
        let entry = [0x5B, 0xAA, 0x61, 0xE4, 0xC9, 0xB9];
        assert_eq!(split(&h, 0), (0, entry));
        assert_eq!(split(&[0xFF; 20], 20), (0xF_FFFF, [0xFF; 6]));
        assert_eq!(split(&[0xFF; 20], 1), (1, [0xFF; 6]));
    }

    #[test]
    fn blocks_stay_small() {
        assert_eq!(bits_for(0), 0);
        assert_eq!(bits_for(1024), 0);
        assert_eq!(bits_for(1025), 1);
        assert_eq!(bits_for(2050), 2);
        assert_eq!(bits_for(2_000_000_000), MAX_BITS);
        assert_eq!(bits_for(u64::MAX), MAX_BITS);
    }

    #[test]
    fn every_kind_of_damage_is_an_error_never_a_pass() {
        let known = hash([7; 8]);
        let hashes: Vec<Hash> = (0..=255).map(|b| hash([b; 8])).collect();
        let good = std::fs::read(list(&hashes, 3).path()).unwrap();
        let check = |bytes: &[u8]| {
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(bytes).unwrap();
            CompactList::open(f).and_then(|l| l.contains(&known))
        };
        assert!(check(&good).unwrap());
        // Any flipped bit that a lookup of this password could be affected by.
        let block = HEADER_LEN..HEADER_LEN + BLOCK_HEAD_LEN + 32 * ENTRY_LEN;
        let tail = good.len() - 8 * 4 - SEAL_LEN..good.len();
        for i in (0..HEADER_LEN).chain(block).chain(tail) {
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[i] ^= 1 << bit;
                // The length in a block's head is only used to resume.
                if !(HEADER_LEN..HEADER_LEN + 4).contains(&i) {
                    assert!(check(&bad).is_err(), "byte {i} bit {bit}");
                }
            }
        }
        for len in 0..good.len() {
            assert!(check(&good[..len]).is_err(), "cut to {len}");
        }
        assert!(check(&[&good[..], b"x"].concat()).is_err(), "too long");
        // Both ends intact, but something missing or added in between, after
        // the block that this password is in.
        let mut gap = good.clone();
        gap.drain(good.len() - 100..good.len() - 100 + ENTRY_LEN);
        let mut extra = good.clone();
        extra.splice(good.len() - 100..good.len() - 100, [0; ENTRY_LEN]);
        assert!(check(&gap).is_err() && check(&extra).is_err());
    }

    #[test]
    fn blocks_may_be_written_in_any_order_and_with_duplicates() {
        let mut f = tempfile::tempfile().unwrap();
        let mut w = ListWriter::new(&mut f, 0, 1).unwrap();
        let entry = |last: u8| [1, 2, 3, 4, 5, last];
        w.push([9, 3, 255, 3, 0, 7, 9].map(entry).to_vec()).unwrap();
        assert_eq!(w.passwords(), 5);
        assert!(w.push(vec![[1; 6]]).is_err(), "there is only one block");
        w.finish().unwrap();
        let l = CompactList::open(f).unwrap();
        for last in 0..=255 {
            let mut h = [0xAB; 20];
            h[..6].copy_from_slice(&entry(last));
            let listed = [0, 3, 7, 9, 255].contains(&last);
            assert_eq!(l.contains(&h).unwrap(), listed, "{last}");
        }
    }

    /// Lists made before entries got longer still work, and are only as exact
    /// as they were.
    #[test]
    fn the_first_version_can_still_be_read() {
        let (a, b) = (hash([0x11; 8]), hash([0xEE; 8]));
        let mut head = header(1, 7);
        head[7] = b'1';
        let mut old = head.to_vec();
        for (n, h) in [a, b].iter().enumerate() {
            let entry = &split(h, 1).1[..4];
            old.extend(1u32.to_le_bytes());
            old.extend(checksum(n, entry));
            old.extend(entry);
        }
        let index = [1u32.to_le_bytes(), 1u32.to_le_bytes()].concat();
        old.extend(&index);
        old.extend(seal(&head, &index));

        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&old).unwrap();
        let l = CompactList::open(f.try_clone().unwrap()).unwrap();
        assert!(l.is_old());
        assert_eq!((l.passwords(), l.min_count()), (2, 7));
        assert!(l.contains(&a).unwrap() && l.contains(&b).unwrap());
        // 33 bits of agreement are too few now, but were enough then.
        let alike = hash([0x11, 0x11, 0x11, 0x11, 0x11, 0, 0, 0]);
        assert!(l.contains(&alike).unwrap());
        assert!(!l.contains(&hash([0x12; 8])).unwrap());
        let new = CompactList::open(list(&[a, b], 1).reopen().unwrap()).unwrap();
        assert!(!new.is_old() && !new.contains(&alike).unwrap());

        // One file has entries of one length.
        let e = ListWriter::resume_divided(f, 1, 7).unwrap_err();
        assert!(e.to_string().contains("another version"), "{e}");
    }

    #[test]
    fn resuming_starts_at_the_beginning_of_the_file() {
        let made = list(&[hash([1; 8]), hash([200; 8])], 1);
        let mut f = made.reopen().unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        let w = ListWriter::resume_divided(f, 1, 1).unwrap();
        assert_eq!((w.next_block(), w.passwords()), (2, 2));
    }

    /// The first 48 bits after the block all count.
    #[test]
    fn one_different_bit_is_a_different_password() {
        let known = [0x5A; 20];
        for bits in [0, 3, 20] {
            let l = CompactList::open(list(&[known], bits).reopen().unwrap()).unwrap();
            assert!(l.contains(&known).unwrap());
            for bit in 0..48 + bits as usize {
                let mut other = known;
                other[bit / 8] ^= 0x80 >> (bit % 8);
                assert!(!l.contains(&other).unwrap(), "{bits} bits, bit {bit}");
            }
        }
    }

    #[test]
    fn a_block_in_the_wrong_place_is_noticed() {
        let (a, b) = (hash([0x00; 8]), hash([0xFF; 8]));
        let good = std::fs::read(list(&[a, b], 1).path()).unwrap();
        let size = BLOCK_HEAD_LEN + ENTRY_LEN;
        let (first, second) = (HEADER_LEN, HEADER_LEN + size);
        let mut swapped = good.clone();
        swapped[first..second].copy_from_slice(&good[second..second + size]);
        swapped[second..second + size].copy_from_slice(&good[first..second]);
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&swapped).unwrap();
        let l = CompactList::open(f).unwrap();
        assert!(l.contains(&a).is_err() && l.contains(&b).is_err());
    }

    /// Whatever an interruption leaves behind, carrying on gives the same file
    /// as never having been interrupted.
    #[test]
    fn a_resumed_list_equals_an_uninterrupted_one() {
        let entries = |n: u32| {
            let entry = |i| [n as u8, i as u8, 1, 2, 3, 4];
            (0..n % 5).map(entry).collect::<Vec<Entry>>()
        };
        let write = |file: File, blocks: u32| {
            let mut w = ListWriter::resume_divided(file, 6, 1).unwrap();
            let from = w.next_block();
            for n in from..blocks {
                w.push(entries(n)).unwrap();
            }
            w.flush().unwrap();
            (from, w)
        };
        let whole = tempfile::NamedTempFile::new().unwrap();
        write(whole.reopen().unwrap(), 40).1.finish().unwrap();
        let whole = std::fs::read(whole.path()).unwrap();

        let start = tempfile::NamedTempFile::new().unwrap();
        write(start.reopen().unwrap(), 12);
        let start = std::fs::read(start.path()).unwrap();
        let zeros = [&start[..], &[0; 500]].concat();
        // More of it than what is still to be written.
        let garbage = [&start[..], &[0xA5; 5000]].concat();
        let mut cases: Vec<Vec<u8>> = (0..start.len()).map(|n| start[..n].to_vec()).collect();
        cases = cases.into_iter().step_by(37).collect();
        cases.extend([start, zeros, garbage, whole.clone()]);
        for (i, left) in cases.iter().enumerate() {
            let f = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(f.path(), left).unwrap();
            let open = || {
                let mut o = std::fs::OpenOptions::new();
                o.read(true).write(true).open(f.path()).unwrap()
            };
            let (from, w) = write(open(), 40);
            w.finish().unwrap();
            assert!(std::fs::read(f.path()).unwrap() == whole, "case {i}");
            if left.len() > 400 {
                assert!(from >= 12, "case {i} started over from {from}");
            }
        }
        // Mixing two kinds of list would quietly lose passwords.
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), &whole).unwrap();
        let e = ListWriter::resume_divided(f.reopen().unwrap(), 6, 100).unwrap_err();
        assert!(e.to_string().contains("--min-count 1"), "{e}");
        std::fs::write(f.path(), "0".repeat(100)).unwrap();
        assert!(ListWriter::resume(f.reopen().unwrap(), 1).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Agrees with a set, for any division and however clustered.
        #[test]
        fn lookups_match_a_set(
            listed in prop::collection::btree_set((0u8..4, any::<[u8; 7]>()), 0..200),
            others in prop::collection::vec((0u8..4, any::<[u8; 7]>()), 0..50),
            bits in 0u32..=8,
        ) {
            let full = |(a, rest): &(u8, [u8; 7])| {
                let mut h = [0xEE; 20];
                h[0] = a * 85;
                h[1..8].copy_from_slice(rest);
                h
            };
            let hashes: Vec<Hash> = listed.iter().map(full).collect();
            let l = CompactList::open(list(&hashes, bits).reopen().unwrap()).unwrap();
            prop_assert_eq!(l.passwords(), listed.len() as u64);
            for h in &hashes {
                prop_assert!(l.contains(h).unwrap());
            }
            for o in &others {
                prop_assert_eq!(l.contains(&full(o)).unwrap(), listed.contains(o));
            }
        }

        /// Arbitrary files are refused, never a panic or a huge allocation.
        #[test]
        fn arbitrary_files_are_safe(
            magic in prop::sample::select(&["", "IAMSPWL", "IAMSPWL1", "IAMSPWL2"][..]),
            rest in prop::collection::vec(any::<u8>(), 0..300),
        ) {
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(magic.as_bytes()).unwrap();
            f.write_all(&rest).unwrap();
            prop_assert!(CompactList::open(f.try_clone().unwrap()).is_err());
            let _ = ListWriter::resume(f, 1);
        }
    }
}
