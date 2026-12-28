//! A tree of hashes over a list that only grows, as in Certificate Transparency (RFC 9162,
//! section 2.1, the same as in RFC 6962).
//!
//! The hash at the top stands for the whole list. With a few more hashes, anybody can
//! check that something is in the list, or that a longer list begins with a shorter one,
//! without having either.

use std::io;

use iams_crypto::hash::sha256;

/// SHA-256.
pub type Hash = [u8; 32];

/// More entries than anybody will ever have. It keeps the arithmetic below from
/// overflowing.
pub const MOST: u64 = 1 << 62;

/// What an entry counts as.
pub fn leaf(entry: &[u8]) -> Hash {
    sha256([&[0][..], entry].concat())
}

fn above(left: &Hash, right: &Hash) -> Hash {
    sha256([&[1][..], left, right].concat())
}

/// The largest power of two that is smaller than `n`, which is at least 2.
fn split(n: u64) -> u64 {
    1 << (63 - (n - 1).leading_zeros())
}

/// The hashes of all complete parts of a tree. Part `n` of level `l` has the entries from
/// `n * 2^l` on, `2^l` of them.
pub trait Parts {
    /// One that is there.
    fn part(&self, level: u32, n: u64) -> io::Result<Hash>;
    /// The next one of this level. Every part comes after the two that it is made of.
    fn add_part(&mut self, level: u32, n: u64, hash: Hash) -> io::Result<()>;
}

impl Parts for Vec<Vec<Hash>> {
    fn part(&self, level: u32, n: u64) -> io::Result<Hash> {
        let level = self.get(level as usize);
        let found = usize::try_from(n).ok().and_then(|n| level?.get(n));
        found.copied().ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn add_part(&mut self, level: u32, _: u64, hash: Hash) -> io::Result<()> {
        let level = level as usize;
        if self.len() <= level {
            self.resize(level + 1, Vec::new());
        }
        self[level].push(hash);
        Ok(())
    }
}

/// The tree.
#[derive(Debug, Default)]
pub struct Tree<P> {
    parts: P,
    size: u64,
}

impl<P: Parts> Tree<P> {
    /// An empty one.
    pub fn new(parts: P) -> Self {
        Self { parts, size: 0 }
    }

    /// One that has so many entries already.
    pub fn with_size(parts: P, size: u64) -> Self {
        Self { parts, size }
    }

    /// How many entries it has.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Add the next entry.
    pub fn add(&mut self, leaf: Hash) -> io::Result<()> {
        if self.size >= MOST {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let (mut hash, mut n, mut level) = (leaf, self.size, 0);
        self.parts.add_part(level, n, hash)?;
        while n % 2 == 1 {
            hash = above(&self.parts.part(level, n - 1)?, &hash);
            (n, level) = (n / 2, level + 1);
            self.parts.add_part(level, n, hash)?;
        }
        self.size += 1;
        Ok(())
    }

    /// The hash that stands for the first `size` entries.
    pub fn root(&self, size: u64) -> io::Result<Hash> {
        self.has(size)?;
        if size == 0 {
            return Ok(sha256([]));
        }
        self.hash(0, size)
    }

    fn has(&self, size: u64) -> io::Result<()> {
        if size > self.size {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(())
    }

    /// The hash of `count` entries. `from` is a multiple of the largest power of two in
    /// there, by the way in which the proofs take the tree apart.
    fn hash(&self, from: u64, count: u64) -> io::Result<Hash> {
        if count.is_power_of_two() {
            let level = count.trailing_zeros();
            return self.parts.part(level, from >> level);
        }
        let left = split(count);
        let right = self.hash(from + left, count - left)?;
        Ok(above(&self.hash(from, left)?, &right))
    }

    /// What shows that entry `n` is one of the first `size` (section 2.1.3.1).
    pub fn inclusion(&self, n: u64, size: u64) -> io::Result<Vec<Hash>> {
        self.has(size)?;
        if n >= size {
            return Err(io::ErrorKind::NotFound.into());
        }
        let (mut from, mut count, mut path) = (0, size, Vec::new());
        while count > 1 {
            let left = split(count);
            if n < from + left {
                path.push(self.hash(from + left, count - left)?);
                count = left;
            } else {
                path.push(self.hash(from, left)?);
                (from, count) = (from + left, count - left);
            }
        }
        path.reverse();
        Ok(path)
    }

    /// What shows that the first `later` entries begin with the first `size` (section
    /// 2.1.4.1).
    pub fn consistency(&self, size: u64, later: u64) -> io::Result<Vec<Hash>> {
        self.has(later)?;
        if size > later {
            return Err(io::ErrorKind::NotFound.into());
        }
        if size == 0 || size == later {
            return Ok(Vec::new());
        }
        let (mut from, mut count, mut path) = (0, later, Vec::new());
        // Whether the smaller tree is the part that is left.
        let mut is_whole = true;
        while size != from + count {
            let left = split(count);
            if size <= from + left {
                path.push(self.hash(from + left, count - left)?);
                count = left;
            } else {
                path.push(self.hash(from, left)?);
                (from, count) = (from + left, count - left);
                is_whole = false;
            }
        }
        if !is_whole {
            path.push(self.hash(from, count)?);
        }
        path.reverse();
        Ok(path)
    }
}

/// Whether entry `n` of the first `size` ones, for which `root` stands, has the hash `leaf`
/// (section 2.1.3.2).
pub fn is_in(leaf: Hash, n: u64, size: u64, root: &Hash, path: &[Hash]) -> bool {
    if n >= size || size > MOST {
        return false;
    }
    let (mut n, mut last, mut hash) = (n, size - 1, leaf);
    for next in path {
        if last == 0 {
            return false;
        }
        if n % 2 == 1 || n == last {
            hash = above(next, &hash);
            while n % 2 == 0 && n != 0 {
                (n, last) = (n >> 1, last >> 1);
            }
        } else {
            hash = above(&hash, next);
        }
        (n, last) = (n >> 1, last >> 1);
    }
    last == 0 && hash == *root
}

/// Whether the first `later` entries, for which `later_root` stands, begin with the first
/// `size`, for which `root` stands (section 2.1.4.2).
pub fn goes_on(
    (size, root): (u64, &Hash),
    (later, later_root): (u64, &Hash),
    path: &[Hash],
) -> bool {
    if size > later || later > MOST {
        return false;
    }
    if size == later {
        return root == later_root && path.is_empty();
    }
    if size == 0 {
        return *root == sha256([]) && path.is_empty();
    }
    let mut path = path.iter();
    let (mut n, mut last) = (size - 1, later - 1);
    while n % 2 == 1 {
        (n, last) = (n >> 1, last >> 1);
    }
    let first = if size.is_power_of_two() {
        Some(root)
    } else {
        path.next()
    };
    let Some(first) = first else { return false };
    let (mut before, mut after) = (*first, *first);
    for next in path {
        if last == 0 {
            return false;
        }
        if n % 2 == 1 || n == last {
            before = above(next, &before);
            after = above(next, &after);
            while n % 2 == 0 && n != 0 {
                (n, last) = (n >> 1, last >> 1);
            }
        } else {
            after = above(&after, next);
        }
        (n, last) = (n >> 1, last >> 1);
    }
    last == 0 && before == *root && after == *later_root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digit = |c: u8| (c as char).to_digit(16).unwrap() as u8;
        let pairs = text.as_bytes().chunks(2);
        pairs.map(|p| digit(p[0]) << 4 | digit(p[1])).collect()
    }

    fn tree(entries: impl IntoIterator<Item = Vec<u8>>) -> Tree<Vec<Vec<Hash>>> {
        let mut tree = Tree::default();
        for entry in entries {
            tree.add(leaf(&entry)).unwrap();
        }
        tree
    }

    /// The definition, word by word: MTH, PATH and SUBPROOF.
    fn mth(d: &[Vec<u8>]) -> Hash {
        match d.len() {
            0 => sha256([]),
            1 => leaf(&d[0]),
            n => {
                let k = split(n as u64) as usize;
                above(&mth(&d[..k]), &mth(&d[k..]))
            }
        }
    }

    fn path(m: usize, d: &[Vec<u8>]) -> Vec<Hash> {
        if d.len() == 1 {
            return Vec::new();
        }
        let k = split(d.len() as u64) as usize;
        let (mut path, other) = match m < k {
            true => (path(m, &d[..k]), mth(&d[k..])),
            false => (path(m - k, &d[k..]), mth(&d[..k])),
        };
        path.push(other);
        path
    }

    fn subproof(m: usize, d: &[Vec<u8>], is_whole: bool) -> Vec<Hash> {
        if m == d.len() {
            return if is_whole { vec![] } else { vec![mth(d)] };
        }
        let k = split(d.len() as u64) as usize;
        let (mut path, other) = match m <= k {
            true => (subproof(m, &d[..k], is_whole), mth(&d[k..])),
            false => (subproof(m - k, &d[k..], false), mth(&d[..k])),
        };
        path.push(other);
        path
    }

    /// Hashes that logs of Certificate Transparency are tested with.
    #[test]
    fn it_is_the_standard() {
        let entries = [
            "",
            "00",
            "10",
            "2021",
            "3031",
            "40414243",
            "5051525354555657",
            "606162636465666768696a6b6c6d6e6f",
        ];
        let roots = [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
        ];
        let tree = tree(entries.map(hex));
        for (size, root) in roots.iter().enumerate() {
            assert_eq!(
                tree.root(size as u64).unwrap().to_vec(),
                hex(root),
                "{size}"
            );
        }
        assert!(tree.root(9).is_err());
    }

    #[test]
    fn everything_in_it_can_be_shown_and_nothing_else() {
        const MOST: usize = 40;
        let entries: Vec<_> = (0..MOST)
            .map(|n| format!("entry {n}").into_bytes())
            .collect();
        let tree = tree(entries.clone());
        for size in 1..=MOST {
            let d = &entries[..size];
            let (count, root) = (size as u64, tree.root(size as u64).unwrap());
            assert_eq!(root, mth(d));
            for n in 0..size {
                let (at, hash) = (n as u64, leaf(&d[n]));
                let shown = tree.inclusion(at, count).unwrap();
                assert_eq!(shown, path(n, d), "{n} of {size}");
                assert!(is_in(hash, at, count, &root, &shown));
                // Somewhere else, something else, or less than what it takes.
                assert!(!is_in(hash, at + 1, count, &root, &shown));
                assert!(!is_in(leaf(b"other"), at, count, &root, &shown));
                assert!(!is_in(hash, at, count, &leaf(b"root"), &shown));
                let mut longer = shown.clone();
                longer.push(root);
                assert!(!is_in(hash, at, count, &root, &longer));
                if let Some((_, less)) = shown.split_last() {
                    assert!(!is_in(hash, at, count, &root, less));
                }
                for wrong in 0..shown.len() {
                    let mut path = shown.clone();
                    path[wrong][7] ^= 1;
                    assert!(!is_in(hash, at, count, &root, &path));
                }
            }
            assert!(tree.inclusion(count, count).is_err());
        }
        assert!(tree.inclusion(0, MOST as u64 + 1).is_err());
        assert!(!is_in(leaf(b""), 0, 0, &sha256([]), &[]));
        assert!(!is_in(leaf(b""), 0, u64::MAX, &sha256([]), &[]));
    }

    #[test]
    fn a_longer_list_begins_with_a_shorter_one() {
        const MOST: usize = 40;
        let entries: Vec<_> = (0..MOST)
            .map(|n| format!("entry {n}").into_bytes())
            .collect();
        let tree = tree(entries.clone());
        let mut other = entries.clone();
        other[3] = b"rewritten".to_vec();
        for later in 1..=MOST {
            let whole = (later as u64, &mth(&entries[..later]));
            for size in 1..=later {
                let begin = (size as u64, &mth(&entries[..size]));
                let shown = tree.consistency(size as u64, later as u64).unwrap();
                assert_eq!(shown, subproof(size, &entries[..later], true));
                assert!(goes_on(begin, whole, &shown), "{size} of {later}");
                // Somebody has changed one that was there before.
                let changed = &mth(&other[..later]);
                if later > 3 {
                    assert!(!goes_on(begin, (later as u64, changed), &shown));
                    let theirs = subproof(size, &other[..later], true);
                    assert_eq!(goes_on(begin, (later as u64, changed), &theirs), size <= 3);
                }
                let mut longer = shown.clone();
                longer.push([0; 32]);
                assert!(!goes_on(begin, whole, &longer));
                for wrong in 0..shown.len() {
                    let mut path = shown.clone();
                    path[wrong][7] ^= 1;
                    assert!(!goes_on(begin, whole, &path));
                }
                if size < later {
                    assert!(!goes_on(whole, begin, &shown), "shorter than before");
                    assert!(!goes_on(begin, whole, &[]) || shown.is_empty());
                }
            }
            assert!(goes_on((0, &sha256([])), whole, &[]));
            assert!(!goes_on((0, &[0; 32]), whole, &[]));
        }
        assert!(tree.consistency(41, 41).is_err() && tree.consistency(5, 4).is_err());
    }
}
