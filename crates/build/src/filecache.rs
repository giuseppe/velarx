// SPDX-License-Identifier: Apache-2.0
//! What a build remembers of the files of a context between builds, as
//! BuildKit's contenthash does: the digest of the content of a file, so
//! that a file that did not change is not read again for the key of a COPY,
//! and its fs-verity digest once a commit learned it, so that a large file
//! the store has is not written again.
//!
//! A file is known by its node and by what changes when its content does
//! ([`Id`]).  One whose times are not older than the change horizon
//! (`change_horizon`) is neither trusted nor remembered: it could change
//! again without its times changing.
//!
//! There is one table per context directory and job ([`FileCache::table`]),
//! rewritten with the files its walk saw: what is gone is forgotten.  The
//! tables together are bounded in number and in bytes, the least
//! recently used are removed first.  A table is written only after the file
//! system of the context is synced, so that no crash leaves a digest of
//! content the disk does not have, and it starts with its own digest: one
//! that was not written whole is not read.  The worker that walks a context
//! is given the table in an anonymous file and leaves the new one there.

use rustix::fs::Stat;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use velarx_proto::buildwork::{KnownFile, KNOWN_MIN};

/// The most files a commit is told of, and the most bytes of their paths.
const MAX_KNOWN: usize = 4096;
const MAX_KNOWN_PATHS: usize = 1 << 19;

/// The most files a table holds.
const MAX_ENTRIES: usize = 1 << 18;
/// The most tables, and the most bytes of them all, and of what a worker is
/// given or gives back.
const MAX_TABLES: usize = 256;
const MAX_BYTES: u64 = 64 << 20;
/// The bytes of a record, without its text.
const RECORD: usize = 7 * 8 + 32 + 2;
// (a full table, each with the longest digest, SHA-512, is within it)
const _: () = assert!(36 + MAX_ENTRIES * (RECORD + 135) <= MAX_BYTES as usize);

const MAGIC: &[u8; 4] = b"VFC1";

/// The node of a file and what a change of its content changes: device,
/// inode, size, and the seconds and nanoseconds of mtime and ctime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Id([u64; 7]);

impl Id {
    // (the types of the fields of a `Stat` differ between the targets)
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    pub fn of(st: &Stat) -> Self {
        Self([
            st.st_dev.into(),
            st.st_ino.into(),
            st.st_size.max(0) as u64,
            i64::from(st.st_mtime) as u64,
            st.st_mtime_nsec as u64,
            i64::from(st.st_ctime) as u64,
            st.st_ctime_nsec as u64,
        ])
    }

    pub fn size(&self) -> u64 {
        self.0[2]
    }

    /// Whether both its times are before `horizon`.
    fn settled(&self, horizon: (i64, i64)) -> bool {
        let before = |at: usize| (self.0[at] as i64, self.0[at + 1] as i64) < horizon;
        before(3) && before(5)
    }
}

/// A large file a copy made: where it put it, what it copied, and the inode
/// of what it made (only for the walk that made it).
#[derive(Debug, Clone)]
pub struct LargeFile {
    pub path: String,
    pub id: Id,
    pub made: u64,
}

/// A record of a table, and of what a worker says of the large files it
/// copied: a file, a digest of its content and a text (its fs-verity digest,
/// or its path).
fn put_record(out: &mut Vec<u8>, id: &Id, content: &[u8; 32], text: &str) {
    for n in id.0 {
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend_from_slice(content);
    // (a path or a digest of the store: far shorter than 64 KiB)
    out.extend_from_slice(&(text.len() as u16).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = b.split_first_chunk::<N>()?;
    *b = rest;
    Some(*head)
}

/// The record at the start of `b`, which is moved past it.
fn take_record(b: &mut &[u8]) -> Option<(Id, [u8; 32], String)> {
    let mut id = [0; 7];
    for n in &mut id {
        *n = u64::from_le_bytes(take(b)?);
    }
    let content = take(b)?;
    let len = u16::from_le_bytes(take(b)?);
    let (text, rest) = b.split_at_checked(len.into())?;
    *b = rest;
    Some((Id(id), content, String::from_utf8(text.to_vec()).ok()?))
}

pub fn encode_large(large: &[LargeFile]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in large {
        // (the commit writes what is not reported)
        if out.len() + RECORD + f.path.len() > MAX_BYTES as usize {
            break;
        }
        put_record(&mut out, &f.id, &[0; 32], &f.path);
    }
    out
}

pub fn decode_large(mut b: &[u8]) -> Vec<LargeFile> {
    let mut large = Vec::new();
    while let Some((id, _, path)) = take_record(&mut b) {
        large.push(LargeFile { path, id, made: 0 });
    }
    large
}

/// All that `file` holds (what a worker is given or gives back), which is
/// not trusted to be of any size.
pub fn read_all(file: &File) -> io::Result<Vec<u8>> {
    let len = file.metadata()?.len();
    if len > MAX_BYTES {
        return Err(io::Error::other(format!(
            "the build worker left a file of {len} bytes"
        )));
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

/// The files of a table: the digest of the content of each, and its
/// fs-verity digest once a commit said it (else empty).
#[derive(Debug, Default, PartialEq)]
pub struct Table(HashMap<Id, ([u8; 32], String)>);

impl Table {
    /// The digests of the file `id`, if it is remembered and its times are
    /// before `horizon`.
    pub fn get(&self, id: &Id, horizon: (i64, i64)) -> Option<([u8; 32], &str)> {
        let (content, verity) = self.0.get(id)?;
        id.settled(horizon).then_some((*content, verity.as_str()))
    }

    /// Remember the file `id`, unless its times are not before `horizon`.
    pub fn put(&mut self, id: Id, horizon: (i64, i64), content: [u8; 32], verity: String) {
        if id.settled(horizon) && self.0.len() < MAX_ENTRIES {
            self.0.insert(id, (content, verity));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, (content, verity)) in &self.0 {
            put_record(&mut body, id, content, verity);
        }
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&Sha256::digest(&body));
        out.extend_from_slice(&body);
        out
    }

    /// The table of `bytes`; an empty one for what is not a whole table.
    fn decode(bytes: &[u8]) -> Self {
        Self::parse(bytes).unwrap_or_default()
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(MAGIC)?;
        let (sum, mut body) = rest.split_first_chunk::<32>()?;
        if Sha256::digest(body).as_slice() != sum {
            return None;
        }
        let mut table = Self::default();
        while !body.is_empty() {
            let (id, content, verity) = take_record(&mut body)?;
            table.0.insert(id, (content, verity));
        }
        Some(table)
    }

    /// The table a file holds (the one a worker is given).
    pub fn read(file: &File) -> io::Result<Self> {
        Ok(Self::decode(&read_all(file)?))
    }

    /// Replace what `file` holds by this table.
    pub fn write(&self, file: &File) -> io::Result<()> {
        file.set_len(0)?;
        file.write_all_at(&self.encode(), 0)
    }
}

/// The tables, in the directory `dir`.
#[derive(Debug, Clone)]
pub struct FileCache {
    pub dir: PathBuf,
}

impl FileCache {
    /// Where the table of the job `job` (its `job_digest`) on the context
    /// directory `root` is.
    pub fn table(&self, root: &Stat, job: &str) -> PathBuf {
        let name = format!("{}\n{}\n{job}", root.st_dev, root.st_ino);
        self.dir.join(hex::encode(Sha256::digest(name)))
    }

    /// The table at `path` (empty when there is none), which is used now.
    pub fn load(path: &Path) -> Table {
        let Ok(bytes) = std::fs::read(path) else {
            return Table::default();
        };
        // (the time of the last use, for what is removed first)
        let _ = File::open(path).and_then(|f| f.set_modified(std::time::SystemTime::now()));
        Table::decode(&bytes)
    }

    /// Keep `table` at `path`.  `source`: the context directory, whose
    /// file system is synced first; none when the table says nothing new of
    /// the content of a file.
    pub fn save(
        &self,
        path: &Path,
        table: &Table,
        source: Option<BorrowedFd<'_>>,
    ) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        if let Some(source) = source {
            // (`source` may be held with `O_PATH`, which syncs nothing)
            let dir = rustix::fs::openat(
                source,
                ".",
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )?;
            rustix::fs::syncfs(dir.as_fd())?;
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        velarx_base::atomic_file::write(path, &table.encode(), 0o600)?;
        self.trim(MAX_TABLES, MAX_BYTES)
    }

    /// Remove the tables used least recently until there are `tables` at
    /// most, of `bytes` at most (the last used stays whatever its size).
    fn trim(&self, tables: usize, bytes: u64) -> io::Result<()> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let (mut all, mut total) = (Vec::new(), 0);
        for e in entries {
            let e = e?;
            // (one that another build removed meanwhile)
            let Ok(m) = e.metadata() else { continue };
            total += m.len();
            all.push((m.modified()?, m.len(), e.path()));
        }
        while all.len() > tables || (total > bytes && all.len() > 1) {
            let mut oldest = 0;
            for i in 1..all.len() {
                if all[i].0 < all[oldest].0 {
                    oldest = i;
                }
            }
            let (_, len, path) = all.swap_remove(oldest);
            total -= len;
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }
}

/// What a commit is told of the large files of a copy, and where to keep
/// what it says of them.
#[derive(Debug, Default, Clone)]
pub struct Hints {
    cache: Option<(FileCache, PathBuf)>,
    pub files: Vec<KnownFile>,
    /// The file each of `files` was copied from.
    ids: Vec<Id>,
}

impl Hints {
    /// Of the files `large` a copy made, those the table at `path` (that of
    /// the digest of the same job) remembers as they were copied, the
    /// largest first (to a factor of two).
    pub fn new(
        cache: FileCache,
        path: PathBuf,
        large: Vec<LargeFile>,
        horizon: (i64, i64),
    ) -> Self {
        let table = FileCache::load(&path);
        let mut hints = Self {
            cache: Some((cache, path)),
            ..Self::default()
        };
        let mut paths = 0;
        'full: for bit in (KNOWN_MIN.ilog2()..u64::BITS).rev() {
            for f in &large {
                if f.id.size().checked_ilog2() != Some(bit) {
                    continue;
                }
                let Some((_, verity)) = table.get(&f.id, horizon) else {
                    continue;
                };
                paths += f.path.len();
                if hints.files.len() >= MAX_KNOWN || paths > MAX_KNOWN_PATHS {
                    break 'full;
                }
                let known = (f.path.clone(), verity.to_string());
                hints.files.push(known);
                hints.ids.push(f.id);
            }
        }
        hints
    }

    /// Remember the fs-verity digests a commit gave of `files`, in their
    /// order.
    pub fn learn(&self, verities: &[String]) -> io::Result<()> {
        let Some((cache, path)) = self.cache.as_ref().filter(|_| !verities.is_empty()) else {
            return Ok(());
        };
        let mut table = FileCache::load(path);
        let mut new = false;
        for (id, verity) in self.ids.iter().zip(verities) {
            if let Some(e) = table.0.get_mut(id) {
                if !verity.is_empty() && e.1 != *verity {
                    e.1.clone_from(verity);
                    new = true;
                }
            }
        }
        match new {
            // (the content is what it was when the table was written)
            true => cache.save(path, &table, None),
            false => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(ino: u64) -> Id {
        Id([1, ino, KNOWN_MIN, 100, 1, 100, 2])
    }

    fn with(mut id: Id, at: usize, n: u64) -> Id {
        id.0[at] = n;
        id
    }

    const LATER: (i64, i64) = (200, 0);

    #[test]
    fn a_file_is_known_while_nothing_of_it_changed() {
        let mut t = Table::default();
        t.put(id(7), LATER, [3; 32], "v".into());
        assert_eq!(t.get(&id(7), LATER), Some(([3; 32], "v")));
        let changed = [
            with(id(7), 0, 2),
            id(8),
            with(id(7), 2, 11),
            with(id(7), 4, 3),
            with(id(7), 5, 101),
        ];
        for other in changed {
            assert_eq!(t.get(&other, LATER), None, "{other:?}");
        }
    }

    #[test]
    fn nothing_within_the_horizon_is_trusted_or_remembered() {
        let mut t = Table::default();
        for horizon in [(100, 2), (100, 1), (50, 0)] {
            t.put(id(7), horizon, [3; 32], String::new());
        }
        assert!(t.is_empty());
        t.put(id(7), (100, 3), [3; 32], String::new());
        assert!(t.get(&id(7), (100, 3)).is_some());
        assert_eq!(t.get(&id(7), (100, 2)), None);
        // (the time of the content alone within it)
        let ahead = with(id(8), 3, 300);
        t.put(ahead, LATER, [1; 32], String::new());
        assert_eq!(t.get(&ahead, LATER), None);
    }

    #[test]
    fn a_table_that_is_not_whole_is_empty() {
        let mut t = Table::default();
        t.put(id(7), LATER, [3; 32], "v".into());
        t.put(id(8), LATER, [4; 32], String::new());
        let bytes = t.encode();
        assert_eq!(Table::decode(&bytes), t);
        for bad in [&bytes[..bytes.len() - 1], &bytes[..3], &[0; 100]] {
            assert!(Table::decode(bad).is_empty());
        }
        let mut flipped = bytes.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(Table::decode(&flipped).is_empty());
    }

    #[test]
    fn what_a_worker_gives_back_is_bounded() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(MAX_BYTES + 1).unwrap();
        assert!(read_all(&file).is_err());
        let one = LargeFile {
            path: "p".repeat(4000),
            id: id(1),
            made: 0,
        };
        let bytes = encode_large(&vec![one; MAX_BYTES as usize / 4000 + 1]);
        assert!(bytes.len() as u64 <= MAX_BYTES);
        assert!(!decode_large(&bytes).is_empty());
    }

    #[test]
    fn the_tables_used_least_recently_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let cache = FileCache {
            dir: d.path().to_path_buf(),
        };
        let at = |n: u64| {
            let p = d.path().join(n.to_string());
            std::fs::write(&p, [0; 100]).unwrap();
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(n);
            File::open(&p).unwrap().set_modified(t).unwrap();
            p
        };
        let all: Vec<_> = (1..=4).map(at).collect();
        let there = || all.iter().map(|p| p.exists()).collect::<Vec<_>>();
        cache.trim(3, 1000).unwrap();
        assert_eq!(there(), [false, true, true, true]);
        cache.trim(3, 250).unwrap();
        assert_eq!(there(), [false, false, true, true]);
        cache.trim(3, 10).unwrap();
        assert_eq!(there(), [false, false, false, true]);
    }

    #[test]
    fn a_commit_is_told_of_what_was_copied_and_is_remembered() {
        let d = tempfile::tempdir().unwrap();
        let cache = FileCache {
            dir: d.path().join("files"),
        };
        let path = cache.dir.join("t");
        let mut t = Table::default();
        t.put(id(7), LATER, [3; 32], String::new());
        cache.save(&path, &t, None).unwrap();
        let large = |file: &str, id| LargeFile {
            path: file.into(),
            id,
            made: 0,
        };
        let files = vec![large("a", id(7)), large("changed", id(9))];
        let hints = Hints::new(cache.clone(), path.clone(), files.clone(), LATER);
        assert_eq!(hints.files.len(), 1);
        assert_eq!(hints.files[0], ("a".to_string(), String::new()));
        hints.learn(&["v".into()]).unwrap();
        let read = decode_large(&encode_large(&files));
        assert_eq!(read[1].id, files[1].id);
        let hints = Hints::new(cache, path, read, LATER);
        assert_eq!(hints.files[0].1, "v");
    }
}
