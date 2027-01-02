// SPDX-License-Identifier: Apache-2.0
//! The layer of a build or a commit, made as the directory is walked: each
//! file is read once, and that one read stages it (by its fs-verity name),
//! builds its entry of the table of contents and feeds the hash of the tar
//! stream, which is the diff id.  The stream is the canonical tar of the
//! layer ([`velarx_storage::canonical`]): it needs no tar-split, its table
//! of contents has the version that says so.  No tar is written, kept or
//! parsed: the stream the walk would emit is hashed on the fly.

use super::entry::{self, FileUse, MAX_ENTRIES};
use super::session::Session;
use super::stagers::Stagers;
use super::stream::{file_hasher, read_content, stage_file, Ingested, StagedFile, SMALL_FILE};
use super::tar::{Header, Kind};
use super::LayerReport;
use crate::layer::dirtar::{self, check_after, open_content, Content, Out};
use rustix::fd::BorrowedFd;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};
use velarx_proto::buildwork::{KnownFile, KNOWN_MIN};
use velarx_storage::{canonical, Toc, TocEntry, TocEntryType, TOC_VERSION_CANONICAL};
use velarx_types::digest::{Algorithm, Digest, DigestWriter, Offloaded};

const BLOCK: u64 = 512;

/// Called with the bytes of the tar stream made so far; an error stops the
/// walk (the operation was cancelled).
pub type Observe<'a> = Box<dyn FnMut(u64) -> io::Result<()> + 'a>;

/// The tar stream the walk stands for: hashed as it goes by, on a thread
/// of its own, never stored.
struct Stream<'a> {
    diff: Offloaded<DigestWriter>,
    size: u64,
    max: u64,
    observe: Observe<'a>,
}

impl Stream<'_> {
    fn push(&mut self, data: &[u8]) -> io::Result<()> {
        self.size += data.len() as u64;
        if self.size > self.max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the layer is larger than {} bytes ([pull] max_layer_gib)",
                    self.max
                ),
            ));
        }
        self.diff.update(data);
        (self.observe)(data.len() as u64)
    }
}

/// What a build knows of files of the directory a layer is made of: the walk
/// gives each the fs-verity digest it measures.
pub type Known = Mutex<Vec<KnownFile>>;

struct MadeOut<'a> {
    known: &'a Known,
    /// The place in `known` of each path.
    told: HashMap<String, usize>,
    session: &'a Session,
    alg: Algorithm,
    /// The extended attributes of the next entry.
    xattrs: BTreeMap<String, Vec<u8>>,
    stream: Stream<'a>,
    entries: Vec<TocEntry>,
    files: Vec<FileUse>,
    report: LayerReport,
    stagers: Stagers,
}

fn kind_of(t: tar::EntryType) -> io::Result<Kind> {
    Ok(match t {
        tar::EntryType::Regular | tar::EntryType::Continuous => Kind::Regular,
        tar::EntryType::Directory => Kind::Directory,
        tar::EntryType::Symlink => Kind::Symlink,
        tar::EntryType::Link => Kind::Hardlink,
        tar::EntryType::Char => Kind::Char,
        tar::EntryType::Block => Kind::Block,
        tar::EntryType::Fifo => Kind::Fifo,
        other => {
            return Err(io::Error::other(format!(
                "no entry of type {other:?} in a layer"
            )))
        }
    })
}

impl MadeOut<'_> {
    /// The header of the entry `h` in the walk.
    fn header(&mut self, h: &tar::Header, path: &str, link: Option<String>) -> io::Result<Header> {
        let kind = kind_of(h.entry_type())?;
        let device = |f: io::Result<Option<u32>>| f.map(|v| v.unwrap_or(0));
        let (dev_major, dev_minor) = if matches!(kind, Kind::Char | Kind::Block) {
            (device(h.device_major())?, device(h.device_minor())?)
        } else {
            (0, 0)
        };
        let header = Header {
            path: path.to_string(),
            kind,
            size: h.size()?,
            mode: h.mode()? & 0o7777,
            uid: u32::try_from(h.uid()?).map_err(|_| io::Error::other("uid is too large"))?,
            gid: u32::try_from(h.gid()?).map_err(|_| io::Error::other("gid is too large"))?,
            mtime: (i64::try_from(h.mtime()?).unwrap_or(0), 0),
            link,
            dev_major,
            dev_minor,
            xattrs: std::mem::take(&mut self.xattrs),
        };
        Ok(header)
    }

    /// The entry of the table of contents of the header, as the canonical
    /// tar names it, and its header sent on: the content is not known yet.
    fn begin(&mut self, header: &Header) -> io::Result<TocEntry> {
        let empty = Digest::empty(self.alg).to_string();
        let mut e = entry::from_header(header, (header.kind == Kind::Regular).then_some(&*empty))?;
        if e.name != "./" {
            e.name = format!("./{}", e.name);
        }
        if e.entry_type == TocEntryType::Dir && e.name != "./" {
            e.name.push('/');
        }
        if e.entry_type == TocEntryType::Hardlink {
            e.link_name = e.link_name.map(|l| format!("./{l}"));
            // (they are the xattrs of the file it is a link to)
            e.xattrs.clear();
        }
        self.stream
            .push(&canonical::header(&e, self.entries.is_empty())?)?;
        Ok(e)
    }

    fn record(&mut self, e: TocEntry) -> io::Result<()> {
        if self.entries.len() >= MAX_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the layer has too many entries (more than {MAX_ENTRIES})"),
            ));
        }
        // (a layer holds paths of `MAX_PATH_DEPTH` components at most:
        // what reads it back, and the EROFS image made from its table,
        // recurse for each)
        if let Some(problem) = entry::toc_problem(std::slice::from_ref(&e)) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, problem));
        }
        self.entries.push(e);
        Ok(())
    }
}

/// What staging a file gave, in the report, the entry of the file and its
/// use.
fn took(report: &mut LayerReport, e: &mut TocEntry, file: &mut FileUse, staged: StagedFile) {
    if staged.added {
        report.fetched_files += 1;
    } else {
        report.reused_files += 1;
    }
    e.fsverity = velarx_storage::to_toc(&staged.key);
    file.digest = staged.key;
    e.chunk_digest = Some(staged.content.clone());
    e.digest = Some(staged.content);
}

impl Out for MadeOut<'_> {
    fn pax(&mut self, records: &[(String, &[u8])]) -> io::Result<()> {
        for (k, v) in records {
            if let Some(name) = k.strip_prefix("SCHILY.xattr.") {
                self.xattrs.insert(name.to_string(), v.to_vec());
            }
        }
        Ok(())
    }

    fn entry(&mut self, h: &mut tar::Header, path: &str, content: Content<'_>) -> io::Result<()> {
        let opened = open_content(&content)?;
        let header = self.header(h, path, None)?;
        let mut e = self.begin(&header)?;
        let mut size = 0;
        if header.kind == Kind::Regular && header.size > 0 {
            let (file, len) = opened
                .as_ref()
                .ok_or_else(|| io::Error::other(format!("`{path}` has no content")))?;
            size = *len;
            if size != header.size {
                return Err(dirtar_changed(path));
            }
            let stream = &mut self.stream;
            let mut seen = |data: &[u8]| stream.push(data);
            // (the store has the file, known by its fs-verity digest: what
            // goes by is the stream's and is hashed here, once, for the
            // digest of its content; nothing is written or measured twice)
            // (of a file of the directory: one seen in the walk, not an
            // object of an image)
            let told = match &content {
                Content::Upper { .. } | Content::Opened { seen: Some(_), .. }
                    if size >= KNOWN_MIN =>
                {
                    let known = self.known.lock().map_err(poisoned)?;
                    self.told.get(path).map(|&i| (i, known[i].1.clone()))
                }
                _ => None,
            };
            let verity = match &content {
                Content::Opened {
                    known: Some(verity),
                    ..
                } => Some(*verity),
                _ => told.as_ref().map(|t| t.1.as_str()),
            };
            // (a digest in the algorithm of the layer: what else is no name
            // of an object of it)
            let known = match verity {
                Some(verity)
                    if Digest::parse_fsverity(verity).is_ok_and(|d| d.alg() == self.alg)
                        && self.session.holds_object(verity, size)? =>
                {
                    Some(verity)
                }
                _ => None,
            };
            let at = self.files.len();
            self.files.push(FileUse {
                digest: String::new(),
                size,
            });
            let staged = match known {
                Some(verity) => {
                    let mut hasher = file_hasher(size, DigestWriter::new(self.alg));
                    read_content(file, size, &mut hasher, &mut seen, &mut |_| Ok(()))?;
                    Some(StagedFile {
                        key: verity.to_string(),
                        content: hasher.finish().finalize().to_string(),
                        added: false,
                        verity: None,
                    })
                }
                // (a small file is staged beside the walk: its entry gets
                // its digests when the walk is over)
                None if size <= SMALL_FILE => {
                    let mut data = vec![0u8; size as usize];
                    file.read_exact_at(&mut data, 0)?;
                    seen(&data)?;
                    self.stagers.stage(self.entries.len(), at, data)?;
                    None
                }
                None => Some(stage_file(self.session, self.alg, file, size, &mut seen)?),
            };
            if let Some(mut staged) = staged {
                if let (Some((i, _)), Some(verity)) = (&told, staged.verity.take()) {
                    self.known.lock().map_err(poisoned)?[*i].1 = verity;
                }
                took(&mut self.report, &mut e, &mut self.files[at], staged);
            }
        }
        let padding = (BLOCK - size % BLOCK) % BLOCK;
        if padding > 0 {
            let zeros = [0u8; BLOCK as usize];
            self.stream.push(&zeros[..padding as usize])?;
        }
        if let Some((file, _)) = &opened {
            match &content {
                Content::Upper { seen, shown, .. }
                | Content::Opened {
                    seen: Some(seen),
                    shown,
                    ..
                } => check_after(file, seen, shown)?,
                _ => {}
            }
        }
        self.record(e)
    }

    fn link(&mut self, h: &mut tar::Header, path: &str, target: &OsStr) -> io::Result<()> {
        let link = velarx_base::filename::from_os(target);
        let header = self.header(h, path, Some(link))?;
        let e = self.begin(&header)?;
        self.record(e)
    }
}

fn poisoned<T>(_: std::sync::PoisonError<T>) -> io::Error {
    io::Error::other("a walk panicked")
}

fn dirtar_changed(path: &str) -> io::Error {
    crate::layer::holes::changed(path)
}

/// Make the layer of the changes in `dir`: its files staged in `session`,
/// its table of contents, tar-split and diff id, all from the one walk.
/// Returns what was made and the size of the tar stream it stands for.
pub fn from_dir(
    dir: BorrowedFd<'_>,
    opts: &dirtar::Options,
    session: &Arc<Session>,
    alg: Algorithm,
    max_size: u64,
    known: &Known,
    observe: Observe<'_>,
) -> io::Result<(Ingested, u64)> {
    // (the walk gives the entries in the order of the directories, a
    // whiteout in the place of the file it hides: the layer has them in
    // the order of its tar)
    let mut entries = dirtar::record(dir, opts)?;
    dirtar::sort_canonical(&mut entries);
    make(session, alg, max_size, known, observe, |out| {
        entries.iter().try_for_each(|e| dirtar::replay(e, dir, out))
    })
}

/// Make a layer of what `walk` gives to the [`Out`] it is called with, in
/// order, as the entries of a tar stream (the directory of a build, the
/// merged tree of a squash): each file read once.
pub fn from_walk(
    session: &Arc<Session>,
    alg: Algorithm,
    max_size: u64,
    observe: Observe<'_>,
    walk: impl FnOnce(&mut dyn Out) -> io::Result<()>,
) -> io::Result<(Ingested, u64)> {
    make(session, alg, max_size, &Known::default(), observe, walk)
}

fn make(
    session: &Arc<Session>,
    alg: Algorithm,
    max_size: u64,
    known: &Known,
    observe: Observe<'_>,
    walk: impl FnOnce(&mut dyn Out) -> io::Result<()>,
) -> io::Result<(Ingested, u64)> {
    let told = (known.lock().map_err(poisoned)?.iter().enumerate())
        .map(|(i, f)| (f.0.clone(), i))
        .collect();
    let mut out = MadeOut {
        known,
        told,
        session,
        alg,
        xattrs: BTreeMap::new(),
        stream: Stream {
            diff: Offloaded::new(DigestWriter::new(alg)),
            size: 0,
            max: max_size,
            observe,
        },
        entries: Vec::new(),
        files: Vec::new(),
        report: LayerReport::default(),
        stagers: Stagers::new(session.clone(), alg),
    };
    walk(&mut out)?;
    for (entry, file, staged) in out.stagers.finish()? {
        took(
            &mut out.report,
            &mut out.entries[entry],
            &mut out.files[file],
            staged,
        );
    }
    // (what the walk gave is what the stream was hashed as: the layer
    // is not made unless the table says the same tar)
    canonical::validate_entries(&out.entries).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the layer is not a canonical tar: {e}"),
        )
    })?;
    out.stream.push(&[0u8; 2 * BLOCK as usize])?;
    let size = out.stream.size;
    Ok((
        Ingested {
            toc: Arc::new(Toc {
                version: TOC_VERSION_CANONICAL,
                entries: out.entries,
                tar_split_digest: None,
            }),
            files: out.files,
            report: out.report,
            diff_id: out.stream.diff.finish().finalize(),
            tarsplit: bytes::Bytes::new(),
        },
        size,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pull::session::Session;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use velarx_storage::FileStore;

    fn session(tmp: &std::path::Path, name: &str) -> Arc<Session> {
        let store = Arc::new(FileStore::new(tmp.join(name).join("files")).unwrap());
        Session::create(&tmp.join(name).join("staging"), store).unwrap()
    }

    /// What the walk makes in its one pass is the canonical tar of the
    /// table of contents it makes: its digest is the diff id, and its files
    /// are the ones staged.
    #[test]
    fn the_walk_makes_the_canonical_tar_of_its_table() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(root.join("d/e")).unwrap();
        std::fs::write(root.join("d/a"), b"hello").unwrap();
        std::fs::write(root.join("d/e/big"), vec![7u8; 700_000]).unwrap();
        std::fs::write(root.join("empty"), b"").unwrap();
        std::fs::write(root.join("same"), b"hello").unwrap();
        std::fs::hard_link(root.join("d/a"), root.join("d/link")).unwrap();
        symlink("a", root.join("d/sym")).unwrap();
        std::fs::set_permissions(root.join("d/a"), std::fs::Permissions::from_mode(0o751)).unwrap();
        let name = "n".repeat(150);
        std::fs::write(root.join(&name), b"long").unwrap();
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            &root,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let opts = dirtar::Options::default();
        let alg = Algorithm::Sha256;
        let by_walk = session(tmp.path(), "walk");
        let sink: Arc<Session> = by_walk.clone();
        let mut seen = 0u64;
        let (made, size) = from_dir(
            rustix::fd::AsFd::as_fd(&fd),
            &opts,
            &sink,
            alg,
            u64::MAX,
            &Known::default(),
            Box::new(|n| {
                seen += n;
                Ok(())
            }),
        )
        .unwrap();
        assert_eq!(seen, size);
        assert!(made.toc.is_canonical() && made.tarsplit.is_empty());
        assert_eq!(made.toc.tar_split_digest, None);
        let names: Vec<_> = made.toc.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "./d/",
                "./d/a",
                "./d/e/",
                "./d/e/big",
                "./d/link",
                "./d/sym",
                "./empty",
                &format!("./{name}"),
                "./same"
            ]
        );
        assert_eq!(made.toc.entries[4].link_name.as_deref(), Some("./d/a"));
        canonical::validate_entries(&made.toc.entries).unwrap();
        // the tar of the table, with the files that were staged
        let mut tar = Vec::new();
        canonical::write(&made.toc.entries, &mut tar, |e, out| {
            let key = e.content_key().unwrap();
            out.write_all(&by_walk.content(&key))
        })
        .unwrap();
        assert_eq!(size, tar.len() as u64);
        assert_eq!(made.diff_id, Digest::of(alg, &tar));
        canonical::validate_tar(&tar[..]).unwrap();
        assert_eq!(made.files.len(), 4);
    }

    /// A file the client of a build knows: its digest is told when it has
    /// none, and with one of an object the store has it is not written.
    #[test]
    fn a_known_file_the_store_has_is_not_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("big"), vec![7u8; 700_000]).unwrap();
        let fd = std::fs::File::open(&root).unwrap();
        let alg = Algorithm::Sha256;
        let make_with = |sink: &Arc<Session>, verity: &str| {
            let known = Known::new(vec![("big".to_string(), verity.to_string())]);
            let (made, _) = from_dir(
                rustix::fd::AsFd::as_fd(&fd),
                &dirtar::Options::default(),
                sink,
                alg,
                u64::MAX,
                &known,
                Box::new(|_| Ok(())),
            )
            .unwrap();
            (made, known.into_inner().unwrap().remove(0).1)
        };
        let first = session(tmp.path(), "walk");
        let (made, measured) = make_with(&first, "");
        let verity = velarx_storage::fsverity_digest_of(alg, &vec![7u8; 700_000]);
        assert_eq!(measured, verity);
        let has = session(tmp.path(), "has");
        has.put_as(&verity, &vec![7u8; 700_000]).unwrap();
        let (again, measured) = make_with(&has, &verity);
        assert_eq!(measured, verity);
        assert_eq!(again.diff_id, made.diff_id);
        assert_eq!(again.toc.entries[0].digest, made.toc.entries[0].digest);
        assert_eq!(again.files[0].digest, verity);
        assert_eq!(again.report.reused_files, 1);
        // (of an object the store does not have: the file is staged)
        let other = velarx_storage::fsverity_digest_of(alg, b"other");
        let (staged, measured) = make_with(&session(tmp.path(), "new"), &other);
        assert_eq!(measured, verity);
        assert_eq!(staged.diff_id, made.diff_id);
    }

    /// The small files are staged beside the walk, in any order: each
    /// entry has the digests of its own file, and a content that is there
    /// twice is staged once.
    #[test]
    fn many_small_files_have_each_their_own_digests() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let content = |i: usize| format!("{}", i % 150).repeat(i % 150 * 7 + 1);
        for i in 0..300 {
            std::fs::write(root.join(format!("f{i:03}")), content(i)).unwrap();
        }
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            &root,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let alg = Algorithm::Sha256;
        let sink = session(tmp.path(), "walk");
        let walk = || {
            from_dir(
                rustix::fd::AsFd::as_fd(&fd),
                &dirtar::Options::default(),
                &sink,
                alg,
                u64::MAX,
                &Known::default(),
                Box::new(|_| Ok(())),
            )
        };
        let (made, _) = walk().unwrap();
        assert_eq!(made.toc.entries.len(), 300);
        for (i, (e, file)) in made.toc.entries.iter().zip(&made.files).enumerate() {
            let data = content(i);
            assert_eq!(e.name, format!("./f{i:03}"));
            assert_eq!(e.digest, Some(Digest::of(alg, data.as_bytes()).to_string()));
            assert_eq!(e.content_key().unwrap(), file.digest);
            assert_eq!(sink.content(&file.digest), data.as_bytes());
        }
        // (two threads that stage the same content at once: one keeps it)
        assert_eq!(made.report.fetched_files, 150);
        assert_eq!(made.report.reused_files, 150);
        // a file that cannot be written fails the layer
        std::fs::remove_dir_all(sink.dir()).unwrap();
        std::fs::write(root.join("new"), b"not staged yet").unwrap();
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            &root,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        from_dir(
            rustix::fd::AsFd::as_fd(&fd),
            &dirtar::Options::default(),
            &sink,
            alg,
            u64::MAX,
            &Known::default(),
            Box::new(|_| Ok(())),
        )
        .map(|_| ())
        .unwrap_err();
    }

    /// A sparse file is staged sparse, with the digests and the diff id of
    /// its content (the holes are zeros in them).
    #[test]
    fn a_sparse_file_is_staged_with_its_holes() {
        use std::os::unix::fs::{FileExt, MetadataExt};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let size = (100 << 20) + 7;
        let f = std::fs::File::create(root.join("big")).unwrap();
        f.set_len(size).unwrap();
        f.write_all_at(b"head", 0).unwrap();
        f.write_all_at(b"tail", size - 4).unwrap();
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            &root,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let alg = Algorithm::Sha256;
        let by_walk = session(tmp.path(), "walk");
        let (made, _) = from_dir(
            rustix::fd::AsFd::as_fd(&fd),
            &dirtar::Options::default(),
            &by_walk,
            alg,
            u64::MAX,
            &Known::default(),
            Box::new(|_| Ok(())),
        )
        .unwrap();
        let mut content = vec![0u8; size as usize];
        content[..4].copy_from_slice(b"head");
        content[size as usize - 4..].copy_from_slice(b"tail");
        let e = &made.toc.entries[0];
        assert_eq!(e.digest, Some(Digest::of(alg, &content).to_string()));
        let mut tar = Vec::new();
        canonical::write(&made.toc.entries, &mut tar, |_, out| {
            out.write_all(&content)
        })
        .unwrap();
        assert_eq!(made.diff_id, Digest::of(alg, &tar));
        let staged = by_walk.open_content(&e.content_key().unwrap()).unwrap();
        assert_eq!(staged.metadata().unwrap().len(), size);
        assert_eq!(
            velarx_storage::fsverity_digest_file(alg, &staged).unwrap(),
            velarx_storage::fsverity_digest_of(alg, &content)
        );
        // (where the file system has holes)
        if f.metadata().unwrap().blocks() * 512 < 1 << 20 {
            assert!(staged.metadata().unwrap().blocks() * 512 < 1 << 20);
        }
    }

    /// A walk that gives a path below a file or a symbolic link (a tree
    /// that changed under a build, the merged tree of a squash with a bug)
    /// makes no layer: the table is checked as the canonical tar it is.
    #[test]
    fn a_walk_with_a_path_below_what_is_not_a_directory_makes_no_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let sink: Arc<Session> = session(tmp.path(), "walk");
        for kind in [tar::EntryType::Regular, tar::EntryType::Symlink] {
            let made = from_walk(
                &sink,
                Algorithm::Sha256,
                u64::MAX,
                Box::new(|_| Ok(())),
                |out| {
                    let header = |kind| {
                        let mut h = tar::Header::new_gnu();
                        h.set_mode(0o644);
                        h.set_uid(0);
                        h.set_gid(0);
                        h.set_mtime(0);
                        h.set_entry_type(kind);
                        h.set_size(0);
                        h
                    };
                    match kind {
                        tar::EntryType::Symlink => {
                            out.link(&mut header(kind), "a", OsStr::new(".."))?
                        }
                        _ => out.entry(&mut header(kind), "a", Content::None)?,
                    }
                    let kind = tar::EntryType::Regular;
                    out.entry(&mut header(kind), "a/passwd", Content::None)
                },
            );
            let e = made.err().unwrap().to_string();
            assert!(
                e.contains("not a canonical tar") && e.contains("./a/passwd") && e.contains("./a`"),
                "{kind:?}: {e}"
            );
        }
    }

    /// A whiteout is where its own name sorts, not where the file it hides
    /// was, and has the mode, owner and time every whiteout has.
    #[test]
    fn a_whiteout_is_in_the_order_of_its_own_name() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        for f in [".a", "b", "c", "z"] {
            std::fs::write(root.join(f), b"x").unwrap();
        }
        std::fs::write(root.join("gone"), b"").unwrap();
        let path = std::ffi::CString::new(root.join("gone").to_str().unwrap()).unwrap();
        let name = std::ffi::CString::new("user.overlay.whiteout").unwrap();
        if rustix::fs::lsetxattr(&path, &name, b"y", rustix::fs::XattrFlags::empty()).is_err() {
            eprintln!("user xattrs are not supported here: skipped");
            return;
        }
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            &root,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let sink: Arc<Session> = session(tmp.path(), "walk");
        let (made, size) = from_dir(
            rustix::fd::AsFd::as_fd(&fd),
            &dirtar::Options::default(),
            &sink,
            Algorithm::Sha256,
            u64::MAX,
            &Known::default(),
            Box::new(|_| Ok(())),
        )
        .unwrap();
        let names: Vec<_> = made.toc.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["./.a", "./.wh.gone", "./b", "./c", "./z"]);
        let wh = &made.toc.entries[1];
        assert_eq!((wh.mode, wh.uid, wh.gid, wh.size), (0o644, 0, 0, 0));
        assert_eq!(wh.mtime(), (0, 0));
        assert_eq!(size, canonical::stream_size(&made.toc.entries).unwrap());
    }

    /// A tree deeper than a layer holds is refused as the walk reaches it:
    /// the reader of the layer and the EROFS image made from its table
    /// recurse for each level.
    #[test]
    fn a_tree_deeper_than_a_layer_holds_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let deep = vec!["d"; crate::pull::tar::MAX_PATH_DEPTH + 2].join("/");
        std::fs::create_dir_all(root.join(deep)).unwrap();
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            &root,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let sink: Arc<Session> = session(tmp.path(), "walk");
        let e = from_dir(
            rustix::fd::AsFd::as_fd(&fd),
            &dirtar::Options::default(),
            &sink,
            Algorithm::Sha256,
            u64::MAX,
            &Known::default(),
            Box::new(|_| Ok(())),
        )
        .map(|_| ())
        .unwrap_err();
        assert!(e.to_string().contains("too deep"), "{e}");
    }

    /// The root of the directory is the first entry when the walk is asked
    /// for it: always, or when it is not the root of the layers below (a
    /// plain one, 0755, root, no attributes, when nothing says).
    #[test]
    fn the_root_of_the_directory_is_the_first_entry_when_asked() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        // ('!' sorts before the `.` of the root's name)
        std::fs::write(root.join("!x"), b"x").unwrap();
        std::fs::write(root.join("a"), b"a").unwrap();
        let own = |host| {
            vec![dirtar::IdRange {
                container: 0,
                host,
                size: 1,
            }]
        };
        let root_of_mode = |mode| {
            std::sync::Arc::new(dirtar::below_entry(&velarx_storage::TocEntry {
                mode,
                ..velarx_storage::TocEntry::new("./", velarx_storage::TocEntryType::Dir)
            }))
        };
        let names = |mode: u32, root_entry: dirtar::Root, below: Option<u32>, onto: Option<u32>| {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
            let fd = rustix::fs::openat(
                rustix::fs::CWD,
                &root,
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
            let opts = dirtar::Options {
                uid_map: own(rustix::process::getuid().as_raw()),
                gid_map: own(rustix::process::getgid().as_raw()),
                root: root_entry,
                below: below.map(root_of_mode),
                onto: onto.map(root_of_mode),
                ..Default::default()
            };
            let sink: Arc<Session> = session(tmp.path(), "walk");
            let (made, size) = from_dir(
                rustix::fd::AsFd::as_fd(&fd),
                &opts,
                &sink,
                Algorithm::Sha256,
                u64::MAX,
                &Known::default(),
                Box::new(|_| Ok(())),
            )
            .unwrap();
            assert_eq!(size, canonical::stream_size(&made.toc.entries).unwrap());
            let e = &made.toc.entries[0];
            if e.name == "./" && below.is_none() {
                assert_eq!((e.mode, e.uid, e.gid), (mode, 0, 0));
            }
            let names: Vec<String> = made.toc.entries.iter().map(|e| e.name.clone()).collect();
            names
        };
        assert_eq!(
            names(0o755, dirtar::Root::Always, None, None),
            ["./", "./!x", "./a"]
        );
        assert_eq!(
            names(0o700, dirtar::Root::Changed, None, None),
            ["./", "./!x", "./a"]
        );
        assert_eq!(
            names(0o755, dirtar::Root::Changed, None, None),
            ["./!x", "./a"]
        );
        assert_eq!(
            names(0o700, dirtar::Root::Never, None, None),
            ["./!x", "./a"]
        );
        // the root of the file system the directory is a copy into is the
        // entry, whatever the directory has
        assert_eq!(
            names(0o755, dirtar::Root::Changed, Some(0o1750), None),
            ["./", "./!x", "./a"]
        );
        assert_eq!(
            names(0o700, dirtar::Root::Changed, Some(0o755), None),
            ["./!x", "./a"]
        );
        // compared with the root of the layers below: the entry is there to
        // make a root plain again, and not to repeat theirs
        assert_eq!(
            names(0o755, dirtar::Root::Changed, None, Some(0o700)),
            ["./", "./!x", "./a"]
        );
        assert_eq!(
            names(0o700, dirtar::Root::Changed, None, Some(0o700)),
            ["./!x", "./a"]
        );
    }

    /// A file the store has, known by its fs-verity digest, goes into the
    /// stream and is hashed once, for the digest of its content that the
    /// layer says (a table that says another is not believed): it is not
    /// staged, and the layer is the one of a file that is measured.
    #[test]
    fn a_file_of_the_store_is_hashed_once_and_not_staged() {
        let tmp = tempfile::tempdir().unwrap();
        let alg = Algorithm::Sha256;
        let data = vec![9u8; 600_000];
        let store = Arc::new(FileStore::new(tmp.path().join("files")).unwrap());
        let key = store.put(alg, &data).unwrap();
        let session = Session::create(&tmp.path().join("staging"), store.clone()).unwrap();
        std::fs::write(tmp.path().join("data"), &data).unwrap();
        let walk = |known: Option<&str>| {
            from_walk(&session, alg, u64::MAX, Box::new(|_| Ok(())), |out| {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_uid(0);
                h.set_gid(0);
                h.set_mtime(0);
                h.set_entry_type(tar::EntryType::Regular);
                out.entry(
                    &mut h,
                    "f",
                    Content::Opened {
                        file: std::fs::File::open(tmp.path().join("data")).unwrap(),
                        size: data.len() as u64,
                        shown: "f",
                        seen: None,
                        known,
                    },
                )
            })
            .unwrap()
            .0
        };
        // (a file that is measured is written to a temporary file of the
        // staging first: the names that appear show which way it went)
        let dir = session.dir().to_path_buf();
        let shards: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        let shards: Vec<&std::path::Path> = shards.iter().map(|p| p.as_path()).collect();
        let watch = crate::pull::testnames::Names::watching(&shards);
        let measured = walk(None);
        let (written, _) = watch.finish();
        assert!(!written.is_empty(), "a measured file is written");
        let watch = crate::pull::testnames::Names::watching(&shards);
        let known = walk(Some(&key));
        let (written, _) = watch.finish();
        assert!(written.is_empty(), "written: {written:?}");
        assert_eq!(known.diff_id, measured.diff_id);
        assert_eq!(known.files[0].digest, measured.files[0].digest);
        assert_eq!(known.files[0].digest, key);
        assert_eq!(known.report.reused_files, 1);
        // the digest of the content is of what went by, whatever a table said
        let content = Digest::of(alg, &data).to_string();
        assert_eq!(known.toc.entries[0].digest.as_deref(), Some(&*content));
        assert_eq!(known.toc.entries[0].digest, measured.toc.entries[0].digest);
        assert_eq!(
            known.toc.entries[0].fsverity,
            measured.toc.entries[0].fsverity
        );
    }
}
