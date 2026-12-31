// SPDX-License-Identifier: Apache-2.0
//! The changes in an overlay upper directory: as the tar stream of a layer,
//! or as the list of what was added, changed and deleted.
//!
//! Overlay whiteouts (0:0 character devices and `overlay.whiteout` xattrs)
//! become `.wh.` entries and opaque directories get a `.wh..wh..opq` entry.
//! Hard links are detected, overlay and SELinux xattrs are dropped.  The
//! directory may still be written by a container: nothing is followed, a
//! regular file is opened with `O_PATH`, checked and opened again, and a
//! file that changes while it is read is an error.  Entries are sorted, so
//! the same tree gives the same stream.
//!
//! This is the reading of the upper directory of an overlay: it is behind
//! `ContainerRoots::diff` and `changes` of the `composefs` driver; the engine
//! calls it on a container's layer itself only for a squash (`record`, and
//! `overlay_marks` in the build's merge, on the directory that
//! `WritableDiff::directory` gives).  What does not depend on the
//! overlay (the options, hard links, the ids of the user namespace, the tar
//! writing, the walk of a plain directory as a build step's) is shared, and
//! is to be split from the overlay's marks (`overlay_marks`, `Lower`) when a
//! driver with another kind of layer needs it.  The image below is a
//! [`BelowTree`] (velarx-content gives the `ImageTree` of a driver as one),
//! so that nothing of the store is linked here.

use rustix::fd::{BorrowedFd, OwnedFd};
use rustix::fs::{fstat, lgetxattr, llistxattr, openat, readlinkat, FileType, Mode, OFlags, Stat};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::io;
use velarx_base::filename;

use crate::holes::{changed, copy_file, pad, HoleWrite};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::Arc;
use velarx_base::walk::{Visit, Walk};
use velarx_files::ObjectOpener;
use velarx_tar_core::MAX_ENTRIES;
use velarx_tarsplit_header::emit::path_order;

/// The longest path of an entry.
const MAX_PATH: usize = 4096;
const MAX_XATTR_LIST: usize = 64 * 1024;
const MAX_XATTR_VALUE: usize = 64 * 1024;

/// The files an engine puts in the root file system of a container: they
/// are not changes of the container.
pub const ENGINE_FILES: &[&str] = &[
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
    "/etc/mtab",
    "/run/.containerenv",
];

/// What an entry of the image below is (the kinds of the entries of a
/// table of contents).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BelowKind {
    Dir,
    Reg,
    Chunk,
    Hardlink,
    Symlink,
    Char,
    Block,
    Fifo,
}

/// An entry of the image below, as a layer has it.
#[derive(Debug, Clone)]
pub struct BelowEntry {
    pub kind: BelowKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Seconds since the epoch.
    pub mtime: i64,
    /// The extended attributes that go in a layer (not the overlay's or
    /// SELinux's), sorted.
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    pub size: u64,
    /// The target of a link.
    pub link_name: Option<String>,
    pub dev_major: u32,
    pub dev_minor: u32,
    /// The key of its content among the objects (its fs-verity digest).
    pub key: Option<String>,
}

/// A node of the image below: its entry, and its links (the names of a file
/// with several have the same `key`).
#[derive(Debug, Clone)]
pub struct BelowNode {
    pub entry: BelowEntry,
    pub nlink: u32,
    pub key: (usize, u64),
}

/// The image below an upper directory, read by node numbers: the root is
/// the node of the empty path.
pub trait BelowTree: Send + Sync {
    /// The node at `path`, without following symbolic links.
    fn resolve(&self, path: &str) -> Option<usize>;
    /// What the node is.
    fn node(&self, id: usize) -> Option<BelowNode>;
    /// The names of a directory, sorted, with their nodes; an error when the
    /// image does not have its entries whole.
    fn children(&self, dir: usize) -> io::Result<Vec<(String, usize)>>;
}

/// A range of ids: `container` is where `host` starts in the user namespace
/// of the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdRange {
    pub container: u32,
    pub host: u32,
    pub size: u32,
}

/// The image below the upper directory of a container whose overlay has
/// `metacopy=on`: a file the container changed the metadata of is in the
/// upper directory without its data, and one it renamed with the name of
/// the file below (`redirect`), as a directory it renamed is without what
/// it holds.  The images of the layers say what the files below are, the
/// objects ([`ObjectOpener`]: the driver that holds the layers, never a
/// path of the engine's own store) have their data.
pub struct Lower {
    pub tree: Arc<dyn BelowTree>,
    pub objects: Arc<dyn ObjectOpener>,
}

impl std::fmt::Debug for Lower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lower")
    }
}

impl Lower {
    fn node(&self, path: &str) -> Option<(usize, BelowNode)> {
        let i = self.tree.resolve(path)?;
        Some((i, self.tree.node(i)?))
    }

    /// The object that has the content of the entry.
    fn content<'a>(&self, e: &BelowEntry, shown: &'a str) -> io::Result<Content<'a>> {
        let key = e
            .key
            .clone()
            .ok_or_else(|| io::Error::other(format!("`{shown}` has no fs-verity digest")))?;
        Ok(Content::Store {
            object: Object {
                objects: self.objects.clone(),
                key,
                size: e.size,
            },
            shown,
        })
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// The path below that a `redirect` attribute says, for an entry of the
/// directory `dir` below (absolute from the root of the layers, else a name
/// of the directory).
fn redirect_to(dir: &str, redirect: &[u8]) -> Option<String> {
    let r = filename::parse(redirect)?;
    let r = r.as_str();
    Some(match r.strip_prefix('/') {
        Some(abs) => abs.to_string(),
        None => join(dir, r),
    })
}

#[derive(Debug, Default, Clone)]
pub struct Options {
    /// The image below, when the upper directory has metadata only files
    /// and redirects.
    pub lower: Option<Arc<Lower>>,
    /// Paths (`/etc/hosts`, the mount points of a RUN) that are not
    /// changes: whatever is there (a file, a whiteout) is left out, and so
    /// are a directory and its parent directories when nothing else is in
    /// them.
    pub exclude: Vec<String>,
    /// The mappings of the container's user namespace, to give the files the
    /// ids the container sees.  Empty: the ids are used as they are.
    pub uid_map: Vec<IdRange>,
    pub gid_map: Vec<IdRange>,
    /// The times of the files of the layer.
    pub mtime: Mtime,
    /// When the layer has an entry for the directory itself (`./`).
    pub root: Root,
    /// The root of the file system the changes are made on: the directory
    /// is not one (the files of a `COPY`), and what it has for `./` is this
    /// entry, the one the layers below leave visible.
    pub below: Option<Arc<BelowEntry>>,
    /// The root of the layers the layer goes on, which `Root::Changed`
    /// compares with (none: a plain root).
    pub onto: Option<Arc<BelowEntry>>,
}

/// When the layer of the changes in a directory has an entry for its root:
/// a layer without one leaves the root of the layers below (a plain one,
/// 0755, root, no time, no attributes, when none has an entry).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Root {
    /// Never: the directory is not a root file system (the files of a
    /// `COPY`, the diff of a container).
    #[default]
    Never,
    /// When its mode, owner or attributes are not those of the root below
    /// (`Options::onto`).
    Changed,
    /// Always, with its mode, owner, time and attributes (a commit).
    Always,
}

/// The time a file of a layer gets.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Mtime {
    /// Its own
    #[default]
    Keep,
    /// This one, seconds since the epoch (`build --timestamp`)
    Fixed(i64),
    /// Its own, at most this one (`build --rewrite-timestamp`)
    Clamp(i64),
}

impl Mtime {
    /// The time of a file whose own is `t`.
    pub fn of(self, t: i64) -> u64 {
        match self {
            Self::Keep => t,
            Self::Fixed(f) => f,
            Self::Clamp(c) => t.min(c),
        }
        .max(0) as u64
    }
}

impl Options {
    /// The owner the container sees for the owner `uid:gid` of a file.
    pub fn to_container(&self, uid: u32, gid: u32) -> io::Result<(u32, u32)> {
        Ok((
            map_id(uid, &self.uid_map, "uid")?,
            map_id(gid, &self.gid_map, "gid")?,
        ))
    }

    pub fn excluded(&self, path: &str) -> bool {
        self.exclude
            .iter()
            .any(|x| x.trim_start_matches('/') == path)
    }

    /// Whether `dir` (`etc/`) is excluded or a parent of an excluded path:
    /// it is a change only with something else in it.
    pub fn holds_excluded(&self, dir: &str) -> bool {
        self.exclude.iter().any(|x| {
            let x = x.trim_start_matches('/');
            x.starts_with(dir) || dir.strip_suffix('/') == Some(x)
        })
    }
}

fn map_id(id: u32, ranges: &[IdRange], what: &str) -> io::Result<u32> {
    if ranges.is_empty() {
        return Ok(id);
    }
    ranges
        .iter()
        .find(|r| id >= r.host && (id - r.host) < r.size)
        .map(|r| r.container + (id - r.host))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the {what} {id} is not mapped in the user namespace of the container"),
            )
        })
}

/// What the xattrs of a node say.
#[derive(Default)]
struct Attrs {
    /// The ones that go in the layer, sorted.
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    opaque: bool,
    whiteout: bool,
    /// The overlay says the data is below, at this path if it says (`redirect`).
    metacopy: bool,
    redirect: Option<Vec<u8>>,
}

/// The path of `name` in `dir` for the `l*xattr` calls: the last component
/// is not followed.
fn proc_path(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<CString> {
    velarx_sys::fd::proc_child(&dir, name)
}

fn get_xattr(path: &CString, name: &[u8], shown: &str) -> io::Result<Option<Vec<u8>>> {
    let name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "an xattr name has a NUL"))?;
    let mut value = vec![0u8; 256];
    loop {
        match lgetxattr(path, &name, &mut value) {
            Ok(len) => {
                value.truncate(len);
                return Ok(Some(value));
            }
            Err(rustix::io::Errno::RANGE) if value.len() < MAX_XATTR_VALUE => {
                value.resize((value.len() * 8).min(MAX_XATTR_VALUE), 0)
            }
            Err(rustix::io::Errno::RANGE) => {
                return Err(io::Error::other(format!(
                    "an xattr of `{shown}` is too big"
                )))
            }
            // Removed meanwhile.
            Err(rustix::io::Errno::NODATA) => return Ok(None),
            Err(e) => return Err(io::Error::from(e)),
        }
    }
}

/// The xattrs of `name` in `dir`.
fn read_xattrs(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    shown: &str,
    lower: bool,
    plain: bool,
) -> io::Result<Attrs> {
    let mut out = Attrs::default();
    let path = proc_path(dir, name)?;
    let mut list = vec![0u8; 1024];
    let len = loop {
        match llistxattr(&path, &mut list) {
            Ok(n) => break n,
            Err(rustix::io::Errno::RANGE) if list.len() < MAX_XATTR_LIST => {
                list.resize((list.len() * 8).min(MAX_XATTR_LIST), 0)
            }
            Err(rustix::io::Errno::RANGE) => {
                return Err(io::Error::other(format!("too many xattrs for `{shown}`")))
            }
            Err(rustix::io::Errno::NOTSUP) => return Ok(out),
            Err(e) => return Err(io::Error::from(e)),
        }
    };
    let mut names: Vec<&[u8]> = list[..len]
        .split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .collect();
    names.sort_unstable();
    for n in names {
        let overlay = n
            .strip_prefix(b"trusted.overlay.")
            .or_else(|| n.strip_prefix(b"user.overlay."));
        match overlay {
            // (a plain directory has no marks of an overlay: what a
            // container set with those names is not read as one)
            Some(_) if plain => {}
            Some(b"metacopy") if lower => out.metacopy = true,
            Some(b"redirect") if lower => out.redirect = get_xattr(&path, n, shown)?,
            Some(b"redirect") | Some(b"metacopy") => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "`{shown}` has the overlay xattr `{}`: not supported",
                        String::from_utf8_lossy(n)
                    ),
                ))
            }
            Some(b"whiteout") => out.whiteout = true,
            Some(b"opaque") => {
                out.opaque = get_xattr(&path, n, shown)?.as_deref() == Some(b"y".as_slice())
            }
            Some(_) => {}
            None if n == b"security.selinux" => {}
            None => {
                if let Some(v) = get_xattr(&path, n, shown)? {
                    out.xattrs.push((n.to_vec(), v));
                }
            }
        }
    }
    Ok(out)
}

/// Whether `name` of `dir` (whose stat is `st`) is an overlay whiteout,
/// and whether it is an opaque directory.
pub fn overlay_marks(dir: BorrowedFd<'_>, name: &OsStr, st: &Stat) -> io::Result<(bool, bool)> {
    if is_whiteout_device(st) {
        return Ok((true, false));
    }
    let a = read_xattrs(dir, name, &name.to_string_lossy(), false, false)?;
    let regular = FileType::from_raw_mode(st.st_mode) == FileType::RegularFile;
    Ok((a.whiteout && regular && st.st_size == 0, a.opaque))
}

fn is_whiteout_device(st: &Stat) -> bool {
    FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice && st.st_rdev == 0
}

/// A directory header that is written only if something goes below it.
struct Pending {
    header: tar::Header,
    path: String,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The content of an entry of the archive: where it is read from, when the
/// entry is written (or later, when it is only recorded).
pub enum Content<'a> {
    None,
    /// A regular file of the walked directory, as it was seen.
    Upper {
        dir: BorrowedFd<'a>,
        name: &'a OsStr,
        shown: &'a str,
        seen: &'a Stat,
    },
    /// An object of the image below.
    Store {
        object: Object,
        shown: &'a str,
    },
    /// A file the caller opened (the object of a tree a squash walks, a
    /// file of the changes it recorded); `seen`, when the file must be
    /// the one that was seen and not have changed while it was read.
    /// `known`: its fs-verity digest, when its table gives one: if the store
    /// has the object it is not staged, only read for the stream.
    Opened {
        file: std::fs::File,
        size: u64,
        shown: &'a str,
        seen: Option<&'a Stat>,
        known: Option<&'a str>,
    },
}

/// An object of the image below, opened when its content is written.
#[derive(Clone)]
pub struct Object {
    objects: Arc<dyn ObjectOpener>,
    key: String,
    size: u64,
}

impl Object {
    /// The object `key` of `size` bytes, read through `objects`.
    pub fn new(objects: Arc<dyn ObjectOpener>, key: String, size: u64) -> Self {
        Self { objects, key, size }
    }

    /// The object as a regular file of exactly its size (`NotFound` when
    /// the driver does not have it).
    fn open(&self) -> io::Result<std::fs::File> {
        self.objects.object_file(&self.key, self.size)
    }
}

/// Where the entries of the walk go.
pub trait Out {
    /// Extended header records for the next entry.
    fn pax(&mut self, records: &[(String, &[u8])]) -> io::Result<()>;
    /// The entry with the header `h` (its size is the size of the content).
    fn entry(&mut self, h: &mut tar::Header, path: &str, content: Content<'_>) -> io::Result<()>;
    fn link(&mut self, h: &mut tar::Header, path: &str, target: &OsStr) -> io::Result<()>;
}

/// Open the file of a regular entry for reading.
pub fn open_content(content: &Content<'_>) -> io::Result<Option<(std::fs::File, u64)>> {
    Ok(match content {
        Content::None => None,
        Content::Upper {
            dir,
            name,
            shown,
            seen,
        } => Some((
            std::fs::File::from(open_checked(*dir, name, seen, shown)?),
            seen.st_size.max(0) as u64,
        )),
        Content::Store { object, .. } => Some((object.open()?, object.size)),
        Content::Opened { file, size, .. } => Some((file.try_clone()?, *size)),
    })
}

/// Whether a file written while it was read: it has another size or time.
pub fn check_after(file: &std::fs::File, seen: &Stat, shown: &str) -> io::Result<()> {
    let after = fstat(file)?;
    if after.st_size != seen.st_size
        || (after.st_mtime, after.st_mtime_nsec) != (seen.st_mtime, seen.st_mtime_nsec)
    {
        return Err(changed(shown));
    }
    Ok(())
}

/// The tar stream: the content of a file is copied as it is read, its holes
/// as holes.
pub struct TarOut<W: HoleWrite> {
    builder: tar::Builder<W>,
}

impl<W: HoleWrite> TarOut<W> {
    pub fn new(out: W) -> Self {
        Self {
            builder: tar::Builder::new(out),
        }
    }

    /// The end of the archive, and the writer.
    pub fn finish(self) -> io::Result<W> {
        self.builder.into_inner()
    }
}

impl<W: HoleWrite> Out for TarOut<W> {
    fn pax(&mut self, records: &[(String, &[u8])]) -> io::Result<()> {
        self.builder
            .append_pax_extensions(records.iter().map(|(k, v)| (k.as_str(), *v)))
    }

    fn entry(&mut self, h: &mut tar::Header, path: &str, content: Content<'_>) -> io::Result<()> {
        let opened = open_content(&content)?;
        // (the header, and the content that follows it)
        self.builder
            .append_data(h, filename::to_os(path), io::empty())?;
        let Some((file, size)) = opened else {
            return Ok(());
        };
        let shown = match &content {
            Content::Upper { shown, .. }
            | Content::Store { shown, .. }
            | Content::Opened { shown, .. } => *shown,
            Content::None => path,
        };
        let out: &mut dyn HoleWrite = self.builder.get_mut();
        copy_file(&file, size, out, shown)?;
        pad(out, size)?;
        match content {
            Content::Upper { seen, shown, .. }
            | Content::Opened {
                seen: Some(seen),
                shown,
                ..
            } => check_after(&file, seen, shown),
            _ => Ok(()),
        }
    }

    fn link(&mut self, h: &mut tar::Header, path: &str, target: &OsStr) -> io::Result<()> {
        self.builder
            .append_link(h, filename::to_os(path), PathBuf::from(target))
    }
}

/// Where the content of a recorded entry is.
#[derive(Clone)]
pub enum Data {
    None,
    /// The regular file `path` of the walked directory, as it was seen.
    Upper {
        path: String,
        seen: Stat,
    },
    Store(Object),
}

impl Data {
    /// The size of the content.
    pub fn size(&self) -> u64 {
        match self {
            Self::None => 0,
            Self::Upper { seen, .. } => seen.st_size.max(0) as u64,
            Self::Store(object) => object.size,
        }
    }
}

/// An entry the walk recorded: what [`replay`] needs to give it to an
/// [`Out`] later, decoded (the header, its extended records, the target of
/// a link), and where its content is.
pub struct Recorded {
    pub path: String,
    pub kind: tar::EntryType,
    header: tar::Header,
    pax: Vec<(String, Vec<u8>)>,
    /// The target of a link.
    pub link: Option<PathBuf>,
    pub data: Data,
}

impl Recorded {
    /// The bytes the entry takes in the tar stream it stands for, header
    /// and extended header blocks, content and padding.
    pub fn stream_len(&self) -> u64 {
        let pax: usize = self.pax.iter().map(|(k, v)| k.len() + v.len() + 24).sum();
        let pax = if pax == 0 {
            0
        } else {
            512 + (pax as u64).div_ceil(512) * 512
        };
        pax + 512 + self.data.size().div_ceil(512) * 512
    }
}

/// The walk without the content: the entries are kept decoded, and what is
/// needed to read the content later is kept in memory.
struct Recorder {
    pax: Vec<(String, Vec<u8>)>,
    entries: Vec<Recorded>,
}

impl Recorder {
    fn record(
        &mut self,
        h: &tar::Header,
        path: &str,
        link: Option<PathBuf>,
        data: Data,
    ) -> io::Result<()> {
        // (an upper directory is not bounded: what is kept is)
        if self.entries.len() >= MAX_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the layer has too many entries (more than {})", MAX_ENTRIES),
            ));
        }
        self.entries.push(Recorded {
            path: path.to_string(),
            kind: h.entry_type(),
            header: h.clone(),
            pax: std::mem::take(&mut self.pax),
            link,
            data,
        });
        Ok(())
    }
}

impl Out for Recorder {
    fn pax(&mut self, records: &[(String, &[u8])]) -> io::Result<()> {
        self.pax
            .extend(records.iter().map(|(k, v)| (k.clone(), v.to_vec())));
        Ok(())
    }

    fn entry(&mut self, h: &mut tar::Header, path: &str, content: Content<'_>) -> io::Result<()> {
        let data = match content {
            Content::None => Data::None,
            Content::Upper { shown, seen, .. } => Data::Upper {
                path: shown.to_string(),
                seen: *seen,
            },
            Content::Store { object, .. } => Data::Store(object),
            Content::Opened { .. } => {
                return Err(io::Error::other("an opened file is not recorded"))
            }
        };
        self.record(h, path, None, data)
    }

    fn link(&mut self, h: &mut tar::Header, path: &str, target: &OsStr) -> io::Result<()> {
        self.record(h, path, Some(PathBuf::from(target)), Data::None)
    }
}

struct Walker<'o> {
    out: &'o mut dyn Out,
    opts: Options,
    /// (dev, ino) of the files with more links than one, and their first path.
    links: HashMap<(u64, u64), String>,
    /// The same for the files of the image below that go in the layer.
    lower_links: HashMap<(usize, u64), String>,
    pending: Vec<Pending>,
}

impl Walker<'_> {
    /// The header and the attributes of the root `e` of a table of contents.
    fn root_of(&self, e: &BelowEntry) -> (tar::Header, Attrs) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_mode(e.mode & 0o7777);
        h.set_uid(e.uid.into());
        h.set_gid(e.gid.into());
        h.set_mtime(self.opts.mtime.of(e.mtime));
        h.set_size(0);
        let xattrs = e.xattrs.clone();
        (
            h,
            Attrs {
                xattrs,
                ..Attrs::default()
            },
        )
    }

    fn header(&self, st: &Stat, kind: tar::EntryType) -> io::Result<tar::Header> {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(st.st_mode & 0o7777);
        h.set_uid(u64::from(map_id(st.st_uid, &self.opts.uid_map, "uid")?));
        h.set_gid(u64::from(map_id(st.st_gid, &self.opts.gid_map, "gid")?));
        h.set_mtime(self.opts.mtime.of(st.st_mtime));
        h.set_size(0);
        Ok(h)
    }

    /// Give a capability read from the directory the root id that the
    /// container sees, as the files get its ids.
    fn map_capability(&self, attrs: &mut Attrs) -> io::Result<()> {
        for (name, value) in &mut attrs.xattrs {
            if name == b"security.capability" {
                *value = velarx_wire::cp::container_capability(std::mem::take(value), |id| {
                    map_id(id, &self.opts.uid_map, "root id of a capability")
                })?;
            }
        }
        Ok(())
    }

    fn pax(&mut self, xattrs: &[(Vec<u8>, Vec<u8>)]) -> io::Result<()> {
        let records: Vec<(String, &[u8])> = xattrs
            .iter()
            .filter_map(|(k, v)| Some((velarx_wire::cp::xattr_key(k)?, v.as_slice())))
            .collect();
        if records.is_empty() {
            return Ok(());
        }
        self.out.pax(&records)
    }

    /// Write the directories that were waiting for an entry.
    fn flush_pending(&mut self) -> io::Result<()> {
        for mut p in std::mem::take(&mut self.pending) {
            self.pax(&p.xattrs)?;
            self.out.entry(&mut p.header, &p.path, Content::None)?;
        }
        Ok(())
    }

    fn append(
        &mut self,
        h: &mut tar::Header,
        path: &str,
        xattrs: &[(Vec<u8>, Vec<u8>)],
        content: Content<'_>,
    ) -> io::Result<()> {
        self.flush_pending()?;
        self.pax(xattrs)?;
        self.out.entry(h, path, content)
    }

    fn append_link(
        &mut self,
        h: &mut tar::Header,
        path: &str,
        xattrs: &[(Vec<u8>, Vec<u8>)],
        target: &OsStr,
    ) -> io::Result<()> {
        self.flush_pending()?;
        self.pax(xattrs)?;
        self.out.link(h, path, target)
    }

    /// A whiteout is a regular file that has the same mode, owner and time
    /// whatever device or mark it stands for.
    fn whiteout(&mut self, prefix: &str, name: &str) -> io::Result<()> {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h.set_size(0);
        self.append(&mut h, &format!("{prefix}.wh.{name}"), &[], Content::None)
    }

    /// The entry `name` of the directory `dir`, whose path in the layer is
    /// `at.prefix`; a directory gives what its walk needs.
    fn upper_entry(
        &mut self,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        st: &Stat,
        at: &UpperDir,
    ) -> io::Result<Option<UpperDir>> {
        let (prefix, below, renamed) = (at.prefix.as_str(), at.below.as_deref(), at.renamed);
        let name_str = filename::from_os(name);
        let shown = format!("{prefix}{name_str}");
        let st = *st;
        let kind = FileType::from_raw_mode(st.st_mode);
        if kind != FileType::Directory && self.opts.excluded(&shown) {
            // (but the removal of a file of the image there is a change: an
            // engine file the container deleted is gone from the image too)
            let in_image = match (&self.opts.lower, below) {
                (Some(l), Some(d)) => l.node(&join(d, &name_str)).is_some(),
                _ => false,
            };
            if renamed || !in_image || !overlay_marks(dir, name, &st)?.0 {
                return Ok(None);
            }
        }
        if is_whiteout_device(&st) {
            if !renamed {
                self.whiteout(prefix, &name_str)?;
            }
            return Ok(None);
        }
        if kind == FileType::Socket {
            return Ok(None);
        }
        let mut attrs = read_xattrs(dir, name, &shown, self.opts.lower.is_some(), false)?;
        self.map_capability(&mut attrs)?;
        if attrs.whiteout && kind == FileType::RegularFile && st.st_size == 0 {
            if !renamed {
                self.whiteout(prefix, &name_str)?;
            }
            return Ok(None);
        }
        // where the entry is below: its name in the directory, or where the
        // overlay says it came from
        let origin: Option<String> = match (&attrs.redirect, below) {
            (Some(r), d) => redirect_to(d.unwrap_or(""), r),
            (None, Some(d)) => Some(join(d, &name_str)),
            (None, None) => None,
        };
        if filename::to_bytes(&shown).len() + usize::from(kind == FileType::Directory) > MAX_PATH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "path too long: `{}...`",
                    &shown[..shown.floor_char_boundary(64)]
                ),
            ));
        }
        match kind {
            FileType::RegularFile => {
                self.regular(dir, name, &shown, &st, &attrs, origin.as_deref())?;
            }
            FileType::Directory => {
                let mut h = self.header(&st, tar::EntryType::Directory)?;
                let child = format!("{shown}/");
                let mark = self.pending.len();
                // (an opaque directory the image does not have hides nothing:
                // a mount point the runtime made is one)
                let new_dir = match (&self.opts.lower, &origin) {
                    (Some(l), Some(o)) => l.node(o).is_none(),
                    (Some(_), None) => true,
                    (None, _) => false,
                };
                let deferred = self.opts.holds_excluded(&child) && (!attrs.opaque || new_dir);
                // the directory below it is merged with it, unless it hides it
                let child_below = match (&self.opts.lower, &origin) {
                    (Some(l), Some(o)) if !attrs.opaque => l
                        .node(o)
                        .filter(|(_, n)| n.entry.kind == BelowKind::Dir)
                        .map(|_| o.clone()),
                    _ => None,
                };
                if deferred {
                    self.pending.push(Pending {
                        header: h,
                        path: child.clone(),
                        xattrs: attrs.xattrs,
                    });
                } else {
                    self.append(&mut h, &child, &attrs.xattrs, Content::None)?;
                    if attrs.opaque {
                        self.whiteout(&child, ".wh..opq")?;
                    }
                }
                // a directory the container renamed (the overlay does not copy
                // what is below it) has all of it in the layer: what the
                // image has below it and the upper does not is written when
                // the walk leaves it
                let redirected = attrs.redirect.is_some();
                return Ok(Some(UpperDir {
                    prefix: child,
                    lower_dir: child_below.clone().filter(|_| redirected),
                    below: child_below,
                    renamed: renamed || redirected,
                    upper_names: HashSet::new(),
                    deferred: deferred.then_some(mark),
                }));
            }
            FileType::Symlink => {
                let target = readlinkat(dir, name, Vec::new())?;
                let target = OsString::from_vec(target.into_bytes());
                let mut h = self.header(&st, tar::EntryType::Symlink)?;
                self.append_link(&mut h, &shown, &attrs.xattrs, &target)?;
            }
            FileType::CharacterDevice | FileType::BlockDevice => {
                let t = if kind == FileType::CharacterDevice {
                    tar::EntryType::Char
                } else {
                    tar::EntryType::Block
                };
                let mut h = self.header(&st, t)?;
                h.set_device_major(rustix::fs::major(st.st_rdev))?;
                h.set_device_minor(rustix::fs::minor(st.st_rdev))?;
                self.append(&mut h, &shown, &attrs.xattrs, Content::None)?;
            }
            FileType::Fifo => {
                let mut h = self.header(&st, tar::EntryType::Fifo)?;
                self.append(&mut h, &shown, &attrs.xattrs, Content::None)?;
            }
            _ => {}
        }
        Ok(None)
    }

    fn regular(
        &mut self,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        shown: &str,
        st: &Stat,
        attrs: &Attrs,
        origin: Option<&str>,
    ) -> io::Result<()> {
        if attrs.metacopy {
            return self.metacopy(shown, st, attrs, origin);
        }
        if st.st_nlink > 1 {
            let key = (st.st_dev, st.st_ino);
            if let Some(first) = self.links.get(&key).cloned() {
                let mut h = self.header(st, tar::EntryType::Link)?;
                return self.append_link(&mut h, shown, &attrs.xattrs, &filename::to_os(&first));
            }
            self.links.insert(key, shown.to_string());
        }
        let mut h = self.header(st, tar::EntryType::Regular)?;
        let size = st.st_size.max(0) as u64;
        h.set_size(size);
        if size == 0 {
            return self.append(&mut h, shown, &attrs.xattrs, Content::None);
        }
        let content = Content::Upper {
            dir,
            name,
            shown,
            seen: st,
        };
        self.append(&mut h, shown, &attrs.xattrs, content)
    }
}

impl Walker<'_> {
    /// A file the container changed the metadata of: its metadata are the
    /// upper file's, its data are the file below's.
    fn metacopy(
        &mut self,
        shown: &str,
        st: &Stat,
        attrs: &Attrs,
        origin: Option<&str>,
    ) -> io::Result<()> {
        let lower = self.opts.lower.clone().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, format!("`{shown}` has no data"))
        })?;
        let entry = origin
            .and_then(|o| lower.node(o))
            .map(|(_, n)| n.entry.clone())
            .filter(|e| e.kind == BelowKind::Reg)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "`{shown}` has its data in `{}`, which the image does not have",
                        origin.unwrap_or("?")
                    ),
                )
            })?;
        let mut h = self.header(st, tar::EntryType::Regular)?;
        h.set_size(entry.size);
        if entry.size == 0 {
            return self.append(&mut h, shown, &attrs.xattrs, Content::None);
        }
        let content = lower.content(&entry, shown)?;
        self.append(&mut h, shown, &attrs.xattrs, content)
    }

    /// What the image has in the directory `below`, but the names of
    /// `skip`, as entries of the layer in `prefix` (`etc/`).
    fn lower_dir(&mut self, below: &str, prefix: &str, skip: &HashSet<String>) -> io::Result<()> {
        let Some(lower) = self.opts.lower.clone() else {
            return Ok(());
        };
        let Some((dir, _)) = lower.node(below) else {
            return Ok(());
        };
        for (name, child) in lower.tree.children(dir)? {
            if skip.contains(&name) {
                continue;
            }
            self.lower_entry(&lower, child, &format!("{prefix}{name}"))?;
        }
        Ok(())
    }

    /// The node `idx` of the image, as the entry `shown`.
    /// (a stack, not a recursion: the image may be as deep as a layer holds)
    fn lower_entry(&mut self, lower: &Arc<Lower>, idx: usize, shown: &str) -> io::Result<()> {
        let mut todo = vec![(idx, shown.to_string())];
        while let Some((idx, shown)) = todo.pop() {
            for (name, c) in self.lower_one(lower, idx, &shown)?.into_iter().rev() {
                todo.push((c, format!("{shown}/{name}")));
            }
        }
        Ok(())
    }

    /// The node `idx` of the image, as the entry `shown`; the children of a
    /// directory are given back.
    fn lower_one(
        &mut self,
        lower: &Arc<Lower>,
        idx: usize,
        shown: &str,
    ) -> io::Result<Vec<(String, usize)>> {
        use BelowKind as T;
        let Some(node) = lower.tree.node(idx) else {
            return Ok(Vec::new());
        };
        let e = &node.entry;
        if e.kind != T::Dir && self.opts.excluded(shown) {
            return Ok(Vec::new());
        }
        let mut h = tar::Header::new_gnu();
        h.set_mode(e.mode & 0o7777);
        h.set_uid(u64::from(e.uid));
        h.set_gid(u64::from(e.gid));
        h.set_mtime(self.opts.mtime.of(e.mtime));
        h.set_size(0);
        let xattrs = e.xattrs.clone();
        let written = match e.kind {
            T::Dir => {
                h.set_entry_type(tar::EntryType::Directory);
                let child = format!("{shown}/");
                self.append(&mut h, &child, &xattrs, Content::None)?;
                return lower.tree.children(idx);
            }
            T::Reg | T::Chunk | T::Hardlink => {
                if node.nlink > 1 {
                    if let Some(first) = self.lower_links.get(&node.key).cloned() {
                        h.set_entry_type(tar::EntryType::Link);
                        return self
                            .append_link(&mut h, shown, &xattrs, &filename::to_os(&first))
                            .map(|()| Vec::new());
                    }
                    self.lower_links.insert(node.key, shown.to_string());
                }
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(e.size);
                if e.size == 0 {
                    self.append(&mut h, shown, &xattrs, Content::None)
                } else {
                    let content = lower.content(e, shown)?;
                    self.append(&mut h, shown, &xattrs, content)
                }
            }
            T::Symlink => {
                h.set_entry_type(tar::EntryType::Symlink);
                self.append_link(
                    &mut h,
                    shown,
                    &[],
                    &filename::to_os(e.link_name.as_deref().unwrap_or("")),
                )
            }
            T::Char | T::Block => {
                h.set_entry_type(if e.kind == T::Char {
                    tar::EntryType::Char
                } else {
                    tar::EntryType::Block
                });
                h.set_device_major(e.dev_major)?;
                h.set_device_minor(e.dev_minor)?;
                self.append(&mut h, shown, &xattrs, Content::None)
            }
            T::Fifo => {
                h.set_entry_type(tar::EntryType::Fifo);
                self.append(&mut h, shown, &xattrs, Content::None)
            }
        };
        written.map(|()| Vec::new())
    }
}

/// Whether `st` is the regular file that was seen.
fn same_file(st: &Stat, seen: &Stat) -> bool {
    FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
        && st.st_ino == seen.st_ino
        && st.st_dev == seen.st_dev
}

/// Open the regular file of the `O_PATH` descriptor `pfd` for reading, after
/// checking that it is the file that was seen.
fn reopen_checked(pfd: OwnedFd, seen: &Stat, shown: &str) -> io::Result<OwnedFd> {
    if !same_file(&fstat(&pfd)?, seen) {
        return Err(changed(shown));
    }
    let fd = openat(
        rustix::fs::CWD,
        velarx_sys::fd::proc_str(&pfd),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let st = fstat(&fd)?;
    if !same_file(&st, seen) || st.st_size != seen.st_size {
        return Err(changed(shown));
    }
    Ok(fd)
}

/// Open the regular file `name` for reading, after checking that it is the
/// file that was seen: the name could be replaced (by a device node, say) by
/// a container that still runs.
fn open_checked(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    seen: &Stat,
    shown: &str,
) -> io::Result<OwnedFd> {
    let pfd = openat(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    reopen_checked(pfd, seen, shown)
}

/// The same for the file at the path `shown` under `root`, which no
/// symbolic link of the path can leave.
fn open_beneath(root: BorrowedFd<'_>, shown: &str, seen: &Stat) -> io::Result<OwnedFd> {
    use velarx_sys::fs::Beneath;
    let pfd = velarx_sys::fs::open_beneath(
        root,
        std::path::Path::new(&filename::to_os(shown)),
        Beneath::Path,
    )?;
    reopen_checked(pfd, seen, shown)
}

/// A directory of the upper being walked.
struct UpperDir {
    /// its path in the layer (`etc/`, empty for the root)
    prefix: String,
    /// the path of the directory below it in the image, when it has one
    below: Option<String>,
    /// it is one the container renamed, or under one: it is all new in the
    /// layer, what was deleted in it is not there
    renamed: bool,
    /// the directory of the image below it when the container renamed it:
    /// what that has and `upper_names` lack goes in the layer too
    lower_dir: Option<String>,
    upper_names: HashSet<String>,
    /// the place of its header among the pending ones, when it waits for an
    /// entry below it
    deferred: Option<usize>,
}

impl UpperDir {
    fn root(opts: &Options) -> Self {
        UpperDir {
            prefix: String::new(),
            // (the root of the container is the root of the image)
            below: opts.lower.as_ref().map(|_| String::new()),
            renamed: false,
            lower_dir: None,
            upper_names: HashSet::new(),
            deferred: None,
        }
    }
}

/// The walk of an upper directory.
struct UpperWalk<'w, 'o>(&'w mut Walker<'o>);

impl Visit for UpperWalk<'_, '_> {
    type Dir = UpperDir;

    fn enter(
        &mut self,
        _: BorrowedFd<'_>,
        names: &[OsString],
        at: &mut UpperDir,
    ) -> io::Result<()> {
        if at.lower_dir.is_some() {
            at.upper_names = names.iter().map(|n| filename::from_os(n)).collect();
        }
        Ok(())
    }

    fn entry(
        &mut self,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        st: &Stat,
        _: usize,
        at: &mut UpperDir,
    ) -> io::Result<Option<UpperDir>> {
        self.0.upper_entry(dir, name, st, at)
    }

    fn exit(&mut self, _: BorrowedFd<'_>, at: &mut UpperDir) -> io::Result<()> {
        if let Some(b) = &at.lower_dir {
            self.0.lower_dir(b, &at.prefix, &at.upper_names)?;
        }
        // Nothing was written below it (that would have written it first): it
        // is a directory the engine files changed only.
        if let Some(mark) = at.deferred {
            self.0.pending.truncate(mark);
        }
        Ok(())
    }
}

/// The walks of an upper or of a copy: as deep as `MAX_PATH` lets a path be
/// (a layer holds `MAX_PATH_DEPTH` components: its reader refuses deeper).
const WALK: Walk = Walk {
    max_depth: MAX_PATH / 2,
    sorted: true,
    skip_gone: false,
    lenient: false,
};

impl Walker<'_> {
    /// Write the entry for the root `dir` as `opts.root` says.
    fn write_root(&mut self, dir: BorrowedFd<'_>) -> io::Result<()> {
        if self.opts.root != Root::Never {
            let (mut h, attrs) = match self.opts.below.clone() {
                Some(e) => self.root_of(&e),
                None => {
                    let st = fstat(dir)?;
                    let h = self.header(&st, tar::EntryType::Directory)?;
                    (h, read_xattrs(dir, OsStr::new("."), "/", false, true)?)
                }
            };
            let below: (u32, u64, u64, &[_]) = match &self.opts.onto {
                Some(e) => (e.mode & 0o7777, e.uid.into(), e.gid.into(), &e.xattrs),
                None => (0o755, 0, 0, &[]),
            };
            let same = (h.mode()?, h.uid()?, h.gid()?, attrs.xattrs.as_slice()) == below;
            if self.opts.root == Root::Always || !same {
                self.append(&mut h, "./", &attrs.xattrs, Content::None)?;
            }
        }
        Ok(())
    }

    /// Walk the upper directory `dir`.
    fn walk_upper(&mut self, dir: BorrowedFd<'_>) -> io::Result<()> {
        self.write_root(dir)?;
        let root = UpperDir::root(&self.opts);
        WALK.run(dir.try_clone_to_owned()?, root, &mut UpperWalk(self))?;
        Ok(())
    }
}

fn walker<'o>(out: &'o mut dyn Out, opts: &Options) -> Walker<'o> {
    Walker {
        out,
        opts: opts.clone(),
        links: HashMap::new(),
        lower_links: HashMap::new(),
        pending: Vec::new(),
    }
}

/// Write the changes in `dir` as a tar stream to `out`: the holes of the
/// files are holes of the stream.
pub fn write<W: HoleWrite>(dir: BorrowedFd<'_>, opts: &Options, out: W) -> io::Result<()> {
    let mut tar = TarOut {
        builder: tar::Builder::new(out),
    };
    walker(&mut tar, opts).walk_upper(dir)?;
    tar.builder.into_inner()?.flush()
}

/// Walk the changes in `dir` without reading the content of the files: the
/// entries are given back in order, with what is needed to read the
/// content later ([`replay`]).
pub fn record(dir: BorrowedFd<'_>, opts: &Options) -> io::Result<Vec<Recorded>> {
    let mut recorder = Recorder {
        pax: Vec::new(),
        entries: Vec::new(),
    };
    walker(&mut recorder, opts).walk_upper(dir)?;
    Ok(recorder.entries)
}

/// Put the entries of a record in the order of a canonical tar: by the
/// components of their paths, each compared as bytes.  The walk gives an
/// entry in the place of the name it has in the directory, a whiteout in
/// that of the file it hides, and what an image below has of a renamed
/// directory after the rest.
pub fn sort_canonical(entries: &mut [Recorded]) {
    // (the root, `./`, is the path with no component: it is first)
    fn key(e: &Recorded) -> Cow<'_, [u8]> {
        match e.path.trim_end_matches('/') {
            "." => Cow::Borrowed(b""),
            path => filename::to_bytes(path),
        }
    }
    entries.sort_by(|a, b| path_order(&key(a), &key(b)));
    first_path_carries_links(entries);
}

/// The walk gives a hard-linked file to the path it meets first, and the
/// others as links to it; in the order of the tar another path may be the
/// first, and a link must come after its target.  So of the paths of one
/// file the first in the order has its header, records and content, and the
/// others are links to it.
fn first_path_carries_links(entries: &mut [Recorded]) {
    let at: HashMap<String, usize> = (entries.iter().enumerate())
        .map(|(i, e)| (e.path.clone(), i))
        .collect();
    // the file (its place) and the places of the links to it
    let mut files: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        let target = e
            .link
            .as_ref()
            .and_then(|l| at.get(&filename::from_os(l.as_os_str())));
        if let (tar::EntryType::Link, Some(&t)) = (e.kind, target) {
            files.entry(t).or_insert_with(|| vec![t]).push(i);
        }
    }
    for (t, paths) in files {
        // (for a file of the image each path has the header and attributes of
        // its own entry of the table of contents: if an image recorded them
        // differently for two names of one file, the first in the tar wins)
        let first = paths.iter().fold(t, |first, &i| first.min(i));
        if first != t {
            let (before, after) = entries.split_at_mut(t);
            let (a, b) = (&mut before[first], &mut after[0]);
            std::mem::swap(&mut a.kind, &mut b.kind);
            std::mem::swap(&mut a.header, &mut b.header);
            std::mem::swap(&mut a.pax, &mut b.pax);
            std::mem::swap(&mut a.link, &mut b.link);
            std::mem::swap(&mut a.data, &mut b.data);
        }
        let name = PathBuf::from(filename::to_os(&entries[first].path).into_owned());
        for i in paths.into_iter().filter(|&i| i != first) {
            entries[i].link = Some(name.clone());
        }
    }
}

/// Give the entry `e` of a record to `out`, its content read now from
/// `root`, the directory that was walked, or from the store.  The file must
/// be the one that was seen.
pub fn replay(e: &Recorded, root: BorrowedFd<'_>, out: &mut dyn Out) -> io::Result<()> {
    let mut h = e.header.clone();
    if !e.pax.is_empty() {
        let records: Vec<(String, &[u8])> = e
            .pax
            .iter()
            .map(|(k, v)| (k.clone(), v.as_slice()))
            .collect();
        out.pax(&records)?;
    }
    if let Some(target) = &e.link {
        return out.link(&mut h, &e.path, target.as_os_str());
    }
    match &e.data {
        Data::None => out.entry(&mut h, &e.path, Content::None),
        Data::Upper { path, seen } => {
            let file = std::fs::File::from(open_beneath(root, path, seen)?);
            out.entry(
                &mut h,
                &e.path,
                Content::Opened {
                    file,
                    size: seen.st_size.max(0) as u64,
                    shown: path,
                    seen: Some(seen),
                    known: None,
                },
            )
        }
        Data::Store(object) => out.entry(
            &mut h,
            &e.path,
            Content::Store {
                object: object.clone(),
                shown: &e.path,
            },
        ),
    }
}

/// A change of a container, as `podman diff` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    Modified,
    Added,
    Deleted,
}

impl Change {
    /// The kind in Docker's `FilesystemChange`.
    pub fn kind(self) -> u8 {
        match self {
            Self::Modified => 0,
            Self::Added => 1,
            Self::Deleted => 2,
        }
    }

    pub fn letter(self) -> char {
        match self {
            Self::Modified => 'C',
            Self::Added => 'A',
            Self::Deleted => 'D',
        }
    }
}

/// The changes in `dir`, sorted by path (`/etc/motd`).  A path that is in
/// the image below (`opts.lower`) is modified, else added.  A directory that
/// is as the image has it, there only for what changed below it, is no
/// change (as podman's).
pub fn changes(dir: BorrowedFd<'_>, opts: &Options) -> io::Result<Vec<(String, Change)>> {
    let mut walk = ChangesWalk {
        opts,
        out: Vec::new(),
    };
    let root = ChangesDir {
        upper: UpperDir::root(opts),
        any: false,
        at: 0,
        change: Change::Modified,
        unchanged: false,
    };
    WALK.run(dir.try_clone_to_owned()?, root, &mut walk)?;
    let mut out = walk.out;
    // (the parents first, the names of a directory in order)
    out.sort_by(|a, b| text_order(&a.0, &b.0));
    Ok(shown_paths(out))
}

/// The order of a layer of two paths that are texts of names: that of the
/// components of their bytes, a directory's `/` left out.
pub fn text_order(a: &str, b: &str) -> std::cmp::Ordering {
    path_order(
        &filename::to_bytes(a.trim_end_matches('/')),
        &filename::to_bytes(b.trim_end_matches('/')),
    )
}

/// The paths of a list of changes, texts of names, as they are shown.
pub fn shown_paths(changes: Vec<(String, Change)>) -> Vec<(String, Change)> {
    changes
        .into_iter()
        .map(|(path, change)| (filename::shown(&path).into_owned(), change))
        .collect()
}

/// A directory of the upper in the list of changes.
struct ChangesDir {
    upper: UpperDir,
    /// something below it is a change
    any: bool,
    /// its place in the list, and what it is
    at: usize,
    change: Change,
    /// it is as the image has it
    unchanged: bool,
}

/// The walk of the list of changes of an upper directory.
struct ChangesWalk<'a> {
    opts: &'a Options,
    out: Vec<(String, Change)>,
}

impl Visit for ChangesWalk<'_> {
    type Dir = ChangesDir;

    fn enter(
        &mut self,
        _: BorrowedFd<'_>,
        names: &[OsString],
        at: &mut ChangesDir,
    ) -> io::Result<()> {
        if at.upper.lower_dir.is_some() {
            at.upper.upper_names = names.iter().map(|n| filename::from_os(n)).collect();
        }
        Ok(())
    }

    fn entry(
        &mut self,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        st: &Stat,
        _: usize,
        parent: &mut ChangesDir,
    ) -> io::Result<Option<ChangesDir>> {
        let opts = self.opts;
        let (prefix, below, renamed) = (
            parent.upper.prefix.as_str(),
            parent.upper.below.as_deref(),
            parent.upper.renamed,
        );
        let name_str = filename::from_os(name);
        let path = format!("{prefix}{name_str}");
        let kind = FileType::from_raw_mode(st.st_mode);
        if kind != FileType::Directory && opts.excluded(&path) {
            return Ok(None);
        }
        let attrs = if is_whiteout_device(st) {
            Attrs {
                whiteout: true,
                ..Attrs::default()
            }
        } else {
            read_xattrs(dir, name, &path, opts.lower.is_some(), false)?
        };
        if attrs.whiteout && (kind != FileType::RegularFile || st.st_size == 0) {
            if !renamed {
                self.out.push((format!("/{path}"), Change::Deleted));
                parent.any = true;
            }
            return Ok(None);
        }
        let node = opts.lower.as_ref().and_then(|l| l.node(&path));
        let change = if node.is_some() {
            Change::Modified
        } else {
            Change::Added
        };
        if kind != FileType::Directory {
            self.out.push((format!("/{path}"), change));
            parent.any = true;
            return Ok(None);
        }
        let at = self.out.len();
        self.out.push((format!("/{path}"), change));
        // the directory below it, which is merged with it unless it hides it
        let origin = match (&attrs.redirect, below) {
            (Some(r), d) => redirect_to(d.unwrap_or(""), r),
            (None, Some(d)) => Some(join(d, &name_str)),
            (None, None) => None,
        };
        let child_below = match (&opts.lower, &origin) {
            (Some(l), Some(o)) if !attrs.opaque => l
                .node(o)
                .filter(|(_, n)| n.entry.kind == BelowKind::Dir)
                .map(|_| o.clone()),
            _ => None,
        };
        let redirected = attrs.redirect.is_some();
        // (the overlay copies a directory up with its owner, mode, time and
        // attributes: all the same, nothing of it was changed)
        let unchanged = !renamed
            && !redirected
            && !attrs.opaque
            && node.is_some_and(|(_, n)| {
                let e = &n.entry;
                e.kind == BelowKind::Dir
                    && e.mode & 0o7777 == st.st_mode & 0o7777
                    && e.mtime == st.st_mtime
                    && map_id(st.st_uid, &opts.uid_map, "uid").ok() == Some(e.uid)
                    && map_id(st.st_gid, &opts.gid_map, "gid").ok() == Some(e.gid)
                    && e.xattrs == attrs.xattrs
            });
        Ok(Some(ChangesDir {
            upper: UpperDir {
                prefix: format!("{path}/"),
                lower_dir: child_below
                    .clone()
                    .filter(|_| redirected && opts.lower.is_some()),
                below: child_below,
                renamed: renamed || redirected,
                upper_names: HashSet::new(),
                deferred: None,
            },
            any: false,
            at,
            change,
            unchanged,
        }))
    }

    fn exit(&mut self, _: BorrowedFd<'_>, at: &mut ChangesDir) -> io::Result<()> {
        // a directory the container renamed has all of what it held
        if let (Some(b), Some(l)) = (&at.upper.lower_dir, &self.opts.lower) {
            if let Some((idx, _)) = l.node(b) {
                added_below(
                    l,
                    idx,
                    &at.upper.prefix,
                    &at.upper.upper_names,
                    self.opts,
                    &mut self.out,
                )?;
            }
        }
        Ok(())
    }

    fn leave(
        &mut self,
        _: BorrowedFd<'_>,
        parent: &mut ChangesDir,
        _: &OsStr,
        _: OwnedFd,
        at: ChangesDir,
    ) -> io::Result<()> {
        // A directory changed only by the engine files is not a change, nor
        // one that is as the image has it.
        if at.unchanged
            || !at.any
                && at.change == Change::Modified
                && self.opts.holds_excluded(&at.upper.prefix)
        {
            self.out.remove(at.at);
            parent.any |= at.any;
        } else {
            parent.any = true;
        }
        Ok(())
    }
}

/// The paths below the node `idx` of the image, but the names of `skip`:
/// added.
fn added_below(
    l: &Lower,
    idx: usize,
    prefix: &str,
    skip: &HashSet<String>,
    opts: &Options,
    out: &mut Vec<(String, Change)>,
) -> io::Result<()> {
    // (a stack, not a recursion: the image may be as deep as a layer holds)
    let mut todo = vec![(idx, prefix.to_string(), skip)];
    let none = HashSet::new();
    while let Some((idx, prefix, skip)) = todo.pop() {
        for (name, c) in l.tree.children(idx)? {
            if skip.contains(&name) {
                continue;
            }
            let path = format!("{prefix}{name}");
            let Some(n) = l.tree.node(c) else { continue };
            let is_dir = n.entry.kind == BelowKind::Dir;
            if !is_dir && opts.excluded(&path) {
                continue;
            }
            if is_dir {
                todo.push((c, format!("{path}/"), &none));
            }
            out.push((format!("/{path}"), Change::Added));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, MetadataExt};

    fn entries(tar: &[u8]) -> Vec<(String, tar::EntryType, Option<String>)> {
        tar::Archive::new(tar)
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.path().unwrap().to_string_lossy().to_string(),
                    e.header().entry_type(),
                    e.link_name()
                        .unwrap()
                        .map(|l| l.to_string_lossy().to_string()),
                )
            })
            .collect()
    }

    fn open(dir: &std::path::Path) -> OwnedFd {
        openat(
            rustix::fs::CWD,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap()
    }

    fn run(dir: &std::path::Path, opts: &Options) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        write(open(dir).as_fd(), opts, &mut out)?;
        Ok(out)
    }

    fn set_xattr(path: &std::path::Path, name: &str, value: &[u8]) -> bool {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = CString::new(name).unwrap();
        rustix::fs::lsetxattr(&path, &name, value, rustix::fs::XattrFlags::empty()).is_ok()
    }

    #[test]
    fn test_files_links_and_exclusions() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir(p.join("etc")).unwrap();
        std::fs::write(p.join("etc/a"), "hello").unwrap();
        std::fs::hard_link(p.join("etc/a"), p.join("etc/b")).unwrap();
        std::fs::write(p.join("etc/hosts"), "127.0.0.1 x\n").unwrap();
        symlink("a", p.join("etc/l")).unwrap();
        let opts = Options {
            exclude: vec!["/etc/hosts".into()],
            ..Default::default()
        };
        let tar = run(p, &opts).unwrap();
        let e = entries(&tar);
        let names: Vec<_> = e.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["etc/", "etc/a", "etc/b", "etc/l"]);
        assert_eq!(e[2].1, tar::EntryType::Link);
        assert_eq!(e[2].2.as_deref(), Some("etc/a"));
        assert_eq!(e[3].2.as_deref(), Some("a"));
        // The same tree gives the same stream.
        assert_eq!(tar, run(p, &opts).unwrap());
    }

    #[test]
    fn the_mount_points_of_a_step_are_not_changes() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(p.join("cache/dir")).unwrap();
        std::fs::create_dir_all(p.join("run/secrets")).unwrap();
        std::fs::write(p.join("run/secrets/token"), "").unwrap();
        std::fs::create_dir_all(p.join("src")).unwrap();
        std::fs::write(p.join("src/kept"), "k").unwrap();
        let opts = Options {
            exclude: ["/cache/dir", "/run/secrets/token", "/src"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            ..Default::default()
        };
        let e = entries(&run(p, &opts).unwrap());
        let names: Vec<_> = e.iter().map(|e| e.0.as_str()).collect();
        // (what else is in a directory keeps it)
        assert_eq!(names, ["src/", "src/kept"]);
    }

    #[test]
    fn test_whiteouts_and_opaque_directories() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir(p.join("dir")).unwrap();
        // A whiteout is a 0:0 device; an unprivileged test cannot make one,
        // the xattr form is what is tried here.
        std::fs::write(p.join("dir/gone"), "").unwrap();
        let ok = set_xattr(&p.join("dir/gone"), "user.overlay.whiteout", b"y")
            && set_xattr(&p.join("dir"), "user.overlay.opaque", b"y");
        if !ok {
            eprintln!("user xattrs are not supported here: skipped");
            return;
        }
        let e = entries(&run(p, &Options::default()).unwrap());
        let names: Vec<_> = e.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["dir/", "dir/.wh..wh..opq", "dir/.wh.gone"]);
        let list = changes(open(p).as_fd(), &Options::default()).unwrap();
        assert_eq!(
            list,
            [
                ("/dir".to_string(), Change::Added),
                ("/dir/gone".to_string(), Change::Deleted)
            ]
        );
    }

    #[test]
    fn test_ids_are_mapped_back() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), "x").unwrap();
        let me = std::fs::metadata(d.path().join("f")).unwrap();
        let opts = Options {
            uid_map: vec![IdRange {
                container: 0,
                host: me.uid(),
                size: 1,
            }],
            gid_map: vec![IdRange {
                container: 5,
                host: me.gid(),
                size: 1,
            }],
            ..Default::default()
        };
        let tar = run(d.path(), &opts).unwrap();
        let mut a = tar::Archive::new(&tar[..]);
        let e = a.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(
            (e.header().uid().unwrap(), e.header().gid().unwrap()),
            (0, 5)
        );
        // An id outside the mapping is an error.
        let opts = Options {
            uid_map: vec![IdRange {
                container: 0,
                host: me.uid() + 1,
                size: 1,
            }],
            ..Default::default()
        };
        assert!(run(d.path(), &opts).is_err());
    }

    #[test]
    fn test_sockets_are_skipped_and_xattrs_kept() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let _s = std::os::unix::net::UnixListener::bind(p.join("sock")).unwrap();
        std::fs::write(p.join("f"), "x").unwrap();
        let has = set_xattr(&p.join("f"), "user.test", b"v");
        let tar = run(p, &Options::default()).unwrap();
        let mut a = tar::Archive::new(&tar[..]);
        let mut names = Vec::new();
        for e in a.entries().unwrap() {
            let mut e = e.unwrap();
            names.push(e.path().unwrap().to_string_lossy().to_string());
            if has {
                let ext = e.pax_extensions().unwrap().unwrap();
                let found = ext
                    .flatten()
                    .any(|x| x.key() == Ok("SCHILY.xattr.user.test") && x.value_bytes() == b"v");
                assert!(found);
            }
        }
        assert_eq!(names, ["f"]);
    }

    /// An xattr whose name has a `=` is left out of the layer: read back it
    /// would be another one.  Without it the layer is the one of the same
    /// file that never had it, byte for byte.
    #[test]
    fn test_an_xattr_no_record_can_name_is_left_out() {
        let d = tempfile::tempdir().unwrap();
        let (one, all) = (d.path().join("one"), d.path().join("all"));
        for p in [&one, &all] {
            std::fs::create_dir(p).unwrap();
            for name in ["alone", "both"] {
                std::fs::write(p.join(name), "x").unwrap();
            }
            if !set_xattr(&p.join("both"), "user.k", b"real") {
                eprintln!("skipped: no user xattrs here");
                return;
            }
        }
        for name in ["alone", "both"] {
            assert!(set_xattr(&all.join(name), "user.k=evil", b"x"));
        }
        let opts = Options {
            mtime: Mtime::Fixed(1),
            ..Default::default()
        };
        let tar = run(&all, &opts).unwrap();
        let mut found = Vec::new();
        for e in tar::Archive::new(&tar[..]).entries().unwrap() {
            for x in e.unwrap().pax_extensions().unwrap().into_iter().flatten() {
                let x = x.unwrap();
                found.push((x.key().unwrap().to_string(), x.value_bytes().to_vec()));
            }
        }
        assert_eq!(found, [("SCHILY.xattr.user.k".into(), b"real".to_vec())]);
        assert!(
            tar == run(&one, &opts).unwrap(),
            "the layer has other bytes"
        );
    }

    /// A capability set in the user namespace of the container is, in the
    /// layer, the one of its root, with no id of the host.
    #[test]
    fn test_a_capability_has_the_root_id_of_the_container() {
        let d = tempfile::tempdir().unwrap();
        let uid = std::fs::metadata(d.path()).unwrap().uid();
        std::fs::write(d.path().join("f"), "x").unwrap();
        let mut cap = 0x0300_0001u32.to_le_bytes().to_vec();
        cap.extend([0u8, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cap.extend(100_000u32.to_le_bytes());
        if !set_xattr(&d.path().join("f"), "security.capability", &cap) {
            eprintln!("skipped: not the root of the host");
            return;
        }
        // (the files are of the root of the host: another id of the container)
        let ranges = |container, host| IdRange {
            container,
            host,
            size: 1,
        };
        let mut opts = Options {
            uid_map: vec![ranges(0, 100_000), ranges(1, uid)],
            ..Default::default()
        };
        let value = |opts: &Options| {
            let tar = run(d.path(), opts).unwrap();
            let mut a = tar::Archive::new(&tar[..]);
            let mut e = a.entries().unwrap().next().unwrap().unwrap();
            let x = e.pax_extensions().unwrap().unwrap().next().unwrap();
            x.unwrap().value_bytes().to_vec()
        };
        let mut v2 = cap[..20].to_vec();
        v2[3] = 2;
        assert_eq!(value(&opts), v2);
        opts.uid_map.clear();
        assert_eq!(value(&opts), cap);
    }

    /// A tree the container made, deeper than a thread of the blocking pool
    /// (2 MiB of stack) would walk by recursion: the walks do not recurse.
    #[test]
    fn test_a_deep_tree_is_walked_on_a_small_stack() {
        const DEPTH: usize = 700;
        let tmp = tempfile::tempdir().unwrap();
        let mut fd = open(tmp.path());
        for _ in 0..DEPTH {
            rustix::fs::mkdirat(&fd, "d", Mode::from_raw_mode(0o755)).unwrap();
            fd = openat(&fd, "d", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        }
        drop(fd);
        let root = open(tmp.path());
        let opts = Options::default();
        let on_small_stack = |f: Box<dyn FnOnce() + Send + '_>| {
            std::thread::scope(|s| {
                std::thread::Builder::new()
                    .stack_size(2 << 20)
                    .spawn_scoped(s, f)
                    .unwrap()
                    .join()
                    .unwrap()
            })
        };
        on_small_stack(Box::new(|| {
            let mut tar = Vec::new();
            write(root.as_fd(), &opts, &mut tar).unwrap();
            assert_eq!(entries(&tar).len(), DEPTH);
            assert_eq!(changes(root.as_fd(), &opts).unwrap().len(), DEPTH);
            let recorded = record(root.as_fd(), &opts).unwrap();
            assert_eq!(recorded.len(), DEPTH);
        }));
    }
}
