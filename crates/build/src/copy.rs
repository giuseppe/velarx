// SPDX-License-Identifier: Apache-2.0
//! The files of a COPY or ADD step, written to a new directory that
//! becomes the layer of the step; and the extraction of a build context.
//!
//! This runs in a confined worker (see `worker`): the sources are in a
//! directory held open, the build context or the root of an image
//! (`COPY --from`, `RUN --mount from=`), or are the archive of a context a
//! client sent.  Nothing is followed out of a root: a source is resolved
//! in it (as `RESOLVE_IN_ROOT` does) to a path that has no link, which is
//! what the ignore patterns are asked about and what is opened, and below
//! it every entry is opened relative to its directory with `O_NOFOLLOW`,
//! its type checked before it is opened for reading.  The
//! destination is a directory the build created empty: its directories
//! are created one component at a time, a link or a file in the way is
//! replaced (never followed), files are created `O_EXCL`.  Copies keep
//! the modes and times of the sources; the owner is the root of the image
//! unless `--chown` says otherwise, and archives and the files of another
//! stage or image (`COPY --from`) keep theirs.
//!
//! The wildcards of a source match as Go's `filepath.Glob` does for
//! buildah and podman: a component at a time, through the links to
//! directories (BuildKit walks the tree below the first wildcard and does
//! not descend through a link).

use super::filecache::{Hints, Id, LargeFile, Table};
use crate::Cancel;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{
    chownat, fchmod, fchown, fstat, futimens, linkat, mkdirat, openat, readlinkat, statat,
    symlinkat, unlinkat, utimensat, AtFlags, Dir, FileType, Gid, Mode, OFlags, ResolveFlags, Stat,
    Timespec, Timestamps, Uid,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use velarx_base::walk::{Cursor, Visit, Walk};
use velarx_copykey_core as key;
use velarx_files::sparse;
use velarx_proto::buildwork::KNOWN_MIN;
use velarx_sys::fs::{get_xattr_at, list_xattrs_at, openat2_retry, openat_in_root};
use velarx_wire::cp::{clean_path, open_resolved, walk_in_root, MAX_DEPTH};
use velarx_wire::parse::{fnmatch, has_glob, Ignore};

const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// The largest number of sources a glob may give.
const MAX_MATCHES: usize = 100_000;

/// Where the sources come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// The build context, a directory.
    Context,
    /// A tar stream extracted as it is: a build context sent by a client.
    Unpack,
    /// The root of a mounted image: copied from as a context is, the
    /// owners kept.
    Image,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// A path in the source tree, maybe a glob, without `..`.
    pub src: String,
    /// `src` is a name, whatever characters it has: the source of a mount,
    /// which BuildKit never matches as a pattern.
    pub literal: bool,
    /// The destination, absolute in the image and clean.
    pub dst: String,
    /// The destination is a directory to copy into (`/dst/`, several
    /// sources).
    pub dest_dir: bool,
    /// `COPY --parents`: what a source gives is placed in the destination
    /// with its path from this component on (the number of components of
    /// the source before the `/./` that marks the start, else all).
    pub pivot: Option<usize>,
}

/// The attributes the image has for a directory: the directories the step
/// creates on the way to its destinations get them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentDir {
    /// Absolute and clean.
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
}

/// What a job may write: decompression bombs stop there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Bytes of file content written, all files together (and the largest
    /// file).
    pub max_bytes: u64,
    /// Entries of the archives extracted.
    pub max_entries: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 64 << 30,
            max_entries: 4 << 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopyJob {
    pub source: Source,
    pub items: Vec<Item>,
    /// `--chown`.
    pub chown: Option<(u32, u32)>,
    /// `--chmod`.
    pub chmod: Option<u32>,
    pub parents: Vec<ParentDir>,
    /// The `.containerignore` patterns of the context.
    pub ignore: Vec<String>,
    /// `--exclude`, patterns of paths below each source (with `--parents`,
    /// below where the path kept of it starts).
    pub exclude: Vec<String>,
    /// ADD: local archives are extracted.
    pub add: bool,
    pub limits: Limits,
    /// The sources are mounted: the digest has the attributes of a source
    /// that is a directory, which a copy gives to nothing.
    pub mounted: bool,
    /// Nothing is copied: the job answers the digest of what it would copy
    /// (see [`digest`]); with `unchanged_since`, only
    /// whether something of it changed since (see [`changed`]).
    pub digest: bool,
    /// A copy from a context answers that a node it copied had its status
    /// changed (its ctime) at or after this time (seconds, nanoseconds): what
    /// it copied may then not be what a digest taken from then on read.
    pub unchanged_since: Option<(i64, i64)>,
    /// A digest of a context that is given the table of its files (see
    /// [`FileCache`](super::filecache::FileCache)): the change horizon of
    /// what it trusts and remembers.
    pub cache: Option<(i64, i64)>,
    /// A copy that says where it put the large files and what they were
    /// ([`Copied::large`]).
    pub report: bool,
    /// Directories (device, inode) that are not in the source though they
    /// are below it: those of the store, which the build writes in.
    pub hidden: Vec<(u64, u64)>,
}

impl CopyJob {
    pub fn new(source: Source) -> Self {
        Self {
            source,
            items: Vec::new(),
            chown: None,
            chmod: None,
            parents: Vec::new(),
            ignore: Vec::new(),
            exclude: Vec::new(),
            add: false,
            limits: Limits::default(),
            mounted: false,
            digest: false,
            unchanged_since: None,
            cache: None,
            report: false,
            hidden: Vec::new(),
        }
    }
}

/// What a job that copies says of what it did.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Copied {
    /// A node copied from a context changed at or after
    /// `CopyJob::unchanged_since`.
    pub changed: bool,
    /// The devices and sockets passed over: how many, and the paths of the
    /// first of them in the source or the archive, each cut to
    /// `NAME_SHOWN` bytes.
    pub skipped: u64,
    pub skipped_names: Vec<String>,
    /// The large files copied (`CopyJob::report`) and still where they
    /// were put.
    #[serde(skip)]
    pub large: Vec<LargeFile>,
    /// What the commit of the copy is told of the large files.
    #[serde(skip)]
    pub hints: Hints,
}

/// The paths of what was passed over that a job answers with.
const SKIPPED_NAMED: usize = 5;
/// The most of each of them: what a job answers is read up to a bound
/// (`helper::MAX_ANSWER`), which these stay far below.
const NAME_SHOWN: usize = 256;

impl Copied {
    /// A device or a socket at `path` is passed over.
    fn skip(&mut self, path: &str) {
        self.skipped += 1;
        if self.skipped_names.len() < SKIPPED_NAMED {
            let mut name = path.to_string();
            if name.len() > NAME_SHOWN {
                name.truncate(name.floor_char_boundary(NAME_SHOWN));
                name.push('…');
            }
            self.skipped_names.push(name);
        }
    }
}

/// Whether the node of `st` is one of the directories `hidden`.
fn is_hidden(hidden: &[(u64, u64)], st: &Stat) -> bool {
    kind(st) == FileType::Directory && hidden.contains(&(st.st_dev, st.st_ino))
}

/// Whether the node of `st` changed (its ctime) at or after `since`.
fn changed_since(st: &Stat, (sec, nsec): (i64, i64)) -> bool {
    (st.st_ctime, st.st_ctime_nsec as i64) >= (sec, nsec)
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn not_found(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("`{what}`: no such file or directory"),
    )
}

fn kind(st: &Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode)
}

fn stamp(sec: i64, nsec: i64) -> Timestamps {
    let t = Timespec {
        tv_sec: sec,
        tv_nsec: nsec as _,
    };
    Timestamps {
        last_access: t,
        last_modification: t,
    }
}

/// Give the file `fd` to `uid` and `gid`.
fn set_owner(fd: impl AsFd, uid: u32, gid: u32) -> io::Result<()> {
    Ok(fchown(
        fd,
        Some(Uid::from_raw_unchecked(uid)),
        Some(Gid::from_raw_unchecked(gid)),
    )?)
}

/// The components of a clean path (`/a/b` or `a/b`).
fn parts(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty() && *c != ".")
}

/// A name that is one component below a directory: not empty, not `.` or
/// `..`, no `/` (such a name would reach the directory itself or above it).
fn plain_name(name: &OsStr) -> io::Result<()> {
    let b = name.as_encoded_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
        return Err(invalid(format!("`{}` is not a name", name.display())));
    }
    Ok(())
}

/// Remove `name` from `dir`, a directory with all it has (nothing is an
/// error when it is not there).
pub(super) fn remove_tree(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    plain_name(name)?;
    match velarx_base::tree::remove_at(dir, name, &velarx_base::tree::Remove::default()) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// The names of a directory opened for reading, sorted.
pub(super) fn list(dir: BorrowedFd<'_>) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    for e in Dir::read_from(dir)? {
        let e = e?;
        let n = e.file_name().to_bytes();
        if n != b"." && n != b".." {
            names.push(OsString::from_vec(n.to_vec()));
        }
    }
    names.sort();
    Ok(names)
}

/// What the destination side of a job does.
struct Dest<'a> {
    root: BorrowedFd<'a>,
    job: &'a CopyJob,
    ignore: Ignore,
    exclude: Ignore,
    /// The directories of the image created on the way, whose times are
    /// set again at the end (what is written in them changes them).
    created: Vec<(String, i64)>,
    /// `COPY --parents`: the directories of the sources, by the path they
    /// are made at: a directory the copy creates there is given the
    /// attributes its source has, as BuildKit's.
    source_dirs: std::collections::HashMap<String, (Stat, Xattrs)>,
    /// Bytes written and archive entries extracted so far.
    bytes: u64,
    entries: u64,
    /// The job stops with an error once this is asked
    cancel: &'a Cancel,
    /// What the job answers.
    copied: Copied,
    /// The entries met in the source trees that the ignore file keeps.
    kept: u64,
    /// [`Copied::large`], of which what is replaced is taken out.
    large: std::cell::RefCell<Vec<LargeFile>>,
    /// The files of [`Self::large`] by the inode of their copy, for its
    /// other names.
    large_made: std::cell::RefCell<std::collections::HashMap<u64, Id>>,
    /// The regular files with other links copied so far, by the node of
    /// the source: their copy (its directory below the destination, name and
    /// node), which a copy of another link of the source becomes a link of.
    /// No descriptor: there may be very many.
    linked: std::collections::HashMap<(u64, u64), (PathBuf, OsString, u64)>,
}

/// A node to copy: opened with `O_PATH` (`open` opens it for reading), its
/// status, and `rel`, its path in the context, for the ignore patterns.
struct Node<'a> {
    src: &'a OwnedFd,
    open: &'a Opener<'a>,
    st: &'a Stat,
    rel: Option<&'a str>,
}

/// How to open the regular file of an entry for reading: by its name in
/// its directory, or by its path, which has no link, in the source tree.
enum Opener<'a> {
    At(BorrowedFd<'a>, &'a OsStr),
    InRoot(BorrowedFd<'a>, &'a Path),
}

impl Opener<'_> {
    /// The file that was seen as `st`, opened for reading without
    /// following a link and without blocking on a fifo planted meanwhile.
    fn open(&self, st: &Stat) -> io::Result<OwnedFd> {
        let flags = OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match self {
            Opener::At(dir, name) => openat(dir, *name, flags | OFlags::NOFOLLOW, Mode::empty())?,
            Opener::InRoot(root, to) => open_resolved(*root, to, flags)?,
        };
        same_node(&fd, st)?;
        Ok(fd)
    }
}

fn same_node(fd: &OwnedFd, st: &Stat) -> io::Result<()> {
    let now = fstat(fd)?;
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) || kind(&now) != kind(st) {
        return Err(io::Error::other("a file changed while it was copied"));
    }
    Ok(())
}

/// The xattrs a copy keeps: the user's and the file capabilities (not the
/// store's, SELinux labels, ACLs or the trusted ones).
fn copied_xattr(name: &[u8]) -> bool {
    (name.starts_with(b"user.") && !name.starts_with(b"user.overlay."))
        || name == b"security.capability"
}

/// The xattrs a mount shows of the files: all but the SELinux label, which
/// is the host's.
fn shown_xattr(name: &[u8]) -> bool {
    name != b"security.selinux"
}

const MAX_XATTR_LIST: usize = 64 * 1024;
const MAX_XATTR_VALUE: usize = 64 * 1024;

/// Copy the xattrs a copy keeps from `from` to `to` (after the owner is
/// set: a chown drops the file capabilities).  A file system without xattrs
/// on either side copies none.
fn copy_xattrs(from: BorrowedFd<'_>, to: BorrowedFd<'_>) -> io::Result<()> {
    for (name, value) in kept_xattrs(from)? {
        set_xattr(to, &name, &value)?;
    }
    Ok(())
}

/// The xattrs a copy keeps of `from`, in the order of their names.
fn kept_xattrs(from: BorrowedFd<'_>) -> io::Result<Xattrs> {
    xattrs_where(Xattred::Open(from), copied_xattr)
}

/// What has the xattrs to read.
#[derive(Clone, Copy)]
enum Xattred<'a> {
    /// A file or a directory, opened to be read.
    Open(BorrowedFd<'a>),
    /// The node of that name in a directory, not opened: a link, a fifo, a
    /// device or a socket.
    Named(BorrowedFd<'a>, &'a CStr),
}

impl Xattred<'_> {
    fn list(self, list: &mut [u8]) -> rustix::io::Result<usize> {
        match self {
            Self::Open(fd) => rustix::fs::flistxattr(fd, list),
            Self::Named(dir, name) => list_xattrs_at(dir, name, list),
        }
    }

    fn get(self, attr: &CStr, value: &mut [u8]) -> rustix::io::Result<usize> {
        match self {
            Self::Open(fd) => rustix::fs::fgetxattr(fd, attr, value),
            Self::Named(dir, name) => get_xattr_at(dir, name, attr, value),
        }
    }
}

/// The xattrs of `from` whose name `keep` takes, in the order of their names.
fn xattrs_where(from: Xattred<'_>, keep: impl Fn(&[u8]) -> bool) -> io::Result<Xattrs> {
    let mut list = vec![0u8; 1024];
    let len = loop {
        match from.list(&mut list) {
            Ok(n) => break n,
            Err(rustix::io::Errno::RANGE) if list.len() < MAX_XATTR_LIST => {
                list.resize((list.len() * 8).min(MAX_XATTR_LIST), 0)
            }
            // (NOSYS: before Linux 6.13 what is not opened cannot be asked,
            // as a worker has no /proc)
            Err(rustix::io::Errno::NOTSUP | rustix::io::Errno::NOSYS) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        }
    };
    let mut kept = Vec::new();
    for name in list[..len]
        .split(|b| *b == 0)
        .filter(|n| !n.is_empty() && keep(n))
    {
        let cname =
            std::ffi::CString::new(name).map_err(|_| invalid("an xattr name has a NUL".into()))?;
        let mut value = vec![0u8; 256];
        let n = loop {
            match from.get(&cname, &mut value) {
                Ok(n) => break Some(n),
                Err(rustix::io::Errno::RANGE) if value.len() < MAX_XATTR_VALUE => {
                    value.resize((value.len() * 8).min(MAX_XATTR_VALUE), 0)
                }
                Err(rustix::io::Errno::NODATA) => break None,
                Err(e) => return Err(e.into()),
            }
        };
        if let Some(n) = n {
            value.truncate(n);
            kept.push((name.to_vec(), value));
        }
    }
    kept.sort();
    Ok(kept)
}

fn set_xattr(to: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    let cname =
        std::ffi::CString::new(name).map_err(|_| invalid("an xattr name has a NUL".into()))?;
    match rustix::fs::fsetxattr(to, &cname, value, rustix::fs::XattrFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOTSUP) => Ok(()),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!(
                "cannot set the xattr {}: {e}",
                String::from_utf8_lossy(name)
            ),
        )),
    }
}

/// A directory opened with `O_PATH`, opened again to be listed.
fn open_listing(src: &OwnedFd, st: &Stat) -> io::Result<OwnedFd> {
    let fd = openat(
        src,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    same_node(&fd, st)?;
    Ok(fd)
}

impl Dest<'_> {
    /// Open the directory `name` in `dir`, creating it (or replacing what
    /// is not a directory, never followed).  Whether it was created.
    fn open_dir(
        &self,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        mode: u32,
    ) -> io::Result<(OwnedFd, bool)> {
        plain_name(name)?;
        let mut created = false;
        match mkdirat(dir, name, Mode::from_raw_mode(mode)) {
            Ok(()) => created = true,
            Err(rustix::io::Errno::EXIST) => {
                let st = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                if kind(&st) != FileType::Directory {
                    self.remove(dir, name)?;
                    mkdirat(dir, name, Mode::from_raw_mode(mode))?;
                    created = true;
                }
            }
            Err(e) => return Err(e.into()),
        }
        let fd = openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok((fd, created))
    }

    /// The directory `path` (absolute in the image), the missing
    /// components created with the attributes the image has for them, else
    /// those of the source they stand for (`--parents`).
    fn open_path(&mut self, path: &str) -> io::Result<OwnedFd> {
        let mut cur = rustix::io::fcntl_dupfd_cloexec(self.root, 0)?;
        let mut so_far = String::new();
        for c in parts(path) {
            if c == ".." {
                return Err(invalid(format!("`..` in the destination `{path}`")));
            }
            so_far.push('/');
            so_far.push_str(c);
            let (next, created) = self.open_dir(cur.as_fd(), OsStr::new(c), 0o755)?;
            if created {
                if let Some(p) = self.job.parents.iter().find(|p| p.path == so_far) {
                    set_owner(&next, p.uid, p.gid)?;
                    fchmod(&next, Mode::from_raw_mode(p.mode & 0o7777))?;
                    self.created.push((so_far.clone(), p.mtime));
                } else if let Some((st, xattrs)) = self.source_dirs.get(&so_far) {
                    self.finish(next.as_fd(), st, self.owner(st))?;
                    for (name, value) in xattrs {
                        set_xattr(next.as_fd(), name, value)?;
                    }
                    self.created.push((so_far.clone(), st.st_mtime));
                } else if let Some((uid, gid)) = self.job.chown {
                    // (a directory the image lacks gets the owner of
                    // `--chown`, not its mode, as buildah's)
                    set_owner(&next, uid, gid)?;
                }
            }
            cur = next;
        }
        Ok(cur)
    }

    /// The owner a copy keeps of the source node `st`: an image's, none of
    /// a context's.
    fn owner(&self, st: &Stat) -> Option<(u32, u32)> {
        (self.job.source == Source::Image).then_some((st.st_uid, st.st_gid))
    }

    /// The owner, mode and times of a node created by a copy.
    fn finish(&self, fd: BorrowedFd<'_>, st: &Stat, owner: Option<(u32, u32)>) -> io::Result<()> {
        if let Some((uid, gid)) = self.job.chown.or(owner) {
            set_owner(fd, uid, gid)?;
        }
        // After the owner: a chown drops the set-id bits.
        let mode = self.job.chmod.unwrap_or(st.st_mode & 0o7777);
        fchmod(fd, Mode::from_raw_mode(mode))?;
        futimens(fd, &stamp(st.st_mtime, st.st_mtime_nsec as i64))?;
        Ok(())
    }

    /// The owner and times of a node that is not opened (a link, a fifo),
    /// and its mode if `mode` (a link has none).
    fn finish_named(
        &self,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        st: &Stat,
        owner: Option<(u32, u32)>,
        mode: bool,
    ) -> io::Result<()> {
        if let Some((uid, gid)) = self.job.chown.or(owner) {
            chownat(
                dir,
                name,
                Some(Uid::from_raw_unchecked(uid)),
                Some(Gid::from_raw_unchecked(gid)),
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
        }
        if mode {
            // The node was just made in the destination, which only this
            // worker writes: it is not a link.
            let mode = self.job.chmod.unwrap_or(st.st_mode & 0o7777);
            rustix::fs::chmodat(dir, name, Mode::from_raw_mode(mode), AtFlags::empty())?;
        }
        utimensat(
            dir,
            name,
            &stamp(st.st_mtime, st.st_mtime_nsec as i64),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        Ok(())
    }

    fn spend(&mut self, bytes: u64, entries: u64) -> io::Result<()> {
        self.cancel.check()?;
        let b = self.bytes.saturating_add(bytes);
        let e = self.entries.saturating_add(entries);
        let limits = self.job.limits;
        if b > limits.max_bytes {
            return Err(invalid(format!(
                "more than {} bytes to write: refused",
                limits.max_bytes
            )));
        }
        if e > limits.max_entries {
            return Err(invalid(format!(
                "more than {} entries to extract: refused",
                limits.max_entries
            )));
        }
        self.bytes = b;
        self.entries = e;
        Ok(())
    }

    /// Note what each directory of the path `--parents` keeps of the source
    /// `rel` is like (the source itself too when it is a directory), for
    /// those the copy makes below `dst`.
    fn note_source_dirs(
        &mut self,
        root: BorrowedFd<'_>,
        dst: &str,
        rel: &str,
        pivot: usize,
        is_dir: bool,
    ) -> io::Result<()> {
        let comps: Vec<&str> = parts(rel).collect();
        let end = comps.len() - usize::from(!is_dir);
        for i in pivot..end {
            let (dir, st) = open_dir_of(root, &comps[..=i].join("/"))?;
            let kept = comps[pivot..=i].join("/");
            let made = format!("{}/{kept}", dst.trim_end_matches('/'));
            self.source_dirs
                .insert(made, (st, kept_xattrs(dir.as_fd())?));
            self.note_change(dir.as_fd())?;
        }
        Ok(())
    }

    /// Whether the source node `fd` (a file, a link, or a directory whose
    /// listing was read) changed since `job.unchanged_since`: looked at
    /// once it is copied, so a change during the copy is seen too.
    fn note_change(&mut self, fd: BorrowedFd<'_>) -> io::Result<()> {
        if let (Some(since), false) = (self.job.unchanged_since, self.copied.changed) {
            self.copied.changed = changed_since(&fstat(fd)?, since);
        }
        Ok(())
    }

    /// The directories and links on the way to the path `rel` of the
    /// context are nodes of the copy too: a directory swapped for another or
    /// a retargeted link changes what the path names, whatever the times of
    /// what it names.
    fn note_path(&mut self, root: BorrowedFd<'_>, rel: &str) -> io::Result<()> {
        if self.job.unchanged_since.is_none() || self.copied.changed {
            return Ok(());
        }
        let mut noted = Ok(());
        let found = walk_in_root(root, rel, |_, fd, _| {
            if noted.is_ok() {
                noted = self.note_change(fd);
            }
        });
        match found {
            Ok((_, false)) => {}
            // (a path that resolved when it was first opened and no longer
            // does changed meanwhile)
            Ok(_) => self.copied.changed = true,
            Err(e) if missing(&e) || e.raw_os_error() == Some(libc::ELOOP) => {
                self.copied.changed = true
            }
            Err(e) => return Err(e),
        }
        noted
    }

    /// Whether the directory `rel` of the context, which a glob looked in,
    /// changed since `job.unchanged_since`.
    fn note_listed(&mut self, root: BorrowedFd<'_>, rel: &str) -> io::Result<()> {
        // (the root is on no path)
        if rel.is_empty() {
            return self.note_change(root);
        }
        self.note_path(root, rel)
    }

    /// Copy the node `node` to `name` in `dst`, the directory `at` of the
    /// destination.
    fn copy_node(
        &mut self,
        node: Node<'_>,
        dst: BorrowedFd<'_>,
        at: &Path,
        name: &OsStr,
    ) -> io::Result<()> {
        let Node { src, open, st, rel } = node;
        match kind(st) {
            FileType::Directory => {
                let (out, _) = self.open_dir(dst, name, 0o700)?;
                self.copy_contents(src, st, rel, "", out.as_fd(), &at.join(name))?;
                self.finish(out.as_fd(), st, self.owner(st))?;
                copy_xattrs(open_listing(src, st)?.as_fd(), out.as_fd())
            }
            _ => self.copy_leaf(Node { src, open, st, rel }, dst, at, name),
        }
    }

    /// [`remove_tree`] of what another node is about to replace: a large
    /// file that was copied there is not one any more (of a directory: all
    /// are forgotten, it is rare).
    fn remove(&self, dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
        plain_name(name)?;
        match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if kind(&st) == FileType::Directory => {
                self.large.borrow_mut().clear();
                self.large_made.borrow_mut().clear();
            }
            Ok(st) => {
                if self.large_made.borrow_mut().remove(&st.st_ino).is_some() {
                    self.large.borrow_mut().retain(|f| f.made != st.st_ino);
                }
            }
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        remove_tree(dir, name)
    }

    /// Copy a node that is not a directory to `name` in `dst`.
    fn copy_leaf(
        &mut self,
        node: Node<'_>,
        dst: BorrowedFd<'_>,
        at: &Path,
        name: &OsStr,
    ) -> io::Result<()> {
        let src = node.src;
        self.copy_leaf_node(node, dst, at, name)?;
        self.note_change(src.as_fd())
    }

    fn copy_leaf_node(
        &mut self,
        node: Node<'_>,
        dst: BorrowedFd<'_>,
        at: &Path,
        name: &OsStr,
    ) -> io::Result<()> {
        let Node { src, open, st, rel } = node;
        match kind(st) {
            FileType::RegularFile => {
                let source = (st.st_dev, st.st_ino);
                if let Some((dir, first, ino)) = self.linked.get(&source) {
                    // (unless its copy, or a directory to it, was replaced
                    // since)
                    let dir = openat2_retry(
                        self.root,
                        if dir.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            dir
                        },
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                        BENEATH,
                    );
                    if let Ok(dir) = dir {
                        if statat(&dir, first.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
                            .is_ok_and(|now| now.st_ino == *ino)
                        {
                            self.remove(dst, name)?;
                            let first = first.as_os_str();
                            linkat(&dir, first, dst, name, AtFlags::empty())?;
                            if st.st_size.max(0) as u64 >= KNOWN_MIN {
                                self.note_link(*ino, at, name);
                            }
                            return Ok(());
                        }
                    }
                }
                self.spend(st.st_size.max(0) as u64, 0)?;
                self.remove(dst, name)?;
                let input = open.open(st)?;
                let out = openat(
                    dst,
                    name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )?;
                let attrs = input.try_clone()?;
                // (the holes of the file stay holes)
                sparse::copy_file(
                    &std::fs::File::from(input),
                    &std::fs::File::from(out.try_clone()?),
                    st.st_size.max(0) as u64,
                    || self.cancel.check(),
                )?;
                self.finish(out.as_fd(), st, self.owner(st))?;
                copy_xattrs(attrs.as_fd(), out.as_fd())?;
                self.note_large(attrs.as_fd(), out.as_fd(), st, at, name)?;
                if st.st_nlink > 1 {
                    let copy = (at.to_path_buf(), name.to_owned(), fstat(&out)?.st_ino);
                    self.linked.insert(source, copy);
                }
                Ok(())
            }
            FileType::Symlink => {
                self.remove(dst, name)?;
                let target = readlinkat(src, "", Vec::new())?;
                symlinkat(target.as_c_str(), dst, name)?;
                self.finish_named(dst, name, st, self.owner(st), false)
            }
            FileType::Fifo => {
                self.remove(dst, name)?;
                make_fifo(dst, name)?;
                self.finish_named(dst, name, st, self.owner(st), true)
            }
            // Devices are not created (the worker cannot: see the worker),
            // sockets are not copied: the step says which.
            _ => {
                match rel {
                    Some(rel) => self.copied.skip(rel),
                    None => self.copied.skip(&name.to_string_lossy()),
                }
                Ok(())
            }
        }
    }

    /// Whether where a copy of the node of `st` is put matters later.
    fn placed(&self, st: &Stat) -> bool {
        st.st_nlink > 1 || (self.job.report && st.st_size.max(0) as u64 >= KNOWN_MIN)
    }

    /// Say that the file `input`, seen as `st`, was copied to `name` in
    /// `at`, if it is large and did not change while it was.
    fn note_large(
        &self,
        input: BorrowedFd<'_>,
        out: BorrowedFd<'_>,
        st: &Stat,
        at: &Path,
        name: &OsStr,
    ) -> io::Result<()> {
        let id = Id::of(st);
        if !self.job.report || id.size() < KNOWN_MIN || Id::of(&fstat(input)?) != id {
            return Ok(());
        }
        if let Some(path) = at.join(name).to_str() {
            let made = fstat(out)?.st_ino;
            self.large_made.borrow_mut().insert(made, id);
            self.large.borrow_mut().push(LargeFile {
                path: path.to_string(),
                id,
                made,
            });
        }
        Ok(())
    }

    /// `name` in `at` is another name of the copy with the inode `made`.  A
    /// layer gives the content to the first of its names in the order of
    /// the tar, which may be this one: the commit is told of both.
    fn note_link(&self, made: u64, at: &Path, name: &OsStr) {
        let path = at.join(name);
        if let (Some(&id), Some(path)) = (self.large_made.borrow().get(&made), path.to_str()) {
            self.large.borrow_mut().push(LargeFile {
                path: path.to_string(),
                id,
                made,
            });
        }
    }

    /// Copy what the directory `src` (opened with `O_PATH`, seen as `st`)
    /// holds into the directory `out`, and all below it: the walk of the
    /// source, a [`Cursor`] on the destination.  `rel` is its path in the
    /// context and `below` the one `--exclude` knows it by.
    fn copy_contents(
        &mut self,
        src: &OwnedFd,
        st: &Stat,
        rel: Option<&str>,
        below: &str,
        out: BorrowedFd<'_>,
        at: &Path,
    ) -> io::Result<()> {
        let mut w = CopyWalk {
            d: &mut *self,
            dst: Cursor::new(rustix::io::fcntl_dupfd_cloexec(out, 0)?)?,
            at: at.to_path_buf(),
        };
        let state = CopyDir {
            rel: rel.map(str::to_string),
            below: below.to_string(),
            st: *st,
            ignored: false,
            created: false,
        };
        // (the depth is checked by the walk's entries: the message is ours)
        Walk {
            max_depth: MAX_DEPTH + 1,
            sorted: true,
            skip_gone: false,
            lenient: false,
        }
        .run(open_listing(src, st)?, state, &mut w)?;
        self.note_change(src.as_fd())
    }
}

/// What the walk of a source keeps of a directory it is in.
struct CopyDir {
    /// its path in the context, for the ignore patterns
    rel: Option<String>,
    /// its path as the `--exclude` patterns know it
    below: String,
    st: Stat,
    /// An ignored directory that is walked for what a `!` pattern takes back
    /// from it, and whether the copy made it.
    ignored: bool,
    created: bool,
}

/// The copy of a source tree: the source is walked, the destination
/// follows with a cursor of its own.
struct CopyWalk<'d, 'a> {
    d: &'d mut Dest<'a>,
    dst: Cursor,
    /// Where the destination of the walk is in the destination.
    at: PathBuf,
}

impl Visit for CopyWalk<'_, '_> {
    type Dir = CopyDir;

    fn entry(
        &mut self,
        dir: BorrowedFd<'_>,
        child: &OsStr,
        _: &Stat,
        depth: usize,
        parent: &mut CopyDir,
    ) -> io::Result<Option<CopyDir>> {
        if depth + 1 > MAX_DEPTH {
            return Err(invalid(format!(
                "the tree is nested deeper than {MAX_DEPTH} directories"
            )));
        }
        let d = &mut *self.d;
        // (an image is bounded in its entries, as an archive is)
        if d.job.source == Source::Image {
            d.spend(0, 1)?;
        }
        let (child_rel, below) = match &parent.rel {
            Some(r) => {
                let n = child.to_str().ok_or_else(|| {
                    invalid(format!("`{r}/{}` is not UTF-8", child.to_string_lossy()))
                })?;
                (Some(join(r, n)), join(&parent.below, n))
            }
            None => (None, String::new()),
        };
        let left = child_rel
            .as_deref()
            .map(|p| LeftOut::of(&d.ignore, p, &d.exclude, &below))
            .unwrap_or_default();
        if child_rel.is_some() && !left.ignored {
            d.kept += 1;
        }
        let ignored = left.out;
        let fd = openat(
            dir,
            child,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let cst = fstat(&fd)?;
        if is_hidden(&d.job.hidden, &cst) {
            return Ok(None);
        }
        let is_dir = kind(&cst) == FileType::Directory;
        if !ignored && !is_dir {
            let open = Opener::At(dir, child);
            let node = Node {
                src: &fd,
                open: &open,
                st: &cst,
                rel: child_rel.as_deref(),
            };
            // (only some files are remembered by where they are)
            let at = match d.placed(&cst) {
                true => self.at.join(self.dst.path().iter().collect::<PathBuf>()),
                false => PathBuf::new(),
            };
            d.copy_leaf(node, self.dst.fd(), &at, child)?;
            return Ok(None);
        }
        // An ignored directory: what a `!` pattern takes back from it is
        // copied, the directory kept only if something is.
        if !is_dir || (ignored && !left.entered) {
            return Ok(None);
        }
        let (sub, created) = d.open_dir(self.dst.fd(), child, 0o700)?;
        self.dst.adopt(child, sub)?;
        Ok(Some(CopyDir {
            rel: child_rel,
            below,
            st: cst,
            ignored,
            created,
        }))
    }

    fn leave(
        &mut self,
        _: BorrowedFd<'_>,
        _: &mut CopyDir,
        name: &OsStr,
        dir: OwnedFd,
        state: CopyDir,
    ) -> io::Result<()> {
        let (_, sub) = self.dst.ascend()?;
        self.d.note_change(dir.as_fd())?;
        if state.ignored {
            // (one that was there is left as it is, as BuildKit leaves it)
            if !state.created {
                return Ok(());
            }
            if list(sub.as_fd())?.is_empty() {
                drop(sub);
                unlinkat(self.dst.fd(), name, AtFlags::REMOVEDIR)?;
            } else {
                self.d
                    .finish(sub.as_fd(), &state.st, self.d.owner(&state.st))?;
            }
            return Ok(());
        }
        self.d
            .finish(sub.as_fd(), &state.st, self.d.owner(&state.st))?;
        copy_xattrs(dir.as_fd(), sub.as_fd())
    }
}

/// What the ignore file and `--exclude` make of a path below a source.
#[derive(Default)]
struct LeftOut {
    /// The ignore file leaves it out.
    ignored: bool,
    /// One of them leaves it out.
    out: bool,
    /// Left out, but a directory that `!` patterns may take something back
    /// from.
    entered: bool,
}

impl LeftOut {
    /// Of the path `rel` of the context, `below` for the excludes.
    fn of(ignore: &Ignore, rel: &str, exclude: &Ignore, below: &str) -> Self {
        let ignored = ignore.ignored(rel);
        let excluded = exclude.ignored(below);
        LeftOut {
            ignored,
            out: ignored || excluded,
            entered: (!ignored || ignore.may_take_back(rel))
                // (BuildKit's copy looks into every excluded directory
                // as soon as there is an exception)
                && (!excluded || exclude.has_exceptions()),
        }
    }
}

/// The paths of the tree that `pattern` matches, sorted, as Go's
/// `filepath.Glob` matches them for buildah: a glob component is matched
/// against the names of the directories matched so far, and what follows
/// the first one must exist in them (a match that is a file, a directory
/// without the next name, or one the process is refused, gives nothing; the
/// worker keeps `CAP_DAC_OVERRIDE`, so it reads the directories whatever
/// their modes, as podman does).  A link on the way is resolved in the tree,
/// never out of it, and `..` stays at its root.  The directories looked in
/// go to `listed`: a name added to or removed from one of them changes what
/// the pattern matches.  A `hidden` directory is not in the tree, so no
/// name of it matches.
fn expand_glob(
    root: BorrowedFd<'_>,
    pattern: &str,
    hidden: &[(u64, u64)],
    listed: &mut Vec<String>,
) -> io::Result<Vec<String>> {
    let mut found = vec![String::new()];
    let mut globbed = false;
    for c in parts(&clean_path(pattern)) {
        let glob = has_glob(c);
        globbed |= glob;
        // (the path up to the first glob is opened by what follows)
        if !globbed {
            for p in &mut found {
                *p = join(p, c);
            }
            continue;
        }
        let mut next = Vec::new();
        for p in found {
            // (to look a name up takes no permission to list)
            let access = if glob { OFlags::RDONLY } else { OFlags::PATH };
            let dir = match openat_in_root(
                root,
                if p.is_empty() { "." } else { p.as_str() },
                access | OFlags::DIRECTORY,
                ResolveFlags::empty(),
            ) {
                Ok(d) => d,
                Err(
                    rustix::io::Errno::NOENT
                    | rustix::io::Errno::NOTDIR
                    | rustix::io::Errno::LOOP
                    | rustix::io::Errno::ACCESS,
                ) => continue,
                Err(e) => return Err(e.into()),
            };
            let mut add = |name: &str| {
                if !hidden.is_empty()
                    && statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|st| is_hidden(hidden, &st))
                {
                    return Ok(());
                }
                if next.len() == MAX_MATCHES {
                    return Err(invalid(format!("`{pattern}` matches too many files")));
                }
                next.push(join(&p, name));
                Ok(())
            };
            if glob {
                for name in list(dir.as_fd())? {
                    let Some(n) = name.to_str() else { continue };
                    if fnmatch(c, n) {
                        add(n)?;
                    }
                }
            } else {
                match statat(&dir, c, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(_) => add(c)?,
                    Err(rustix::io::Errno::NOENT | rustix::io::Errno::ACCESS) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            // (its path, not its descriptor: there may be very many)
            listed.push(p);
        }
        found = next;
    }
    found.sort();
    Ok(found)
}

/// `name` below the path `dir` of the context (`""`: its root).
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// A fifo `name` in `dir`, mode 0600 until it is finished.
fn make_fifo(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    rustix::fs::mknodat(dir, name, FileType::Fifo, Mode::from_raw_mode(0o600), 0)?;
    Ok(())
}

/// How ADD reads the file to extract it, `None` for one it copies as it is:
/// only a tar, compressed or not, is extracted, which, as BuildKit, is what
/// gives a first entry once decompressed.
fn extracted_as(open: &Opener<'_>, st: &Stat) -> io::Result<Option<&'static str>> {
    let file = std::fs::File::from(open.open(st)?);
    let mut head = [0u8; 512];
    let n = std::os::unix::fs::FileExt::read_at(&file, &mut head, 0)?;
    // (no magic: a tar of any format, V7 too, which only its first header
    // tells, by its checksum, as for Go's reader)
    let k = archive_kind(&head[..n]).unwrap_or("tar");
    let first = tar::Archive::new(decompress(k, Box::new(file))?)
        .entries()?
        .next()
        .is_some_and(|e| e.is_ok());
    Ok(first.then_some(k))
}

/// Whether the first bytes are those of an archive ADD extracts.
pub(super) fn archive_kind(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(&[0x1f, 0x8b]) {
        Some("gzip")
    } else if let Some(format) = velarx_archive::external::format_of(head) {
        Some(format)
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some("zstd")
    } else if head.len() >= 262 && &head[257..262] == b"ustar" {
        Some("tar")
    } else {
        None
    }
}

/// `r`, compressed as `kind` says, decompressed.  (A box, so that there is
/// one decompressor of each kind whatever is read.)
fn decompress<'a>(kind: &str, r: Box<dyn Read + 'a>) -> io::Result<Box<dyn Read + 'a>> {
    use velarx_tarsplit::decompress::Padded;
    Ok(match kind {
        // the system programs (see `external`)
        "bzip2" | "xz" => return velarx_archive::external::decompress(kind, r),
        "gzip" => Box::new(Padded::gzip(io::BufReader::new(r))),
        "zstd" => Box::new(Padded::zstd(io::BufReader::new(r))?),
        _ => Box::new(io::BufReader::new(r)),
    })
}

/// The owner given to a node, if not the worker's.
type Owner = Option<(u32, u32)>;
/// The xattrs of an entry to set: names and values.
type Xattrs = Vec<(Vec<u8>, Vec<u8>)>;

/// How the paths of a tar stream are placed.
enum Placement<'a> {
    /// Below the root as they are.
    AsIs,
    /// Below the directory `dst` (absolute in the image).
    Under(&'a str),
}

impl Dest<'_> {
    /// Extract the tar archive `file`, compressed as `kind` says
    /// ([`archive_kind`]).  A compressed one is read to its end, past that
    /// of the tar, at most what is left of `max_bytes`: only there does the
    /// decompressor check the last of it, and a corrupt archive is no
    /// archive to take a part of.  (BuildKit stops at the end of the tar.)
    fn unpack(
        &mut self,
        kind: &str,
        file: impl Read,
        place: Placement<'_>,
        keep_owners: bool,
    ) -> io::Result<()> {
        // (the input is stopped too: a decompressor may read much of it
        // before it gives anything)
        let mut r = decompress(kind, Box::new(self.cancel.io(file)))?;
        self.extract(&mut r, place, keep_owners)?;
        if kind == "tar" {
            return Ok(());
        }
        let max = self.job.limits.max_bytes.saturating_sub(self.bytes);
        let mut rest = self.cancel.io(r).take(max.saturating_add(1));
        if io::copy(&mut rest, &mut io::sink())? > max {
            return Err(invalid(format!(
                "more than the {max} bytes left of the limit after the end of the archive: refused"
            )));
        }
        Ok(())
    }

    /// Extract a tar stream.  `keep_owners`: the owners of the archive,
    /// otherwise the worker's (or `--chown`).
    fn extract(&mut self, r: impl Read, place: Placement<'_>, keep_owners: bool) -> io::Result<()> {
        let mut ar = velarx_wire::sparse::archive(self.cancel.io(r));
        // Directories get their mode, owner and times once what they hold
        // is written.
        let mut dirs: Vec<(String, Stat, Owner, Xattrs)> = Vec::new();
        for entry in ar.entries()? {
            let mut entry = entry?;
            let raw = velarx_wire::sparse::path(&mut entry)?;
            let mut comps: Vec<String> = Vec::new();
            for c in raw.components() {
                match c {
                    Component::Normal(n) => comps.push(
                        n.to_str()
                            .ok_or_else(|| invalid(format!("`{}` is not UTF-8", raw.display())))?
                            .to_string(),
                    ),
                    Component::CurDir | Component::RootDir => {}
                    _ => {
                        return Err(invalid(format!(
                            "invalid path in the archive: {}",
                            raw.display()
                        )))
                    }
                }
            }
            let path = match &place {
                Placement::AsIs => comps.join("/"),
                Placement::Under(dst) => {
                    let mut p: Vec<&str> = parts(dst).collect();
                    p.extend(comps.iter().map(String::as_str));
                    p.join("/")
                }
            };
            if path.is_empty() || path.split('/').count() > MAX_DEPTH {
                continue;
            }
            let (parent, name) = match path.rsplit_once('/') {
                Some((p, n)) => (p, n),
                None => ("", path.as_str()),
            };
            let dir = self.open_path(parent)?;
            let name = OsStr::new(name);
            let size = match velarx_wire::sparse::real_size(&mut entry)? {
                Some(real) => real,
                None => entry.header().entry_size().unwrap_or(0),
            };
            self.spend(size, 1)?;
            let h = entry.header();
            let owner = keep_owners
                .then(|| Some((h.uid().ok()? as u32, h.gid().ok()? as u32)))
                .flatten();
            let mtime = h.mtime().unwrap_or(0).min(i64::MAX as u64) as i64;
            let mode = h.mode().unwrap_or(0o644) & 0o7777;
            let st = fake_stat(mode, mtime);
            let mut xattrs = Vec::new();
            if let Some(exts) = entry.pax_extensions()? {
                for ext in exts {
                    let ext = ext?;
                    if let Some(n) = ext.key_bytes().strip_prefix(b"SCHILY.xattr.") {
                        if copied_xattr(n) && ext.value_bytes().len() <= MAX_XATTR_VALUE {
                            xattrs.push((n.to_vec(), ext.value_bytes().to_vec()));
                        }
                    }
                }
            }
            let h = entry.header();
            match h.entry_type() {
                tar::EntryType::Directory => {
                    self.open_dir(dir.as_fd(), name, 0o700)?;
                    dirs.push((path.clone(), st, owner, xattrs));
                }
                tar::EntryType::Regular
                | tar::EntryType::Continuous
                | tar::EntryType::GNUSparse => {
                    self.remove(dir.as_fd(), name)?;
                    let out = openat(
                        &dir,
                        name,
                        OFlags::WRONLY
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o600),
                    )?;
                    velarx_wire::sparse::copy(
                        &mut entry,
                        &mut std::fs::File::from(out.try_clone()?),
                        self.job.limits.max_bytes,
                    )?;
                    self.finish(out.as_fd(), &st, owner)?;
                    for (n, v) in &xattrs {
                        set_xattr(out.as_fd(), n, v)?;
                    }
                }
                tar::EntryType::Symlink => {
                    let target = entry
                        .link_name_bytes()
                        .ok_or_else(|| invalid(format!("the link `{path}` has no target")))?
                        .into_owned();
                    self.remove(dir.as_fd(), name)?;
                    symlinkat(OsStr::from_bytes(&target), &dir, name)?;
                    self.finish_named(dir.as_fd(), name, &st, owner, false)?;
                }
                tar::EntryType::Link => {
                    let target = entry
                        .link_name()?
                        .ok_or_else(|| invalid(format!("the link `{path}` has no target")))?
                        .into_owned();
                    self.hard_link(&target, &place, dir.as_fd(), name)?;
                }
                tar::EntryType::Fifo => {
                    self.remove(dir.as_fd(), name)?;
                    make_fifo(dir.as_fd(), name)?;
                    self.finish_named(dir.as_fd(), name, &st, owner, true)?;
                }
                // Devices are not created (see the worker): the step says
                // which.
                tar::EntryType::Char | tar::EntryType::Block => self.copied.skip(&path),
                _ => {}
            }
        }
        for (path, st, owner, xattrs) in dirs.iter().rev() {
            // Replaced by a later entry: nothing to do.
            if let Ok(fd) = openat2_retry(
                self.root,
                path.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                BENEATH,
            ) {
                self.finish(fd.as_fd(), st, *owner)?;
                for (n, v) in xattrs {
                    set_xattr(fd.as_fd(), n, v)?;
                }
            }
        }
        Ok(())
    }

    /// A hard link to a regular file the archive extracted already.
    fn hard_link(
        &self,
        target: &Path,
        place: &Placement<'_>,
        dir: BorrowedFd<'_>,
        name: &OsStr,
    ) -> io::Result<()> {
        let mut comps: Vec<String> = Vec::new();
        for c in target.components() {
            match c {
                Component::Normal(n) => comps.push(n.to_string_lossy().into_owned()),
                Component::CurDir | Component::RootDir => {}
                _ => {
                    return Err(invalid(format!(
                        "invalid link target `{}`",
                        target.display()
                    )))
                }
            }
        }
        let path = match place {
            Placement::AsIs => comps.join("/"),
            Placement::Under(dst) => format!("{}/{}", dst.trim_start_matches('/'), comps.join("/")),
        };
        let (parent, base) = match path.trim_start_matches('/').rsplit_once('/') {
            Some((p, b)) => (p.to_string(), b.to_string()),
            None => (String::new(), path.trim_start_matches('/').to_string()),
        };
        let from = openat2_retry(
            self.root,
            if parent.is_empty() {
                "."
            } else {
                parent.as_str()
            },
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            BENEATH,
        )?;
        let st = statat(&from, base.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        if kind(&st) != FileType::RegularFile {
            return Err(invalid(format!(
                "the hard link target `{}` is not a file",
                target.display()
            )));
        }
        self.remove(dir, name)?;
        linkat(&from, base.as_str(), dir, name, AtFlags::empty())?;
        Ok(())
    }
}

fn fake_stat(mode: u32, mtime: i64) -> Stat {
    let mut st: Stat = velarx_sys::fs::zeroed_stat();
    st.st_mode = mode as _;
    st.st_mtime = mtime as _;
    st
}

/// Run a job: `dest` is the new directory, `source` the context or image
/// directory, or the archive to extract.
pub fn run(
    job: &CopyJob,
    dest: BorrowedFd<'_>,
    source: OwnedFd,
    cancel: &Cancel,
) -> io::Result<Copied> {
    let mut d = Dest {
        root: dest,
        job,
        ignore: Ignore::parse(&job.ignore.join("\n")),
        exclude: Ignore::parse(&job.exclude.join("\n")),
        created: Default::default(),
        source_dirs: Default::default(),
        bytes: Default::default(),
        entries: Default::default(),
        cancel,
        copied: Default::default(),
        kept: 0,
        linked: Default::default(),
        large: Default::default(),
        large_made: Default::default(),
    };
    run_dest(&mut d, source)?;
    d.copied.large = d.large.take();
    for (path, mtime) in d.created.iter().rev() {
        let fd = openat2_retry(
            dest,
            path.trim_start_matches('/'),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            BENEATH,
        )?;
        futimens(&fd, &stamp(*mtime, 0))?;
    }
    Ok(d.copied)
}

fn run_dest(d: &mut Dest<'_>, source: OwnedFd) -> io::Result<()> {
    let job = d.job;
    match job.source {
        Source::Unpack => {
            // A context may come compressed; the stream is a pipe: its head
            // is read and put back in front of the rest.
            let mut file = std::fs::File::from(source);
            let mut head = Vec::with_capacity(512);
            (&mut file).take(512).read_to_end(&mut head)?;
            let kind = archive_kind(&head).filter(|k| *k != "tar");
            let stream = io::Cursor::new(head).chain(file);
            match kind {
                Some(k) => d.unpack(k, stream, Placement::AsIs, false),
                None => d.extract(stream, Placement::AsIs, false),
            }
        }
        Source::Context | Source::Image => {
            let mut listed = Vec::new();
            let matches = context_matches(job, &d.ignore, source.as_fd(), &mut listed)?;
            let several = matches.iter().map(|(_, f)| f.len()).sum::<usize>() > 1;
            for (item, found) in matches {
                // (with nothing taken back from the directories the ignore
                // file leaves out, there is no source)
                let taken_back = found.iter().all(|m| m.taken_back);
                let kept = d.kept;
                for found in found {
                    copy_source(d, source.as_fd(), item, &found, several)?;
                }
                if taken_back && d.kept == kept {
                    return Err(not_found(&item.src));
                }
            }
            // (a match of a glob removed since the digest is not copied:
            // its directory says it)
            for dir in &listed {
                d.note_listed(source.as_fd(), dir)?;
            }
            Ok(())
        }
    }
}

/// A path of the tree an item copies.
struct Match {
    /// As the item names it: what the copy is named by.
    rel: String,
    /// Where its links lead, a path without any: what the ignore patterns
    /// were asked about, and what is opened.
    to: PathBuf,
    /// The ignore file leaves this directory out, but for what a `!`
    /// pattern takes back from it.
    taken_back: bool,
}

impl Match {
    /// What was matched, opened: no link is followed, so it is what is at
    /// the path the patterns allowed.
    fn open(&self, root: BorrowedFd<'_>) -> io::Result<OwnedFd> {
        let mut flags = OFlags::PATH;
        if self.taken_back {
            flags |= OFlags::DIRECTORY;
        }
        open_resolved(root, &self.to, flags)
    }
}

/// The paths of the tree that each item of a job copies.
fn context_matches<'a>(
    job: &'a CopyJob,
    ignore: &Ignore,
    root: BorrowedFd<'_>,
    listed: &mut Vec<String>,
) -> io::Result<Vec<(&'a Item, Vec<Match>)>> {
    let mut matches = Vec::new();
    for item in &job.items {
        let found = if !item.literal && has_glob(&item.src) {
            expand_glob(root, &item.src, &job.hidden, listed)?
        } else {
            vec![parts(&item.src).collect::<Vec<_>>().join("/")]
        };
        let mut kept = Vec::new();
        for rel in found {
            // What the ignore file leaves out is not in the context.
            match in_context(root, ignore, &job.hidden, &rel) {
                Ok(m) => kept.extend(m),
                Err(e) if missing(&e) => return Err(not_found(&item.src)),
                Err(e) => return Err(e),
            }
        }
        if kept.is_empty() {
            return Err(not_found(&item.src));
        }
        matches.push((item, kept));
    }
    Ok(matches)
}

/// The version of what [`digest`] answers: changed with the walk or the
/// encoding, so that a digest kept by an earlier one is not used.
pub const DIGEST_VERSION: u32 = 2;

/// The key of what a job copies, before it is copied: the digest of the
/// bytes `velarx_copykey_core` makes of the job's parameters and of a record
/// of each node the copy reads, in the order of the walk: the paths each
/// item matches and, for every node, its name, type, the owner, mode and
/// xattrs the copy gives it (a mount: all it shows), the content or target,
/// and the hard links.  What a copy leaves out (the ignored and excluded
/// paths, the devices and sockets) is not read; what it may take back from an ignored directory (a
/// `!` pattern) is.  Not the times: as with BuildKit, a step the cache has
/// keeps the layer it has, whatever the times of the sources are now.
/// Equal digests make copies that differ in their times at most, whether
/// the sources are a context or the files of a stage or an image.
pub fn digest(job: &CopyJob, source: OwnedFd) -> io::Result<String> {
    digest_cached(job, source, None)
}

/// [`digest`] of a context, `job.cache` set, with the table of its files in
/// `table`: a file it remembers is not read.  The table of the files of
/// this walk replaces it.
pub fn digest_cached(
    job: &CopyJob,
    source: OwnedFd,
    table: Option<&std::fs::File>,
) -> io::Result<String> {
    use sha2::Digest;
    let cache = match job.cache.zip(table) {
        Some((horizon, table)) => Some(Cache {
            horizon,
            old: Table::read(table)?,
            new: Table::default(),
            dev: fstat(&source)?.st_dev,
        }),
        None => None,
    };
    let (hasher, _, cache) = digest_walk(job, source, None, cache)?;
    if let (Some(cache), Some(table)) = (cache, table) {
        cache.new.write(table)?;
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Whether a node that [`digest`] reads for `job`, or a link on the way to
/// one, changed (its ctime) at or after `job.unchanged_since`: for what is
/// mounted where it is, once the step is over, the digest taken before it
/// may then not be of what it saw.  A name added to or removed from a
/// directory read changes it, an ignored one too.  Nothing is read but what
/// the times are of.  The sources of `job` are names, not patterns.
pub fn changed(job: &CopyJob, source: OwnedFd) -> io::Result<bool> {
    Ok(digest_walk(job, source, job.unchanged_since, None)?.1)
}

fn owner_of((uid, gid): (u32, u32)) -> key::Owner {
    key::Owner { uid, gid }
}

/// What of `job` the digest of its sources depends on (see [`digest`]):
/// two jobs with the same answer read the same of the same files.
pub fn job_digest(job: &CopyJob) -> String {
    use sha2::Digest;
    let mut bytes = Vec::new();
    key::encode_params(&params(job), &mut bytes);
    hex::encode(sha2::Sha256::digest(&bytes))
}

/// The parameters of `job` as the key has them.  Not the limits, which say
/// only whether a job fails.
fn params(job: &CopyJob) -> key::Params {
    let texts = |t: &[String]| t.iter().map(|s| s.as_bytes().to_vec()).collect();
    key::Params {
        image: job.source == Source::Image,
        add: job.add,
        mounted: job.mounted,
        chown: job.chown.map(owner_of),
        chmod: job.chmod,
        items: job
            .items
            .iter()
            .map(|i| key::Item {
                src: i.src.as_bytes().to_vec(),
                literal: i.literal,
                dst: i.dst.as_bytes().to_vec(),
                dest_dir: i.dest_dir,
                pivot: i.pivot.map(|p| p as u64),
            })
            .collect(),
        parents: job
            .parents
            .iter()
            .map(|p| key::ParentDir {
                path: p.path.as_bytes().to_vec(),
                mode: p.mode,
                uid: p.uid,
                gid: p.gid,
                mtime: p.mtime as u64,
            })
            .collect(),
        ignore: texts(&job.ignore),
        exclude: texts(&job.exclude),
    }
}

/// The walk of [`digest`], hashed, and, `since` given, that of [`changed`].
fn digest_walk(
    job: &CopyJob,
    source: OwnedFd,
    since: Option<(i64, i64)>,
    cache: Option<Cache>,
) -> io::Result<(sha2::Sha256, bool, Option<Cache>)> {
    use sha2::{Digest, Sha256};
    if job.source == Source::Unpack {
        return Err(invalid("an archive has no digest".into()));
    }
    let ignore = Ignore::parse(&job.ignore.join("\n"));
    let exclude = Ignore::parse(&job.exclude.join("\n"));
    let mut h = Digester {
        job,
        hasher: Sha256::new(),
        out: Vec::new(),
        records: 0,
        pending: Vec::new(),
        linked: Default::default(),
        ignore: &ignore,
        exclude: &exclude,
        source: String::new(),
        below: String::new(),
        since,
        changed: false,
        buf: vec![0u8; 64 * sparse::HOLE_BLOCK],
        cache,
    };
    key::encode_params(&params(job), &mut h.out);
    h.flush_out();
    let root = source.as_fd();
    let matches = context_matches(job, &ignore, root, &mut Vec::new())?;
    let several = matches.iter().map(|(_, f)| f.len()).sum::<usize>() > 1;
    for (item, found) in matches {
        h.emit(key::Record::Source(found.len() as u64));
        for m in found {
            let src = m.open(root)?;
            let st = fstat(&src)?;
            h.below = below_source(item, &m.rel);
            // (as text, for the patterns)
            h.source = m.to.to_string_lossy().into_owned();
            // (the directories and links on the way: swapped for others,
            // the source is another one)
            if since.is_some() {
                walk_in_root(root, &m.rel, |_, _, st| h.note_change(st))?;
            }
            // (a source itself is excluded as `copy_source` says)
            if !h.below.is_empty()
                && exclude.ignored(&h.below)
                && !(kind(&st) == FileType::Directory && exclude.has_exceptions())
            {
                h.note_change(&st);
                continue;
            }
            // (the directories `--parents` makes like the sources')
            if let Some(pivot) = item.pivot {
                h.parents(root, &m.rel, pivot, kind(&st) == FileType::Directory)?;
            }
            // (the name of a file is that of its copy into a directory;
            // that of a mounted source is seen nowhere)
            let name = match item.pivot {
                _ if job.mounted => "",
                Some(_) => m.rel.as_str(),
                None if item.dest_dir || several => m.rel.rsplit('/').next().unwrap_or_default(),
                None => "",
            };
            let to = h.source.clone();
            h.node(&src, &Opener::InRoot(root, &m.to), &st, name, to)?;
        }
    }
    Ok((h.hasher, h.changed, h.cache))
}

/// What the walk of a digest keeps of a directory it is in.
struct DigestDir {
    /// Its path in the source, for the patterns.
    path: String,
    /// Left out, but walked for what is taken back from it.
    taken_back: bool,
}

/// The digest is a walk of the sources.
impl Visit for Digester<'_> {
    type Dir = DigestDir;

    fn entry(
        &mut self,
        dir: BorrowedFd<'_>,
        child: &OsStr,
        st: &Stat,
        depth: usize,
        parent: &mut DigestDir,
    ) -> io::Result<Option<DigestDir>> {
        if depth + 1 > MAX_DEPTH {
            return Err(invalid(format!(
                "the tree is nested deeper than {MAX_DEPTH} directories"
            )));
        }
        let rel = parent.path.as_str();
        // A pattern cannot say a name that is not UTF-8: with patterns it is
        // refused, as the copy refuses it, and without any the text is asked
        // about by nothing.  The key has the bytes.
        let n = match child.to_str() {
            Some(n) => Cow::Borrowed(n),
            None if self.job.ignore.is_empty() && self.job.exclude.is_empty() => {
                child.to_string_lossy()
            }
            None => {
                return Err(invalid(format!(
                    "`{rel}/{}` is not UTF-8",
                    child.to_string_lossy()
                )))
            }
        };
        let n = n.as_ref();
        let p = join(rel, n);
        // (to look at its times, what the walk saw of it is enough)
        let fd = match self.since {
            Some(_) => None,
            None => Some(openat(
                dir,
                child,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?),
        };
        let cst = match &fd {
            Some(fd) => fstat(fd)?,
            None => *st,
        };
        if is_hidden(&self.job.hidden, &cst) {
            return Ok(None);
        }
        // As a copy: an ignored path is left out, but for a directory a `!`
        // pattern may take something back from.
        let below = p.strip_prefix(&self.source).unwrap_or(&p);
        let below = join(&self.below, below.trim_start_matches('/'));
        let left = LeftOut::of(self.ignore, &p, self.exclude, &below);
        let is_dir = kind(&cst) == FileType::Directory;
        if left.out && !(is_dir && left.entered) {
            return Ok(None);
        }
        self.note_change(&cst);
        if let Some(fd) = &fd {
            if is_dir {
                self.directory(fd, &cst, child.as_bytes(), left.out)?;
            } else {
                self.leaf(fd, &Opener::At(dir, child), &cst, child.as_bytes())?;
            }
        }
        Ok(is_dir.then_some(DigestDir {
            path: p,
            taken_back: left.out,
        }))
    }

    fn exit(&mut self, _: BorrowedFd<'_>, state: &mut DigestDir) -> io::Result<()> {
        // A directory left out from which nothing was taken back is not in
        // what the copy makes.
        if state.taken_back && self.pending.pop().is_some() {
            return Ok(());
        }
        if self.since.is_none() {
            self.emit(key::Record::End);
        }
        Ok(())
    }
}

struct Digester<'a> {
    job: &'a CopyJob,
    hasher: sha2::Sha256,
    /// The bytes of the record being hashed.
    out: Vec<u8>,
    /// The number of records hashed.
    records: u64,
    /// The directories left out that are walked and have given nothing yet:
    /// hashed once something of theirs is.
    pending: Vec<key::Record>,
    /// The record of each file with other links, by its node.
    linked: std::collections::HashMap<(u64, u64), u64>,
    ignore: &'a Ignore,
    exclude: &'a Ignore,
    /// The source walked, as it is opened and as `--exclude` knows it.
    source: String,
    below: String,
    /// Looking for changes since then: no content is read.
    since: Option<(i64, i64)>,
    changed: bool,
    buf: Vec<u8>,
    cache: Option<Cache>,
}

/// The table of the files of a context as a walk has it: the one it was
/// given, and that of what it sees.
struct Cache {
    horizon: (i64, i64),
    old: Table,
    new: Table,
    /// The device of the context: only its file system is synced before
    /// the table is kept.
    dev: u64,
}

impl Digester<'_> {
    fn flush_out(&mut self) {
        use sha2::Digest;
        self.hasher.update(&self.out);
        self.out.clear();
    }

    fn hash(&mut self, record: &key::Record) {
        key::encode_record(record, &mut self.out);
        self.records += 1;
        self.flush_out();
    }

    /// Hash `record`, after the directories it is in that were waiting.
    fn emit(&mut self, record: key::Record) {
        for dir in std::mem::take(&mut self.pending) {
            self.hash(&dir);
        }
        self.hash(&record);
    }

    /// The xattrs of the open file `fd` that the step takes: those a copy
    /// keeps, or all that a mount shows but the SELinux label, which is the
    /// host's and not of the files.
    fn xattrs(&self, fd: BorrowedFd<'_>) -> io::Result<Xattrs> {
        match self.job.mounted {
            true => xattrs_where(Xattred::Open(fd), shown_xattr),
            false => kept_xattrs(fd),
        }
    }

    /// The xattrs of a node that is neither a file nor a directory, which
    /// `open` says where to find: what a mount shows.  A copy gives it none.
    fn node_xattrs(&self, open: &Opener<'_>) -> io::Result<Xattrs> {
        if !self.job.mounted {
            return Ok(Vec::new());
        }
        let parent;
        let (dir, name) = match open {
            Opener::At(dir, name) => (*dir, *name),
            // (a source: resolved, so no link is on the way)
            Opener::InRoot(root, to) => {
                let name = to
                    .file_name()
                    .ok_or_else(|| invalid(format!("`{}` has no name", to.display())))?;
                let dir = match to.parent().filter(|p| !p.as_os_str().is_empty()) {
                    Some(p) => {
                        parent = open_resolved(*root, p, OFlags::PATH | OFlags::DIRECTORY)?;
                        parent.as_fd()
                    }
                    None => *root,
                };
                (dir, name)
            }
        };
        let name = CString::new(name.as_bytes()).map_err(|_| invalid("a name has a NUL".into()))?;
        xattrs_where(Xattred::Named(dir, &name), shown_xattr)
    }

    /// The owner the copy gives what it copies from a node of `st`; a mount
    /// shows that of the node, of a context too.
    fn owner(&self, st: &Stat) -> Option<key::Owner> {
        self.job
            .chown
            .or((self.job.mounted || self.job.source == Source::Image)
                .then_some((st.st_uid, st.st_gid)))
            .map(owner_of)
    }

    /// The owner, mode and xattrs the copy gives a file or a directory.
    fn attrs(&self, st: &Stat, xattrs: Xattrs) -> key::Attrs {
        key::Attrs {
            mode: self.job.chmod.unwrap_or(st.st_mode & 0o7777),
            owner: self.owner(st),
            xattrs: xattrs
                .into_iter()
                .map(|(name, value)| key::Xattr { name, value })
                .collect(),
        }
    }

    /// The source `src` (opened with `O_PATH`, seen as `st`), named `name`:
    /// a directory is walked, with the records of its entries after its own.
    fn node(
        &mut self,
        src: &OwnedFd,
        open: &Opener<'_>,
        st: &Stat,
        name: &str,
        to: String,
    ) -> io::Result<()> {
        self.note_change(st);
        if kind(st) != FileType::Directory {
            if self.since.is_some() {
                return Ok(());
            }
            return self.leaf(src, open, st, name.as_bytes());
        }
        if self.since.is_none() {
            // (a copy takes what the directory holds, a mount shows it too)
            let attrs = match self.job.mounted {
                true => {
                    let listing = open_listing(src, st)?;
                    Some(self.attrs(st, self.xattrs(listing.as_fd())?))
                }
                false => None,
            };
            self.emit(key::Record::Dir(Vec::new(), attrs, false));
        }
        Walk {
            max_depth: MAX_DEPTH + 1,
            sorted: true,
            skip_gone: false,
            lenient: false,
        }
        .run(
            open_listing(src, st)?,
            DigestDir {
                path: to,
                taken_back: false,
            },
            self,
        )?;
        Ok(())
    }

    /// The record of a directory in a source.  One left out and taken back
    /// from is given no xattrs, and waits for what it holds.
    fn directory(
        &mut self,
        fd: &OwnedFd,
        st: &Stat,
        name: &[u8],
        taken_back: bool,
    ) -> io::Result<()> {
        let xattrs = match taken_back {
            true => Vec::new(),
            false => self.xattrs(open_listing(fd, st)?.as_fd())?,
        };
        let record = key::Record::Dir(name.to_vec(), Some(self.attrs(st, xattrs)), taken_back);
        match taken_back {
            true => self.pending.push(record),
            false => self.emit(record),
        }
        Ok(())
    }

    /// The directories on the way to `rel`, from its component `pivot` on,
    /// itself too when it is a directory, as `note_source_dirs` takes them.
    fn parents(
        &mut self,
        root: BorrowedFd<'_>,
        rel: &str,
        pivot: usize,
        is_dir: bool,
    ) -> io::Result<()> {
        let comps: Vec<&str> = parts(rel).collect();
        let end = comps.len().saturating_sub(usize::from(!is_dir));
        for i in pivot..end {
            let (dir, st) = open_dir_of(root, &comps[..=i].join("/"))?;
            self.note_change(&st);
            if self.since.is_none() {
                let attrs = self.attrs(&st, self.xattrs(dir.as_fd())?);
                let kept = comps[pivot..=i].join("/");
                self.emit(key::Record::Parent(kept.into_bytes(), attrs));
            }
        }
        Ok(())
    }

    fn note_change(&mut self, st: &Stat) {
        if let Some(since) = self.since {
            self.changed |= changed_since(st, since);
        }
    }

    /// The record of a node that is no directory.
    fn leaf(&mut self, src: &OwnedFd, open: &Opener<'_>, st: &Stat, name: &[u8]) -> io::Result<()> {
        let name = name.to_vec();
        let kind = kind(st);
        // (a copy makes a node of its own of each name of what is no regular
        // file; a mount shows the links)
        let linked = st.st_nlink > 1 && (kind == FileType::RegularFile || self.job.mounted);
        let node = (st.st_dev, st.st_ino);
        if linked {
            if let Some(&first) = self.linked.get(&node) {
                self.emit(key::Record::HardLink(name, first));
                return Ok(());
            }
        }
        let record = match kind {
            FileType::RegularFile => {
                let input = open.open(st)?;
                let attrs = self.attrs(st, self.xattrs(input.as_fd())?);
                let size = st.st_size.max(0) as u64;
                let content = self.cached_content(input, st, size)?;
                key::Record::File(name, attrs, size, content)
            }
            FileType::Symlink => {
                let target = readlinkat(src, "", Vec::new())?;
                let attrs = self.attrs(st, self.node_xattrs(open)?);
                key::Record::Symlink(name, attrs, target.into_bytes())
            }
            FileType::Fifo => key::Record::Fifo(name, self.attrs(st, self.node_xattrs(open)?)),
            // Devices and sockets are not copied; a mount shows them.
            _ if self.job.mounted => {
                let mut attrs = self.attrs(st, self.node_xattrs(open)?);
                attrs.mode = st.st_mode;
                key::Record::Other(name, attrs, st.st_rdev)
            }
            _ => return Ok(()),
        };
        self.emit(record);
        if linked {
            self.linked.insert(node, self.records - 1);
        }
        Ok(())
    }

    /// [`Digester::content`] of the file seen as `st`, not read when the
    /// table remembers it.
    fn cached_content(&mut self, input: OwnedFd, st: &Stat, size: u64) -> io::Result<Vec<u8>> {
        let id = Id::of(st);
        // (one that grew since the walk saw it would be hashed short, as one
        // that shrank fails when it is read; one written to otherwise is
        // read, and nothing of it is remembered)
        let now = fstat(&input)?;
        if now.st_size != st.st_size {
            return Err(io::Error::other("a file changed while it was read"));
        }
        let same = self.cache.is_some() && Id::of(&now) == id;
        if let Some(cache) = self.cache.as_mut().filter(|_| same) {
            if let Some((content, verity)) = cache.old.get(&id, cache.horizon) {
                let verity = verity.to_string();
                cache.new.put(id, cache.horizon, content, verity);
                return Ok(content.to_vec());
            }
        }
        let content = self.content(input, size)?;
        if let Some(cache) = self.cache.as_mut().filter(|_| same) {
            if let (true, Ok(digest)) = (st.st_dev == cache.dev, content.as_slice().try_into()) {
                cache.new.put(id, cache.horizon, digest, String::new());
            }
        }
        Ok(content)
    }

    /// The digest of the content of the file `input`, of `size` bytes (see
    /// [`Blocks`]).  Only its data is read, so that a hole costs nothing
    /// however large it is.
    fn content(&mut self, input: OwnedFd, size: u64) -> io::Result<Vec<u8>> {
        let file = std::fs::File::from(input);
        let mut at = sparse::Extents::new(size);
        let mut blocks = Blocks::default();
        while let Some(piece) =
            at.next(&file, &mut self.buf, u64::MAX)
                .map_err(|e| match e.kind() {
                    io::ErrorKind::UnexpectedEof => {
                        io::Error::other("a file changed while it was read")
                    }
                    _ => e,
                })?
        {
            match piece {
                sparse::Piece::Data(d) => blocks.data(d),
                sparse::Piece::Zeros(n) => blocks.zeros(n),
            }
        }
        Ok(blocks.finish())
    }
}

/// The digest of the content of a file: of its blocks that are not all
/// zeros, each with its place (see `velarx_copykey_core`).  It takes the
/// content in order, in pieces cut anywhere: the blocks are those of the
/// file.
#[derive(Default)]
struct Blocks {
    hasher: sha2::Sha256,
    /// How much of the content was given.
    pos: u64,
    /// The block in progress: its first `pos % BLOCK` bytes.
    partial: Vec<u8>,
    head: Vec<u8>,
}

impl Blocks {
    const BLOCK: u64 = sparse::HOLE_BLOCK as u64;

    fn data(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let have = self.partial.len();
            let (piece, rest) = data.split_at(data.len().min(sparse::HOLE_BLOCK - have));
            data = rest;
            self.pos += piece.len() as u64;
            // (a whole block is hashed where it is)
            if piece.len() == sparse::HOLE_BLOCK {
                self.block(piece);
                continue;
            }
            self.partial.extend_from_slice(piece);
            if self.partial.len() == sparse::HOLE_BLOCK {
                self.last_block();
            }
        }
    }

    /// `len` zeros: the whole blocks among them are only counted.
    fn zeros(&mut self, len: u64) {
        const ZEROS: [u8; sparse::HOLE_BLOCK] = [0; sparse::HOLE_BLOCK];
        let head = ((Self::BLOCK - self.pos % Self::BLOCK) % Self::BLOCK).min(len);
        self.data(&ZEROS[..head as usize]);
        let len = len - head;
        self.pos += len - len % Self::BLOCK;
        self.data(&ZEROS[..(len % Self::BLOCK) as usize]);
    }

    /// Hash `block`, which ends at `pos`.
    fn block(&mut self, block: &[u8]) {
        use sha2::Digest;
        if !sparse::is_zeros(block) {
            self.head.clear();
            let offset = self.pos - block.len() as u64;
            key::encode_block_head(offset, block.len() as u64, &mut self.head);
            self.hasher.update(&self.head);
            self.hasher.update(block);
        }
    }

    /// Hash the block in progress.
    fn last_block(&mut self) {
        let mut block = std::mem::take(&mut self.partial);
        self.block(&block);
        block.clear();
        self.partial = block;
    }

    fn finish(mut self) -> Vec<u8> {
        use sha2::Digest;
        self.last_block();
        self.hasher.finalize().to_vec()
    }
}

/// A path of a tree resolved in it, as the kernel does with
/// `RESOLVE_IN_ROOT`.
pub(super) struct Resolved {
    /// The paths of the links on the way, those they point to and so on.
    pub(super) links: Vec<String>,
    /// Where they all lead: a path without a link.
    pub(super) to: PathBuf,
    /// Nothing is there.
    missing: bool,
}

pub(super) fn resolve(
    root: BorrowedFd<'_>,
    rel: &str,
    hidden: &[(u64, u64)],
) -> io::Result<Resolved> {
    let mut links = Vec::new();
    let mut in_hidden = false;
    let (to, missing) = walk_in_root(root, rel, |comps, _, st| {
        in_hidden |= is_hidden(hidden, st);
        if kind(st) == FileType::Symlink {
            let path: PathBuf = comps.iter().collect();
            links.push(path.to_string_lossy().into_owned());
        }
    })?;
    Ok(Resolved {
        links,
        to: to.iter().collect(),
        missing: missing || in_hidden,
    })
}

/// Whether a path does not resolve: a component is missing or is no
/// directory.
fn missing(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// What the path `rel` of the tree names, or `None` when the ignore file
/// leaves it out: what it leaves out is not in the context, so a link to it
/// leads nowhere, as with BuildKit, which is not sent it.  A directory it
/// leaves out is there for what a `!` pattern may take back from it, which
/// the patterns alone say (the copy tells whether anything was).  An error
/// [`missing`] when nothing is at `rel`.
fn in_context(
    root: BorrowedFd<'_>,
    ignore: &Ignore,
    hidden: &[(u64, u64)],
    rel: &str,
) -> io::Result<Option<Match>> {
    let left_out = |p: &str| !p.is_empty() && ignore.ignored(p);
    let gone = || match left_out(rel) {
        true => Ok(None),
        false => Err(io::Error::from(io::ErrorKind::NotFound)),
    };
    let found = match resolve(root, rel, hidden) {
        Ok(f) if !f.missing => f,
        Ok(_) => return gone(),
        Err(e) if missing(&e) => return gone(),
        Err(e) => return Err(e),
    };
    if found.links.iter().any(|p| left_out(p)) {
        return Ok(None);
    }
    let mut m = Match {
        rel: rel.to_string(),
        to: found.to,
        taken_back: false,
    };
    let to = m.to.to_string_lossy();
    if left_out(&to) {
        if !ignore.may_take_back(&to) {
            return Ok(None);
        }
        m.taken_back = true;
    }
    Ok(Some(m))
}

/// The directory `rel` of the tree, links followed in it, opened to be
/// read.
fn open_dir_of(root: BorrowedFd<'_>, rel: &str) -> io::Result<(OwnedFd, Stat)> {
    let dir = openat_in_root(
        root,
        rel,
        OFlags::RDONLY | OFlags::DIRECTORY,
        ResolveFlags::empty(),
    )
    .map_err(io::Error::from)?;
    let st = fstat(&dir)?;
    Ok((dir, st))
}

/// The path of the source `rel` as the `--exclude` patterns know it: none
/// but with `--parents`, where they are below what the path kept of it
/// starts from.
fn below_source(item: &Item, rel: &str) -> String {
    match item.pivot {
        Some(pivot) => parts(rel).skip(pivot).collect::<Vec<_>>().join("/"),
        None => String::new(),
    }
}

fn copy_source(
    d: &mut Dest<'_>,
    root: BorrowedFd<'_>,
    item: &Item,
    found: &Match,
    several: bool,
) -> io::Result<()> {
    let rel = found.rel.as_str();
    let clean = format!("/{}", parts(&item.dst).collect::<Vec<_>>().join("/"));
    let item = &Item {
        dst: clean,
        ..item.clone()
    };
    let src = found.open(root).map_err(|e| match missing(&e) {
        true => not_found(&item.src),
        false => e,
    })?;
    let st = fstat(&src)?;
    d.note_path(root, rel)?;
    let open = Opener::InRoot(root, &found.to);
    // (as text, for the patterns)
    let to = found.to.to_string_lossy();
    // (an image is bounded in its entries, as an archive is)
    if d.job.source == Source::Image {
        d.spend(0, 1)?;
    }
    let mut dest_dir = item.dest_dir || several;
    // (a source itself is excluded only as a part of the path `--parents`
    // keeps)
    let below = below_source(item, rel);
    if !below.is_empty()
        && d.exclude.ignored(&below)
        && !(kind(&st) == FileType::Directory && d.exclude.has_exceptions())
    {
        return Ok(());
    }
    // `COPY --parents`: the path of the source goes below the destination
    let placed;
    let item = match item.pivot {
        Some(pivot) => {
            let kept: Vec<&str> = parts(rel).skip(pivot).collect();
            if kept.is_empty() {
                item
            } else {
                dest_dir = false;
                let is_dir = kind(&st) == FileType::Directory;
                d.note_source_dirs(root, &item.dst, rel, pivot, is_dir)?;
                placed = Item {
                    dst: format!("{}/{}", item.dst.trim_end_matches('/'), kept.join("/")),
                    ..item.clone()
                };
                &placed
            }
        }
        None => item,
    };
    if kind(&st) == FileType::Directory {
        // The content of a directory goes into the destination, which keeps
        // what the image has for it, else is made as a missing parent is:
        // the owner, mode and times of the source directory are not its,
        // as buildah's (`COPY dir /etc` left /etc with the mode of dir).
        if parts(&item.dst).next().is_none() {
            return d.copy_contents(&src, &st, Some(&to), &below, d.root, Path::new(""));
        }
        let out = d.open_path(&item.dst)?;
        let at = Path::new(item.dst.trim_start_matches('/'));
        return d.copy_contents(&src, &st, Some(&to), &below, out.as_fd(), at);
    }
    if d.job.add && kind(&st) == FileType::RegularFile {
        if let Some(k) = extracted_as(&open, &st)? {
            let file = std::fs::File::from(open.open(&st)?);
            d.open_path(&item.dst)?;
            d.unpack(k, file, Placement::Under(&item.dst), true)?;
            return d.note_change(src.as_fd());
        }
    }
    let base = rel.rsplit('/').next().unwrap_or(rel);
    let target = if dest_dir {
        format!("{}/{base}", item.dst.trim_end_matches('/'))
    } else {
        item.dst.clone()
    };
    let (parent, name) = target.rsplit_once('/').unwrap_or(("", &target));
    if name.is_empty() {
        return Err(invalid(format!("invalid destination `{}`", item.dst)));
    }
    let out = d.open_path(parent)?;
    let node = Node {
        src: &src,
        open: &open,
        st: &st,
        rel: Some(rel),
    };
    let at = Path::new(parent.trim_start_matches('/'));
    d.copy_node(node, out.as_fd(), at, OsStr::new(name))
}

#[cfg(test)]
mod tests {
    use super::super::helper;
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    #[test]
    fn test_remove_tree_and_open_dir_refuse_names_that_are_not_below() {
        let d = tempfile::tempdir().unwrap();
        let inner = d.path().join("in");
        std::fs::create_dir_all(inner.join("sub")).unwrap();
        std::fs::write(d.path().join("keep"), "x").unwrap();
        let fd = open(&inner);
        for name in ["..", ".", "", "a/b", "../in"] {
            let e = remove_tree(fd.as_fd(), OsStr::new(name)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
        assert!(d.path().join("keep").exists() && inner.join("sub").exists());
        remove_tree(fd.as_fd(), OsStr::new("sub")).unwrap();
        assert!(!inner.join("sub").exists());
    }

    fn open(p: &Path) -> OwnedFd {
        openat(
            rustix::fs::CWD,
            p,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    fn job(items: &[(&str, &str, bool)]) -> CopyJob {
        CopyJob {
            source: Source::Context,
            items: items
                .iter()
                .map(|(s, d, dir)| Item {
                    src: s.to_string(),
                    dst: d.to_string(),
                    dest_dir: *dir,
                    ..Default::default()
                })
                .collect(),
            chown: None,
            chmod: None,
            parents: Vec::new(),
            ignore: Vec::new(),
            exclude: Vec::new(),
            add: false,
            limits: Default::default(),
            mounted: false,
            digest: false,
            unchanged_since: None,
            cache: None,
            report: false,
            hidden: Vec::new(),
        }
    }

    struct Setup {
        _tmp: tempfile::TempDir,
        ctx: std::path::PathBuf,
        out: std::path::PathBuf,
        outside: std::path::PathBuf,
    }

    fn setup() -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = tmp.path().join("ctx");
        let out = tmp.path().join("out");
        let outside = tmp.path().join("outside");
        for d in [&ctx, &out, &outside] {
            std::fs::create_dir(d).unwrap();
        }
        std::fs::write(outside.join("secret"), "SECRET").unwrap();
        std::fs::create_dir_all(ctx.join("a/sub")).unwrap();
        std::fs::write(ctx.join("a/one.txt"), "1").unwrap();
        std::fs::write(ctx.join("a/sub/two.log"), "2").unwrap();
        std::fs::write(ctx.join("top.txt"), "top").unwrap();
        std::fs::set_permissions(ctx.join("top.txt"), std::fs::Permissions::from_mode(0o751))
            .unwrap();
        symlink(&outside, ctx.join("link")).unwrap();
        symlink("one.txt", ctx.join("a/rel")).unwrap();
        Setup {
            _tmp: tmp,
            ctx,
            out,
            outside,
        }
    }

    fn run_job(s: &Setup, j: &CopyJob) -> io::Result<()> {
        let out = open(&s.out);
        run(j, out.as_fd(), open(&s.ctx), &Cancel::default()).map(drop)
    }

    /// The table of a digest: what it remembers is not read (a wrong
    /// digest in it changes the key), what changed is, and the files of the
    /// walk are all it keeps.
    #[test]
    fn the_digest_with_a_table_of_the_files() {
        let s = setup();
        let job = CopyJob {
            // (the files were just written: a horizon after them)
            cache: Some((i64::MAX, 0)),
            ..job(&[("a", "/a", false)])
        };
        let plain = digest_of(&s, &job).unwrap();
        let table: std::fs::File = tempfile::tempfile().unwrap();
        let cached = || digest_cached(&job, open(&s.ctx), Some(&table)).unwrap();
        assert_eq!(cached(), plain);
        let one = Id::of(&fstat(open_file(&s.ctx.join("a/one.txt"))).unwrap());
        let mut kept = Table::read(&table).unwrap();
        assert!(kept.get(&one, (i64::MAX, 0)).is_some());
        assert_eq!(cached(), plain);
        kept.put(one, (i64::MAX, 0), [7; 32], String::new());
        kept.write(&table).unwrap();
        assert_ne!(cached(), plain, "the file was read again");
        // (the same size, and the time of the content set back: the ctime
        // tells)
        let path = s.ctx.join("a/one.txt");
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        std::fs::write(&path, "2").unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(mtime).unwrap();
        assert_eq!(cached(), digest_of(&s, &job).unwrap());
        std::fs::remove_file(&path).unwrap();
        cached();
        let kept = Table::read(&table).unwrap();
        assert!(kept.get(&one, (i64::MAX, 0)).is_none());
        // (nothing within the horizon is remembered)
        let late = CopyJob {
            cache: Some((0, 0)),
            ..job.clone()
        };
        digest_cached(&late, open(&s.ctx), Some(&table)).unwrap();
        assert!(Table::read(&table).unwrap().is_empty());
    }

    #[test]
    fn a_file_changed_since_the_walk_saw_it_is_read() {
        let s = setup();
        let path = s.ctx.join("a/one.txt");
        let seen = fstat(open_file(&path)).unwrap();
        let mut old = Table::default();
        old.put(Id::of(&seen), (i64::MAX, 0), [7; 32], String::new());
        let (job, ignore) = (job(&[]), Ignore::default());
        let mut h = Digester {
            job: &job,
            hasher: Default::default(),
            out: Vec::new(),
            records: 0,
            pending: Vec::new(),
            linked: Default::default(),
            ignore: &ignore,
            exclude: &ignore,
            source: String::new(),
            below: String::new(),
            since: None,
            changed: false,
            buf: vec![0u8; 64 * sparse::HOLE_BLOCK],
            cache: Some(Cache {
                horizon: (i64::MAX, 0),
                old,
                new: Table::default(),
                dev: seen.st_dev,
            }),
        };
        let mut content = || {
            let input = open_file(&path).into();
            h.cached_content(input, &seen, 1)
        };
        assert_eq!(content().unwrap(), [7; 32]);
        // (written in place with the same size)
        std::fs::write(&path, "2").unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH).unwrap();
        assert_ne!(content().unwrap(), [7; 32]);
        // (grown: hashed at the size the walk saw, it would be the old key)
        std::fs::write(&path, "23").unwrap();
        assert!(content().is_err());
    }

    #[test]
    fn a_copy_reports_the_large_files_it_does_not_replace() {
        let s = setup();
        std::fs::create_dir(s.ctx.join("big")).unwrap();
        std::fs::write(s.ctx.join("big/f"), vec![1u8; KNOWN_MIN as usize]).unwrap();
        std::fs::write(s.ctx.join("big/small"), "x").unwrap();
        let report_job = |items: &[(&str, &str, bool)], add| {
            let out = tempfile::tempdir().unwrap();
            let job = CopyJob {
                add,
                report: true,
                ..job(items)
            };
            let copied = run(
                &job,
                open(out.path()).as_fd(),
                open(&s.ctx),
                &Cancel::default(),
            );
            let large = copied.unwrap().large;
            large.into_iter().map(|f| f.path).collect::<Vec<_>>()
        };
        let report = |items| report_job(items, false);
        assert_eq!(report(&[("big", "/d/big", false)]), ["d/big/f"]);
        assert_eq!(report(&[("big/f", "/x/y", false)]), ["x/y"]);
        std::fs::create_dir(s.ctx.join("over")).unwrap();
        std::fs::write(s.ctx.join("over/f"), "y").unwrap();
        let twice = [("big/f", "/x", true), ("over/f", "/x", true)];
        assert!(report(&twice).is_empty());
        // (only what was replaced is forgotten)
        let other = [
            ("big/f", "/y", true),
            ("big/f", "/x", true),
            ("over/f", "/x", true),
        ];
        assert_eq!(report(&other), ["y/f"]);
        let archive = s.ctx.join("over/a.tar");
        let mut tar = tar::Builder::new(std::fs::File::create(&archive).unwrap());
        tar.append_path_with_name(s.ctx.join("over/f"), "x")
            .unwrap();
        tar.finish().unwrap();
        let added = [("big/f", "/d/x", false), ("over/a.tar", "/d/", true)];
        assert!(report_job(&added, true).is_empty());
        // (each name of a file with several: which has the content in the
        // layer is not the copy's to say)
        std::fs::hard_link(s.ctx.join("big/f"), s.ctx.join("big/a")).unwrap();
        let mut both = report(&[("big/f", "/h/", true), ("big/a", "/h/", true)]);
        both.sort();
        assert_eq!(both, ["h/a", "h/f"]);
    }

    fn open_file(p: &Path) -> std::fs::File {
        std::fs::File::open(p).unwrap()
    }

    #[test]
    fn test_copy_files_and_directories() {
        let s = setup();
        for j in [
            ("a", "/app", false),
            ("top.txt", "/bin/", true),
            ("top.txt", "/x/renamed", false),
        ] {
            run_job(&s, &job(&[j])).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(s.out.join("app/one.txt")).unwrap(),
            "1"
        );
        assert_eq!(
            std::fs::read_to_string(s.out.join("app/sub/two.log")).unwrap(),
            "2"
        );
        assert_eq!(
            std::fs::read_link(s.out.join("app/rel")).unwrap(),
            Path::new("one.txt")
        );
        let m = std::fs::metadata(s.out.join("bin/top.txt")).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o751);
        assert_eq!(
            m.mtime(),
            std::fs::metadata(s.ctx.join("top.txt")).unwrap().mtime()
        );
        assert_eq!(
            std::fs::read_to_string(s.out.join("x/renamed")).unwrap(),
            "top"
        );
    }

    #[test]
    fn the_links_of_a_file_copied_by_one_job_stay_links() {
        let s = setup();
        std::fs::hard_link(s.ctx.join("a/one.txt"), s.ctx.join("a/sub/also")).unwrap();
        std::fs::hard_link(s.ctx.join("a/one.txt"), s.ctx.join("again")).unwrap();
        run_job(&s, &job(&[("a", "/app/", true), ("again", "/app/", true)])).unwrap();
        let ino = |p: &str| std::fs::metadata(s.out.join(p)).unwrap().ino();
        assert_eq!(ino("app/one.txt"), ino("app/sub/also"));
        assert_eq!(ino("app/one.txt"), ino("app/again"));
        assert_ne!(ino("app/one.txt"), ino("app/sub/two.log"));
        // (a copy replaced since is not linked to)
        std::fs::create_dir(s.ctx.join("other")).unwrap();
        std::fs::write(s.ctx.join("other/one.txt"), "other").unwrap();
        run_job(
            &s,
            &job(&[
                ("a", "/b/", true),
                ("other/one.txt", "/b/", true),
                ("again", "/b/", true),
            ]),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(s.out.join("b/one.txt")).unwrap(),
            "other"
        );
        assert_eq!(std::fs::read_to_string(s.out.join("b/again")).unwrap(), "1");
        assert_ne!(ino("b/one.txt"), ino("b/again"));
    }

    #[test]
    fn test_symlinks_do_not_lead_out_of_the_context() {
        let s = setup();
        let err = run_job(&s, &job(&[("link/secret", "/leak", false)])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        assert!(run_job(&s, &job(&[("../outside/secret", "/leak", false)])).is_err());
        assert_eq!(
            run_job(&s, &job(&[("link", "/l", false)]))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        // A link given as the source is resolved in the context: `/` is
        // the root of the context, not the one of the host.
        symlink("/", s.ctx.join("root")).unwrap();
        run_job(&s, &job(&[("root", "/l", false)])).unwrap();
        assert!(s.out.join("l/top.txt").exists());
        assert!(!s.out.join("l/etc").exists());
    }

    #[test]
    fn test_nothing_is_written_through_a_link() {
        let s = setup();
        // A first source makes /dst/etc a link out; the second writes
        // /dst/etc/victim: the link is replaced by a directory.
        std::fs::create_dir_all(s.ctx.join("p/etc")).unwrap();
        symlink(&s.outside, s.ctx.join("q")).unwrap();
        std::fs::create_dir_all(s.ctx.join("r/etc")).unwrap();
        std::fs::write(s.ctx.join("r/etc/victim"), "v").unwrap();
        std::fs::remove_dir(s.ctx.join("p/etc")).unwrap();
        symlink(&s.outside, s.ctx.join("p/etc")).unwrap();
        run_job(&s, &job(&[("p/", "/dst/", true), ("r/", "/dst/", true)])).unwrap();
        assert!(!s.outside.join("victim").exists());
        let m = std::fs::symlink_metadata(s.out.join("dst/etc")).unwrap();
        assert!(m.is_dir());
        assert_eq!(
            std::fs::read_to_string(s.out.join("dst/etc/victim")).unwrap(),
            "v"
        );
    }

    #[test]
    fn test_globs_ignore_and_modes() {
        let s = setup();
        let mut j = job(&[("a/*.txt", "/g/", true), ("a/sub", "/s", false)]);
        j.ignore = vec!["**/*.log".into()];
        j.chmod = Some(0o600);
        run_job(&s, &j).unwrap();
        assert!(s.out.join("g/one.txt").exists());
        assert!(!s.out.join("s/two.log").exists());
        let m = std::fs::metadata(s.out.join("g/one.txt")).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o600);
        assert_eq!(
            run_job(&s, &job(&[("nomatch*", "/x", false)]))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn test_excluded_files_of_an_image_are_left_out() {
        let s = setup();
        let mut j = job(&[("/a", "/t", false)]);
        j.source = Source::Image;
        j.ignore = vec!["a/sub/*.log".into(), "a/rel".into()];
        run_job(&s, &j).unwrap();
        assert_eq!(files(&s.out.join("t")), ["one.txt"]);
    }

    #[test]
    fn test_parents_get_the_attributes_of_the_image() {
        let s = setup();
        let mut j = job(&[("top.txt", "/usr/local/bin/", true)]);
        j.parents = vec![ParentDir {
            path: "/usr".into(),
            mode: 0o711,
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
            mtime: 1_000_000,
        }];
        run_job(&s, &j).unwrap();
        let m = std::fs::metadata(s.out.join("usr")).unwrap();
        assert_eq!((m.mode() & 0o7777, m.mtime()), (0o711, 1_000_000));
        assert_eq!(
            std::fs::metadata(s.out.join("usr/local")).unwrap().mode() & 0o7777,
            0o755
        );
    }

    fn tar_of(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, t, data, link) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*t);
            h.set_mode(if *t == tar::EntryType::Directory {
                0o750
            } else {
                0o640
            });
            h.set_mtime(1_600_000_000);
            h.set_size(data.len() as u64);
            match link {
                Some(l) => b.append_link(&mut h, name, l).unwrap(),
                None => b.append_data(&mut h, name, *data).unwrap(),
            }
        }
        b.into_inner().unwrap()
    }

    fn pipe_of(data: Vec<u8>) -> OwnedFd {
        let (r, mut w) = std::io::pipe().unwrap();
        std::thread::spawn(move || {
            let _ = io::Write::write_all(&mut w, &data);
        });
        r.into()
    }

    #[test]
    fn test_add_extracts_archives_and_streams_are_confined() {
        let s = setup();
        let tar = tar_of(&[
            ("d/", tar::EntryType::Directory, b"", None),
            ("d/f", tar::EntryType::Regular, b"inner", None),
            ("d/h", tar::EntryType::Link, b"", Some("d/f")),
            ("d/l", tar::EntryType::Symlink, b"", Some("/etc/passwd")),
        ]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        io::Write::write_all(&mut gz, &tar).unwrap();
        std::fs::write(s.ctx.join("arch.tar.gz"), gz.finish().unwrap()).unwrap();
        let mut j = job(&[("arch.tar.gz", "/ex", false)]);
        j.add = true;
        run_job(&s, &j).unwrap();
        assert_eq!(
            std::fs::read_to_string(s.out.join("ex/d/f")).unwrap(),
            "inner"
        );
        assert_eq!(std::fs::metadata(s.out.join("ex/d/h")).unwrap().nlink(), 2);
        assert_eq!(
            std::fs::read_link(s.out.join("ex/d/l")).unwrap(),
            Path::new("/etc/passwd")
        );
        assert_eq!(
            std::fs::metadata(s.out.join("ex/d/f")).unwrap().mode() & 0o7777,
            0o640
        );

        // A link planted by an entry is not written through, `..` is
        // refused.
        let out2 = tempfile::tempdir().unwrap();
        let tar = tar_of(&[
            (
                "esc",
                tar::EntryType::Symlink,
                b"",
                Some(s.outside.to_str().unwrap()),
            ),
            ("esc/f", tar::EntryType::Regular, b"x", None),
        ]);
        let j = CopyJob {
            source: Source::Unpack,
            ..job(&[])
        };
        run(
            &j,
            open(out2.path()).as_fd(),
            pipe_of(tar),
            &Cancel::default(),
        )
        .unwrap();
        assert!(!s.outside.join("f").exists());
        assert_eq!(
            std::fs::read_to_string(out2.path().join("esc/f")).unwrap(),
            "x"
        );
        // The tar crate refuses to write `..`: the header is made by hand.
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..4].copy_from_slice(b"../x");
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(1);
        h.set_cksum();
        let mut b = tar::Builder::new(Vec::new());
        b.append(&h, &b"x"[..]).unwrap();
        let j = CopyJob {
            source: Source::Unpack,
            ..job(&[])
        };
        let err = run(
            &j,
            open(out2.path()).as_fd(),
            pipe_of(b.into_inner().unwrap()),
            &Cancel::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid path"), "{err}");
    }

    /// A context with a file that has holes (the tar of the command line
    /// has it as a sparse entry) is unpacked whole, the holes kept; a file
    /// that is larger than the limits allow is refused.
    #[test]
    fn test_unpack_of_a_sparse_file_keeps_it_and_its_holes() {
        let src = tempfile::tempdir().unwrap();
        let f = src.path().join("big");
        let mut file = std::fs::File::create(&f).unwrap();
        file.set_len(32 << 20).unwrap();
        io::Seek::seek(&mut file, io::SeekFrom::Start(16 << 20)).unwrap();
        io::Write::write_all(&mut file, b"middle").unwrap();
        file.set_len(32 << 20).unwrap();
        std::fs::write(src.path().join("hole"), b"").unwrap();
        std::fs::File::options()
            .write(true)
            .open(src.path().join("hole"))
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        let mut b = tar::Builder::new(Vec::new());
        b.append_path_with_name(&f, "d/big").unwrap();
        b.append_path_with_name(src.path().join("hole"), "hole")
            .unwrap();
        let tar = b.into_inner().unwrap();
        assert_eq!(tar[156], b'S', "the tar has a sparse entry");
        let j = CopyJob {
            source: Source::Unpack,
            ..job(&[])
        };
        let out = tempfile::tempdir().unwrap();
        run(
            &j,
            open(out.path()).as_fd(),
            pipe_of(tar.clone()),
            &Cancel::default(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read(out.path().join("d/big")).unwrap(),
            std::fs::read(&f).unwrap()
        );
        let m = std::fs::metadata(out.path().join("d/big")).unwrap();
        assert_eq!(m.len(), 32 << 20);
        assert!(m.blocks() * 512 < 1 << 20, "{} blocks", m.blocks());
        let m = std::fs::metadata(out.path().join("hole")).unwrap();
        assert_eq!((m.len(), m.blocks()), (1 << 20, 0));

        let mut j = j;
        j.limits.max_bytes = 16 << 20;
        let out = tempfile::tempdir().unwrap();
        let err = run(
            &j,
            open(out.path()).as_fd(),
            pipe_of(tar),
            &Cancel::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("to write: refused"), "{err}");
    }

    fn digest_of(s: &Setup, j: &CopyJob) -> io::Result<String> {
        digest(j, open(&s.ctx))
    }

    /// The key of a copy is of what it copies, not of which files hold it
    /// or when they were written: the same files made again give the same
    /// key, and whatever changes what the copy makes changes it.
    #[test]
    fn the_key_of_a_copy_is_of_what_it_makes() {
        let make = |tree: &Path, change: &dyn Fn(&Path)| {
            std::fs::create_dir_all(tree.join("out/sub")).unwrap();
            for f in ["out/r", "out/sub/s"] {
                std::fs::write(tree.join(f), "constant").unwrap();
                std::fs::set_permissions(tree.join(f), std::fs::Permissions::from_mode(0o644))
                    .unwrap();
            }
            for d in ["out", "out/sub"] {
                std::fs::set_permissions(tree.join(d), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            symlink("r", tree.join("out/l")).unwrap();
            change(tree);
        };
        let key = |job: &CopyJob, change: &dyn Fn(&Path)| {
            let d = tempfile::tempdir().unwrap();
            make(d.path(), change);
            digest(job, open(d.path())).unwrap()
        };
        let mut j = job(&[("out", "/x", true)]);
        j.source = Source::Image;
        let same = |_: &Path| {};
        let first = key(&j, &same);
        // the files made again, with other times, and beside what is copied
        assert_eq!(key(&j, &same), first);
        let times = |t: &Path| {
            let f = std::fs::File::open(t.join("out/r")).unwrap();
            f.set_modified(std::time::SystemTime::UNIX_EPOCH).unwrap();
        };
        assert_eq!(key(&j, &times), first, "mtime");
        let beside = |t: &Path| std::fs::write(t.join("noise"), "1").unwrap();
        assert_eq!(key(&j, &beside), first, "outside");
        let top = |t: &Path| {
            std::fs::set_permissions(t.join("out"), std::fs::Permissions::from_mode(0o700)).unwrap()
        };
        assert_eq!(key(&j, &top), first, "the mode of the source directory");
        type Change = fn(&Path);
        let changes: [(&str, Change); 7] = [
            ("content", |t| {
                std::fs::write(t.join("out/r"), "Constant").unwrap()
            }),
            ("mode", |t| {
                std::fs::set_permissions(t.join("out/r"), std::fs::Permissions::from_mode(0o755))
                    .unwrap()
            }),
            ("directory mode", |t| {
                std::fs::set_permissions(t.join("out/sub"), std::fs::Permissions::from_mode(0o700))
                    .unwrap()
            }),
            ("name", |t| {
                std::fs::rename(t.join("out/r"), t.join("out/q")).unwrap()
            }),
            ("link target", |t| {
                std::fs::remove_file(t.join("out/l")).unwrap();
                symlink("q", t.join("out/l")).unwrap();
            }),
            ("hard link", |t| {
                std::fs::remove_file(t.join("out/sub/s")).unwrap();
                std::fs::hard_link(t.join("out/r"), t.join("out/sub/s")).unwrap();
            }),
            ("empty directory", |t| {
                std::fs::create_dir(t.join("out/new")).unwrap()
            }),
        ];
        for (what, change) in changes {
            assert_ne!(key(&j, &change), first, "{what}");
        }
        for (what, other) in [
            (
                "chown",
                CopyJob {
                    chown: Some((1, 1)),
                    ..j.clone()
                },
            ),
            (
                "chmod",
                CopyJob {
                    chmod: Some(0o600),
                    ..j.clone()
                },
            ),
            (
                "exclude",
                CopyJob {
                    exclude: vec!["r".into()],
                    ..j.clone()
                },
            ),
            (
                "mounted",
                CopyJob {
                    mounted: true,
                    ..j.clone()
                },
            ),
        ] {
            assert_ne!(key(&other, &same), first, "{what}");
            // and the digest of the one is kept apart from the other's
            assert_ne!(job_digest(&other), job_digest(&j), "{what}");
        }
        // what changes nothing of what is read finds the digest kept
        let again = CopyJob {
            limits: Limits {
                max_entries: 1,
                ..j.limits
            },
            digest: true,
            ..j.clone()
        };
        assert_eq!(job_digest(&again), job_digest(&j));
        // (with --chmod the modes of the sources make nothing)
        let chmod = CopyJob {
            chmod: Some(0o600),
            ..j.clone()
        };
        let exec = |t: &Path| {
            std::fs::set_permissions(t.join("out/r"), std::fs::Permissions::from_mode(0o755))
                .unwrap()
        };
        assert_eq!(key(&chmod, &exec), key(&chmod, &same));
        // a directory left out from which nothing is taken back is not there
        let ignored = CopyJob {
            exclude: vec!["sub".into(), "!sub/nothing".into()],
            ..j.clone()
        };
        let gone = |t: &Path| std::fs::remove_dir_all(t.join("out/sub")).unwrap();
        assert_eq!(key(&ignored, &same), key(&ignored, &gone));
    }

    /// The source of a mount has a key whatever it holds: names that are not
    /// UTF-8, more than a copy may write, device numbers and the attributes
    /// the mount shows.
    #[test]
    fn a_mounted_source_is_keyed_whatever_it_holds() {
        let d = tempfile::tempdir().unwrap();
        let tree = d.path();
        std::fs::create_dir(tree.join("out")).unwrap();
        let name = OsStr::from_bytes(b"out/n\xff");
        std::fs::write(tree.join(name), "constant").unwrap();
        let mut j = job(&[("out", "/x", true)]);
        j.source = Source::Image;
        j.mounted = true;
        let key = |j: &CopyJob| digest(j, open(tree)).unwrap();
        let first = key(&j);
        let other = OsStr::from_bytes(b"out/n\xfe");
        std::fs::rename(tree.join(name), tree.join(other)).unwrap();
        assert_ne!(key(&j), first, "the bytes of a name");
        // nothing is written: the limits of a copy are not the walk's
        let small = CopyJob {
            limits: Limits {
                max_bytes: 1,
                max_entries: 1,
            },
            ..j.clone()
        };
        assert_eq!(key(&small), key(&j));
        // a pattern cannot say such a name
        let patterns = CopyJob {
            exclude: vec!["a".into()],
            ..j.clone()
        };
        let e = digest(&patterns, open(tree)).unwrap_err().to_string();
        assert!(e.contains("is not UTF-8"), "{e}");
        // (making a device or a trusted xattr takes root)
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let dev = tree.join("out/dev");
        let make = |minor| {
            let dev_of = rustix::fs::makedev(1, minor);
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &dev,
                FileType::CharacterDevice,
                Mode::RUSR,
                dev_of,
            )
            .unwrap();
        };
        make(3);
        let null = key(&j);
        std::fs::remove_file(&dev).unwrap();
        make(5);
        assert_ne!(key(&j), null, "the number of a device");
        let before = key(&j);
        rustix::fs::setxattr(
            tree.join("out"),
            "trusted.velarx",
            b"1",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        assert_ne!(key(&j), before, "an xattr the mount shows");
    }

    /// The key of a tree of `make`, changed by `change`.
    fn key_of_tree(job: &CopyJob, make: &dyn Fn(&Path)) -> String {
        let d = tempfile::tempdir().unwrap();
        make(d.path());
        digest(job, open(d.path())).unwrap()
    }

    /// A mount shows the owners, the hard links and the xattrs of what is no
    /// regular file, of a context too: they are in its key.  A copy gives
    /// none of the last two, and keeps no owner of a context.
    #[test]
    fn a_mount_is_keyed_on_the_links_and_attributes_of_every_node() {
        let copy = job(&[("out", "/x", true)]);
        let mount = CopyJob {
            mounted: true,
            ..copy.clone()
        };
        let tree = |t: &Path, linked: bool| {
            std::fs::create_dir(t.join("out")).unwrap();
            symlink("to", t.join("out/l1")).unwrap();
            velarx_base::testing::make_fifo(&t.join("out/p1"));
            for (one, two) in [("out/l1", "out/l2"), ("out/p1", "out/p2")] {
                if linked {
                    std::fs::hard_link(t.join(one), t.join(two)).unwrap();
                } else if one == "out/l1" {
                    symlink("to", t.join(two)).unwrap();
                } else {
                    velarx_base::testing::make_fifo(&t.join(two));
                }
            }
        };
        let apart = |t: &Path| tree(t, false);
        let linked = |t: &Path| tree(t, true);
        assert_eq!(key_of_tree(&mount, &apart), key_of_tree(&mount, &apart));
        assert_ne!(
            key_of_tree(&mount, &apart),
            key_of_tree(&mount, &linked),
            "hard links"
        );
        assert_eq!(key_of_tree(&copy, &apart), key_of_tree(&copy, &linked));

        // an ACL of a fifo, which its owner may set: user::rw-,
        // user:65534:r--, group::r--, mask::r--, other::r--
        let acl: Vec<u8> = [2u32.to_le_bytes().to_vec()]
            .into_iter()
            .chain(
                [
                    (1u16, 6u16, u32::MAX),
                    (2, 4, 65534),
                    (4, 4, u32::MAX),
                    (0x10, 4, u32::MAX),
                    (0x20, 4, u32::MAX),
                ]
                .map(|(tag, perm, id)| {
                    [
                        &tag.to_le_bytes()[..],
                        &perm.to_le_bytes(),
                        &id.to_le_bytes(),
                    ]
                    .concat()
                }),
            )
            .flatten()
            .collect();
        let set = |p: &Path, name: &str, value: &[u8]| {
            rustix::fs::lsetxattr(p, name, value, rustix::fs::XattrFlags::empty())
        };
        // (the mode the ACL gives, on both)
        let fifo = |t: &Path, with: bool| {
            tree(t, false);
            let p = t.join("out/p1");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            if with {
                set(&p, "system.posix_acl_access", &acl).unwrap();
            }
        };
        let (plain, with) = (|t: &Path| fifo(t, false), |t: &Path| fifo(t, true));
        assert_ne!(
            key_of_tree(&mount, &plain),
            key_of_tree(&mount, &with),
            "an xattr of a fifo"
        );
        assert_eq!(key_of_tree(&copy, &plain), key_of_tree(&copy, &with));
        // (the source itself, not found by a walk)
        let one = CopyJob {
            items: job(&[("out/p1", "/x", false)]).items,
            ..mount.clone()
        };
        assert_ne!(
            key_of_tree(&one, &plain),
            key_of_tree(&one, &with),
            "an xattr of the source"
        );

        // (a link takes an xattr, and a node another owner, from root)
        let link = |t: &Path| {
            tree(t, false);
            set(&t.join("out/l1"), "trusted.velarx", b"1").unwrap();
        };
        let owned = |t: &Path| {
            tree(t, false);
            std::os::unix::fs::lchown(t.join("out/l1"), Some(1), Some(1)).unwrap();
        };
        if !rustix::process::geteuid().is_root() {
            return;
        }
        assert_ne!(
            key_of_tree(&mount, &apart),
            key_of_tree(&mount, &link),
            "an xattr of a link"
        );
        assert_eq!(key_of_tree(&copy, &apart), key_of_tree(&copy, &link));
        assert_ne!(
            key_of_tree(&mount, &apart),
            key_of_tree(&mount, &owned),
            "the owner a mount of the context shows"
        );
        assert_eq!(key_of_tree(&copy, &apart), key_of_tree(&copy, &owned));
    }

    /// A directory of the store below a context is not in it: not copied,
    /// not found by its name, through a link or by a pattern, not in a key.
    #[test]
    fn a_hidden_directory_is_not_in_the_source() {
        use std::os::unix::fs::MetadataExt;
        let s = setup();
        let store = s.ctx.join("kept/store");
        std::fs::create_dir_all(store.join("sub")).unwrap();
        std::fs::write(store.join("sub/f"), "private").unwrap();
        std::fs::write(s.ctx.join("kept/file"), "kept").unwrap();
        std::os::unix::fs::symlink("kept/store/sub/f", s.ctx.join("to-store")).unwrap();
        let m = std::fs::metadata(&store).unwrap();
        let hiding = |items: &[(&str, &str, bool)]| CopyJob {
            hidden: vec![(m.dev(), m.ino())],
            ..job(items)
        };
        for src in ["kept/store", "kept/store/sub/f", "to-store", "kept/st*/sub"] {
            let e = run_job(&s, &hiding(&[(src, "/x", false)])).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotFound, "{src}: {e}");
        }
        for pattern in ["kept/*", "kept/st*"] {
            let found = expand_glob(
                open(&s.ctx).as_fd(),
                pattern,
                &[(m.dev(), m.ino())],
                &mut Vec::new(),
            )
            .unwrap();
            assert!(!found.iter().any(|p| p == "kept/store"), "{found:?}");
        }
        let all = hiding(&[("kept", "/all", false)]);
        run_job(&s, &all).unwrap();
        assert!(s.out.join("all/file").exists() && !s.out.join("all/store").exists());
        let with_it = digest_of(&s, &all).unwrap();
        std::fs::remove_dir_all(&store).unwrap();
        assert_eq!(with_it, digest_of(&s, &all).unwrap(), "the key without it");
    }

    /// An xattr or a capability of a file is in the layer a copy makes, so
    /// in its key.
    #[test]
    fn the_key_of_a_copy_follows_the_xattrs() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("f");
        std::fs::write(&file, "content").unwrap();
        let key = || digest(&job(&[("f", "/x", false)]), open(d.path())).unwrap();
        let set = |name: &str, value: &[u8]| {
            rustix::fs::setxattr(&file, name, value, rustix::fs::XattrFlags::empty())
        };
        let plain = key();
        set("user.velarx", b"1").unwrap();
        let one = key();
        assert_ne!(one, plain, "an xattr");
        set("user.velarx", b"2").unwrap();
        assert_ne!(key(), one, "its value");
        rustix::fs::removexattr(&file, "user.velarx").unwrap();
        assert_eq!(key(), plain);
        // (a capability takes root: revision 2, CAP_NET_RAW permitted)
        let mut capability = [0u8; 20];
        capability[..4].copy_from_slice(&0x0200_0000u32.to_le_bytes());
        capability[4..8].copy_from_slice(&(1u32 << 13).to_le_bytes());
        if set("security.capability", &capability).is_ok() {
            assert_ne!(key(), plain, "a capability");
        }
    }

    /// With `--parents` the excludes are below where the kept path starts:
    /// what they leave out is not in the key.
    #[test]
    fn the_digest_with_parents_and_excludes() {
        let s = setup();
        let mut j = job(&[("a", "/dst/", true)]);
        j.items[0].pivot = Some(0);
        let all = digest_of(&s, &j).unwrap();
        j.exclude = vec!["a/sub".into()];
        let d = digest_of(&s, &j).unwrap();
        assert_ne!(d, all);
        std::fs::write(s.ctx.join("a/sub/two.log"), "left out").unwrap();
        assert_eq!(digest_of(&s, &j).unwrap(), d, "what is excluded");
        std::fs::write(s.ctx.join("a/one.txt"), "kept").unwrap();
        assert_ne!(digest_of(&s, &j).unwrap(), d, "what is copied");
    }

    /// A hole costs a key nothing however large it is, and its place is in
    /// the key: the same bytes are the same key whether the zeros around
    /// them are written or not.
    #[test]
    fn a_sparse_file_is_keyed_by_its_data() {
        use std::os::unix::fs::FileExt;
        const SIZE: u64 = 1 << 40;
        let key = |data: &[(u64, &[u8])], size: u64| {
            let d = tempfile::tempdir().unwrap();
            let f = std::fs::File::create(d.path().join("f")).unwrap();
            f.set_len(size).unwrap();
            for (at, bytes) in data {
                f.write_all_at(bytes, *at).unwrap();
            }
            drop(f);
            let tree = open(d.path());
            velarx_base::testing::returns_within(std::time::Duration::from_secs(60), move || {
                digest(&job(&[("f", "/x", false)]), tree).unwrap()
            })
        };
        let at: u64 = 500 << 30;
        let first = key(&[(at, b"data"), (SIZE - 2, b"z")], SIZE);
        assert_eq!(key(&[(at, b"data"), (SIZE - 2, b"z")], SIZE), first);
        for (what, data) in [
            ("other bytes", [(at, &b"date"[..]), (SIZE - 2, &b"z"[..])]),
            (
                "another place",
                [(at + 4096, &b"data"[..]), (SIZE - 2, &b"z"[..])],
            ),
            (
                "another place in the block",
                [(at + 1, &b"data"[..]), (SIZE - 2, &b"z"[..])],
            ),
        ] {
            assert_ne!(key(&data, SIZE), first, "{what}");
        }
        assert_ne!(
            key(&[(at, b"data"), (SIZE - 2, b"z")], SIZE + 1),
            first,
            "the size"
        );
        // written zeros are a hole
        let zeros = vec![0u8; 3 * 4096 + 17];
        assert_eq!(
            key(&[(0, &zeros), (at, b"data"), (SIZE - 2, b"z")], SIZE),
            first
        );
        let small = |data: &[(u64, &[u8])]| key(data, zeros.len() as u64);
        assert_eq!(small(&[]), small(&[(0, &zeros)]));
        assert_ne!(small(&[]), small(&[(zeros.len() as u64 - 1, b"1")]));
    }

    /// The digest of a content is that of its blocks, however a reader cuts
    /// it and whichever of its zeros come as holes.
    #[test]
    fn the_digest_of_a_content_does_not_depend_on_its_pieces() {
        use sha2::{Digest, Sha256};
        let mut data = vec![0u8; 8 * 4096 + 100];
        for at in [3, 4095, 4096, 6 * 4096 + 7, 8 * 4096 + 99] {
            data[at] = 1;
        }
        let mut hasher = Sha256::new();
        for (i, block) in data.chunks(4096).enumerate() {
            if block.iter().any(|b| *b != 0) {
                let mut head = Vec::new();
                key::encode_block_head(i as u64 * 4096, block.len() as u64, &mut head);
                hasher.update(&head);
                hasher.update(block);
            }
        }
        let want = hasher.finalize().to_vec();
        // pieces of a size, and the runs of zeros and of other bytes
        let mut layouts: Vec<Vec<&[u8]>> = [1, 7, 4095, 4096, 4097, 10_000, data.len()]
            .iter()
            .map(|n| data.chunks(*n).collect())
            .collect();
        layouts.push(data.chunk_by(|a, b| (*a == 0) == (*b == 0)).collect());
        for (i, pieces) in layouts.iter().enumerate() {
            for holes in [false, true] {
                let mut blocks = Blocks::default();
                for piece in pieces {
                    match holes && sparse::is_zeros(piece) {
                        true => blocks.zeros(piece.len() as u64),
                        false => blocks.data(piece),
                    }
                }
                assert_eq!(blocks.finish(), want, "layout {i}, holes {holes}");
            }
        }
    }

    /// A link is followed to a target whatever its bytes.
    #[test]
    fn a_link_leads_to_a_name_that_is_not_utf8() {
        let s = setup();
        let name = OsStr::from_bytes(b"caf\xe9");
        std::fs::write(s.ctx.join(name), "bytes").unwrap();
        symlink(name, s.ctx.join("to-bytes")).unwrap();
        let j = job(&[("to-bytes", "/x", false)]);
        digest_of(&s, &j).unwrap();
        run_job(&s, &j).unwrap();
        assert_eq!(std::fs::read_to_string(s.out.join("x")).unwrap(), "bytes");
    }

    /// A literal source is the file of that name, pattern or not.
    #[test]
    fn a_literal_source_is_no_pattern() {
        let s = setup();
        for name in ["f1", "f[1]"] {
            std::fs::write(s.ctx.join(name), name).unwrap();
        }
        let mut j = job(&[("f[1]", "/x", false)]);
        j.items[0].literal = true;
        run_job(&s, &j).unwrap();
        assert_eq!(std::fs::read_to_string(s.out.join("x")).unwrap(), "f[1]");
    }

    /// A long name is kept in memory to read the entry after it: one said
    /// to be of gigabytes is refused before any of it is read.
    #[test]
    fn a_long_name_of_gigabytes_is_not_read() {
        let s = setup();
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::GNULongName);
        h.set_size(8 << 30);
        h.set_cksum();
        let mut bytes = h.as_bytes().to_vec();
        bytes.resize(2048, b'a');
        let e = tar::Archive::new(&bytes[..])
            .entries()
            .unwrap()
            .next()
            .unwrap()
            .err()
            .unwrap();
        assert!(e.to_string().contains("more than 1 MiB"), "{e}");
        std::fs::write(s.ctx.join("long.tar"), &bytes).unwrap();
        let mut j = job(&[("long.tar", "/x", true)]);
        j.add = true;
        run_job(&s, &j).unwrap();
        assert_eq!(files(&s.out.join("x")), ["long.tar"]);
    }

    /// The answer of a job fits in what is read of it, whatever the names
    /// of what it passed over, and a device of an archive is one of them.
    #[test]
    fn what_is_passed_over_is_named_shortly() {
        let mut copied = Copied {
            changed: true,
            ..Default::default()
        };
        for _ in 0..SKIPPED_NAMED + 1 {
            copied.skip(&"\u{1}".repeat(8192));
        }
        copied.skipped = u64::MAX;
        let answer = serde_json::to_string(&copied).unwrap();
        assert!((answer.len() as u64) < helper::MAX_ANSWER / 4);
        let mut copied = Copied::default();
        copied.skip(&"é".repeat(NAME_SHOWN));
        assert_eq!(copied.skipped_names, ["é".repeat(NAME_SHOWN / 2) + "…"]);

        let s = setup();
        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Char);
        h.set_size(0);
        tar.append_data(&mut h, "dev/nil", io::empty()).unwrap();
        std::fs::write(s.ctx.join("dev.tar"), tar.into_inner().unwrap()).unwrap();
        let mut j = job(&[("dev.tar", "/x", true)]);
        j.add = true;
        let copied = run(&j, open(&s.out).as_fd(), open(&s.ctx), &Cancel::default()).unwrap();
        assert_eq!(
            (copied.skipped, &copied.skipped_names[..]),
            (1, &["x/dev/nil".to_string()][..])
        );
    }

    /// A copy names the sockets it passes over, the first few of them.
    #[test]
    fn a_copy_says_what_it_passes_over() {
        let s = setup();
        for n in 0..7 {
            std::os::unix::net::UnixListener::bind(s.ctx.join(format!("a/sub/s{n}"))).unwrap();
        }
        let out = open(&s.out);
        let j = job(&[("a", "/x", true)]);
        let copied = run(&j, out.as_fd(), open(&s.ctx), &Cancel::default()).unwrap();
        assert_eq!(copied.skipped, 7);
        assert_eq!(copied.skipped_names[0], "a/sub/s0");
        assert_eq!(copied.skipped_names.len(), SKIPPED_NAMED);
    }

    /// A copy says whether a node it copied (a file, a link, a directory's
    /// listing) had its status changed at or after `unchanged_since`.
    #[test]
    fn a_copy_says_whether_its_sources_changed_since() {
        let s = setup();
        let ctime = |p: &str| {
            let m = std::fs::symlink_metadata(s.ctx.join(p)).unwrap();
            (m.ctime(), m.ctime_nsec())
        };
        let copy = |since, src: &str| {
            let out = tempfile::tempdir_in(&s.out).unwrap();
            let j = CopyJob {
                unchanged_since: since,
                ..job(&[(src, "/dst", true)])
            };
            run(
                &j,
                open(out.path()).as_fd(),
                open(&s.ctx),
                &Cancel::default(),
            )
            .unwrap()
            .changed
        };
        let newest = ["a", "a/sub", "a/one.txt", "a/sub/two.log", "a/rel"]
            .map(ctime)
            .into_iter()
            .max()
            .unwrap();
        assert!(!copy(None, "a"));
        assert!(!copy(Some((newest.0 + 1, 0)), "a"));
        assert!(copy(Some(newest), "a"));
        // a file written, a name removed from a directory
        std::fs::write(s.ctx.join("a/sub/two.log"), "changed").unwrap();
        assert!(copy(Some(ctime("a/sub/two.log")), "a"));
        std::fs::remove_file(s.ctx.join("a/sub/two.log")).unwrap();
        assert!(copy(Some(ctime("a/sub")), "a"));
        // (a link is a node too)
        assert!(copy(Some(ctime("a/rel")), "a/rel"));
    }

    /// What the digest of a source reads, and the links to it, is looked at
    /// for changes, as for a source mounted where it is once its step is
    /// over: a file, a name of a directory (an ignored one too, which the
    /// mount shows).
    #[test]
    fn what_a_digest_reads_is_looked_at_for_changes() {
        let s = setup();
        std::fs::create_dir(s.ctx.join("a/out")).unwrap();
        std::fs::write(s.ctx.join("a/out/f"), "").unwrap();
        symlink("a", s.ctx.join("d")).unwrap();
        let ctime = |p: &str| {
            let m = std::fs::symlink_metadata(s.ctx.join(p)).unwrap();
            (m.ctime(), m.ctime_nsec())
        };
        let changed_at = |since, src: &str| {
            let j = CopyJob {
                unchanged_since: Some(since),
                ignore: vec!["a/out".into(), "**/*.tmp".into()],
                ..job(&[(src, "/", true)])
            };
            changed(&j, open(&s.ctx))
        };
        let later = |p: &str| (ctime(p).0 + 1, 0);
        let newest = ["a", "a/sub", "a/one.txt", "a/sub/two.log", "a/rel"]
            .map(ctime)
            .into_iter()
            .max()
            .unwrap();
        for src in ["a", "d/sub", "a/one.txt", "."] {
            assert!(!changed_at((newest.0 + 2, 0), src).unwrap(), "{src}");
        }
        assert!(changed_at(newest, "a").unwrap());
        // (a link on the way, the source a file)
        assert!(changed_at(ctime("d"), "d/one.txt").unwrap());
        std::fs::write(s.ctx.join("a/sub/two.log"), "changed").unwrap();
        assert!(changed_at(ctime("a/sub/two.log"), "a").unwrap());
        // (an ignored file added: its directory)
        std::fs::write(s.ctx.join("a/sub/new.tmp"), "").unwrap();
        assert!(changed_at(ctime("a/sub"), "a").unwrap());
        // (what is below an ignored directory is not looked at)
        std::fs::write(s.ctx.join("a/out/f"), "changed").unwrap();
        assert!(!changed_at(later("a/out/f"), "a").unwrap());
        // (a directory on the way swapped for another one; times that were
        // asked for are not given again, so the renames are after all that
        // was made)
        for d in ["x/y/a", "x/z/a"] {
            std::fs::create_dir_all(s.ctx.join(d)).unwrap();
        }
        ctime("x/y");
        ctime("x/z");
        std::fs::rename(s.ctx.join("x/y"), s.ctx.join("x/old")).unwrap();
        std::fs::rename(s.ctx.join("x/z"), s.ctx.join("x/y")).unwrap();
        assert!(changed_at(ctime("x/y"), "x/y/a").unwrap());
        // (a source that is gone is no source)
        std::fs::remove_file(s.ctx.join("a/one.txt")).unwrap();
        assert!(changed_at(later("a"), "a/one.txt").is_err());
    }

    /// The links a source path goes through are nodes of the copy: those of
    /// its components (a link to a directory), those they point to (a
    /// chain, an absolute link resolved in the context, a `..` that cannot
    /// leave it), each once as the resolution follows it.
    #[test]
    fn the_links_of_a_source_path_are_nodes_of_its_copy() {
        use std::os::unix::fs::MetadataExt;
        let s = setup();
        symlink("a", s.ctx.join("d")).unwrap();
        symlink("/a/l2", s.ctx.join("a/l1")).unwrap();
        symlink("../../../a/rel", s.ctx.join("a/l2")).unwrap();
        symlink("nothing", s.ctx.join("a/gone")).unwrap();
        let links =
            |rel: &str| resolve(open(&s.ctx).as_fd(), rel, &[]).map(|f| (f.links, f.missing));
        let through = |rel: &str| links(rel).unwrap().0;
        assert_eq!(through("d/l1"), ["d", "a/l1", "a/l2", "a/rel"]);
        assert!(through("a/one.txt").is_empty());
        assert_eq!(through("d/sub/two.log"), ["d"]);
        // (a dangling link, a link out of the context: no source)
        assert!(links("a/gone").unwrap().1);
        assert_eq!(links("link").unwrap_err().kind(), io::ErrorKind::NotFound);
        // a copy notes each: the newest of them is a change
        let newest = ["d", "a/l1", "a/l2", "a/rel"]
            .map(|p| {
                let m = std::fs::symlink_metadata(s.ctx.join(p)).unwrap();
                (m.ctime(), m.ctime_nsec())
            })
            .into_iter()
            .max()
            .unwrap();
        let copy = |since, src: &str| {
            let out = tempfile::tempdir_in(&s.out).unwrap();
            let j = CopyJob {
                unchanged_since: Some(since),
                ..job(&[(src, "/dst", true)])
            };
            run(
                &j,
                open(out.path()).as_fd(),
                open(&s.ctx),
                &Cancel::default(),
            )
            .unwrap()
            .changed
        };
        assert!(copy(newest, "d/l1"));
        assert!(!copy((newest.0 + 1, 0), "d/l1"));
        // (and a directory a glob listed: a match removed is a change)
        let m = std::fs::symlink_metadata(s.ctx.join("a")).unwrap();
        assert!(copy((m.ctime(), m.ctime_nsec()), "a/*.txt"));
        // (a directory on the way swapped for another one: nothing of the
        // source changed, the directories did)
        for d in ["x/y/a", "x/z/a"] {
            std::fs::create_dir_all(s.ctx.join(d)).unwrap();
        }
        // (times that were asked for are not given again: the renames are
        // after all that was made)
        for d in ["x/y", "x/z"] {
            std::fs::symlink_metadata(s.ctx.join(d)).unwrap();
        }
        std::fs::rename(s.ctx.join("x/y"), s.ctx.join("x/old")).unwrap();
        std::fs::rename(s.ctx.join("x/z"), s.ctx.join("x/y")).unwrap();
        let m = std::fs::symlink_metadata(s.ctx.join("x/y")).unwrap();
        assert!(copy((m.ctime(), m.ctime_nsec()), "x/y/a"));
    }

    /// The files below the output of a job, sorted.
    fn files(dir: &Path) -> Vec<String> {
        fn walk(dir: &Path, rel: &str, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                let p = join(rel, e.file_name().to_str().unwrap());
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path(), &p, out);
                } else {
                    out.push(p);
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, "", &mut out);
        out.sort();
        out
    }

    /// The paths the glob `pattern` matches in the context.
    fn glob(s: &Setup, pattern: &str) -> Vec<String> {
        expand_glob(open(&s.ctx).as_fd(), pattern, &[], &mut Vec::new()).unwrap()
    }

    /// A wildcard may be in any component: what follows it matches only
    /// where it exists, a file or a directory without it gives nothing, and
    /// a pattern that matches nothing at all is an error.
    #[test]
    fn a_wildcard_in_any_component() {
        let s = setup();
        for d in ["ab/b1", "ab/c", "ac/b2", "b", "e"] {
            std::fs::create_dir_all(s.ctx.join(d)).unwrap();
        }
        for f in ["a/file", "ab/b1/c", "ac/b2/c", "ab/c/c", "b/other", "afile"] {
            std::fs::write(s.ctx.join(f), f).unwrap();
        }
        assert_eq!(glob(&s, "*/file"), ["a/file"]);
        assert_eq!(glob(&s, "?/file"), ["a/file"]);
        assert_eq!(glob(&s, "[ab]/file"), ["a/file"]);
        assert_eq!(glob(&s, "[^b]/file"), ["a/file"]);
        assert_eq!(glob(&s, "a*/b*/c"), ["ab/b1/c", "ac/b2/c"]);
        assert_eq!(glob(&s, "a*/c"), ["ab/c"]);
        assert_eq!(glob(&s, "a*/c/c"), ["ab/c/c"]);
        // files and directories alike
        assert_eq!(glob(&s, "a*"), ["a", "ab", "ac", "afile"]);
        for none in ["*/none", "*/file/x", "a*/b*/none", "none*/file", "*/[x]"] {
            assert!(glob(&s, none).is_empty(), "{none}");
            let j = job(&[(none, "/d/", true)]);
            let e = run_job(&s, &j).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotFound, "{none}: {e}");
            assert!(digest_of(&s, &j).is_err(), "{none}");
        }
        let j = job(&[("*/file", "/dir/", true)]);
        assert!(digest_of(&s, &j).is_ok());
        run_job(&s, &j).unwrap();
        assert_eq!(files(&s.out), ["dir/file"]);
        // files go into the destination, directories give their content
        run_job(&s, &job(&[("a[bf]*", "/mix/", true)])).unwrap();
        assert_eq!(
            files(&s.out.join("mix")),
            ["afile", "b1/c", "c/c"].map(str::to_string)
        );
        let mut j = job(&[("a*/b*/c", "/p", true)]);
        j.items[0].pivot = Some(0);
        run_job(&s, &j).unwrap();
        assert_eq!(files(&s.out.join("p")), ["ab/b1/c", "ac/b2/c"]);
    }

    /// A copy from an image takes what its globs match as one from a
    /// context does, and keeps the modes and the owners; a link of the
    /// image is resolved in it.
    #[test]
    fn a_copy_from_an_image_keeps_what_its_files_have() {
        use std::os::unix::fs::MetadataExt;
        let s = setup();
        symlink("/a", s.ctx.join("to_a")).unwrap();
        let mut j = job(&[("*/sub/?wo.log", "/found", true), ("/top.txt", "/t", false)]);
        j.items[0].pivot = Some(0);
        j.source = Source::Image;
        run_job(&s, &j).unwrap();
        assert_eq!(
            files(&s.out),
            ["found/a/sub/two.log", "found/to_a/sub/two.log", "t/top.txt"]
        );
        let of = |p: std::path::PathBuf| {
            let m = std::fs::metadata(p).unwrap();
            (m.mode(), m.uid(), m.gid(), m.mtime(), m.mtime_nsec())
        };
        assert_eq!(of(s.out.join("t/top.txt")), of(s.ctx.join("top.txt")));
    }

    /// ADD copies a compressed file that is no tar as it is.
    #[test]
    fn add_extracts_only_what_is_a_tar() {
        use std::io::Write;
        let s = setup();
        let gzip = |data: &[u8]| {
            let mut z = flate2::write::GzEncoder::new(Vec::new(), Default::default());
            z.write_all(data).unwrap();
            z.finish().unwrap()
        };
        let mut tar = tar::Builder::new(Vec::new());
        tar.append_path_with_name(s.ctx.join("top.txt"), "in-tar")
            .unwrap();
        // (a V7 tar has no magic)
        let mut v7 = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_old();
        h.set_size(1);
        h.set_mode(0o644);
        v7.append_data(&mut h, "in-v7", &b"1"[..]).unwrap();
        for (name, data) in [
            ("v7.tar", v7.into_inner().unwrap()),
            ("zeros", vec![0; 2048]),
            ("text", vec![b'x'; 2048]),
            ("short.gz", gzip(b"text")),
            ("long.gz", gzip(&[b'x'; 2048])),
            ("empty.gz", gzip(b"")),
            ("a.tgz", gzip(&tar.into_inner().unwrap())),
        ] {
            std::fs::write(s.ctx.join(name), &data).unwrap();
            let mut j = job(&[(name, "/x", true)]);
            j.add = true;
            run_job(&s, &j).unwrap();
            let want = match name {
                "a.tgz" => "in-tar",
                "v7.tar" => "in-v7",
                _ => name,
            };
            assert_eq!(files(&s.out.join("x")), [want]);
            if want == name {
                assert_eq!(std::fs::read(s.out.join("x").join(name)).unwrap(), data);
            }
            std::fs::remove_dir_all(s.out.join("x")).unwrap();
        }
    }

    /// The directories `--parents` creates have the mode of the sources',
    /// and the digest says it.
    #[test]
    fn parents_are_like_the_sources() {
        let s = setup();
        let chmod = |dir: &str, mode| {
            std::fs::set_permissions(s.ctx.join(dir), std::fs::Permissions::from_mode(mode))
                .unwrap()
        };
        let mode = |p: &str| std::fs::metadata(s.out.join(p)).unwrap().mode() & 0o7777;
        for src in ["a/sub/two.log", "a/s?b"] {
            chmod("a", 0o750);
            chmod("a/sub", 0o711);
            let mut j = job(&[(src, "/x", true)]);
            j.items[0].pivot = Some(0);
            let digest = digest_of(&s, &j).unwrap();
            run_job(&s, &j).unwrap();
            assert_eq!((mode("x/a"), mode("x/a/sub")), (0o750, 0o711), "{src}");
            chmod("a", 0o700);
            assert_ne!(digest_of(&s, &j).unwrap(), digest, "{src}");
            std::fs::remove_dir_all(s.out.join("x")).unwrap();
        }
    }

    /// `--exclude` is asked about the paths below each source, with
    /// `--parents` about those the copy keeps.
    #[test]
    fn excludes_are_below_each_source() {
        let s = setup();
        let excluding = |src: &str, pivot: Option<usize>, patterns: &[&str]| {
            let mut j = job(&[(src, "/x", true)]);
            j.items[0].pivot = pivot;
            j.exclude = patterns.iter().map(|p| p.to_string()).collect();
            j
        };
        for (src, pivot, patterns, want) in [
            ("a", None, &["*.txt"][..], &["rel", "sub/two.log"][..]),
            ("a", None, &["a", "sub"], &["one.txt", "rel"]),
            ("a/one.txt", None, &["*.txt"], &["one.txt"]),
            (
                "a",
                None,
                &["sub", "!sub/two.log", "rel", "*.txt"],
                &["sub/two.log"],
            ),
            (
                "a",
                Some(0),
                &["*.txt"],
                &["a/one.txt", "a/rel", "a/sub/two.log"],
            ),
            ("a", Some(0), &["a/*.txt", "a/sub"], &["a/rel"]),
            (
                "a",
                None,
                &["sub", "!**/two.log"],
                &["one.txt", "rel", "sub/two.log"],
            ),
        ] {
            let j = excluding(src, pivot, patterns);
            digest_of(&s, &j).unwrap();
            run_job(&s, &j).unwrap();
            assert_eq!(files(&s.out.join("x")), want, "{src} {patterns:?}");
            std::fs::remove_dir_all(s.out.join("x")).unwrap();
        }
    }

    /// An ignored directory is a source for what a `!` pattern takes back
    /// from it, and only when that is something.
    #[test]
    fn an_ignored_directory_with_exceptions_is_copied() {
        let s = setup();
        let ignoring = |src: &str, patterns: &[&str]| {
            let mut j = job(&[(src, "/x", true)]);
            j.ignore = patterns.iter().map(|p| p.to_string()).collect();
            j
        };
        for patterns in [
            &["a", "!a/nothing"][..],
            &["a", "!a/sub/nothing"],
            &["a", "!*/nothing"],
        ] {
            let e = run_job(&s, &ignoring("a", patterns)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotFound, "{patterns:?}");
        }
        // (a wildcard in an exception looks into every directory, as
        // BuildKit does)
        run_job(&s, &ignoring("a", &["a", "!*/one.txt"])).unwrap();
        assert_eq!(files(&s.out.join("x")), ["one.txt"]);
        std::fs::remove_dir_all(s.out.join("x")).unwrap();
        for src in ["a", "?"] {
            let j = ignoring(src, &["a", "!a/sub/two.log"]);
            let d = digest_of(&s, &j).unwrap();
            run_job(&s, &j).unwrap();
            assert_eq!(files(&s.out.join("x")), ["sub/two.log"], "{src}");
            std::fs::write(s.ctx.join("a/one.txt"), "changed").unwrap();
            assert_eq!(digest_of(&s, &j).unwrap(), d, "{src}");
            std::fs::remove_dir_all(s.out.join("x")).unwrap();
        }
    }

    /// A directory that was there is not given the mode of an ignored one.
    #[test]
    fn an_ignored_directory_leaves_the_one_that_was_there() {
        let s = setup();
        for (dir, mode) in [("p/d", 0o750), ("q/d", 0o700)] {
            std::fs::create_dir_all(s.ctx.join(dir)).unwrap();
            std::fs::set_permissions(s.ctx.join(dir), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        std::fs::write(s.ctx.join("q/d/hidden"), "").unwrap();
        let mut j = job(&[("p", "/x", true), ("q", "/x", true)]);
        j.ignore = vec!["q/d".into(), "!q/d/nothing".into()];
        run_job(&s, &j).unwrap();
        let m = std::fs::metadata(s.out.join("x/d")).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, 0o750);
    }

    /// `..` stays at the root, and a glob passes over what may not be read.
    #[test]
    fn a_glob_stays_in_its_tree_and_passes_over_the_unreadable() {
        let s = setup();
        assert_eq!(glob(&s, "../*.txt"), ["top.txt"]);
        assert_eq!(glob(&s, "a/../../t*"), ["top.txt"]);
        std::fs::create_dir(s.ctx.join("locked")).unwrap();
        std::fs::set_permissions(s.ctx.join("locked"), std::fs::Permissions::from_mode(0o0))
            .unwrap();
        assert_eq!(glob(&s, "*/one.txt"), ["a/one.txt"]);
        std::fs::set_permissions(s.ctx.join("locked"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    /// A match removed between the digest and the copy is a change, which
    /// only the directory it was in tells.
    #[test]
    fn a_match_of_a_glob_removed_is_a_change() {
        use std::os::unix::fs::MetadataExt;
        let s = setup();
        std::fs::create_dir(s.ctx.join("b")).unwrap();
        std::fs::write(s.ctx.join("b/one.txt"), "1").unwrap();
        let mut j = job(&[("*/one.txt", "/dst/", true)]);
        digest_of(&s, &j).unwrap();
        std::fs::remove_file(s.ctx.join("b/one.txt")).unwrap();
        let m = std::fs::metadata(s.ctx.join("b")).unwrap();
        j.unchanged_since = Some((m.ctime(), m.ctime_nsec()));
        let copied = run(&j, open(&s.out).as_fd(), open(&s.ctx), &Cancel::default());
        assert!(copied.unwrap().changed);
    }

    /// The digest is what the copy reads: the same files (whatever their
    /// times) the same digest, another content, mode, name or link target
    /// another one.
    #[test]
    fn the_digest_follows_what_is_copied() {
        let s = setup();
        let j = job(&[("a", "/dst", false)]);
        let d = digest_of(&s, &j).unwrap();
        assert!(d.parse::<velarx_types::digest::Digest>().is_ok());
        std::fs::File::options()
            .write(true)
            .open(s.ctx.join("a/one.txt"))
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        assert_eq!(digest_of(&s, &j).unwrap(), d);
        // Not copied: no change.
        std::fs::write(s.ctx.join("top.txt"), "other").unwrap();
        assert_eq!(digest_of(&s, &j).unwrap(), d);

        let changes: [&dyn Fn(); 4] = [
            &|| std::fs::write(s.ctx.join("a/one.txt"), "x").unwrap(),
            &|| {
                std::fs::set_permissions(
                    s.ctx.join("a/one.txt"),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap()
            },
            &|| std::fs::rename(s.ctx.join("a/one.txt"), s.ctx.join("a/1.txt")).unwrap(),
            &|| {
                std::fs::remove_file(s.ctx.join("a/rel")).unwrap();
                symlink("1.txt", s.ctx.join("a/rel")).unwrap();
            },
        ];
        let mut seen = vec![d];
        for change in changes {
            change();
            let d = digest_of(&s, &j).unwrap();
            assert!(!seen.contains(&d));
            seen.push(d);
        }
    }

    /// What the ignore file leaves out does not count, but for what a `!`
    /// pattern may take back; a missing source is an error, as in a copy.
    #[test]
    fn the_digest_leaves_out_what_is_ignored() {
        let s = setup();
        let mut j = job(&[(".", "/dst", true)]);
        j.ignore = vec!["a/sub".into()];
        let d = digest_of(&s, &j).unwrap();
        std::fs::write(s.ctx.join("a/sub/two.log"), "changed").unwrap();
        assert_eq!(digest_of(&s, &j).unwrap(), d);

        j.ignore = vec!["a/sub".into(), "!a/sub/two.log".into()];
        let d = digest_of(&s, &j).unwrap();
        std::fs::write(s.ctx.join("a/sub/two.log"), "again").unwrap();
        assert_ne!(digest_of(&s, &j).unwrap(), d);

        assert!(digest_of(&s, &job(&[("nothere", "/dst", false)])).is_err());
        assert!(digest_of(&s, &job(&[("*.none", "/dst", false)])).is_err());
    }

    /// A link does not reach what the ignore file leaves out.
    #[test]
    fn a_link_to_an_ignored_path_leads_nowhere() {
        let s = setup();
        for d in ["ign", "open"] {
            std::fs::create_dir(s.ctx.join(d)).unwrap();
        }
        std::fs::write(s.ctx.join("ign/secret"), "s").unwrap();
        std::fs::write(s.ctx.join("ign/kept"), "k").unwrap();
        std::fs::write(s.ctx.join("open/ok"), "o").unwrap();
        symlink("ign", s.ctx.join("todir")).unwrap();
        symlink("ign/secret", s.ctx.join("tofile")).unwrap();
        symlink("../open", s.ctx.join("ign/via")).unwrap();
        symlink("ign/via/ok", s.ctx.join("through")).unwrap();
        let ignoring = |src: &str, patterns: &[&str]| {
            let mut j = job(&[(src, "/dst", true)]);
            j.ignore = patterns.iter().map(|p| p.to_string()).collect();
            j
        };
        for src in ["todir", "tofile", "through", "todir/secret", "to*/secret"] {
            let j = ignoring(src, &["ign"]);
            for e in [run_job(&s, &j), digest_of(&s, &j).map(drop)] {
                assert_eq!(e.unwrap_err().kind(), io::ErrorKind::NotFound, "{src}");
            }
        }
        assert!(!s.out.join("dst").exists());
        // the path they lead to decides, for what is below it too
        let j = ignoring("todir", &["ign/secret"]);
        let d = digest_of(&s, &j).unwrap();
        run_job(&s, &j).unwrap();
        assert!(s.out.join("dst/kept").exists() && !s.out.join("dst/secret").exists());
        std::fs::write(s.ctx.join("ign/secret"), "changed").unwrap();
        assert_eq!(digest_of(&s, &j).unwrap(), d);
    }

    /// The paths a glob matches are part of the digest.
    #[test]
    fn the_digest_of_a_glob() {
        let s = setup();
        let j = job(&[("a/*.txt", "/dst/", true)]);
        let d = digest_of(&s, &j).unwrap();
        std::fs::write(s.ctx.join("a/three.txt"), "3").unwrap();
        assert_ne!(digest_of(&s, &j).unwrap(), d);
    }
}
