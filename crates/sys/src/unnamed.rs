// SPDX-License-Identifier: Apache-2.0
//! Files with no name (`O_TMPFILE`) and renames that never replace
//! (`RENAME_NOREPLACE`) on every file system.  Where the kernel has no such
//! call for a directory (`EOPNOTSUPP` or `EINVAL`), the same is made of
//! calls every file system has; nothing here looks at what the file system
//! is.
//!
//! * A file with no name that the kernel cannot make is a file
//!   `.velarx-tmp-<unique>` made with `O_EXCL` in the same directory and
//!   written the same way.  One that is never to be named loses its name at
//!   once ([`open`] with `linkable` false): a process it is passed to cannot
//!   link it either.  One that is to be named keeps its temporary name until
//!   it is linked by its descriptor and the [`Unnamed`] is dropped, which
//!   removes it, and holds a shared `flock` on it meanwhile (on a read-only
//!   descriptor of its own, which no file system refuses and which keeps
//!   nothing from enabling fs-verity): a process that died leaves a name
//!   nobody holds, which [`sweep`] removes.
//! * A rename that cannot refuse to replace is a `link` and an `unlink` for
//!   a file (the link fails with `EEXIST` where the name exists), and a
//!   plain rename for a directory, which the kernel refuses (`ENOTEMPTY`,
//!   `EEXIST`) over a directory with entries.  The directories moved this
//!   way are never empty.

use crate::flock::Held;
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, RenameFlags, CWD};
use rustix::io::Errno;
use std::cell::Cell;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// The start of the name of a file made in place of a file with no name.
pub const TEMP_PREFIX: &str = ".velarx-tmp-";

/// A call a test makes look missing on its thread ([`pretend_missing`]).
pub const NO_TMPFILE: u8 = 1;
/// See [`NO_TMPFILE`].
pub const NO_NOREPLACE: u8 = 2;

thread_local! {
    static MISSING: Cell<u8> = const { Cell::new(0) };
}

/// Until the guard is dropped, the calls in `missing` ([`NO_TMPFILE`],
/// [`NO_NOREPLACE`]) fail on this thread as on a file system without them,
/// so that a test takes the other way on any file system.
#[doc(hidden)]
pub fn pretend_missing(missing: u8) -> impl Drop {
    struct Reset(u8);
    impl Drop for Reset {
        fn drop(&mut self) {
            MISSING.with(|m| m.set(self.0));
        }
    }
    Reset(MISSING.with(|m| m.replace(missing)))
}

fn missing(call: u8) -> bool {
    MISSING.with(|m| m.get() & call != 0)
}

/// Whether `e`, the error of an open with `O_TMPFILE` or of a rename with
/// `RENAME_NOREPLACE`, says that the file system has no such call.
fn lacks(e: Errno) -> bool {
    matches!(e, Errno::OPNOTSUPP | Errno::INVAL)
}

/// A file with no name, or the file made in its place (see the module).
#[derive(Debug)]
pub struct Unnamed {
    file: File,
    /// The temporary name the file has until it is dropped
    name: Option<TempName>,
}

/// The temporary name of a file, removed when it is dropped (unless kept).
#[derive(Debug)]
struct TempName {
    dir: OwnedFd,
    name: Vec<u8>,
    /// The shared `flock` that tells a live writer
    _lock: Held,
    remove: bool,
}

impl Drop for TempName {
    fn drop(&mut self) {
        if self.remove {
            let _ =
                rustix::fs::unlinkat(&self.dir, OsStr::from_bytes(&self.name), AtFlags::empty());
        }
    }
}

/// A file with no name in the directory `path` beneath `dir` (`"."`: `dir`
/// itself), opened with `access` (`RDWR` or `WRONLY`) and made with `mode`.
/// `linkable`: it may be given a name by its descriptor (`linkat`) while
/// the [`Unnamed`] lives; otherwise it never can be (`O_EXCL`).
pub fn open(
    dir: BorrowedFd<'_>,
    path: impl AsRef<Path>,
    access: OFlags,
    mode: Mode,
    linkable: bool,
) -> io::Result<Unnamed> {
    let path = path.as_ref();
    let excl = if linkable {
        OFlags::empty()
    } else {
        OFlags::EXCL
    };
    let tried = if missing(NO_TMPFILE) {
        Err(Errno::OPNOTSUPP)
    } else {
        rustix::fs::openat(
            dir,
            path,
            OFlags::TMPFILE | excl | access | OFlags::CLOEXEC,
            mode,
        )
    };
    match tried {
        Ok(fd) => Ok(Unnamed {
            file: fd.into(),
            name: None,
        }),
        Err(e) if lacks(e) => named(dir, path, access, mode, linkable),
        Err(e) => Err(e.into()),
    }
}

/// [`open`] of the directory at `path`.
pub fn open_in(path: &Path, access: OFlags, mode: Mode, linkable: bool) -> io::Result<Unnamed> {
    open(CWD, path, access, mode, linkable)
}

/// A new unique name of a temporary file.
fn temp_name() -> Vec<u8> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(
        "{TEMP_PREFIX}{}-{now:x}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
    .into_bytes()
}

/// Whether `name` in `dir` is the file `fd` is open on.
fn is_named(dir: BorrowedFd<'_>, name: &[u8], fd: BorrowedFd<'_>) -> io::Result<bool> {
    let held = rustix::fs::fstat(fd)?;
    match rustix::fs::statat(dir, OsStr::from_bytes(name), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(now) => Ok((now.st_dev, now.st_ino) == (held.st_dev, held.st_ino)),
        Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// The file made in place of a file with no name (see the module).
fn named(
    at: BorrowedFd<'_>,
    path: &Path,
    access: OFlags,
    mode: Mode,
    linkable: bool,
) -> io::Result<Unnamed> {
    let dir = rustix::fs::openat(
        at,
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    loop {
        let name = temp_name();
        let file: File = match rustix::fs::openat(
            &dir,
            OsStr::from_bytes(&name),
            access | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        ) {
            Ok(fd) => fd.into(),
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(e.into()),
        };
        if !linkable {
            // (gone before anybody is given it; a sweep may have taken it)
            match rustix::fs::unlinkat(&dir, OsStr::from_bytes(&name), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
            return Ok(Unnamed { file, name: None });
        }
        let lock = crate::fd::reopen_read_only(&file)?;
        let lock = Held::lock(lock, FlockOperation::LockShared)?;
        // (a sweep that took the name before it was locked: another name)
        if !is_named(dir.as_fd(), &name, file.as_fd())? {
            continue;
        }
        return Ok(Unnamed {
            file,
            name: Some(TempName {
                dir,
                name,
                _lock: lock,
                remove: true,
            }),
        });
    }
}

impl Unnamed {
    /// The file.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// The file; the temporary name, if it has one, goes (a file that was
    /// linked keeps the name it was given; one that was not has none).
    pub fn into_file(self) -> File {
        drop(self.name);
        self.file
    }

    /// The file; a temporary name stays, for the owner of the directory to
    /// remove with it (a file handed to another process, which links it by
    /// its descriptor).  The shared `flock` moves to the file itself (which
    /// is open for reading), so it goes with the last descriptor of the file
    /// in any process, after which [`sweep`] may remove the name.
    pub fn into_file_keeping_name(self) -> io::Result<File> {
        if let Some(mut name) = self.name {
            crate::flock::flock_retrying(&self.file, FlockOperation::LockShared)?;
            name.remove = false;
        }
        Ok(self.file)
    }

    /// The file opened again, read-only, in place of this one (a new open
    /// file, which no process can write through), with the temporary name.
    pub fn reopen_read_only(self) -> io::Result<Unnamed> {
        let file = crate::fd::reopen_read_only(&self.file)?;
        Ok(Unnamed {
            file,
            name: self.name,
        })
    }
}

impl From<File> for Unnamed {
    /// A file that has no temporary name (a sealed memory file).
    fn from(file: File) -> Self {
        Unnamed { file, name: None }
    }
}

impl std::ops::Deref for Unnamed {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl std::ops::DerefMut for Unnamed {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

impl AsFd for Unnamed {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl io::Write for Unnamed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Remove the temporary files of `dir` nobody holds (made by a process that
/// died): how many.  A file a live process holds is left.
pub fn sweep(dir: &Path) -> io::Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let fd = rustix::fs::open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut removed = 0;
    for entry in entries {
        let name = entry?.file_name();
        if !name.as_bytes().starts_with(TEMP_PREFIX.as_bytes()) {
            continue;
        }
        let file = match rustix::fs::openat(
            &fd,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(f) => File::from(f),
            Err(Errno::NOENT) => continue,
            Err(e) => return Err(e.into()),
        };
        // (one that cannot be locked is left: live, or not this user's)
        let Ok(file) =
            crate::flock::flock_exclusive(file, FlockOperation::NonBlockingLockExclusive)
        else {
            continue;
        };
        let file = Held::new(file);
        if is_named(fd.as_fd(), name.as_bytes(), file.as_fd())? {
            match rustix::fs::unlinkat(&fd, &name, AtFlags::empty()) {
                Ok(()) => removed += 1,
                Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(removed)
}

/// Rename `from` beneath `from_dir` to `to` beneath `to_dir`, which must not
/// exist (`EEXIST`, or `ENOTEMPTY` for a directory): `RENAME_NOREPLACE`, or
/// where the file system has none, a `link` and an `unlink` of a file, and a
/// rename of a directory (which is never empty; see the module).
pub fn rename_noreplace(
    from_dir: BorrowedFd<'_>,
    from: impl AsRef<Path>,
    to_dir: BorrowedFd<'_>,
    to: impl AsRef<Path>,
) -> io::Result<()> {
    let (from, to) = (from.as_ref(), to.as_ref());
    let tried = if missing(NO_NOREPLACE) {
        Err(Errno::INVAL)
    } else {
        rustix::fs::renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE)
    };
    match tried {
        Err(e) if lacks(e) => {}
        r => return r.map_err(Into::into),
    }
    let st = rustix::fs::statat(from_dir, from, AtFlags::SYMLINK_NOFOLLOW)?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory {
        return rustix::fs::renameat(from_dir, from, to_dir, to).map_err(Into::into);
    }
    rustix::fs::linkat(from_dir, from, to_dir, to, AtFlags::empty())?;
    rustix::fs::unlinkat(from_dir, from, AtFlags::empty())?;
    Ok(())
}

/// [`rename_noreplace`] of two paths.
pub fn rename_noreplace_path(from: &Path, to: &Path) -> io::Result<()> {
    rename_noreplace(CWD, from, CWD, to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Write};

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn rw() -> (OFlags, Mode) {
        (OFlags::RDWR, Mode::from_raw_mode(0o600))
    }

    /// Where the kernel makes no file with no name, a file that is never to
    /// be named has no name from the start, and cannot be given one.
    #[test]
    fn a_file_never_named_has_no_name_on_any_file_system() {
        for pretend in [0, NO_TMPFILE] {
            let _p = pretend_missing(pretend);
            let dir = tempfile::tempdir().unwrap();
            let (access, mode) = rw();
            let mut f = open_in(dir.path(), access, mode, false).unwrap();
            f.write_all(b"abc").unwrap();
            assert!(names(dir.path()).is_empty(), "{pretend}");
            let to = dir.path().join("named");
            let linked = rustix::fs::linkat(
                CWD,
                crate::fd::proc_str(&*f).as_str(),
                CWD,
                &to,
                AtFlags::SYMLINK_FOLLOW,
            );
            assert!(linked.is_err(), "{pretend}");
            drop(f.into_file());
            assert!(names(dir.path()).is_empty(), "{pretend}");
        }
    }

    /// A file that is to be named is linked by its descriptor, read-only,
    /// and what is left is the name it was given, on any file system.
    #[test]
    fn a_file_to_be_named_leaves_only_its_name() {
        for pretend in [0, NO_TMPFILE] {
            let _p = pretend_missing(pretend);
            let dir = tempfile::tempdir().unwrap();
            let (access, mode) = rw();
            let mut f = open_in(dir.path(), access, mode, true).unwrap();
            f.write_all(b"abc").unwrap();
            let ro = f.reopen_read_only().unwrap();
            assert!(sweep(dir.path()).unwrap() == 0, "a live file is not swept");
            rustix::fs::linkat(
                CWD,
                crate::fd::proc_str(&*ro).as_str(),
                CWD,
                dir.path().join("named"),
                AtFlags::SYMLINK_FOLLOW,
            )
            .unwrap();
            drop(ro);
            assert_eq!(names(dir.path()), ["named"], "{pretend}");
            assert_eq!(std::fs::read(dir.path().join("named")).unwrap(), b"abc");
            // (one dropped before it is linked leaves nothing)
            drop(open_in(dir.path(), access, mode, true).unwrap());
            assert_eq!(names(dir.path()), ["named"], "{pretend}");
        }
    }

    /// A file handed on with its temporary name keeps it from a sweep for as
    /// long as a descriptor of it is open.
    #[test]
    fn a_file_handed_on_is_held_by_its_descriptor() {
        let _p = pretend_missing(NO_TMPFILE);
        let dir = tempfile::tempdir().unwrap();
        let (access, mode) = rw();
        let f = open_in(dir.path(), access, mode, true).unwrap();
        let handed = f.into_file_keeping_name().unwrap();
        assert_eq!(sweep(dir.path()).unwrap(), 0);
        assert_eq!(names(dir.path()).len(), 1);
        drop(handed);
        // (at once, but for the moment another test of this binary that starts
        // a program holds a copy of the descriptor until it executes)
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while sweep(dir.path()).unwrap() == 0 {
            assert!(std::time::Instant::now() < deadline, "still held");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(names(dir.path()).is_empty());
    }

    /// The writer of [`a_killed_writer_leaves_nothing_after_a_sweep`]: run as
    /// a child, it makes a file to be named and waits to be killed.
    #[test]
    fn writer() {
        let Some(dir) = std::env::var_os("VELARX_TEST_UNNAMED_WRITER") else {
            return;
        };
        let _p = pretend_missing(NO_TMPFILE);
        let (access, mode) = rw();
        let mut f = open_in(Path::new(&dir), access, mode, true).unwrap();
        f.write_all(b"half").unwrap();
        println!("made");
        std::thread::sleep(std::time::Duration::from_secs(60));
    }

    /// A writer that dies leaves a temporary name that a sweep removes, and
    /// nothing else.
    #[test]
    fn a_killed_writer_leaves_nothing_after_a_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "unnamed::tests::writer", "--nocapture"])
            .args(["--test-threads", "1"])
            .env("VELARX_TEST_UNNAMED_WRITER", dir.path())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.trim_end().ends_with("made") {
            line.clear();
            assert_ne!(out.read_line(&mut line).unwrap(), 0, "the writer ended");
        }
        let left = names(dir.path());
        assert_eq!(left.len(), 1);
        assert!(left[0].starts_with(TEMP_PREFIX), "{left:?}");
        assert_eq!(
            sweep(dir.path()).unwrap(),
            0,
            "a live writer keeps its file"
        );
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(sweep(dir.path()).unwrap(), 1);
        assert!(names(dir.path()).is_empty());
    }

    /// A rename that never replaces, on any file system: a file or a
    /// directory moves where nothing is, and a name that is there stays.
    #[test]
    fn a_rename_never_replaces_on_any_file_system() {
        for pretend in [0, NO_NOREPLACE] {
            let _p = pretend_missing(pretend);
            let dir = tempfile::tempdir().unwrap();
            let p = |n: &str| dir.path().join(n);
            std::fs::write(p("a"), "a").unwrap();
            std::fs::write(p("b"), "b").unwrap();
            let e = rename_noreplace_path(&p("a"), &p("b")).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{pretend}");
            assert_eq!(std::fs::read(p("b")).unwrap(), b"b");
            rename_noreplace_path(&p("a"), &p("c")).unwrap();
            assert_eq!(names(dir.path()), ["b", "c"]);
            for d in ["d", "e"] {
                std::fs::create_dir(p(d)).unwrap();
                std::fs::write(p(d).join("f"), d).unwrap();
            }
            assert!(
                rename_noreplace_path(&p("d"), &p("e")).is_err(),
                "{pretend}"
            );
            assert_eq!(std::fs::read(p("e").join("f")).unwrap(), b"e");
            rename_noreplace_path(&p("d"), &p("g")).unwrap();
            assert_eq!(names(dir.path()), ["b", "c", "e", "g"]);
        }
    }
}
