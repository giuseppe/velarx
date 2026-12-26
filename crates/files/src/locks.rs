// SPDX-License-Identifier: Apache-2.0
//! The exclusive locks on single things (`<root>/locks/<name>`: the file
//! being fetched, the commit of an image).  A lock file is removed once
//! nothing holds it ([`remove_unused`]), so a holder checks after it got
//! the lock that the path still names the file it holds, and takes it
//! again if not.

use rustix::fs::{flock, FlockOperation};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use velarx_sys::flock::{flock_retrying, Held};

fn open(path: &Path, create: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// Whether `path` is the file `file` is open on.
fn names(path: &Path, file: impl std::os::fd::AsFd) -> bool {
    match (std::fs::symlink_metadata(path), rustix::fs::fstat(file)) {
        (Ok(a), Ok(b)) => a.dev() == b.st_dev && a.ino() == b.st_ino,
        _ => false,
    }
}

/// The lock file `path`, created if need be and not locked: a holder
/// that waits for it on a thread of its own takes it with this file,
/// so that the file and its directory are not made again by a wait that
/// outlives them.
pub fn open_unlocked(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent() {
        velarx_base::ipc::create_private_dirs(dir)?;
    }
    open(path, true)
}

/// The lock on `path`, created if need be; with `wait` false, None when
/// another holds it.  Blocks with `wait`.  Dropped, it is let go for
/// every copy of its descriptor.
pub fn lock(path: &Path, wait: bool) -> io::Result<Option<Held>> {
    if let Some(dir) = path.parent() {
        velarx_base::ipc::create_private_dirs(dir)?;
    }
    loop {
        let file = open(path, true)?;
        let op = if wait {
            FlockOperation::LockExclusive
        } else {
            FlockOperation::NonBlockingLockExclusive
        };
        match flock_retrying(&file, op) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        }
        if names(path, &file) {
            return Ok(Some(Held::new(file)));
        }
    }
}

/// Remove the lock files of `dir` that nothing holds; how many.
pub fn remove_unused(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file) = open(&path, false) else {
            continue;
        };
        // (removed while held: a holder that opened it before checks
        // the path after it has the lock)
        if flock(&file, FlockOperation::NonBlockingLockExclusive).is_ok()
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_files_nothing_holds_are_removed() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let (a, b) = (d.path().join("a"), d.path().join("b"));
            let held = lock(&a, false).unwrap().unwrap();
            // (another holder is refused)
            assert!(lock(&a, false).unwrap().is_none());
            drop(lock(&b, false).unwrap().unwrap());
            assert_eq!(remove_unused(d.path()), 1);
            assert!(a.exists() && !b.exists());
            drop(held);
            assert_eq!(remove_unused(d.path()), 1);
            assert!(!a.exists());
            // a lock is made again, whole
            assert!(lock(&a, false).unwrap().is_some());
        });
    }

    #[test]
    fn a_lock_taken_on_a_removed_file_is_taken_again() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("l");
        let stale = open(&path, true).unwrap();
        std::fs::remove_file(&path).unwrap();
        // the old file is not the one the path names
        assert!(!names(&path, &stale));
        let fresh = lock(&path, false).unwrap().unwrap();
        assert!(names(&path, &fresh));
    }
}
