// SPDX-License-Identifier: Apache-2.0
//! The lock of the start of a container.

use std::io;
use std::path::Path;
use velarx_sys::flock::Held;

/// Lock the file `path` (created when it is not there) exclusively.  The
/// removal of a container unlinks the file while it holds the lock: a lock
/// on a file that is gone is none, the one that waited takes the lock again
/// on the file that replaces it (else two processes would hold "the" lock).
pub fn exclusive(path: &Path) -> io::Result<Held> {
    use std::os::unix::fs::OpenOptionsExt;
    loop {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)?;
        let held = Held::lock(file, rustix::fs::FlockOperation::LockExclusive)?;
        if is_file_at(held.file(), path)? {
            return Ok(held);
        }
    }
}

/// [`exclusive`] on the file `path` as it is, never made: none when it is
/// not there (the container is removed, the removal took its file away).
pub fn exclusive_existing(path: &Path) -> io::Result<Option<Held>> {
    use std::os::unix::fs::OpenOptionsExt;
    loop {
        let file = match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let held = Held::lock(file, rustix::fs::FlockOperation::LockExclusive)?;
        if is_file_at(held.file(), path)? {
            return Ok(Some(held));
        }
    }
}

/// Remove the file `path` of the lock `held`, taken for a container whose
/// row is gone: taking it made the file again, which nothing else removes.
pub fn remove_held(path: &Path, held: &Held) -> io::Result<()> {
    if !is_file_at(held.file(), path)? {
        return Ok(());
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Whether `file` is the file at `path` (not one unlinked, or replaced).
fn is_file_at(file: &std::fs::File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(m.ino() == file.metadata()?.ino()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The holder of a lock for a container that is gone removes the file
    /// it made again; a file that replaced it is not its to remove.
    #[test]
    fn the_holder_removes_the_file_it_holds_and_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.lock");
        let held = exclusive(&path).unwrap();
        remove_held(&path, &held).unwrap();
        assert!(!path.exists());
        let other = exclusive(&path).unwrap();
        remove_held(&path, &held).unwrap();
        assert!(is_file_at(other.file(), &path).unwrap());
    }

    /// A lock on a file that is not there is none, and makes no file.
    #[test]
    fn a_lock_on_a_file_that_is_not_there_makes_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.lock");
        assert!(exclusive_existing(&path).unwrap().is_none());
        assert!(!path.exists());
        let held = exclusive(&path).unwrap();
        drop(held);
        let held = exclusive_existing(&path).unwrap().unwrap();
        assert!(is_file_at(held.file(), &path).unwrap());
    }

    /// A lock on a file that was unlinked while it was waited for is none:
    /// the one that holds it is not at the path any more, and the next
    /// `exclusive` is on the file that replaces it.
    #[test]
    fn a_lock_on_an_unlinked_file_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.lock");
        let holder = exclusive(&path).unwrap();
        assert!(is_file_at(holder.file(), &path).unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(!is_file_at(holder.file(), &path).unwrap());
        let second = exclusive(&path).unwrap();
        assert!(!is_file_at(holder.file(), &path).unwrap());
        assert!(is_file_at(second.file(), &path).unwrap());
        // the lock of the new file excludes a third holder
        let third = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert!(
            rustix::fs::flock(&third, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .is_err()
        );
    }
}
