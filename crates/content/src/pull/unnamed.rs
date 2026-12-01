// SPDX-License-Identifier: Apache-2.0
//! Files with no name.

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

/// A file in `dir` with no name (`O_TMPFILE`): what is written to it counts
/// against the quota of the file system from the first byte, and a process
/// that fails or dies leaves nothing behind.  A directory that cannot have
/// one is an error naming it.  It can never be given a name (`O_EXCL`):
/// a process it is passed to cannot link it into a directory and keep it.
pub fn unnamed_file(dir: &Path) -> io::Result<File> {
    unnamed_in(rustix::fs::CWD, dir, true)
}

/// [`unnamed_file`] in the open directory `dir`.
pub fn unnamed_file_at(dir: &File) -> io::Result<File> {
    unnamed_in(dir, Path::new("."), true)
}

/// [`unnamed_file`] that can be given a name later (`linkat` of its
/// descriptor): the file of a commit that is copied, which no process but
/// the engine ever sees.
pub fn unnamed_to_link(dir: &Path) -> io::Result<File> {
    unnamed_in(rustix::fs::CWD, dir, false)
}

fn unnamed_in(at: impl std::os::fd::AsFd, dir: &Path, exclusive: bool) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let excl = if exclusive {
        OFlags::EXCL
    } else {
        OFlags::empty()
    };
    rustix::fs::openat(
        at,
        dir,
        OFlags::TMPFILE | excl | OFlags::RDWR | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map(File::from)
    .map_err(|e| {
        if lacks_unnamed_files(e) {
            io::Error::other(format!(
                "{} cannot hold files without a name (O_TMPFILE): {e}",
                dir.display()
            ))
        } else {
            io::Error::from(e)
        }
    })
}

/// Whether `e`, the error of an open with `O_TMPFILE`, says that the file
/// system has no files without a name (NFS has none).
fn lacks_unnamed_files(e: rustix::io::Errno) -> bool {
    use rustix::io::Errno;
    matches!(e, Errno::OPNOTSUPP | Errno::ISDIR | Errno::INVAL)
}

/// Whether the store at `store` can be the one the engine writes to: every
/// file a pull, a commit or a build adds to it starts as a file without a
/// name in its staging, so a file system that has none (NFS) is refused
/// when the store is first opened, and not by a pull half way.  Such a store
/// can be an additional (read-only) store.  Nothing is created (see
/// `probe_unnamed`).
pub fn check_written_store(store: &Path) -> io::Result<()> {
    refuse_without_unnamed(store, probe_unnamed(store), |e| {
        format!(
            "the store {} cannot be written: its file system has no files without \
             a name (O_TMPFILE: {e}), which every file added to a store starts as \
             (NFS has none); put the store velarx writes on a local file system, \
             and use this one as a read-only store ([[store]] additional)",
            store.display()
        )
    })
}

/// Whether `root_dir` (`[server] root_dir`) can hold the containers and the
/// volumes: the writable layer of a container is the upper directory of an
/// overlay, which refuses one on a network file system, and a volume is
/// put in place with a rename that NFS does not have.  The sign of such a
/// file system that can be asked without a mount is that it has no files
/// without a name: refused at the start, with nothing created, and not at
/// the first run with "fsconfig_create failed: Permission denied".
pub fn check_root_dir(root_dir: &Path) -> io::Result<()> {
    refuse_without_unnamed(root_dir, probe_unnamed(root_dir), |e| {
        format!(
            "[server] root_dir {} cannot hold the containers and the volumes: its \
             file system has no files without a name (O_TMPFILE: {e}), as a network \
             file system (NFS); the writable layers of the containers (an overlay \
             refuses an upper directory there) and the volumes need a local file \
             system",
            root_dir.display()
        )
    })
}

/// A file without a name tried in `path`, or in the nearest directory above
/// it that exists when it does not yet, so that a refused path is left as
/// it was: nothing is created.
fn probe_unnamed(path: &Path) -> rustix::io::Result<()> {
    use rustix::fs::{Mode, OFlags};
    let dir = path
        .ancestors()
        .find(|d| d.is_dir())
        .unwrap_or(Path::new("/"));
    rustix::fs::openat(
        rustix::fs::CWD,
        dir,
        OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map(drop)
}

/// What a check says of its `probe` of `path`: the `refusal` when the file
/// system has no files without a name, the error as it is otherwise.
fn refuse_without_unnamed(
    path: &Path,
    probe: rustix::io::Result<()>,
    refusal: impl FnOnce(rustix::io::Errno) -> String,
) -> io::Result<()> {
    match probe {
        Ok(()) => Ok(()),
        Err(e) if lacks_unnamed_files(e) => {
            Err(io::Error::new(io::ErrorKind::Unsupported, refusal(e)))
        }
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

/// A file with no name in `dir` (`O_TMPFILE`) holding `bytes`, opened again
/// read-only: the writable descriptor is closed here, so no process can
/// change what the one that is passed on reads, and nothing is left behind
/// by a process that dies.
pub fn read_only_unnamed(dir: &Path, bytes: &[u8]) -> io::Result<OwnedFd> {
    let mut file = crate::pull::unnamed::unnamed_file(dir)?;
    io::Write::write_all(&mut file, bytes)?;
    // (read-only for its owner too: the descriptor cannot be reopened for
    // writing through /proc by a process of the same user)
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o400))?;
    let reopened = velarx_sys::fd::reopen_read_only(&file)?;
    Ok(reopened.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_store_needs_files_without_a_name() {
        let dir = tempfile::tempdir().unwrap();
        check_written_store(dir.path()).unwrap();
        check_root_dir(dir.path()).unwrap();
        // (a store not made yet is probed where it would be, and not made)
        check_written_store(&dir.path().join("a/store")).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        let nfs = Path::new("/mnt/nfs/store");
        let unsupported = || Err(rustix::io::Errno::OPNOTSUPP);
        let e =
            refuse_without_unnamed(nfs, unsupported(), |e| format!("refused: {e}")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert!(e.to_string().starts_with("refused: "), "{e}");
        // (any other error is the one of the path, as it is)
        let e = refuse_without_unnamed(nfs, Err(rustix::io::Errno::ACCESS), |_| String::new())
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().starts_with("/mnt/nfs/store: "), "{e}");
    }

    #[test]
    fn an_unnamed_read_only_file_cannot_be_written_and_leaves_no_name() {
        let dir = tempfile::tempdir().unwrap();
        let fd = read_only_unnamed(dir.path(), b"index").unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        let file = std::fs::File::from(fd);
        assert!(std::io::Write::write_all(&mut &file, b"more").is_err());
        let mut back = vec![0u8; 5];
        std::os::unix::fs::FileExt::read_exact_at(&file, &mut back, 0).unwrap();
        assert_eq!(back, b"index");
        // (nor reopened for writing through /proc, but by root)
        if rustix::process::geteuid().is_root() {
            return;
        }
        let again = std::fs::OpenOptions::new()
            .write(true)
            .open(velarx_sys::fd::proc_str(&file));
        assert!(again.is_err());
    }

    #[test]
    fn an_unnamed_file_leaves_no_name() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let mut f = unnamed_file(dir.path()).unwrap();
        f.write_all(&[1u8; 4096]).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // (nor can it be given one)
        let named = dir.path().join("named");
        let linked = rustix::fs::linkat(
            rustix::fs::CWD,
            velarx_sys::fd::proc_str(&f),
            rustix::fs::CWD,
            &named,
            rustix::fs::AtFlags::SYMLINK_FOLLOW,
        );
        assert!(linked.is_err() && !named.exists());
        drop(f);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        let missing = dir.path().join("no/such");
        assert!(unnamed_file(&missing).is_err());
        let plain = dir.path().join("plain");
        std::fs::write(&plain, "").unwrap();
        assert!(unnamed_file(&plain).is_err());
    }
}
