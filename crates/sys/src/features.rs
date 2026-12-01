// SPDX-License-Identifier: Apache-2.0
//! What velarx needs of the file system of a directory it writes, tried in
//! that directory with the call itself when the engine starts: a missing
//! one is refused with an error that names the directory and the feature,
//! before the first command fails half way.  Nothing looks at what the file
//! system is.  What has another way ([`crate::unnamed`]: files with no name,
//! renames that refuse to replace) is not asked; neither is what only a
//! mount can tell (an overlay's upper directory: the mount fails with its
//! own error).  The probe is a file with a unique name, removed after.

use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// A feature of a file system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// A file made only when its name is new (`O_EXCL`)
    ExclusiveCreate,
    /// Hard links (`link`)
    HardLinks,
    /// Locks of open files (`flock`)
    Flock,
    /// Locks of byte ranges (`fcntl`), which the database takes
    RecordLocks,
    /// A sync of a directory (`fsync`), which makes a name durable
    DirectorySync,
    /// Extended attributes of the namespace (`user`, `trusted`), which an
    /// overlay keeps in its upper directory
    Xattrs(&'static str),
}

impl Feature {
    /// What the feature is, in words.
    pub fn words(self) -> String {
        match self {
            Feature::ExclusiveCreate => "files created exclusively (O_EXCL)".into(),
            Feature::HardLinks => "hard links".into(),
            Feature::Flock => "file locks (flock)".into(),
            Feature::RecordLocks => "record locks (fcntl)".into(),
            Feature::DirectorySync => "a sync of a directory (fsync)".into(),
            Feature::Xattrs(ns) => format!("extended attributes ({ns}.*)"),
        }
    }

    /// Whether `e`, the error of the try of the feature, says that the file
    /// system has none (any other error is the error as it is).
    fn lacks(self, e: Errno) -> bool {
        match self {
            Feature::Flock | Feature::RecordLocks => {
                matches!(
                    e,
                    Errno::NOLCK | Errno::OPNOTSUPP | Errno::INVAL | Errno::NOSYS
                )
            }
            Feature::HardLinks => matches!(e, Errno::PERM | Errno::OPNOTSUPP | Errno::MLINK),
            _ => matches!(e, Errno::OPNOTSUPP | Errno::INVAL | Errno::NOSYS),
        }
    }
}

// (a call a test makes look missing on its thread, with the error it gives)
#[cfg(test)]
thread_local! {
    static PRETEND: std::cell::Cell<Option<(Feature, Errno)>> = const { std::cell::Cell::new(None) };
}

/// Try `feature` (`call`), as a test may make it fail.
fn tried<T>(feature: Feature, call: impl FnOnce() -> rustix::io::Result<T>) -> Result<(), Errno> {
    #[cfg(test)]
    if let Some((f, e)) = PRETEND.with(|p| p.get()) {
        if f == feature {
            return Err(e);
        }
    }
    let _ = feature;
    call().map(drop)
}

/// The probe file, removed when dropped.
struct Probe {
    dir: OwnedFd,
    name: Vec<u8>,
    file: OwnedFd,
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(&self.dir, OsStr::from_bytes(&self.name), AtFlags::empty());
    }
}

/// Whether the directory `path`, the `what` of the engine (`the store`,
/// `[server] root_dir`), has every one of `needs`: a missing one is an
/// error (`Unsupported`) that names `what`, `path` and the feature.  A
/// directory that does not exist yet is tried in the nearest one above it
/// that does, where it would be made: nothing is left at `path`.
pub fn check(what: &str, path: &Path, needs: &[Feature]) -> io::Result<()> {
    let at = path
        .ancestors()
        .find(|d| d.is_dir())
        .unwrap_or(Path::new("/"));
    let failed = |e: Errno| io::Error::new(e.kind(), format!("{what} {}: {e}", path.display()));
    let missing = |f: Feature, e: Errno| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "{what} {}: its file system has no {}, which velarx needs there ({e})",
                path.display(),
                f.words()
            ),
        )
    };
    let dir = rustix::fs::open(
        at,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(failed)?;
    let name = format!(
        ".velarx-probe-{}-{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    )
    .into_bytes();
    let mut file = None;
    let made = tried(Feature::ExclusiveCreate, || {
        file = Some(rustix::fs::openat(
            &dir,
            OsStr::from_bytes(&name),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        Ok(())
    });
    let probe = match (made, file) {
        (Ok(()), Some(file)) => Probe { dir, name, file },
        (Err(e), file) => {
            // (made, and the test says it failed: not left behind)
            if file.is_some() {
                let _ = rustix::fs::unlinkat(&dir, OsStr::from_bytes(&name), AtFlags::empty());
            }
            return Err(match Feature::ExclusiveCreate.lacks(e) {
                true => missing(Feature::ExclusiveCreate, e),
                false => failed(e),
            });
        }
        (Ok(()), None) => unreachable!("a file made"),
    };
    for &feature in needs {
        let r = match feature {
            Feature::ExclusiveCreate => Ok(()),
            Feature::HardLinks => {
                let mut link = probe.name.clone();
                link.extend_from_slice(b".link");
                tried(feature, || {
                    rustix::fs::linkat(
                        &probe.dir,
                        OsStr::from_bytes(&probe.name),
                        &probe.dir,
                        OsStr::from_bytes(&link),
                        AtFlags::empty(),
                    )?;
                    rustix::fs::unlinkat(&probe.dir, OsStr::from_bytes(&link), AtFlags::empty())
                })
            }
            Feature::Flock => tried(feature, || {
                rustix::fs::flock(&probe.file, FlockOperation::NonBlockingLockExclusive)?;
                // (let go: a record lock tried next would meet it where a
                // `flock` is one)
                rustix::fs::flock(&probe.file, FlockOperation::Unlock)
            }),
            Feature::RecordLocks => tried(feature, || {
                crate::fs::lock_for_process(probe.file.as_fd())
                    .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))
            }),
            Feature::DirectorySync => tried(feature, || rustix::fs::fsync(&probe.dir)),
            Feature::Xattrs(ns) => match tried(feature, || {
                rustix::fs::fsetxattr(
                    &probe.file,
                    format!("{ns}.velarx.probe").as_str(),
                    b"1",
                    rustix::fs::XattrFlags::empty(),
                )
            }) {
                // (a namespace this process may not write cannot be tried
                // by it: nor can it mount what would need it)
                Err(Errno::PERM) => Ok(()),
                r => r,
            },
        };
        if let Err(e) = r {
            return Err(match feature.lacks(e) {
                true => missing(feature, e),
                false => failed(e),
            });
        }
    }
    drop(probe);
    Ok(())
}

/// What the store the engine writes needs.
pub const STORE: &[Feature] = &[
    Feature::ExclusiveCreate,
    Feature::HardLinks,
    Feature::Flock,
    Feature::RecordLocks,
    Feature::DirectorySync,
];

/// What `[server] root_dir` needs: the volumes and their locks, and the
/// attributes the overlays of the containers keep in their upper
/// directories (`user.*` for an overlay mounted in a user namespace, which
/// mounts with `userxattr`, `trusted.*` otherwise).
pub fn root_dir(in_user_namespace: bool) -> [Feature; 4] {
    [
        Feature::ExclusiveCreate,
        Feature::Flock,
        Feature::DirectorySync,
        Feature::Xattrs(if in_user_namespace { "user" } else { "trusted" }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pretend(feature: Feature, e: Errno) -> impl Drop {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                PRETEND.with(|p| p.set(None));
            }
        }
        PRETEND.with(|p| p.set(Some((feature, e))));
        Reset
    }

    #[test]
    fn a_directory_with_every_feature_passes_and_keeps_nothing() {
        let dir = tempfile::tempdir().unwrap();
        check("the store", dir.path(), STORE).unwrap();
        check("the store", &dir.path().join("a/b"), STORE).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_missing_feature_is_named_with_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        for (feature, e, words) in [
            (Feature::Flock, Errno::NOLCK, "file locks (flock)"),
            (Feature::RecordLocks, Errno::NOLCK, "record locks (fcntl)"),
            (Feature::HardLinks, Errno::PERM, "hard links"),
            (
                Feature::DirectorySync,
                Errno::INVAL,
                "a sync of a directory",
            ),
            (
                Feature::ExclusiveCreate,
                Errno::OPNOTSUPP,
                "files created exclusively",
            ),
            (
                Feature::Xattrs("user"),
                Errno::OPNOTSUPP,
                "extended attributes (user.*)",
            ),
        ] {
            let _p = pretend(feature, e);
            let err = check("[server] root_dir", dir.path(), &[feature]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
            let text = err.to_string();
            assert!(
                text.starts_with(&format!("[server] root_dir {}: ", dir.path().display())),
                "{text}"
            );
            assert!(text.contains(words), "{text}");
            assert_eq!(
                std::fs::read_dir(dir.path()).unwrap().count(),
                0,
                "{feature:?}"
            );
        }
    }

    /// Attributes of a namespace this process may not write are not
    /// refused: they cannot be tried.
    #[test]
    fn attributes_this_process_may_not_write_are_not_refused() {
        let dir = tempfile::tempdir().unwrap();
        let _p = pretend(Feature::Xattrs("trusted"), Errno::PERM);
        check("[server] root_dir", dir.path(), &root_dir(false)).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn another_error_is_the_error_of_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let _p = pretend(Feature::Flock, Errno::IO);
        let err = check("the store", dir.path(), &[Feature::Flock]).unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::Unsupported);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
