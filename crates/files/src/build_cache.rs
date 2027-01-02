// SPDX-License-Identifier: Apache-2.0
//! The directories of RUN --mount=type=cache, which stay between builds:
//! a build holds the lock of each it mounts (shared, or exclusive for
//! `sharing=locked`), and `system prune --build` (the engine) removes those
//! no build holds.

use rustix::fs::{Mode, OFlags};
use std::path::{Path, PathBuf};

/// The directory of the RUN --mount=type=cache directories of the builds
/// whose work directory is `work_dir`: next to it, they stay between
/// builds.
pub fn cache_mounts_dir(work_dir: &Path) -> PathBuf {
    work_dir.with_file_name("build-cache")
}

/// The directory of what the builds whose work directory is `work_dir`
/// remember of the files of their contexts: next to it too.
pub fn context_files_dir(work_dir: &Path) -> PathBuf {
    work_dir.with_file_name("build-files")
}

/// The lock of a cache directory, taken as `exclusive` says; `wait`: until
/// it is free, else `None` when it is held.
pub fn lock_file(
    path: &Path,
    exclusive: bool,
    wait: bool,
) -> std::io::Result<Option<velarx_sys::flock::Held>> {
    use rustix::fs::FlockOperation as Op;
    let fd = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )?;
    let op = match (exclusive, wait) {
        (true, true) => Op::LockExclusive,
        (true, false) => Op::NonBlockingLockExclusive,
        (false, true) => Op::LockShared,
        (false, false) => Op::NonBlockingLockShared,
    };
    match velarx_sys::flock::Held::lock(fd.into(), op) {
        Ok(held) => Ok(Some(held)),
        Err(e) if !wait && e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e),
    }
}

/// Remove the cache directories of RUN --mount=type=cache nothing uses:
/// the bytes they took.  Their lock files are never removed (a few bytes
/// each, one per id a build used).
pub fn prune_cache_mounts(dir: &Path) -> std::io::Result<u64> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut freed = 0;
    for e in entries {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".lock") || !e.file_type()?.is_dir() {
            continue;
        }
        let Some(_lock) = lock_file(&dir.join(format!("{name}.lock")), true, false)? else {
            continue;
        };
        freed += velarx_base::tree::usage(&e.path(), &velarx_base::tree::Measure::default())
            .map(|u| u.blocks.saturating_mul(512))
            .unwrap_or(0);
        if let Err(err) = velarx_base::tree::remove_dir_all_confined(e.path()) {
            tracing::warn!("Cannot remove {}: {err}", e.path().display());
        }
        // (the lock file stays: one unlinked while a build waits for it, or
        // has it open to lock it, would let that build lock an inode no
        // other build can reach, and two builds would both hold "the" lock)
    }
    Ok(freed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (in a process of its own: a program another test starts holds a copy
    /// of the lock until it is executed, so a lock that was dropped would
    /// still be taken for a moment)
    #[test]
    fn cache_locks_and_prune() {
        velarx_base::testing::in_child(|| {
            let d = tempfile::tempdir().unwrap();
            let lock = d.path().join("x.lock");
            let shared = lock_file(&lock, false, true).unwrap().unwrap();
            assert!(lock_file(&lock, false, false).unwrap().is_some());
            assert!(lock_file(&lock, true, false).unwrap().is_none());
            std::fs::create_dir_all(d.path().join("x/sub")).unwrap();
            std::fs::write(d.path().join("x/sub/f"), vec![0u8; 8192]).unwrap();
            std::fs::create_dir(d.path().join("y")).unwrap();
            // the one in use stays
            prune_cache_mounts(d.path()).unwrap();
            assert!(d.path().join("x/sub/f").exists());
            assert!(!d.path().join("y").exists());
            drop(shared);
            assert!(prune_cache_mounts(d.path()).unwrap() >= 8192);
            assert!(!d.path().join("x").exists());
            // the lock is the same file after the prune: a build that took
            // it meanwhile excludes the next one
            assert!(lock.exists());
            let held = lock_file(&lock, true, true).unwrap().unwrap();
            assert!(lock_file(&lock, false, false).unwrap().is_none());
            drop(held);
            assert_eq!(prune_cache_mounts(&d.path().join("none")).unwrap(), 0);
        });
    }

    /// A cache directory a build let go of is unused at once, though a copy
    /// of the descriptor of its lock lives (that of a child being spawned):
    /// a `sharing=private` step takes it, and a prune removes it.
    #[test]
    fn a_cache_lock_let_go_leaves_nothing_with_a_copy_of_its_descriptor() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("c")).unwrap();
        let lock = d.path().join("c.lock");
        let held = lock_file(&lock, false, true).unwrap().unwrap();
        let copy = rustix::io::dup(&held).unwrap();
        drop(held);
        assert!(lock_file(&lock, true, false).unwrap().is_some(), "in use");
        prune_cache_mounts(d.path()).unwrap();
        assert!(!d.path().join("c").exists(), "the prune left it");
        drop(copy);
    }
}
