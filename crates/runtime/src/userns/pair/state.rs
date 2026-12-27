// SPDX-License-Identifier: Apache-2.0
//! The record of the pair in the run directory: which namespaces they are
//! and which pause process keeps them.  Private to [`super`]: nothing else
//! reads it.
//!
//! The file [`STATE`] of `<run>/ns`:
//!
//! ```text
//! user DEV INO TYPE MOUNT HANDLE
//! mnt DEV INO TYPE MOUNT HANDLE
//! pause PID START
//! ```
//!
//! (each namespace as [`NamespaceId::to_fields`] writes it, the pid of the
//! pause process and its start time).  It is written whole (a new file
//! renamed over the old one) under the lock [`LOCK`].  The run directory is
//! a tmpfs: a reboot forgets it with the namespaces.

use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use velarx_nsid::{start_time, Kind, NamespaceId};

/// The record of the pair, in the directory of [`dir`].
const STATE: &str = "pair";

/// The lock of the record and of the making of the pair.
const LOCK: &str = "pair.lock";

/// The pause process: its pid and its start time (field 22 of
/// `/proc/PID/stat`), which another process with the pid does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Pause {
    pub pid: i32,
    pub start: u64,
}

impl Pause {
    /// The process `pid` as it is now; `None` when there is none.
    pub fn of(pid: i32) -> Option<Self> {
        Some(Pause {
            pid,
            start: start_time(pid)?,
        })
    }
}

/// The record of the pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pair {
    pub user: NamespaceId,
    pub mnt: NamespaceId,
    pub pause: Pause,
}

impl Pair {
    fn to_text(&self) -> String {
        format!(
            "user {}\nmnt {}\npause {} {}\n",
            self.user.to_fields(),
            self.mnt.to_fields(),
            self.pause.pid,
            self.pause.start
        )
    }

    fn parse(text: &str) -> Option<Self> {
        let (mut user, mut mnt, mut pause) = (None, None, None);
        for line in text.lines() {
            let mut f = line.split_whitespace();
            match f.next()? {
                "user" => user = Some(NamespaceId::from_fields(&mut f)?),
                "mnt" => mnt = Some(NamespaceId::from_fields(&mut f)?),
                "pause" => {
                    pause = Some(Pause {
                        pid: f.next()?.parse().ok()?,
                        start: f.next()?.parse().ok()?,
                    })
                }
                _ => return None,
            }
            if f.next().is_some() {
                return None;
            }
        }
        Some(Pair {
            user: user?,
            mnt: mnt?,
            pause: pause?,
        })
    }

    /// Whether `user` and `mnt` are the namespaces of the pair.
    pub fn is(&self, user: &NamespaceId, mnt: &NamespaceId) -> bool {
        self.user.is_same(user) && self.mnt.is_same(mnt)
    }
}

/// `<run>/ns`, the directory of the record.
pub(super) fn dir(run: &Path) -> PathBuf {
    run.join(velarx_nsid::RUN_DIR)
}

fn context(what: String, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// What the record in `dir` says; `None` when there is none.  A record that
/// cannot be parsed is an error that names it.
pub(super) fn read(dir: &Path) -> io::Result<Option<Pair>> {
    let path = dir.join(STATE);
    match std::fs::read_to_string(&path) {
        Ok(text) => Pair::parse(&text).map(Some).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not a record of the namespaces", path.display()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(context(format!("read {}", path.display()), e)),
    }
}

/// Write the record `pair` in `dir`, whole: a reader sees the old one or the
/// new one.  The caller holds [`lock`].
pub(super) fn write(dir: &Path, pair: &Pair) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    velarx_base::ipc::create_private_dirs(dir)?;
    let path = dir.join(STATE);
    let tmp = dir.join(format!(".{STATE}.tmp"));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(pair.to_text().as_bytes()))
        .and_then(|()| std::fs::rename(&tmp, &path));
    written.map_err(|e| context(format!("write {}", path.display()), e))
}

/// Forget the record in `dir`.  The caller holds [`lock`].
pub(super) fn remove(dir: &Path) -> io::Result<()> {
    let path = dir.join(STATE);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(context(format!("remove {}", path.display()), e))
        }
        _ => Ok(()),
    }
}

/// Take the lock of the record in `dir` (made with the directory when it is
/// not there), waiting for the process that holds it: let go when the guard
/// is dropped.  The lock of whoever writes the record or makes the pair.
pub(super) fn lock(dir: &Path) -> io::Result<velarx_sys::flock::Held> {
    lock_as(dir, rustix::fs::FlockOperation::LockExclusive)
}

/// The lock of the record in `dir`, shared: the lock of a process that
/// joins the recorded pair, from its read of the record until it is in
/// the namespaces.  Whoever takes [`lock`] waits for those that hold it,
/// so a process that joins is in the pair, where a search of its
/// processes finds it, before the pair can be given up for a new one.
pub(super) fn lock_shared(dir: &Path) -> io::Result<velarx_sys::flock::Held> {
    lock_as(dir, rustix::fs::FlockOperation::LockShared)
}

fn lock_as(dir: &Path, op: rustix::fs::FlockOperation) -> io::Result<velarx_sys::flock::Held> {
    use std::os::unix::fs::OpenOptionsExt;
    velarx_base::ipc::create_private_dirs(dir)?;
    let path = dir.join(LOCK);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| context(format!("open {}", path.display()), e))?;
    velarx_sys::flock::Held::lock(file, op)
        .map_err(|e| context(format!("lock {}", path.display()), e))
}

/// The namespaces of `pair` opened by their handles (`open_by_handle_at`).
/// The kernel lets root of the initial user namespace and a process that
/// is in them already; since Linux 7.0 (and 6.18.50, 6.19.y) the rootless
/// owner outside them gets `ESTALE`, before it the owner could.  `ENOENT`
/// when the kernel gave no handles.
pub(super) fn open_by_handles(pair: &Pair) -> io::Result<(OwnedFd, OwnedFd)> {
    Ok((
        velarx_nsid::open(&pair.user)?,
        velarx_nsid::open(&pair.mnt)?,
    ))
}

/// The namespace of `kind` of the process `pid`, if it is `recorded`.
fn open_if(pid: i32, kind: Kind, recorded: &NamespaceId) -> Option<OwnedFd> {
    velarx_nsid::open_of(&pid.to_string(), kind)
        .ok()
        .filter(|fd| velarx_nsid::id_of(fd.as_fd()).is_ok_and(|id| id.is_same(recorded)))
}

/// The namespaces of `pair` opened through the pause process: its pidfd is
/// opened first, then its namespace files, which must be the recorded ones,
/// and it must be the process recorded (its start time) and alive after:
/// the namespaces opened are its own.  An error that says why when not.
pub(super) fn open_through_pause(pair: &Pair) -> io::Result<(OwnedFd, OwnedFd)> {
    let Pause { pid, start } = pair.pause;
    let gone = |why: &str| io::Error::other(format!("the pause process {pid} {why}"));
    let pidfd = velarx_sys::pidfd::open(pid).map_err(|e| gone(&format!("is gone ({e})")))?;
    if start_time(pid) != Some(start) {
        return Err(gone("is gone (its pid is another process's)"));
    }
    let user = open_if(pid, Kind::User, &pair.user)
        .ok_or_else(|| gone("is not in the recorded user namespace"))?;
    let mnt = open_if(pid, Kind::Mnt, &pair.mnt)
        .ok_or_else(|| gone("is not in the recorded mount namespace"))?;
    if velarx_sys::pidfd::has_exited(&pidfd) {
        return Err(gone("has exited"));
    }
    Ok((user, mnt))
}

/// The namespaces of `pair` that the process `pid` is in, opened: the user
/// namespace, and the mount namespace when it is in that one too.  `None`
/// when it is not in the user namespace (another process has the pid).
pub(super) fn open_member(pid: i32, pair: &Pair) -> Option<(OwnedFd, Option<OwnedFd>)> {
    let user = open_if(pid, Kind::User, &pair.user)?;
    Some((user, open_if(pid, Kind::Mnt, &pair.mnt)))
}

/// Kill the pause process `pause` that was just started and is not to be
/// kept (what failed after its start is the error the caller returns):
/// `SIGKILL` through its pidfd, not waited for (it is reparented away,
/// nobody's child to reap); a failure of the kill is only logged.
pub(super) fn kill_pause(pause: Pause) {
    let Ok(pidfd) = velarx_sys::pidfd::open(pause.pid) else {
        return;
    };
    if start_time(pause.pid) != Some(pause.start) {
        return;
    }
    match rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => {}
        Err(e) => tracing::warn!("cannot kill the pause process {}: {e}", pause.pid),
    }
}

/// Ask the pause process of `pair` to end (`SIGTERM`), if it is the one
/// recorded and lives: whether it was asked.
pub(super) fn stop_pause(pair: &Pair) -> io::Result<bool> {
    let Pause { pid, start } = pair.pause;
    // (the pidfd first, then the start time and the namespace: a pid that
    // was reused is another process, and the pidfd is the one signalled)
    let Ok(pidfd) = velarx_sys::pidfd::open(pid) else {
        return Ok(false);
    };
    if start_time(pid) != Some(start) || open_if(pid, Kind::User, &pair.user).is_none() {
        return Ok(false);
    }
    match rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::TERM) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::SRCH) => Ok(false),
        Err(e) => Err(io::Error::other(format!(
            "stop the pause process {pid}: {e}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn here(pid: i32) -> Pair {
        Pair {
            user: velarx_nsid::own(Kind::User).unwrap(),
            mnt: velarx_nsid::own(Kind::Mnt).unwrap(),
            pause: Pause::of(pid).unwrap(),
        }
    }

    #[test]
    fn a_record_reads_back_as_it_was_written() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("ns");
        assert_eq!(read(&dir).unwrap(), None);
        let pair = here(std::process::id() as i32);
        write(&dir, &pair).unwrap();
        assert_eq!(read(&dir).unwrap(), Some(pair.clone()));
        // (namespaces without handles, as a kernel older than 6.18 gives)
        let old = Pair {
            user: NamespaceId {
                handle: None,
                ..pair.user.clone()
            },
            ..pair
        };
        write(&dir, &old).unwrap();
        assert_eq!(read(&dir).unwrap(), Some(old));
        remove(&dir).unwrap();
        assert_eq!(read(&dir).unwrap(), None);
        remove(&dir).unwrap();
    }

    #[test]
    fn a_record_that_is_not_one_is_an_error_that_names_it() {
        let d = tempfile::tempdir().unwrap();
        let text = here(std::process::id() as i32).to_text();
        for bad in [
            String::new(),
            "garbage\n".to_string(),
            text.replace("pause ", "pause x"),
            format!("{text}more\n"),
            text.lines().take(2).collect::<Vec<_>>().join("\n"),
        ] {
            std::fs::write(d.path().join(STATE), &bad).unwrap();
            let e = read(d.path()).unwrap_err().to_string();
            assert!(
                e.contains(&d.path().join(STATE).display().to_string()),
                "{e}"
            );
        }
    }

    /// A pause process that lives in the recorded namespaces opens them;
    /// a pid recorded with another start time (reused) does not, nor one
    /// that is in other namespaces, nor one that is gone.
    #[test]
    fn the_pair_opens_through_the_recorded_pause_process_alone() {
        let me = std::process::id() as i32;
        let pair = here(me);
        let (user, mnt) = open_through_pause(&pair).unwrap();
        assert!(pair.is(
            &velarx_nsid::id_of(user.as_fd()).unwrap(),
            &velarx_nsid::id_of(mnt.as_fd()).unwrap()
        ));

        let recycled = Pair {
            pause: Pause {
                start: pair.pause.start + 1,
                ..pair.pause
            },
            ..pair.clone()
        };
        let e = open_through_pause(&recycled).unwrap_err().to_string();
        assert!(e.contains("another process"), "{e}");

        let mut other = pair.clone();
        other.user.ino ^= 1;
        if let Some(h) = other.user.handle.as_mut() {
            h.bytes[0] ^= 1;
        }
        let e = open_through_pause(&other).unwrap_err().to_string();
        assert!(e.contains("not in the recorded user namespace"), "{e}");
        assert!(open_member(me, &other).is_none());
        assert!(open_member(me, &pair).unwrap().1.is_some());

        let gone = Pair {
            pause: Pause {
                pid: i32::MAX,
                start: 1,
            },
            ..pair
        };
        assert!(open_through_pause(&gone).is_err());
    }

    /// A process in the namespaces opens them by their handles (the path
    /// that a kernel without d2324a9317f0 gives the owner outside them
    /// too); handles that name nothing are refused; without handles the
    /// open says so (`ENOENT`).
    #[test]
    fn the_handles_open_the_recorded_namespaces_alone() {
        let pair = here(std::process::id() as i32);
        if pair.user.handle.is_none() {
            let e = open_by_handles(&pair).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotFound);
            return;
        }
        let (user, mnt) = open_by_handles(&pair).unwrap();
        assert!(pair.is(
            &velarx_nsid::id_of(user.as_fd()).unwrap(),
            &velarx_nsid::id_of(mnt.as_fd()).unwrap()
        ));
        let mut stale = pair.clone();
        for id in [&mut stale.user, &mut stale.mnt] {
            let h = id.handle.as_mut().unwrap();
            h.bytes.iter_mut().for_each(|b| *b ^= 0xff);
        }
        assert!(open_by_handles(&stale).is_err());
    }

    /// The lock is one holder's at a time, whatever thread asks.
    #[test]
    fn the_lock_has_one_holder() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("ns");
        let held = lock(&dir).unwrap();
        let other = std::fs::File::open(dir.join(LOCK)).unwrap();
        assert!(
            rustix::fs::flock(&other, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .is_err()
        );
        let waiting = velarx_sys::flock::on_wait(&dir.join(LOCK));
        let (tx, rx) = std::sync::mpsc::channel();
        let dir2 = dir.clone();
        let t = std::thread::spawn(move || {
            let l = lock(&dir2).unwrap();
            tx.send(()).unwrap();
            drop(l);
        });
        waiting.recv().unwrap();
        assert!(rx.try_recv().is_err(), "it waits for the holder");
        drop(held);
        rx.recv().unwrap();
        t.join().unwrap();
    }

    /// The shared lock is held by several at once; the lock waits for
    /// them all to let go.
    #[test]
    fn the_lock_waits_for_the_shared_holders() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("ns");
        let a = lock_shared(&dir).unwrap();
        let b = lock_shared(&dir).unwrap();
        let waiting = velarx_sys::flock::on_wait(&dir.join(LOCK));
        let (tx, rx) = std::sync::mpsc::channel();
        let dir2 = dir.clone();
        let t = std::thread::spawn(move || {
            let l = lock(&dir2).unwrap();
            tx.send(()).unwrap();
            drop(l);
        });
        waiting.recv().unwrap();
        drop(a);
        assert!(
            rx.try_recv().is_err(),
            "it waits for the last shared holder"
        );
        drop(b);
        rx.recv().unwrap();
        t.join().unwrap();
    }

    /// Of creators that run at once under the lock, the first writes the
    /// record and the others find it.
    #[test]
    fn concurrent_creators_make_one_record() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("ns");
        let made = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let _l = lock(&dir).unwrap();
                    if read(&dir).unwrap().is_none() {
                        made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        write(&dir, &here(std::process::id() as i32)).unwrap();
                    }
                });
            }
        });
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The stop signals the recorded pause process only when it is the one
    /// recorded.
    #[test]
    fn the_stop_signals_the_recorded_process_alone() {
        let mut child = std::process::Command::new("sleep")
            .arg("1000")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let mut pair = here(pid);
        pair.pause.start += 1;
        assert!(!stop_pause(&pair).unwrap());
        assert!(child.try_wait().unwrap().is_none(), "not signalled");
        assert!(stop_pause(&here(pid)).unwrap());
        assert!(!child.wait().unwrap().success());
        assert!(!stop_pause(&Pair {
            pause: Pause {
                pid: i32::MAX,
                start: 1
            },
            ..here(std::process::id() as i32)
        })
        .unwrap());
    }
}
