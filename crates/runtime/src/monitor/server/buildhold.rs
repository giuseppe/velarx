// SPDX-License-Identifier: Apache-2.0
//! The hold of the build a container is a step of (`build_hold` of its
//! configuration): the build keeps its directory locked shared for as long
//! as it runs, however it ends.  A thread of the monitor waits to lock it
//! exclusive (`flock`, which the kernel answers when the last holder lets
//! go: no polling); it lets the lock go at once and tells the loop, which
//! kills the container and removes it, as `--rm` does.  A container whose
//! build is gone is of no use: its build will not read its changes.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{FlockOperation, Mode, OFlags};

/// The end of the build, as a descriptor that is readable once it ended.
pub(super) struct BuildHoldWatch {
    gone: OwnedFd,
}

impl BuildHoldWatch {
    /// Watch the hold `dir`; one that cannot be opened is gone already.
    pub(super) fn start(dir: &Path) -> io::Result<Self> {
        let (gone, tell) = super::pipe()?;
        let opened = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        );
        match opened {
            Ok(hold) => {
                std::thread::Builder::new()
                    .name("build-hold".into())
                    .spawn(move || wait(hold, tell))?;
            }
            Err(e) => {
                super::diag(&format!("the hold of the build {}: {e}", dir.display()));
                ended(&tell);
            }
        }
        Ok(Self { gone })
    }

    pub(super) fn fd(&self) -> BorrowedFd<'_> {
        self.gone.as_fd()
    }
}

/// Wait for every holder of `hold` to let go, then say so on `tell`.  The
/// exclusive lock is let go at once (`LOCK_UN`, for every copy of the
/// descriptor): it only stood for "nobody holds it".
fn wait(hold: OwnedFd, tell: OwnedFd) {
    match velarx_sys::flock::flock_retrying(&hold, FlockOperation::LockExclusive) {
        Ok(()) => {
            let _ = rustix::fs::flock(&hold, FlockOperation::Unlock);
        }
        Err(e) => super::diag(&format!("the hold of the build: {e}")),
    }
    drop(hold);
    ended(&tell);
}

fn ended(tell: &OwnedFd) {
    let _ = rustix::io::write(tell, &[1]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readable(fd: BorrowedFd<'_>, ms: i32) -> bool {
        let mut fds = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        let timeout = rustix::event::Timespec {
            tv_sec: (ms / 1000).into(),
            tv_nsec: ((ms % 1000) * 1_000_000).into(),
        };
        rustix::event::poll(&mut fds, Some(&timeout)).unwrap_or(0) == 1
    }

    /// (in a process of its own: a program another test starts would hold
    /// a copy of the lock for a moment)
    #[test]
    fn the_end_of_the_build_is_seen_and_nothing_before() {
        velarx_base::testing::in_child(|| {
            let dir = tempfile::tempdir().unwrap();
            let held = std::fs::File::open(dir.path()).unwrap();
            velarx_sys::flock::flock_retrying(&held, FlockOperation::LockShared).unwrap();
            let watch = BuildHoldWatch::start(dir.path()).unwrap();
            assert!(!readable(watch.fd(), 50), "the build runs");
            drop(held);
            assert!(readable(watch.fd(), 10_000), "the build ended");
            // (a hold that is not there is gone)
            let watch = BuildHoldWatch::start(&dir.path().join("none")).unwrap();
            assert!(readable(watch.fd(), 0));
        });
    }
}
