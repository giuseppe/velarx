// SPDX-License-Identifier: Apache-2.0
//! The lease of a staging (`meta/<stem>/lease`, `staged.rs`): who may use
//! the staging of a layer and who may remove it.  The lease is a file whose
//! lock a puller holds while it stages the layer; the sweep of the staging
//! removes the staging of a layer only while it holds the same lock.
//!
//! The file may be removed (the sweep removes the directory with it) between
//! the `open` of another and its `flock`, so whoever got the lock checks
//! that the path still names the inode it holds, and starts again when not
//! (`lease_stem_if`).
//!
//! Every remover (the sweep, `remove_layer`, `forget_earlier_boots`, a puller
//! that lets go of a layer it does not keep) holds the lease and removes the
//! lease file last (`remove_stem`): once the file is gone a puller makes
//! another and leases the layer.  The removal here is one step.
//!
//! The world: the directory `dir`, the file `lease` in it (an inode, or none),
//! and the lock of each inode.  An actor holds an open file (`fd`).

/// What an actor does when it holds the lock and looks at the path.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Check {
    /// The path names the file it holds: the lease is its own
    Held,
    /// The file was replaced or removed: let go, start again
    Retry,
}

pub fn check(same_inode: bool) -> Check {
    if same_inode {
        Check::Held
    } else {
        Check::Retry
    }
}

/// Whether the sweep removes the staging of a layer, from what it found:
/// it holds the lease (`leased`), the layer is staged lazily (its containers
/// read it), or a pull pins it.
pub fn sweep_may_remove(leased: bool, lazily_staged: bool, pinned: bool) -> bool {
    leased && !lazily_staged && !pinned
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Pc {
    PullerStart,
    /// The directory is made (or was there)
    PullerDir,
    /// The lease file is open
    PullerOpen,
    /// The lock is held; the path is not looked at yet
    PullerLocked,
    /// The lease is held and the staging is the puller's
    PullerLeased,
    PullerRelease,
    SweeperStart,
    SweeperDir,
    SweeperOpen,
    SweeperLocked,
    /// The lock is held, the file is the path's: the staging is removed
    SweeperRemoving,
    SweeperRelease,
    Done,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Obs {
    /// The directory is there
    pub dir: bool,
    /// The path of the lease names the file this actor holds open
    pub same_inode: bool,
    /// No other holds the lock of this actor's file
    pub lock_free: bool,
    /// The layer is staged lazily (its containers read the staging)
    pub lazily_staged: bool,
    /// A pull pins the layer
    pub pinned: bool,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Op {
    Nop,
    /// `create_private_dirs`: the directory is there when it returns
    MakeDir,
    /// `open(create)`: the file at the path, made when it is not there; the
    /// actor holds it open.  `NotFound` (no directory) is not an open.
    OpenLease,
    /// `flock`, waiting
    Lock,
    /// `flock`, not waiting, when the lock is free
    TryLock,
    /// The file is let go (closed), and its lock with it
    Unlock,
    /// The staging of the layer: the working files in the directory
    Stage,
    /// The directory and the file in it are removed
    RemoveStaging,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Step {
    pub op: Op,
    pub next: Pc,
}

fn go(op: Op, next: Pc) -> Step {
    Step { op, next }
}

/// Whether an actor at `pc` holds the lock of its file.
pub fn locked(pc: Pc) -> bool {
    match pc {
        Pc::PullerLocked
        | Pc::PullerLeased
        | Pc::PullerRelease
        | Pc::SweeperLocked
        | Pc::SweeperRemoving
        | Pc::SweeperRelease => true,
        Pc::PullerStart
        | Pc::PullerDir
        | Pc::PullerOpen
        | Pc::SweeperStart
        | Pc::SweeperDir
        | Pc::SweeperOpen
        | Pc::Done => false,
    }
}

pub fn step(pc: Pc, obs: Obs) -> Step {
    match pc {
        Pc::PullerStart => go(Op::MakeDir, Pc::PullerDir),
        // (a directory the sweep removed since: make it again)
        Pc::PullerDir => {
            if obs.dir {
                go(Op::OpenLease, Pc::PullerOpen)
            } else {
                go(Op::Nop, Pc::PullerStart)
            }
        }
        Pc::PullerOpen => go(Op::Lock, Pc::PullerLocked),
        Pc::PullerLocked => match check(obs.same_inode) {
            Check::Held => go(Op::Nop, Pc::PullerLeased),
            Check::Retry => go(Op::Unlock, Pc::PullerStart),
        },
        Pc::PullerLeased => go(Op::Stage, Pc::PullerRelease),
        Pc::PullerRelease => go(Op::Unlock, Pc::Done),

        Pc::SweeperStart => go(Op::MakeDir, Pc::SweeperDir),
        Pc::SweeperDir => {
            if obs.dir {
                go(Op::OpenLease, Pc::SweeperOpen)
            } else {
                go(Op::Nop, Pc::SweeperStart)
            }
        }
        // (the lock is not waited for: a held lease is a staging in use)
        Pc::SweeperOpen => {
            if obs.lock_free {
                go(Op::TryLock, Pc::SweeperLocked)
            } else {
                go(Op::Unlock, Pc::Done)
            }
        }
        // (a staging that stays is left as it is: the lease is let go)
        Pc::SweeperLocked => {
            let leased = match check(obs.same_inode) {
                Check::Held => true,
                Check::Retry => false,
            };
            if sweep_may_remove(leased, obs.lazily_staged, obs.pinned) {
                go(Op::Nop, Pc::SweeperRemoving)
            } else if leased {
                go(Op::Unlock, Pc::Done)
            } else {
                go(Op::Unlock, Pc::SweeperStart)
            }
        }
        Pc::SweeperRemoving => go(Op::RemoveStaging, Pc::SweeperRelease),
        Pc::SweeperRelease => go(Op::Unlock, Pc::Done),
        Pc::Done => go(Op::Nop, Pc::Done),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sweep_removes_only_what_it_holds_the_lease_of() {
        assert!(sweep_may_remove(true, false, false));
        assert!(!sweep_may_remove(false, false, false));
        assert!(!sweep_may_remove(true, true, false));
        assert!(!sweep_may_remove(true, false, true));
    }

    #[test]
    fn the_sweep_lets_go_of_a_staging_that_stays() {
        let obs = |lazily_staged, pinned| Obs {
            dir: true,
            same_inode: true,
            lock_free: true,
            lazily_staged,
            pinned,
        };
        assert_eq!(
            step(Pc::SweeperLocked, obs(false, false)).next,
            Pc::SweeperRemoving
        );
        for (lazily, pinned) in [(true, false), (false, true)] {
            let s = step(Pc::SweeperLocked, obs(lazily, pinned));
            assert_eq!((s.op, s.next), (Op::Unlock, Pc::Done));
        }
        let gone = Obs {
            same_inode: false,
            ..obs(false, false)
        };
        let s = step(Pc::SweeperLocked, gone);
        assert_eq!((s.op, s.next), (Op::Unlock, Pc::SweeperStart));
    }

    #[test]
    fn a_lease_taken_on_a_file_the_path_no_longer_names_is_taken_again() {
        assert_eq!(check(true), Check::Held);
        assert_eq!(check(false), Check::Retry);
    }
}
