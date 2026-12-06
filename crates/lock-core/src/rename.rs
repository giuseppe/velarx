// SPDX-License-Identifier: Apache-2.0
//! `volume rename`: the steps of one rename of a volume, from the name it
//! has to a new one, under the lock of the volumes (`volumes.lock`) held
//! EXCLUSIVE from the look at the volume to the replace of its row, so no
//! create names the volume, no container starts to use it and no other
//! rename takes the new name in between.
//!
//! The steps, in [`step`]: take the lock; look (the volume has a row, a
//! container uses it, the new name is free: [`rename_verdict`]); move the
//! directory to the new name (it is the volume under the new name from then
//! on, whatever the rows say); replace the row (one transaction: the row of
//! the old name goes, the one of the new name comes); let go.  A rename that
//! is refused changes nothing.
//!
//! Two names are in the world of this program, where the world of
//! `volume.rs` has one for each actor: the name the volume has (`from`) and
//! the new one (`to`).  Only renames are actors here; that the other actors
//! of the volumes lock (creates, removals, the check) wait for it is the
//! lock's, proved in `volume.rs`; a world with both is not modelled.

use crate::volume::{rename_verdict, volumes_mode, Rename, Role};
use crate::{Hold, Mode};

/// Where a rename is.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Pc {
    Start,
    /// The lock is held; the volume and the new name are looked at next
    Check,
    /// The directory is at the new name; the row is at the old one
    Moved,
    /// The row is at the new name; the lock is not let go yet
    Rowed,
    /// Refused: nothing was changed; the lock is not let go yet
    Refused,
    Done,
}

/// What a rename sees of the world: the volume has a row (`row`), a container
/// row mounts it (`users`), the new name has neither a row nor a directory
/// (`free`).
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Obs {
    pub row: bool,
    pub users: bool,
    pub free: bool,
}

/// What a step does to the lock and the world.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Op {
    /// Nothing but the choice of the next step.
    Nop,
    /// Wait for the lock of the volumes and take it.
    Lock(Mode),
    Unlock,
    /// The directory of the volume is moved to the new name.
    MoveDir,
    /// The row of the volume is replaced by one of the new name.
    MoveRow,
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

/// What a rename at `pc` holds of the lock of the volumes.
pub fn held(pc: Pc) -> Hold {
    match pc {
        Pc::Check | Pc::Moved | Pc::Rowed | Pc::Refused => Hold::Exclusive,
        Pc::Start | Pc::Done => Hold::No,
    }
}

/// The step of a rename at `pc`.  At `Done` there is none: it answers `Nop`
/// and stays.
pub fn step(pc: Pc, obs: Obs) -> Step {
    match pc {
        Pc::Start => go(Op::Lock(volumes_mode(Role::Take)), Pc::Check),
        Pc::Check => match rename_verdict(obs.row, obs.users, obs.free) {
            Rename::Go => go(Op::MoveDir, Pc::Moved),
            Rename::Absent | Rename::InUse | Rename::Taken => go(Op::Nop, Pc::Refused),
        },
        Pc::Moved => go(Op::MoveRow, Pc::Rowed),
        Pc::Rowed | Pc::Refused => go(Op::Unlock, Pc::Done),
        Pc::Done => go(Op::Nop, Pc::Done),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(row: bool, users: bool, free: bool) -> Obs {
        Obs { row, users, free }
    }

    #[test]
    fn a_rename_that_goes_moves_the_directory_then_the_row_and_lets_go() {
        let mut pc = Pc::Start;
        let mut ops = Vec::new();
        while pc != Pc::Done {
            let s = step(pc, obs(true, false, true));
            ops.push(s.op);
            pc = s.next;
        }
        assert_eq!(
            ops,
            [
                Op::Lock(Mode::Exclusive),
                Op::MoveDir,
                Op::MoveRow,
                Op::Unlock
            ]
        );
    }

    #[test]
    fn a_rename_that_is_refused_changes_nothing_and_lets_go() {
        for (row, users, free) in [
            (false, false, true),
            (true, true, true),
            (true, false, false),
        ] {
            let mut pc = Pc::Start;
            while pc != Pc::Done {
                let s = step(pc, obs(row, users, free));
                assert!(!matches!(s.op, Op::MoveDir | Op::MoveRow));
                pc = s.next;
            }
        }
    }

    #[test]
    fn the_lock_is_held_from_its_take_to_its_release() {
        assert_eq!(held(Pc::Start), Hold::No);
        assert_eq!(held(Pc::Check), Hold::Exclusive);
        assert_eq!(held(Pc::Rowed), Hold::Exclusive);
        assert_eq!(held(Pc::Done), Hold::No);
    }
}
