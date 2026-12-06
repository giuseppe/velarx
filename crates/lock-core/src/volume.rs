// SPDX-License-Identifier: Apache-2.0
//! The volumes: who holds which lock while a volume is made, used and taken
//! away.  Two locks, always in this order: the lock of the store
//! (`storage.lock`), then the lock of the volumes (`volumes.lock`).
//!
//! The actors, each with its steps in [`step`]:
//!
//! - a container create that names a volume (`create.rs`): the store shared,
//!   the volumes shared from the volume to the row of the container;
//! - `volume create` (`volume.rs`, `create_with`): the volumes shared;
//! - `volume rm` and `volume prune` (`remove`) and the `--rm` settle of a
//!   container (`settle/remove.rs`): the volumes EXCLUSIVE for the check
//!   that nothing uses the volume, the move of its directory to a `.dead-`
//!   name and the delete of its row; the data is deleted after the lock is
//!   let go; the settle holds the store shared from before until after;
//! - whatever takes the store exclusive (a collection, the removal of an
//!   image): it holds nothing else;
//! - the check of the volumes (`system check`, `volcheck.rs`): the volumes
//!   EXCLUSIVE, and nothing else, while it makes every row say what the
//!   directories say and deletes the `.dead-` directories.
//!
//! The world of one volume name: `dir` is a directory of that name in the
//! volumes directory, `row` a row of the table of volumes, `users` a
//! container row that mounts it (for a settle: of another container than
//! the one it removes), `dead` the `.dead-` directories not deleted yet.
//! `rm -f` does not look at the users and is not here.
//!
//! An actor may also die at any `Pc` (a kill, or an I/O error the code does
//! not undo): `flock` lets go of its locks and the world stays as it was.
//! That is not a step of `step`: the model of the Lean proofs adds it, and
//! no shell takes it.

use crate::store::{store_mode, Role as StoreRole};
use crate::{Hold, Mode};

/// The two locks, in the order they are taken.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Lock {
    Storage,
    Volumes,
}

/// What an operation does to the volumes: it makes one, or takes one away.
#[derive(Clone, Copy)]
pub enum Role {
    Make,
    Take,
}

/// The mode in which the lock of the volumes is taken to make a volume or a
/// container that names one (shared: nothing is taken from them), or to
/// take a volume away (exclusive: nothing may use it or name it meanwhile).
pub fn volumes_mode(role: Role) -> Mode {
    match role {
        Role::Make => Mode::Shared,
        Role::Take => Mode::Exclusive,
    }
}

/// What is to be done with a volume that is asked to go (the lock is held
/// exclusive): it has no row (it is gone already), a container uses it, or
/// it goes.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Verdict {
    Absent,
    InUse,
    Go,
}

pub fn verdict(row: bool, users: bool) -> Verdict {
    if !row {
        Verdict::Absent
    } else if users {
        Verdict::InUse
    } else {
        Verdict::Go
    }
}

/// What `volume rename` finds (the lock of the volumes is held exclusive, so
/// no create names the volume meanwhile): the volume has no row, a container
/// uses it, the new name is taken (it has a row or a directory, or both: half
/// of a volume is taken too), or it is moved.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Rename {
    Absent,
    InUse,
    Taken,
    Go,
}

/// What a rename does: `row` (the volume is there), `users` (a container
/// mounts it), `free` (the new name has neither a row nor a directory).
/// The volume goes, directory then row, to the new name only when it is there,
/// nothing uses it and the new name is free.
pub fn rename_verdict(row: bool, users: bool, free: bool) -> Rename {
    if !row {
        Rename::Absent
    } else if users {
        Rename::InUse
    } else if !free {
        Rename::Taken
    } else {
        Rename::Go
    }
}

/// What a create finds of a name it wants: a volume (a row and its
/// directory), nothing, or half of one (a directory no row names, or a row
/// no directory has: another create is between its directory and its row, a
/// removal is between its two writes, or a crash left it; the one that
/// finds it does not take it, and the check completes it).
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Ensure {
    Use,
    Make,
    Refuse,
}

pub fn ensure(row: bool, dir: bool) -> Ensure {
    if row && dir {
        Ensure::Use
    } else if row || dir {
        Ensure::Refuse
    } else {
        Ensure::Make
    }
}

/// What the check of the volumes (it holds the lock of the volumes
/// exclusive, so nothing is half done but what a death left) does about one
/// thing it finds: the directory is the truth, the row a copy of it.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Repair {
    /// The row and the directory agree: nothing.
    Keep,
    /// A directory no row names: its row is written.
    WriteRow,
    /// A row no directory has: the row is deleted.
    DropRow,
    /// A `.dead-` directory: it is deleted with its data.
    RemoveDead,
}

/// What the check does about a name with or without a `row` and a `dir`,
/// or about a `.dead-` entry (`dead`: it names no volume).  It removes no
/// directory of a name, and no `.dead-` directory stays.
pub fn repair(row: bool, dir: bool, dead: bool) -> Repair {
    if dead {
        Repair::RemoveDead
    } else if row == dir {
        Repair::Keep
    } else if dir {
        Repair::WriteRow
    } else {
        Repair::DropRow
    }
}

/// Where an actor is.  `bool` of the `Remove` ones: the actor is a settle
/// (it holds the store as well).
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Pc {
    CreateStart,
    CreateStorage,
    CreateEnsure,
    CreateMade,
    CreateUsing,
    CreateRecorded,
    CreateRefused,
    CreateLeave,
    VolumeStart,
    VolumeEnsure,
    VolumeMade,
    VolumeEnd,
    RemoveStart,
    SettleStart,
    SettleStorage,
    RemoveCheck(bool),
    RemoveMoved(bool),
    RemoveRowGone(bool),
    RemoveFree(bool),
    RemoveRefused(bool),
    SettleLeave,
    GcStart,
    GcHeld,
    CheckStart,
    CheckHeld,
    CheckEnd,
    Done,
}

/// What an actor sees of the world when it is about to take its step.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Obs {
    pub row: bool,
    pub dir: bool,
    pub users: bool,
}

/// What a step does to the locks and the world.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Op {
    /// Nothing but the choice of the next step.
    Nop,
    /// Wait for the lock and take it.
    Lock(Lock, Mode),
    Unlock(Lock),
    /// `dir`: the directory is moved into place.
    MakeDir,
    /// `row`: the row is written.
    StoreRow,
    /// `users`: the row of a container that mounts the volume is written.
    InsertUser,
    /// `dir` goes (when there is one), a `.dead-` directory comes.
    MoveAway,
    DeleteRow,
    /// A `.dead-` directory is deleted.
    DeleteTree,
    /// The check repairs every name and deletes every `.dead-` directory
    /// (`repair` says what is done with each).
    Check,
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

/// The locks an actor holds when it is at `pc`.
pub fn held(pc: Pc) -> (Hold, Hold) {
    match pc {
        Pc::CreateStorage | Pc::CreateLeave => (Hold::Shared, Hold::No),
        Pc::CreateEnsure
        | Pc::CreateMade
        | Pc::CreateUsing
        | Pc::CreateRecorded
        | Pc::CreateRefused => (Hold::Shared, Hold::Shared),
        Pc::VolumeEnsure | Pc::VolumeMade | Pc::VolumeEnd => (Hold::No, Hold::Shared),
        Pc::SettleStorage | Pc::SettleLeave => (Hold::Shared, Hold::No),
        Pc::RemoveCheck(s) | Pc::RemoveMoved(s) | Pc::RemoveRowGone(s) | Pc::RemoveRefused(s) => {
            (if s { Hold::Shared } else { Hold::No }, Hold::Exclusive)
        }
        Pc::RemoveFree(s) => (if s { Hold::Shared } else { Hold::No }, Hold::No),
        Pc::GcHeld => (Hold::Exclusive, Hold::No),
        Pc::CheckHeld | Pc::CheckEnd => (Hold::No, Hold::Exclusive),
        Pc::CreateStart
        | Pc::VolumeStart
        | Pc::RemoveStart
        | Pc::SettleStart
        | Pc::GcStart
        | Pc::CheckStart
        | Pc::Done => (Hold::No, Hold::No),
    }
}

/// The step of an actor at `pc`.  At `Done` there is none: it answers
/// `Nop` and stays.
pub fn step(pc: Pc, obs: Obs) -> Step {
    match pc {
        Pc::CreateStart => go(Op::Lock(Lock::Storage, Mode::Shared), Pc::CreateStorage),
        Pc::CreateStorage => go(
            Op::Lock(Lock::Volumes, volumes_mode(Role::Make)),
            Pc::CreateEnsure,
        ),
        Pc::CreateEnsure => match ensure(obs.row, obs.dir) {
            Ensure::Use => go(Op::Nop, Pc::CreateUsing),
            Ensure::Make => go(Op::MakeDir, Pc::CreateMade),
            Ensure::Refuse => go(Op::Nop, Pc::CreateRefused),
        },
        Pc::CreateMade => go(Op::StoreRow, Pc::CreateUsing),
        Pc::CreateUsing => go(Op::InsertUser, Pc::CreateRecorded),
        Pc::CreateRecorded | Pc::CreateRefused => go(Op::Unlock(Lock::Volumes), Pc::CreateLeave),
        Pc::CreateLeave => go(Op::Unlock(Lock::Storage), Pc::Done),

        Pc::VolumeStart => go(
            Op::Lock(Lock::Volumes, volumes_mode(Role::Make)),
            Pc::VolumeEnsure,
        ),
        Pc::VolumeEnsure => match ensure(obs.row, obs.dir) {
            Ensure::Make => go(Op::MakeDir, Pc::VolumeMade),
            Ensure::Use | Ensure::Refuse => go(Op::Nop, Pc::VolumeEnd),
        },
        Pc::VolumeMade => go(Op::StoreRow, Pc::VolumeEnd),
        Pc::VolumeEnd => go(Op::Unlock(Lock::Volumes), Pc::Done),

        Pc::RemoveStart => go(
            Op::Lock(Lock::Volumes, volumes_mode(Role::Take)),
            Pc::RemoveCheck(false),
        ),
        Pc::SettleStart => go(Op::Lock(Lock::Storage, Mode::Shared), Pc::SettleStorage),
        Pc::SettleStorage => go(
            Op::Lock(Lock::Volumes, volumes_mode(Role::Take)),
            Pc::RemoveCheck(true),
        ),
        Pc::RemoveCheck(s) => match verdict(obs.row, obs.users) {
            Verdict::Go => go(Op::MoveAway, Pc::RemoveMoved(s)),
            Verdict::Absent | Verdict::InUse => go(Op::Nop, Pc::RemoveRefused(s)),
        },
        Pc::RemoveMoved(s) => go(Op::DeleteRow, Pc::RemoveRowGone(s)),
        Pc::RemoveRowGone(s) => go(Op::Unlock(Lock::Volumes), Pc::RemoveFree(s)),
        Pc::RemoveRefused(true) => go(Op::Unlock(Lock::Volumes), Pc::SettleLeave),
        Pc::RemoveRefused(false) => go(Op::Unlock(Lock::Volumes), Pc::Done),
        Pc::RemoveFree(true) => go(Op::DeleteTree, Pc::SettleLeave),
        Pc::RemoveFree(false) => go(Op::DeleteTree, Pc::Done),
        Pc::SettleLeave => go(Op::Unlock(Lock::Storage), Pc::Done),

        Pc::GcStart => go(
            Op::Lock(Lock::Storage, store_mode(StoreRole::Take)),
            Pc::GcHeld,
        ),
        Pc::GcHeld => go(Op::Unlock(Lock::Storage), Pc::Done),
        Pc::CheckStart => go(
            Op::Lock(Lock::Volumes, volumes_mode(Role::Take)),
            Pc::CheckHeld,
        ),
        Pc::CheckHeld => go(Op::Check, Pc::CheckEnd),
        Pc::CheckEnd => go(Op::Unlock(Lock::Volumes), Pc::Done),
        Pc::Done => go(Op::Nop, Pc::Done),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_is_taken_away_under_the_exclusive_lock_and_made_under_the_shared_one() {
        assert_eq!(volumes_mode(Role::Take), Mode::Exclusive);
        assert_eq!(volumes_mode(Role::Make), Mode::Shared);
    }

    #[test]
    fn a_volume_is_renamed_only_when_it_is_there_unused_and_the_new_name_is_free() {
        for bits in 0..8u8 {
            let (row, users, free) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            let go = row && !users && free;
            assert_eq!(rename_verdict(row, users, free) == Rename::Go, go);
        }
        assert_eq!(rename_verdict(false, true, false), Rename::Absent);
        assert_eq!(rename_verdict(true, true, false), Rename::InUse);
        assert_eq!(rename_verdict(true, false, false), Rename::Taken);
    }

    #[test]
    fn a_collection_takes_the_store_exclusive() {
        assert_eq!(store_mode(StoreRole::Take), Mode::Exclusive);
        let obs = Obs {
            row: false,
            dir: false,
            users: false,
        };
        assert_eq!(
            step(Pc::GcStart, obs).op,
            Op::Lock(Lock::Storage, Mode::Exclusive)
        );
    }

    #[test]
    fn the_verdict_of_a_volume_asked_to_go() {
        assert_eq!(verdict(false, false), Verdict::Absent);
        assert_eq!(verdict(false, true), Verdict::Absent);
        assert_eq!(verdict(true, true), Verdict::InUse);
        assert_eq!(verdict(true, false), Verdict::Go);
    }

    #[test]
    fn a_name_is_made_only_when_nothing_has_it() {
        assert_eq!(ensure(true, true), Ensure::Use);
        assert_eq!(ensure(true, false), Ensure::Refuse);
        assert_eq!(ensure(false, true), Ensure::Refuse);
        assert_eq!(ensure(false, false), Ensure::Make);
    }

    #[test]
    fn the_check_makes_the_row_say_what_the_directory_says() {
        assert_eq!(repair(true, true, false), Repair::Keep);
        assert_eq!(repair(false, false, false), Repair::Keep);
        assert_eq!(repair(false, true, false), Repair::WriteRow);
        assert_eq!(repair(true, false, false), Repair::DropRow);
        assert_eq!(repair(false, false, true), Repair::RemoveDead);
    }

    /// Every program ends: from each start, taking the first step with the
    /// world that lets it go on, `Done` is reached.
    #[test]
    fn a_run_alone_ends_and_lets_go_of_what_it_took() {
        for start in [
            Pc::CreateStart,
            Pc::VolumeStart,
            Pc::RemoveStart,
            Pc::SettleStart,
            Pc::GcStart,
            Pc::CheckStart,
        ] {
            let obs = Obs {
                row: false,
                dir: false,
                users: false,
            };
            let (mut pc, mut world) = (start, (false, false));
            let mut n = 0;
            while pc != Pc::Done {
                let s = step(
                    pc,
                    Obs {
                        row: world.0,
                        dir: world.1,
                        ..obs
                    },
                );
                match s.op {
                    Op::MakeDir => world.1 = true,
                    Op::StoreRow => world.0 = true,
                    Op::MoveAway => world.1 = false,
                    Op::DeleteRow => world.0 = false,
                    Op::Check => world.0 = world.1,
                    _ => {}
                }
                pc = s.next;
                n += 1;
                assert!(n < 20, "{start:?} does not end");
            }
            assert_eq!(held(pc), (Hold::No, Hold::No));
        }
    }
}
