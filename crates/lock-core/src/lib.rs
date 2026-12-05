// SPDX-License-Identifier: Apache-2.0
//! The protocols of the engine that hold file locks, as the steps each
//! actor takes: for a program counter [`volume::Pc`] (and the like of the
//! other modules) and what the actor sees of the world, `step` says what
//! the actor does next (lock, unlock, change a directory, a row) and where
//! it goes.  The world, the locks (`flock`) and every other actor are not
//! here: the Lean proofs (tools/verify/lock-core) put N actors on one
//! world, in every order, and show what holds in each of them.
//!
//! Two kinds of function:
//!
//! - the decisions the shells call themselves: [`volume::volumes_mode`] (in
//!   which mode a volume operation takes the lock of the volumes),
//!   [`volume::verdict`], [`start::adopt_verdict`],
//!   [`lease::sweep_may_remove`] and [`lease::check`] ([`claim::insert_verdict`]
//!   is the rule of the unique indexes: the database decides, no shell calls it);
//! - the order of the steps of each protocol (`step`): what the code
//!   of the shells does in the order they do it.  That the shells do it is
//!   NOT checked; tools/verify/lock-core lists what a shell must keep.
//!
//! Written to be translated (tools/verify): plain enums, structs and
//! `match`, no loop, no closure.

pub mod claim;
pub mod lease;
pub mod start;
pub mod volume;

/// How a lock is asked for.
#[cfg_attr(test, derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Mode {
    Shared,
    Exclusive,
}

/// How an actor holds a lock.
#[cfg_attr(test, derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Hold {
    No,
    Shared,
    Exclusive,
}
