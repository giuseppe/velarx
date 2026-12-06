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
//!   [`volume::verdict`], [`volume::ensure`] (what a create finds of a name),
//!   [`volume::repair`] (what the check does), [`volume::rename_verdict`], [`store::store_mode`] (the mode of the lock of the
//!   store), [`store::layer_verdict`], [`store::image_verdict`],
//!   [`store::create_verdict`], [`store::pull_finds`], [`store::orphan_goes`],
//!   [`start::adopt_verdict`],
//!   [`lease::sweep_may_remove`] and [`lease::check`] ([`claim::insert_verdict`]
//!   is the rule of the unique indexes: the database decides, no shell calls it);
//! - the order of the steps of each protocol (`step`): what the code
//!   of the shells does in the order they do it.  That they do is tested,
//!   not proved: under the feature `trace` the shells record their steps
//!   ([`traced!`]) and a test replays them through `step` (the `trace`
//!   module); tools/verify/lock-core says what that covers.
//!
//! Written to be translated (tools/verify): plain enums, structs and
//! `match`, no loop, no closure.

pub mod claim;
pub mod lease;
pub mod rename;
pub mod start;
pub mod store;
pub mod volume;

#[cfg(feature = "trace")]
pub mod trace;

/// A shell notes a step it takes or a thing it sees for the test that
/// replays the trace through `step` (the module `trace`): `traced!(did_volume(Op::MakeDir))`.
/// It expands to nothing unless the feature `trace` is on, and what it names
/// is not looked at then, so a name used only in it is unused.
#[cfg(feature = "trace")]
#[macro_export]
macro_rules! traced {
    ($f:ident($($arg:tt)*)) => {
        $crate::trace::$f($($arg)*)
    };
}

#[cfg(not(feature = "trace"))]
#[macro_export]
macro_rules! traced {
    ($($tokens:tt)*) => {};
}

/// How a lock is asked for.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Mode {
    Shared,
    Exclusive,
}

/// How an actor holds a lock.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Hold {
    No,
    Shared,
    Exclusive,
}
