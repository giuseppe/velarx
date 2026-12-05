// SPDX-License-Identifier: Apache-2.0
//! The namespace tree of a rootless user: ONE pair of a user namespace and a
//! mount namespace per store and boot, which every process of the store
//! joins.  The pair is made only when no process lives in the one that is
//! recorded; otherwise it is joined.  What is recorded (the pair, and the
//! processes that live in it: the holders) is in the database of the store,
//! and one transaction that holds its write lock covers the look, the join
//! or the making and the record of the process as a holder.
//!
//! Two kinds of function:
//!
//! - the decisions the shells call themselves: [`plan`] (what a process has to
//!   do to be in the pair, from what it saw of the recorded namespaces and of
//!   the holders), [`needs_write`] (whether it takes the write lock for it),
//!   [`written`] (what it records once it is in the pair), [`replaced`] and
//!   [`record`] (what a process that recorded nothing when it joined records
//!   when it starts what outlives it);
//! - the order of the steps of a process ([`step`]): what `enter` and
//!   `register_holder` do, in the order they do it.  The world, the write
//!   lock, the kernel and the other processes are not here: the Lean proofs
//!   (tools/verify/tree-core) put N processes on one world, in every order,
//!   any of them dying at any time, and show what holds in each of them.
//!
//! That the shells take the steps in that order is tested, not proved: under
//! the feature `trace` of velarx-lock-core they note their steps
//! (`traced!`) and a test replays them through `step`.
//!
//! Written to be translated (tools/verify): plain enums, structs and
//! `match`, no loop, no closure.

/// What looking at the holders of the store found for one kind of namespace
/// (the user namespace or the mount namespace) of the recorded pair.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Seen {
    /// No holder lives in it (or none is recorded).
    Absent,
    /// A holder lives and this process cannot open its namespace file: it
    /// is not known whether it is in the recorded namespace.
    Unknown,
    /// A holder that lives is in it, and this process has a descriptor of it.
    Found,
}

/// The two kinds of namespace of the tree.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Kind {
    User,
    Mnt,
}

/// What a process does about its mount namespace.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum MntWay {
    /// It is in the recorded one.
    Stay,
    /// Join the recorded one.
    Join,
    /// The recorded one is gone: make a new one in the user namespace.
    Make,
}

/// What a process has to do to be in the pair.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Plan {
    /// It is in it.
    Inside,
    /// Join the recorded user namespace (the flag) and do the `MntWay`.
    Join(bool, MntWay),
    /// No member of the pair lives: make both.
    Fresh,
    /// A holder lives in a recorded namespace that this process cannot
    /// open: neither join nor replace it.
    Blocked(Kind),
}

fn found(seen: Seen) -> bool {
    match seen {
        Seen::Found => true,
        Seen::Absent | Seen::Unknown => false,
    }
}

fn unknown(seen: Seen) -> bool {
    match seen {
        Seen::Unknown => true,
        Seen::Absent | Seen::Found => false,
    }
}

/// The plan of a process that is (`in_user`, `in_mnt`) in the recorded user
/// and mount namespaces or not, given what was seen of the holders in each.
/// A pair is made only when no holder lives in the recorded user namespace,
/// one that cannot be looked at counting as living there; a mount namespace
/// is made only when none lives in the recorded one, with the same rule.
pub fn plan(in_user: bool, in_mnt: bool, user: Seen, mnt: Seen) -> Plan {
    if in_user && in_mnt {
        Plan::Inside
    } else if !in_user && !found(user) {
        if unknown(user) {
            Plan::Blocked(Kind::User)
        } else {
            Plan::Fresh
        }
    } else if !in_mnt && unknown(mnt) {
        Plan::Blocked(Kind::Mnt)
    } else if in_mnt {
        Plan::Join(!in_user, MntWay::Stay)
    } else if found(mnt) {
        Plan::Join(!in_user, MntWay::Join)
    } else {
        Plan::Join(!in_user, MntWay::Make)
    }
}

/// Whether a process that wants to be recorded as a holder (`register`)
/// takes the write lock of the database for `plan`: not for a process that is
/// inside already or whose plan is refused, and not for a process that records
/// nothing (a command that only reads: nothing outlives it to be found through).
pub fn needs_write(plan: Plan, register: bool) -> bool {
    match plan {
        Plan::Inside | Plan::Blocked(_) => false,
        Plan::Join(_, _) | Plan::Fresh => register,
    }
}

/// What a process records in the transaction that holds the write lock.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Write {
    /// Nothing.
    Nothing,
    /// It is a holder of the pair that is recorded.
    Add,
    /// It is a holder, and its mount namespace is the recorded one now.
    NewMnt,
    /// It is a holder, and the pair it is in is the recorded one now: the
    /// holders recorded before are forgotten.
    Fresh,
}

/// What a process that carried out `plan` records.
pub fn written(plan: Plan) -> Write {
    match plan {
        Plan::Inside | Plan::Blocked(_) => Write::Nothing,
        Plan::Join(_, MntWay::Make) => Write::NewMnt,
        Plan::Join(_, _) => Write::Add,
        Plan::Fresh => Write::Fresh,
    }
}

/// The namespace a process that is not in the recorded pair would replace
/// when it records its own.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Replaced {
    /// It is in the pair: nothing is replaced.
    Nothing,
    /// The whole pair.
    User,
    /// Its mount namespace, in the user namespace it is in.
    Mnt,
}

pub fn replaced(in_user: bool, in_mnt: bool) -> Replaced {
    if in_user && in_mnt {
        Replaced::Nothing
    } else if in_user {
        Replaced::Mnt
    } else {
        Replaced::User
    }
}

/// What a process that recorded nothing when it joined, and starts what
/// outlives it, records.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Record {
    /// A process lives in the namespace it would replace (it may be that
    /// this process made its own while the holder of that one was not
    /// recorded yet): what it starts would split the processes of the user in
    /// two trees, so it is an error.
    Refuse,
    Do(Write),
}

/// The record of a process that `replaced` a namespace of which `seen` is
/// what was seen of the holders.
pub fn record(replaced: Replaced, seen: Seen) -> Record {
    match replaced {
        Replaced::Nothing => Record::Do(Write::Add),
        Replaced::User | Replaced::Mnt => match seen {
            Seen::Absent => match replaced {
                Replaced::User => Record::Do(Write::Fresh),
                _ => Record::Do(Write::NewMnt),
            },
            Seen::Unknown | Seen::Found => Record::Refuse,
        },
    }
}

/// Where a process is in its program: `enter` (`Start` to `Entered`) and then
/// `register_holder` (`RegStart` to `Done`).  The `bool` of a pc is whether
/// the process holds the write lock (it took it).
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Pc {
    Start,
    /// What was seen says to take the write lock.
    Want,
    /// The write lock is held; what is recorded is read again.
    Locked,
    /// The plan is made: carry it out.
    Run(Plan, bool),
    /// The user namespace is made and its id maps are not written yet.
    Maps(bool),
    /// In the pair.  The `Write` is what the plan records.
    Executed(Write, bool),
    /// `enter` is over; the flag is whether it recorded the process.
    Entered(bool),
    RegStart,
    /// The write lock is held; what is recorded is read.
    RegLocked,
    RegWrite(Write),
    Done,
    /// The process is not in the pair and nothing was changed.
    Failed,
}

/// What a process sees of the world when it is about to take its step.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Obs {
    /// `enter` is asked to record the process as a holder.
    pub register: bool,
    /// The process starts what outlives it (`register_holder` is called).
    pub later: bool,
    pub in_user: bool,
    pub in_mnt: bool,
    pub user: Seen,
    pub mnt: Seen,
}

/// What a step does to the world and to the write lock.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Op {
    /// Nothing but the choice of the next step.
    Nop,
    /// Read what is recorded and look at the holders: the process opens the
    /// namespace files of the holders it found in the recorded namespaces.
    Look,
    /// Begin the transaction: wait for the write lock and take it.
    Begin,
    /// The transaction ends with nothing written, and lets the lock go.
    Abort,
    /// The transaction writes what is said and commits: the lock goes.
    Commit(Write),
    /// `unshare` of a user and a mount namespace.
    Unshare,
    /// The id maps of the user namespace are written.
    Maps,
    /// `setns` of the user namespace (the flag), then the mount namespace
    /// as the `MntWay` says.
    Join(bool, MntWay),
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

/// Whether a process at `pc` holds the write lock of the database.
pub fn held(pc: Pc) -> bool {
    match pc {
        Pc::Locked | Pc::RegLocked | Pc::RegWrite(_) => true,
        Pc::Run(_, locked) | Pc::Maps(locked) | Pc::Executed(_, locked) => locked,
        Pc::Start | Pc::Want | Pc::Entered(_) | Pc::RegStart | Pc::Done | Pc::Failed => false,
    }
}

/// What a process does to carry out `plan`, and where it goes.
fn run(plan: Plan, locked: bool) -> Step {
    match plan {
        Plan::Inside => go(Op::Nop, Pc::Executed(Write::Nothing, locked)),
        Plan::Blocked(_) => {
            if locked {
                go(Op::Abort, Pc::Failed)
            } else {
                go(Op::Nop, Pc::Failed)
            }
        }
        Plan::Fresh => go(Op::Unshare, Pc::Maps(locked)),
        Plan::Join(user, way) => go(Op::Join(user, way), Pc::Executed(written(plan), locked)),
    }
}

pub fn step(pc: Pc, obs: Obs) -> Step {
    match pc {
        // (what is recorded is read without a lock first: a process that
        // joins what is recorded and has nothing to record writes nothing)
        Pc::Start => {
            let first = plan(obs.in_user, obs.in_mnt, obs.user, obs.mnt);
            if needs_write(first, obs.register) {
                go(Op::Look, Pc::Want)
            } else {
                go(Op::Look, Pc::Run(first, false))
            }
        }
        Pc::Want => go(Op::Begin, Pc::Locked),
        // (the look and the plan are made again under the lock)
        Pc::Locked => go(
            Op::Look,
            Pc::Run(plan(obs.in_user, obs.in_mnt, obs.user, obs.mnt), true),
        ),
        Pc::Run(plan, locked) => run(plan, locked),
        Pc::Maps(locked) => go(Op::Maps, Pc::Executed(Write::Fresh, locked)),
        Pc::Executed(write, locked) => {
            if locked {
                go(Op::Commit(write), Pc::Entered(recorded(write)))
            } else {
                go(Op::Nop, Pc::Entered(false))
            }
        }
        Pc::Entered(recorded) => {
            if obs.later && !recorded {
                go(Op::Nop, Pc::RegStart)
            } else {
                go(Op::Nop, Pc::Done)
            }
        }
        Pc::RegStart => go(Op::Begin, Pc::RegLocked),
        Pc::RegLocked => {
            let replaced = replaced(obs.in_user, obs.in_mnt);
            let seen = match replaced {
                Replaced::Mnt => obs.mnt,
                Replaced::User | Replaced::Nothing => obs.user,
            };
            match record(replaced, seen) {
                Record::Refuse => go(Op::Abort, Pc::Failed),
                Record::Do(write) => go(Op::Nop, Pc::RegWrite(write)),
            }
        }
        Pc::RegWrite(write) => go(Op::Commit(write), Pc::Done),
        Pc::Done => go(Op::Nop, Pc::Done),
        Pc::Failed => go(Op::Nop, Pc::Failed),
    }
}

/// Whether a process that carried out a plan with `write` is recorded as a holder.
pub fn recorded(write: Write) -> bool {
    match write {
        Write::Nothing => false,
        Write::Add | Write::NewMnt | Write::Fresh => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run the program of one process through `step`, with `obs` at every
    /// step: its steps, and where it ends.
    fn run_of(obs: Obs) -> (Vec<Op>, Pc) {
        let (mut pc, mut ops) = (Pc::Start, Vec::new());
        while !matches!(pc, Pc::Done | Pc::Failed) {
            let s = step(pc, obs);
            if s.op != Op::Nop {
                ops.push(s.op);
            }
            pc = s.next;
        }
        (ops, pc)
    }

    fn obs(register: bool, in_user: bool, in_mnt: bool, user: Seen, mnt: Seen) -> Obs {
        Obs {
            register,
            later: false,
            in_user,
            in_mnt,
            user,
            mnt,
        }
    }

    #[test]
    fn a_process_that_records_makes_the_pair_under_the_lock() {
        let (ops, pc) = run_of(obs(true, false, false, Seen::Absent, Seen::Absent));
        assert_eq!(
            ops,
            [
                Op::Look,
                Op::Begin,
                Op::Look,
                Op::Unshare,
                Op::Maps,
                Op::Commit(Write::Fresh)
            ]
        );
        assert_eq!(pc, Pc::Done);
    }

    #[test]
    fn a_process_that_records_nothing_joins_without_the_lock() {
        let (ops, pc) = run_of(obs(false, false, false, Seen::Found, Seen::Found));
        assert_eq!(ops, [Op::Look, Op::Join(true, MntWay::Join)]);
        assert_eq!(pc, Pc::Done);
    }

    #[test]
    fn a_plan_that_is_refused_changes_nothing() {
        let (ops, pc) = run_of(obs(true, false, false, Seen::Unknown, Seen::Absent));
        assert_eq!(ops, [Op::Look]);
        assert_eq!(pc, Pc::Failed);
    }

    const SEEN: [Seen; 3] = [Seen::Absent, Seen::Unknown, Seen::Found];

    #[test]
    fn a_pair_is_made_only_where_no_holder_lives_in_the_user_namespace() {
        for (user, mnt) in SEEN.into_iter().flat_map(|u| SEEN.map(|m| (u, m))) {
            assert_eq!(
                plan(false, false, user, mnt) == Plan::Fresh,
                user == Seen::Absent
            );
        }
    }

    #[test]
    fn a_holder_that_cannot_be_opened_blocks_the_plan() {
        assert_eq!(
            plan(false, false, Seen::Unknown, Seen::Found),
            Plan::Blocked(Kind::User)
        );
        assert_eq!(
            plan(true, false, Seen::Found, Seen::Unknown),
            Plan::Blocked(Kind::Mnt)
        );
        assert_eq!(
            plan(true, false, Seen::Found, Seen::Absent),
            Plan::Join(false, MntWay::Make)
        );
    }

    #[test]
    fn a_process_that_records_nothing_takes_no_lock() {
        assert!(!needs_write(Plan::Fresh, false));
        assert!(!needs_write(Plan::Join(true, MntWay::Join), false));
        assert!(needs_write(Plan::Fresh, true));
        assert!(!needs_write(Plan::Inside, true));
    }

    #[test]
    fn a_namespace_a_holder_lives_in_is_not_replaced() {
        assert_eq!(record(Replaced::User, Seen::Unknown), Record::Refuse);
        assert_eq!(record(Replaced::Mnt, Seen::Found), Record::Refuse);
        assert_eq!(
            record(Replaced::User, Seen::Absent),
            Record::Do(Write::Fresh)
        );
        assert_eq!(
            record(Replaced::Mnt, Seen::Absent),
            Record::Do(Write::NewMnt)
        );
    }
}
