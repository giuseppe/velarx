// SPDX-License-Identifier: Apache-2.0
//! The steps the shells take, as the tests of the shells see them: a shell
//! notes what it did (`did_*`) and what it saw to decide (`saw_*`) with
//! `traced!`; a test starts the record, runs the shell, takes the
//! record and replays it through the `step` of the protocol, the function
//! the Lean proofs are about.  A shell that takes its steps in another order
//! than the program, skips one, takes one the program does not, or acts on
//! something the record does not show it saw, fails the replay.
//!
//! Only the order of the steps of ONE actor is checked (the record is of
//! the thread that runs the shell: a test uses a runtime of one thread and
//! one actor at a time).  What the world was while other actors ran is not
//! recorded.  Only what a shell notes is seen: a step it does not note is
//! not missed, unless the program expects it before a step that is noted.
//!
//! Not translated to Lean (the feature is off there): it uses `std`.

use crate::{claim, lease, start, volume};
use std::cell::RefCell;
use std::fmt::Debug;

/// One line of a record: what the shell saw of the world (`S`: the parts of
/// an observation it looked at), a step it took, or the start of a new run
/// of the program (a shell that tries again).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Line<S, P> {
    Saw(S),
    Did(P),
    Again,
}

/// A line of the record of one of the protocols.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Entry {
    Volume(Line<VolumeSeen, volume::Op>),
    Start(Line<StartSeen, start::Op>),
    Claim(Line<ClaimSeen, claim::Op>),
    Lease(Line<LeaseSeen, lease::Op>),
}

/// What a shell saw of the world, field by field: a field it did not look at
/// is `None`, and a step that decides on it is then not a step of the shell.
macro_rules! seen {
    ($(#[$m:meta])* $name:ident, $obs:ty { $($f:ident: $t:ty),* }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Default)]
        pub struct $name {
            $(pub $f: Option<$t>),*
        }
        impl $name {
            /// Whether the observation `o` is one this could be.
            fn allows(&self, o: &$obs) -> bool {
                true $(&& self.$f.is_none_or(|v| v == o.$f))*
            }
        }
    };
}
seen!(
    /// What a volume operation looked at.
    VolumeSeen,
    volume::Obs {
        row: bool,
        dir: bool,
        users: bool
    }
);
seen!(
    /// What a start or an adoption looked at.
    StartSeen,
    start::Obs {
        row: start::Row,
        fails: bool
    }
);
seen!(
    /// What a create looked at of the id and the name.
    ClaimSeen,
    claim::Obs {
        bundle_free: bool,
        name_free: bool,
        id_free: bool
    }
);
seen!(
    /// What a lease or a sweep looked at.
    LeaseSeen,
    lease::Obs {
        dir: bool,
        same_inode: bool,
        lock_free: bool,
        lazily_staged: bool,
        pinned: bool
    }
);

thread_local! {
    static RECORD: RefCell<Option<Vec<Entry>>> = const { RefCell::new(None) };
}

/// Begin to record the steps the shells take on this thread.
pub fn start_record() {
    RECORD.with(|r| *r.borrow_mut() = Some(Vec::new()));
}

/// Stop recording; what was recorded since `start_record`.
pub fn take_record() -> Vec<Entry> {
    RECORD.with(|r| r.borrow_mut().take().unwrap_or_default())
}

/// (`try_with`: a guard that notes its release may be dropped as the thread ends)
fn note(e: Entry) {
    let _ = RECORD.try_with(|r| {
        if let Some(v) = r.borrow_mut().as_mut() {
            v.push(e);
        }
    });
}

pub fn saw_volume(set: impl FnOnce(&mut VolumeSeen)) {
    let mut seen = VolumeSeen::default();
    set(&mut seen);
    note(Entry::Volume(Line::Saw(seen)));
}
pub fn did_volume(op: volume::Op) {
    note(Entry::Volume(Line::Did(op)));
}
/// The actor starts again from the beginning of its program.
pub fn again_volume() {
    note(Entry::Volume(Line::Again));
}
pub fn saw_start(set: impl FnOnce(&mut StartSeen)) {
    let mut seen = StartSeen::default();
    set(&mut seen);
    note(Entry::Start(Line::Saw(seen)));
}
pub fn did_start(op: start::Op) {
    note(Entry::Start(Line::Did(op)));
}
/// The actor starts again from the beginning of its program.
pub fn again_start() {
    note(Entry::Start(Line::Again));
}
pub fn saw_claim(set: impl FnOnce(&mut ClaimSeen)) {
    let mut seen = ClaimSeen::default();
    set(&mut seen);
    note(Entry::Claim(Line::Saw(seen)));
}
pub fn did_claim(op: claim::Op) {
    note(Entry::Claim(Line::Did(op)));
}
/// The actor starts again from the beginning of its program.
pub fn again_claim() {
    note(Entry::Claim(Line::Again));
}
pub fn saw_lease(set: impl FnOnce(&mut LeaseSeen)) {
    let mut seen = LeaseSeen::default();
    set(&mut seen);
    note(Entry::Lease(Line::Saw(seen)));
}
pub fn did_lease(op: lease::Op) {
    note(Entry::Lease(Line::Did(op)));
}
/// The actor starts again from the beginning of its program.
pub fn again_lease() {
    note(Entry::Lease(Line::Again));
}

/// A protocol, for the replay: its program and what is needed to tell the
/// steps that do nothing from the others.
pub trait Protocol {
    type Pc: Copy + Debug + PartialEq;
    type Obs: Copy + Debug + PartialEq;
    type Seen: Copy + Debug + PartialEq + Default;
    type Op: Copy + Debug + PartialEq;
    const NOP: Self::Op;
    /// How many observations there are: `probe(0)` to `probe(PROBES - 1)` are
    /// all of them.  A step that answers differently to two of them reads
    /// the observation.
    const PROBES: u32;
    fn probe(n: u32) -> Self::Obs;
    fn step(pc: Self::Pc, obs: Self::Obs) -> (Self::Op, Self::Pc);
    /// Whether `obs` is one the shell may have seen, from what it noted.
    fn allows(seen: &Self::Seen, obs: &Self::Obs) -> bool;
    fn line(e: &Entry) -> Option<Line<Self::Seen, Self::Op>>;
}

macro_rules! protocol {
    ($name:ident, $m:ident, $variant:ident, $seen:ident, $probes:expr, |$n:ident| $probe:expr) => {
        #[derive(Debug, PartialEq)]
        pub struct $name;
        impl Protocol for $name {
            type Pc = $m::Pc;
            type Obs = $m::Obs;
            type Seen = $seen;
            type Op = $m::Op;
            const NOP: $m::Op = $m::Op::Nop;
            const PROBES: u32 = $probes;
            fn probe($n: u32) -> $m::Obs {
                $probe
            }
            fn step(pc: $m::Pc, obs: $m::Obs) -> ($m::Op, $m::Pc) {
                let s = $m::step(pc, obs);
                (s.op, s.next)
            }
            fn allows(seen: &$seen, obs: &$m::Obs) -> bool {
                seen.allows(obs)
            }
            fn line(e: &Entry) -> Option<Line<$seen, $m::Op>> {
                match e {
                    Entry::$variant(l) => Some(*l),
                    _ => None,
                }
            }
        }
    };
}

protocol!(Volume, volume, Volume, VolumeSeen, 8, |n| volume::Obs {
    row: n & 1 != 0,
    dir: n & 2 != 0,
    users: n & 4 != 0
});
protocol!(Start, start, Start, StartSeen, 6, |n| start::Obs {
    row: [start::Row::Absent, start::Row::Created, start::Row::Other][(n % 3) as usize],
    fails: n >= 3
});
protocol!(Claim, claim, Claim, ClaimSeen, 8, |n| claim::Obs {
    bundle_free: n & 1 != 0,
    name_free: n & 2 != 0,
    id_free: n & 4 != 0
});
protocol!(Lease, lease, Lease, LeaseSeen, 32, |n| lease::Obs {
    dir: n & 1 != 0,
    same_inode: n & 2 != 0,
    lock_free: n & 4 != 0,
    lazily_staged: n & 8 != 0,
    pinned: n & 16 != 0
});

/// Why a record is not a run of the program.
#[derive(Debug, PartialEq)]
pub enum Mismatch<P: Protocol> {
    /// The program, at `pc`, takes `expected` next; the shell did `did`.
    Order {
        pc: P::Pc,
        expected: P::Op,
        did: P::Op,
    },
    /// The program had ended.
    Over { did: P::Op },
    /// The program decides at `pc` on what the shell never said it saw.
    Unseen { pc: P::Pc },
}

/// Where the program is when a record ends.
#[derive(Debug, PartialEq)]
pub struct Replayed<P: Protocol> {
    /// The steps that do nothing the program takes next are taken: `pc` is
    /// where the next step does something, or `Done`.
    pub pc: P::Pc,
}

/// The step at `pc`, for what the shell saw since its last step: the same
/// whatever the world it did not look at was, or the shell decided on what it
/// did not see.
fn next_step<P: Protocol>(pc: P::Pc, seen: P::Seen) -> Result<(P::Op, P::Pc), Mismatch<P>> {
    let mut steps = (0..P::PROBES)
        .map(P::probe)
        .filter(|o| P::allows(&seen, o))
        .map(|o| P::step(pc, o));
    // (a `Seen` that no observation fits cannot be made: each field is a value of its type)
    let first = steps.next().expect("an observation fits what was seen");
    if steps.all(|s| s == first) {
        Ok(first)
    } else {
        Err(Mismatch::Unseen { pc })
    }
}

/// Replay the lines of the record that are of the protocol `P`, an actor
/// that starts at `start`, through `P::step`: each step the shell took is the
/// step of the program (the steps that do nothing are taken as they come),
/// and each decision is the program's on what the shell said it saw.
pub fn replay<P: Protocol>(start: P::Pc, record: &[Entry]) -> Result<Replayed<P>, Mismatch<P>> {
    let (mut pc, mut seen) = (start, P::Seen::default());
    for line in record.iter().filter_map(P::line) {
        match line {
            Line::Again => (pc, seen) = (start, P::Seen::default()),
            Line::Saw(s) => seen = s,
            Line::Did(did) => loop {
                let (op, next) = next_step::<P>(pc, seen)?;
                if op == P::NOP {
                    if next == pc {
                        return Err(Mismatch::Over { did });
                    }
                    pc = next;
                } else if op == did {
                    (pc, seen) = (next, P::Seen::default());
                    break;
                } else {
                    return Err(Mismatch::Order {
                        pc,
                        expected: op,
                        did,
                    });
                }
            },
        }
    }
    // (what the shell saw and did nothing about decides the steps that do nothing)
    while let Ok((op, next)) = next_step::<P>(pc, seen) {
        if op != P::NOP || next == pc {
            break;
        }
        pc = next;
    }
    Ok(Replayed { pc })
}

#[cfg(test)]
mod tests {
    use super::*;
    use volume::{Lock, Op, Pc};

    fn world(row: bool, dir: bool, users: bool) -> Entry {
        Entry::Volume(Line::Saw(VolumeSeen {
            row: Some(row),
            dir: Some(dir),
            users: Some(users),
        }))
    }
    fn did(op: Op) -> Entry {
        Entry::Volume(Line::Did(op))
    }
    fn take_away() -> Vec<Entry> {
        vec![
            did(Op::Lock(Lock::Volumes, crate::Mode::Exclusive)),
            world(true, true, false),
            did(Op::MoveAway),
            did(Op::DeleteRow),
            did(Op::Unlock(Lock::Volumes)),
            did(Op::DeleteTree),
        ]
    }

    #[test]
    fn a_take_away_in_the_order_of_the_program_ends_it() {
        let r = replay::<Volume>(Pc::RemoveStart, &take_away()).unwrap();
        assert_eq!(r.pc, Pc::Done);
    }

    #[test]
    fn a_step_out_of_order_is_found() {
        let mut t = take_away();
        t.swap(3, 4);
        let e = replay::<Volume>(Pc::RemoveStart, &t).unwrap_err();
        assert_eq!(
            e,
            Mismatch::Order {
                pc: Pc::RemoveMoved(false),
                expected: Op::DeleteRow,
                did: Op::Unlock(Lock::Volumes)
            }
        );
    }

    #[test]
    fn a_step_the_program_does_not_take_is_found() {
        let mut t = take_away();
        t.insert(2, did(Op::StoreRow));
        assert!(replay::<Volume>(Pc::RemoveStart, &t).is_err());
    }

    #[test]
    fn a_step_after_the_end_is_found() {
        let mut t = take_away();
        t.push(did(Op::DeleteTree));
        assert_eq!(
            replay::<Volume>(Pc::RemoveStart, &t).unwrap_err(),
            Mismatch::Over {
                did: Op::DeleteTree
            }
        );
    }

    /// The shell that moves the directory of a volume that is used, or has no
    /// row, does not follow the verdict.
    #[test]
    fn a_step_against_the_verdict_is_found() {
        for (row, users) in [(true, true), (false, false)] {
            let mut t = take_away();
            t[1] = world(row, true, users);
            assert!(replay::<Volume>(Pc::RemoveStart, &t).is_err());
        }
    }

    #[test]
    fn a_decision_on_what_was_not_seen_is_found() {
        let mut t = take_away();
        t.remove(1);
        assert_eq!(
            replay::<Volume>(Pc::RemoveStart, &t).unwrap_err(),
            Mismatch::Unseen {
                pc: Pc::RemoveCheck(false)
            }
        );
    }

    /// What the shell did not look at may be anything: a verdict that needs it is
    /// not the shell's.
    #[test]
    fn a_field_the_shell_did_not_look_at_is_not_a_default() {
        let mut t = take_away();
        t[1] = Entry::Volume(Line::Saw(VolumeSeen {
            row: Some(true),
            ..Default::default()
        }));
        assert_eq!(
            replay::<Volume>(Pc::RemoveStart, &t).unwrap_err(),
            Mismatch::Unseen {
                pc: Pc::RemoveCheck(false)
            }
        );
    }

    #[test]
    fn an_actor_that_starts_again_runs_its_program_again() {
        let mut t = take_away();
        t.push(Entry::Volume(Line::Again));
        t.extend(take_away());
        assert_eq!(replay::<Volume>(Pc::RemoveStart, &t).unwrap().pc, Pc::Done);
    }

    #[test]
    fn a_record_that_stops_early_says_where() {
        let r = replay::<Volume>(Pc::RemoveStart, &take_away()[..3]).unwrap();
        assert_eq!(r.pc, Pc::RemoveMoved(false));
    }

    #[test]
    fn the_record_is_of_the_thread_that_asked_for_it() {
        did_volume(Op::MakeDir);
        assert!(take_record().is_empty());
        start_record();
        did_volume(Op::MakeDir);
        std::thread::spawn(|| did_volume(Op::StoreRow))
            .join()
            .unwrap();
        assert_eq!(take_record(), [did(Op::MakeDir)]);
    }
}
