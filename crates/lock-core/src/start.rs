// SPDX-License-Identifier: Apache-2.0
//! The start lock of a container (`mon/<id12>.lock`): who may end the monitor
//! of a container that is made and not started.
//!
//! - the starter (`velarx start`, `run -d`) holds the lock while the monitor
//!   is made and the container started, or while it removes the container
//!   when that fails;
//! - the service that starts (`adopt_containers`, `adopt.rs`) finds a
//!   container row in `created` state whose monitor says `Created`: that
//!   is a starter that went away, or one that is at work.  It takes the
//!   lock, reads the row again, and ends the monitor only when the row
//!   still says `created`.
//!
//! The world: the row of the container (`Row`), and whether its monitor
//! lives (`monitor`).  A starter that finds the row in no other state than
//! `created` once it holds the lock does nothing here (the restart of a
//! stopped container is not modelled).

/// What the row of the container says.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Row {
    /// There is none (the starter that failed removed the container)
    Absent,
    Created,
    /// Running, stopped, or any other state a starter or an adoption left
    Other,
}

/// What the service does with a container it reads under the start lock.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Adopt {
    /// Gone: its starter failed and removed it, nothing is left to look after
    Gone,
    /// Not ours: no longer in the state the service came for
    Leave,
    /// Its starter went away: the monitor ends and the row says stopped
    End,
}

/// What the service does once it holds the start lock and read the row.
pub fn adopt_verdict(row: Row) -> Adopt {
    match row {
        Row::Created => Adopt::End,
        Row::Absent => Adopt::Gone,
        Row::Other => Adopt::Leave,
    }
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Pc {
    StarterStart,
    /// The lock is held; the monitor is not made yet
    StarterLocked,
    /// The monitor is made and the container is not started
    StarterMade,
    /// The start failed: the container is being removed
    StarterFailing,
    StarterEnd,
    AdopterStart,
    /// The lock is held; the row is read next
    AdopterLocked,
    AdopterEnding,
    AdopterEnd,
    Done,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Obs {
    pub row: Row,
    /// The starter's start fails (the world decides, in every order)
    pub fails: bool,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Op {
    Nop,
    Lock,
    Unlock,
    /// The monitor is made (its state: created)
    MakeMonitor,
    /// The container is started: the row says running
    Start,
    /// The monitor and the row of the container go
    Remove,
    /// The monitor is told to quit and the row says stopped
    EndMonitor,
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

/// Whether an actor at `pc` holds the start lock.
pub fn held(pc: Pc) -> bool {
    match pc {
        Pc::StarterLocked
        | Pc::StarterMade
        | Pc::StarterFailing
        | Pc::StarterEnd
        | Pc::AdopterLocked
        | Pc::AdopterEnding
        | Pc::AdopterEnd => true,
        Pc::StarterStart | Pc::AdopterStart | Pc::Done => false,
    }
}

pub fn step(pc: Pc, obs: Obs) -> Step {
    match pc {
        Pc::StarterStart => go(Op::Lock, Pc::StarterLocked),
        // (the row is read again under the lock: a container that is not
        // created any more is not made by this starter)
        Pc::StarterLocked => match obs.row {
            Row::Created => go(Op::MakeMonitor, Pc::StarterMade),
            Row::Absent | Row::Other => go(Op::Nop, Pc::StarterEnd),
        },
        Pc::StarterMade => {
            if obs.fails {
                go(Op::Nop, Pc::StarterFailing)
            } else {
                go(Op::Start, Pc::StarterEnd)
            }
        }
        Pc::StarterFailing => go(Op::Remove, Pc::StarterEnd),
        Pc::StarterEnd => go(Op::Unlock, Pc::Done),
        Pc::AdopterStart => go(Op::Lock, Pc::AdopterLocked),
        Pc::AdopterLocked => match adopt_verdict(obs.row) {
            Adopt::End => go(Op::Nop, Pc::AdopterEnding),
            Adopt::Gone | Adopt::Leave => go(Op::Nop, Pc::AdopterEnd),
        },
        Pc::AdopterEnding => go(Op::EndMonitor, Pc::AdopterEnd),
        Pc::AdopterEnd => go(Op::Unlock, Pc::Done),
        Pc::Done => go(Op::Nop, Pc::Done),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_ends_only_a_container_still_created_once_it_holds_the_lock() {
        assert_eq!(adopt_verdict(Row::Created), Adopt::End);
        assert_eq!(adopt_verdict(Row::Other), Adopt::Leave);
        assert_eq!(adopt_verdict(Row::Absent), Adopt::Gone);
    }

    #[test]
    fn the_adopter_asks_for_the_lock_before_it_reads_the_row() {
        let obs = Obs {
            row: Row::Created,
            fails: false,
        };
        assert_eq!(step(Pc::AdopterStart, obs).op, Op::Lock);
        assert_eq!(step(Pc::AdopterLocked, obs).next, Pc::AdopterEnding);
        assert_eq!(step(Pc::AdopterEnding, obs).op, Op::EndMonitor);
    }
}
