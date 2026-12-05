// SPDX-License-Identifier: Apache-2.0
//! The claim of a container's id and name by a create.  Two creates may ask
//! for the same id (an explicit one: CRI, restore, build steps) or for the
//! same name.  What decides each is one atomic thing:
//!
//! - the id: the bundle directory is made with `mkdir`, which one create
//!   gets and the others are refused (`create.rs`: the bundle claims the
//!   id);
//! - the name and the id of the row: the insert of the row, one
//!   transaction, whose unique indexes refuse the second.
//!
//! A create that is refused, or whose insert fails, removes what IT made
//! (its own bundle), never the bundle of another.

/// What the insert of the row finds.
#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Insert {
    Inserted,
    NameTaken,
    IdTaken,
}

/// What the unique indexes of the table of containers answer to a row with
/// this name and id: `name_free` and `id_free` say no other row has them.
pub fn insert_verdict(name_free: bool, id_free: bool) -> Insert {
    if !name_free {
        Insert::NameTaken
    } else if !id_free {
        Insert::IdTaken
    } else {
        Insert::Inserted
    }
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Pc {
    Start,
    /// The bundle is made, by this create
    Owns,
    /// Its files are made
    Made,
    /// The row is its own
    Committed,
    /// The insert was refused: the bundle is removed next
    Undo,
    /// The bundle was there: refused, nothing was made
    Refused,
    /// Refused, and its own bundle removed
    Failed,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub struct Obs {
    /// No bundle of this id is there
    pub bundle_free: bool,
    pub name_free: bool,
    pub id_free: bool,
}

#[cfg_attr(any(test, feature = "trace"), derive(Debug, PartialEq))]
#[derive(Clone, Copy)]
pub enum Op {
    Nop,
    /// `mkdir` of the bundle that was not there
    ClaimBundle,
    /// The files in its own bundle
    MakeFiles,
    /// The row of the container
    InsertRow,
    /// The removal of its own bundle
    RemoveBundle,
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

/// Whether the bundle of the id is this create's, at `pc`.
pub fn owns(pc: Pc) -> bool {
    match pc {
        Pc::Owns | Pc::Made | Pc::Committed | Pc::Undo => true,
        Pc::Start | Pc::Refused | Pc::Failed => false,
    }
}

pub fn step(pc: Pc, obs: Obs) -> Step {
    match pc {
        Pc::Start => {
            if obs.bundle_free {
                go(Op::ClaimBundle, Pc::Owns)
            } else {
                go(Op::Nop, Pc::Refused)
            }
        }
        Pc::Owns => go(Op::MakeFiles, Pc::Made),
        Pc::Made => match insert_verdict(obs.name_free, obs.id_free) {
            Insert::Inserted => go(Op::InsertRow, Pc::Committed),
            Insert::NameTaken | Insert::IdTaken => go(Op::Nop, Pc::Undo),
        },
        Pc::Undo => go(Op::RemoveBundle, Pc::Failed),
        Pc::Committed | Pc::Refused | Pc::Failed => go(Op::Nop, pc),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_second_row_of_a_name_or_an_id_is_refused() {
        assert_eq!(insert_verdict(true, true), Insert::Inserted);
        assert_eq!(insert_verdict(false, true), Insert::NameTaken);
        assert_eq!(insert_verdict(true, false), Insert::IdTaken);
    }

    #[test]
    fn a_create_removes_a_bundle_only_when_it_made_it() {
        let lost = Obs {
            bundle_free: false,
            name_free: true,
            id_free: true,
        };
        let s = step(Pc::Start, lost);
        assert_eq!((s.op, s.next), (Op::Nop, Pc::Refused));
        assert!(!owns(Pc::Refused));
        assert_eq!(step(Pc::Refused, lost).op, Op::Nop);
        assert_eq!(step(Pc::Undo, lost).op, Op::RemoveBundle);
        assert!(owns(Pc::Undo));
    }
}
