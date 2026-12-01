-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: a model of the merge of what several NRI plugins answer to the creation of
-- one container, for ONE keyed field (the annotations, or the mounts by destination, or any other
-- keyed field of crates/nri-core/src/owners.rs).  `merge` is `Merged::merge` for that field.
--
-- Why it is needed: the merge decides who owns a key, and fails when two plugins set the same
-- one.  The claims of Spec.lean are about this decision, for every table of owners, so the
-- decision is written here in a small form that Lean can reason about.  The code has the same
-- rules, for 40 fields at once; the tests of the crate (tests/merge.rs, tests/properties.rs) check
-- the code against the rules written as plainly as here.
--
-- Read before this file: the header of crates/nri-core/src/owners.rs.
--
-- Notation: `Key → Option Slot` is a table: for a key, nothing, or what is known of it.
-- `x.bind f` is "the result of `x`, if it has one, and then `f` of it": the merge of an answer is
-- a list of steps, each of which can fail.
namespace NriModel

abbrev Plugin := Nat
abbrev Key := Nat

/-- What is known of a key that a plugin touched (`Slot` of owners.rs): set by `owner`, or removed.
A removal by `some p` took back what another plugin set; a removal by `none` is the removal of an
entry of the container as the engine generated it, which nobody owns. -/
inductive Slot where
  | set (owner : Plugin)
  | removed (by_ : Option Plugin)
  deriving DecidableEq

/-- The owners of the keys of one field: a key that no plugin touched has no slot. -/
abbrev Table := Key → Option Slot

/-- An entry of the answer of a plugin for the field: the setting of a key, or the removal of one
(`Edit::Set` and `Edit::Remove`).  A plugin that replaces a key sends both. -/
inductive Edit where
  | set (k : Key)
  | remove (k : Key)

/-- The key an edit is about. -/
def Edit.key : Edit → Key
  | .set k => k
  | .remove k => k

/-- The table with `s` in the slot of `k`. -/
def put (t : Table) (k : Key) (s : Slot) : Table :=
  fun k' => if k' = k then some s else t k'

/-- Whether the slot stands in the way of `p` setting the key: a key that is set, by anyone, `p`
included; or removed by a plugin other than `p` (`blocker` of owners.rs). -/
def Blocks (p : Plugin) : Option Slot → Bool
  | some (.set _) => true
  | some (.removed (some q)) => q != p
  | _ => false

/-- The removal of a key by `p` (`Keyed::remove`): a key that was set is taken back, and `p` owns
the removal; a key that was removed stays so; a key nobody touched is removed with no owner. -/
def removeSlot (p : Plugin) : Option Slot → Option (Option Slot)
  | some (.set _) => some (some (.removed (some p)))
  | some (.removed b) => some (some (.removed b))
  | none => some (some (.removed none))

/-- The setting of a key by `p` (`Keyed::claim`): it fails when the slot blocks `p`. -/
def setSlot (p : Plugin) (s : Option Slot) : Option (Option Slot) :=
  if Blocks p s then none else some (some (.set p))

/-- One step of a merge: a key, and what becomes of its slot, if the step does not fail. -/
abbrev Act := Key × (Option Slot → Option (Option Slot))

/-- Make a step on a table: the slot of its key changes and the other keys do not. -/
def act (x : Act) (t : Table) : Option Table :=
  match x.2 (t x.1) with
  | none => none
  | some s => some (fun k' => if k' = x.1 then s else t k')

/-- Make the steps one after the other; the first that fails fails the merge. -/
def run : List Act → Table → Option Table
  | [], t => some t
  | x :: r, t => (act x t).bind (run r)

/-- The steps of an answer of `p`: the removals first, then the settings (`Keyed::edits`), so that
a plugin that removes and sets a key replaces it. -/
def acts (p : Plugin) (a : List Edit) : List Act :=
  (a.filterMap fun e => match e with | .remove k => some (k, removeSlot p) | _ => none) ++
  (a.filterMap fun e => match e with | .set k => some (k, setSlot p) | _ => none)

/-- The merge of the answer `a` of the plugin `p` into the owners `t`: the new owners, or `none`
for a conflict, in which case nothing is merged. -/
def merge (p : Plugin) (a : List Edit) (t : Table) : Option Table := run (acts p a) t

end NriModel
