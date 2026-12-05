-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N creates of containers, each with an id and a name of its own choice
-- (two may have the same), that run the program of crates/lock-core/src/claim.rs, in every order.
--
-- Why it is needed: the winner of a name or of an id is decided by the order of the steps of the
-- creates; what the loser leaves behind, and whose files it removes, too.  The machine says what
-- an order is; Spec.lean says what holds in all of them.
--
-- It is not the code of the shell (create.rs): that it takes the steps of `claim::step` in that
-- order is kept by hand.  What a step does to the world is written here: `mkdir` of a bundle is
-- given to one create, the unique indexes of the table to one row.
--
-- Read before this file: the comments of crates/lock-core/src/claim.rs.
-- Notation: `Option (Fin n)` is "one of the creates, or nobody"; `Function.update f k v` is `f`
-- with the value at `k` changed to `v`.
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Claim

/-- Which create made the bundle of an id, which one has the row of an id and which one the row
of a name. -/
structure W (n : Nat) where
  bundle : Nat → Option (Fin n)
  idRow : Nat → Option (Fin n)
  nameRow : Nat → Option (Fin n)

/-- The ids and the names the creates ask for. -/
structure Ask (n : Nat) where
  idOf : Fin n → Nat
  nameOf : Fin n → Nat

/-- What the create `i` sees of the world. -/
def W.obs {n} (a : Ask n) (w : W n) (i : Fin n) : claim.Obs :=
  { bundle_free := (w.bundle (a.idOf i)).isNone, name_free := (w.nameRow (a.nameOf i)).isNone,
    id_free := (w.idRow (a.idOf i)).isNone }

/-- What a step of the create `i` does to the world. -/
def W.apply {n} (a : Ask n) (i : Fin n) : claim.Op → W n → W n
  | claim.Op.Nop, w => w
  | claim.Op.MakeFiles, w => w
  | claim.Op.ClaimBundle, w => { w with bundle := Function.update w.bundle (a.idOf i) (some i) }
  | claim.Op.InsertRow, w =>
      { w with idRow := Function.update w.idRow (a.idOf i) (some i),
               nameRow := Function.update w.nameRow (a.nameOf i) (some i) }
  | claim.Op.RemoveBundle, w => { w with bundle := Function.update w.bundle (a.idOf i) none }

structure G (n : Nat) where
  w : W n
  pc : Fin n → claim.Pc

def G.after {n} (a : Ask n) (g : G n) (i : Fin n) (r : claim.Step) : G n :=
  { w := g.w.apply a i r.op, pc := fun j => if j = i then r.next else g.pc j }

inductive Move {n : Nat} (a : Ask n) : G n → G n → Prop where
  | step (g : G n) (i : Fin n) (r : claim.Step) :
      claim.step (g.pc i) (g.w.obs a i) = ok r → Move a g (g.after a i r)

/-- Where the runs start: every create at its start, no bundle, no row. -/
def Init {n : Nat} (g : G n) : Prop :=
  (∀ i, g.pc i = claim.Pc.Start) ∧ (∀ k, g.w.bundle k = none) ∧ (∀ k, g.w.idRow k = none) ∧
    (∀ k, g.w.nameRow k = none)

inductive Reach {n : Nat} (a : Ask n) : G n → Prop where
  | init (g : G n) : Init g → Reach a g
  | step {g g' : G n} : Reach a g → Move a g g' → Reach a g'

/-- A create has ended. -/
def Final : claim.Pc → Prop
  | claim.Pc.Committed | claim.Pc.Refused | claim.Pc.Failed => True
  | _ => False

/-- Whether the bundle of the id is this create's at `pc`, as `claim::owns` says. -/
def ownsB (pc : claim.Pc) : Bool :=
  match (claim.owns pc).match with
  | MatchResult.ok b => b
  | _ => false

end LockCore.Claim
