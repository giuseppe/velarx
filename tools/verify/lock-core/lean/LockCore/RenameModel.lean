-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N actors that each run the program of a volume rename of
-- crates/lock-core/src/rename.rs, on any number of volume names, in every order.
--
-- Why it is needed: a rename works on TWO names (the one the volume has, `src`, and the new one,
-- `dst`), which the model of VolumeModel.lean, one name for each actor, cannot say.  The claims of
-- Spec.lean (section "A rename") are about every order of the steps of N renames.
--
-- It is not the code of the shells: that `rename` of services/volume.rs takes the steps of
-- `rename::step` in that order is tested by a replay (Spec.lean says what it covers).  What a step
-- does to the world, and the rule of `flock`, are written here.  Only renames are actors of this
-- model: the creates, the removals and the check that wait for the lock are the volume model's.
--
-- Read before this file: the comments of crates/lock-core/src/rename.rs.
-- Notation: `{ w with f := v }` is `w` with the field `f` changed; `Fin n` are the actors; `Nat` are
-- the volume names.
import LockCore.VolumeModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Rename

/-- The world of one volume name: a directory of that name, a row, a container row that mounts it. -/
structure W where
  row : Bool
  dir : Bool
  users : Bool

/-- What a name has when it is whole: its row exactly when its directory, and a container row only
on a volume that is there. -/
def Consistent (w : W) : Prop := w.row = w.dir ∧ (w.users = true → w.row = true)

/-- What an actor at `pc` holds of the lock of the volumes, as `rename::held` says. -/
def holdOf (pc : rename.Pc) : Hold :=
  match (rename.held pc).match with
  | MatchResult.ok h => h
  | _ => Hold.No

/-- N renames: `ws a` is the world of the volume name `a`, `pc i` where the actor `i` is, `src i` the
name its volume has and `dst i` the name it asks for. -/
structure G (n : Nat) where
  ws : Nat → W
  pc : Fin n → rename.Pc
  src : Fin n → Nat
  dst : Fin n → Nat

/-- What the actor `i` sees: the volume of its name has a row and a container row, and whether the
new name has neither a row nor a directory. -/
def G.obs {n} (g : G n) (i : Fin n) : rename.Obs :=
  { row := (g.ws (g.src i)).row, users := (g.ws (g.src i)).users,
    free := !(g.ws (g.dst i)).row && !(g.ws (g.dst i)).dir }

/-- What a step of the actor `i` does to the world: the move of the directory takes it from the old
name to the new one, the replace of the row takes the row; no other step touches a name. -/
def G.apply {n} (g : G n) (i : Fin n) : rename.Op → Nat → W
  | rename.Op.MoveDir, a =>
      if a = g.src i then { g.ws a with dir := false }
      else if a = g.dst i then { g.ws a with dir := true } else g.ws a
  | rename.Op.MoveRow, a =>
      if a = g.src i then { g.ws a with row := false }
      else if a = g.dst i then { g.ws a with row := true } else g.ws a
  | _, a => g.ws a

/-- The state after the actor `i` took the step `r`. -/
def G.after {n} (g : G n) (i : Fin n) (r : rename.Step) : G n :=
  { g with ws := g.apply i r.op, pc := fun j => if j = i then r.next else g.pc j }

/-- One step of one actor: `rename::step` gives the step from what the actor sees, and the lock it
asks for is given (the others hold nothing: it is exclusive). -/
inductive Move {n : Nat} : G n → G n → Prop where
  | step (g : G n) (i : Fin n) (r : rename.Step) :
      g.pc i ≠ rename.Pc.Done → rename.step (g.pc i) (g.obs i) = ok r →
      (∀ m, r.op = rename.Op.Lock m → ∀ j, j ≠ i → Volume.Grants m (holdOf (g.pc j))) →
      Move g (g.after i r)

/-- A state a run can start in: every actor at its start, asking for another name than its own, and
every volume name whole. -/
def Init {n : Nat} (g : G n) : Prop :=
  (∀ i, g.pc i = rename.Pc.Start) ∧ (∀ i, g.src i ≠ g.dst i) ∧ ∀ a, Consistent (g.ws a)

/-- The states a run can reach, for every order of the steps. -/
inductive Reach {n : Nat} : G n → Prop where
  | init (g : G n) : Init g → Reach g
  | step {g g' : G n} : Reach g → Move g g' → Reach g'

end LockCore.Rename
