-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N actors that each run a program of crates/lock-core/src/volume.rs, on
-- one volume name, in every order.
--
-- Why it is needed: whether a create can lose its volume to a prune depends on the ORDER of
-- the steps of the two, so the claims of Spec.lean are about every order.  The machine says what
-- an order is; Spec.lean says what holds in all of them.
--
-- It is not the code of the shells: that the shells take the steps of `volume::step` in that
-- order is a thing to keep by hand (the list is in Spec.lean).  What a step does to the locks
-- and to the world is written here (`W.apply`, `Grants`): the rules of `flock` and of the
-- file system, not Rust.
--
-- Read before this file: the comments of crates/lock-core/src/volume.rs.
-- Notation: `{ w with f := v }` is `w` with the field `f` changed; `fun j => ...` is the
-- function that takes `j`; `Fin n` are the numbers below `n` (the actors).
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Volume

/-- The world of one volume name: a directory of that name, a row, a container row that
mounts it, and the number of `.dead-` directories not deleted yet. -/
structure W where
  row : Bool
  dir : Bool
  users : Bool
  dead : Nat

/-- What an actor sees of the world. -/
def W.obs (w : W) : volume.Obs := { row := w.row, dir := w.dir, users := w.users }

/-- What the check of the volumes does to a name: the row is written or deleted as
`volume::repair` says of what the check finds (a directory with no row, a row with no directory),
and every `.dead-` directory goes (`repair` of a `.dead-` entry).  The directory and the
container rows are not touched. -/
def W.check (w : W) : W :=
  { w with
    row := match (volume.repair w.row w.dir false).match with
      | MatchResult.ok volume.Repair.WriteRow => true
      | MatchResult.ok volume.Repair.DropRow => false
      | _ => w.row
    dead := match (volume.repair false false true).match with
      | MatchResult.ok volume.Repair.RemoveDead => 0
      | _ => w.dead }

/-- What a step does to the world (locks are not part of it). -/
def W.apply : volume.Op → W → W
  | volume.Op.Nop, w => w
  | volume.Op.Lock _ _, w => w
  | volume.Op.Unlock _, w => w
  | volume.Op.MakeDir, w => { w with dir := true }
  | volume.Op.StoreRow, w => { w with row := true }
  | volume.Op.InsertUser, w => { w with users := true }
  | volume.Op.MoveAway, w => { w with dir := false, dead := if w.dir then w.dead + 1 else w.dead }
  | volume.Op.DeleteRow, w => { w with row := false }
  | volume.Op.DeleteTree, w => { w with dead := w.dead - 1 }
  | volume.Op.Check, w => w.check

/-- What an actor at `pc` holds of the lock `l`, as `volume::held` says. -/
def holds (pc : volume.Pc) (l : volume.Lock) : Hold :=
  match (volume.held pc).match with
  | MatchResult.ok h => (match l with | volume.Lock.Storage => h.1 | volume.Lock.Volumes => h.2)
  | _ => Hold.No

/-- The rule of `flock`: a lock is given in the mode asked when what the others hold fits:
anything with no holder, shared with shared; nothing with an exclusive holder. -/
def Grants : Mode → Hold → Prop
  | _, Hold.No => True
  | Mode.Shared, Hold.Shared => True
  | _, _ => False

/-- N actors (`pc i` is where the actor `i` is) and the world. -/
structure G (n : Nat) where
  w : W
  pc : Fin n → volume.Pc

/-- The state after the actor `i` took the step `r`. -/
def G.after {n} (g : G n) (i : Fin n) (r : volume.Step) : G n :=
  { w := g.w.apply r.op, pc := fun j => if j = i then r.next else g.pc j }

/-- One step of one actor: it is not finished, `volume::step` gives the step from what it sees,
and a lock it asks for is given by the others (the actor waits otherwise: there is no step). -/
inductive Move {n : Nat} : G n → G n → Prop where
  | step (g : G n) (i : Fin n) (r : volume.Step) :
      g.pc i ≠ volume.Pc.Done → volume.step (g.pc i) g.w.obs = ok r →
      (∀ l m, r.op = volume.Op.Lock l m → ∀ j, j ≠ i → Grants m (holds (g.pc j) l)) →
      Move g (g.after i r)

/-- Where an actor starts. -/
def AtStart : volume.Pc → Prop
  | volume.Pc.CreateStart | volume.Pc.VolumeStart | volume.Pc.RemoveStart
  | volume.Pc.SettleStart | volume.Pc.GcStart | volume.Pc.CheckStart => True
  | _ => False

/-- The world a run starts in: a volume has its directory and its row or neither, and a container
row that names it only when it is there. -/
def Consistent (w : W) : Prop := w.row = w.dir ∧ (w.users = true → w.row = true)

/-- A state a run can start in: any actors at their starts, any consistent world. -/
def Init {n : Nat} (g : G n) : Prop := (∀ i, AtStart (g.pc i)) ∧ Consistent g.w

/-- The states a run can reach, for every order of the steps. -/
inductive Reach {n : Nat} : G n → Prop where
  | init (g : G n) : Init g → Reach g
  | step {g g' : G n} : Reach g → Move g g' → Reach g'

/-- An actor between the `mkdir` of a volume and its row. -/
def Made : volume.Pc → Prop
  | volume.Pc.CreateMade | volume.Pc.VolumeMade => True
  | _ => False

/-- An actor that took the directory away and has not deleted the row. -/
def Moved : volume.Pc → Prop
  | volume.Pc.RemoveMoved _ => True
  | _ => False

/-- An actor that deleted the row and has not let go of the lock. -/
def Gone : volume.Pc → Prop
  | volume.Pc.RemoveRowGone _ => True
  | _ => False

/-- A container create that has its volume and has not let go of the lock. -/
def Holding : volume.Pc → Prop
  | volume.Pc.CreateUsing | volume.Pc.CreateRecorded => True
  | _ => False

/-- The hold a mode asks for. -/
def Hold.ofMode : Mode → Hold
  | Mode.Shared => Hold.Shared
  | Mode.Exclusive => Hold.Exclusive

/-- A lock is taken by an actor that does not hold it, and the actor holds it in the mode asked,
nothing else changes. -/
def TakesWhatItAsks (pc : volume.Pc) (r : volume.Step) : Prop :=
  ∀ l m, r.op = volume.Op.Lock l m →
    holds pc l = Hold.No ∧ holds r.next l = Hold.ofMode m ∧
      ∀ l', l' ≠ l → holds r.next l' = holds pc l'

/-- A lock let go is one the actor held, and it holds none of it after; nothing else changes. -/
def LetsGoWhatItUnlocks (pc : volume.Pc) (r : volume.Step) : Prop :=
  ∀ l, r.op = volume.Op.Unlock l →
    holds pc l ≠ Hold.No ∧ holds r.next l = Hold.No ∧ ∀ l', l' ≠ l → holds r.next l' = holds pc l'

/-- Every other step leaves what is held. -/
def KeepsTheRest (pc : volume.Pc) (r : volume.Step) : Prop :=
  (∀ l m, r.op ≠ volume.Op.Lock l m) → (∀ l, r.op ≠ volume.Op.Unlock l) →
    ∀ l, holds r.next l = holds pc l

end LockCore.Volume
