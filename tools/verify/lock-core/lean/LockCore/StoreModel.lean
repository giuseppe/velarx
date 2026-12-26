-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: N actors that each run a program of crates/lock-core/src/store.rs (a pull,
-- a create, a settle, the removal of an image, a collection, the sweep of what no row names, a
-- build that pins its image), on one store, in every order.
--
-- Why it is needed: whether a collection can take a layer an image names, or a sweep a bundle a
-- create is making, depends on the ORDER of the steps of the actors, so the claims of Spec.lean
-- are about every order.  The machine says what an order is; Spec.lean says what holds in all.
--
-- It is not the code of the shells: that they take the steps of `store::step` in that order is
-- kept by hand and replayed in some tests (the list is in Spec.lean).  What a step does to the
-- locks and to the world is written here (`W.apply`, `Grants`): the rules of `flock` and of the
-- database, not Rust.
--
-- Read before this file: the comments of crates/lock-core/src/store.rs, VolumeModel.lean.
-- Notation: `{ w with f := v }` is `w` with the field `f` changed; `fun j => ...` is the
-- function that takes `j`; `Fin n` are the numbers below `n` (the actors).
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Store

/-- The world of the store, as far as the protocol is concerned: the row of the one image, the
rows of the one layer it names, and for each actor `j` its pin (a pull in flight keeps the layer),
its bundle directory, the row of its container and its hold (a build that pins the image). -/
structure W (n : Nat) where
  image : Bool
  layer : Bool
  pin : Fin n → Bool
  dir : Fin n → Bool
  row : Fin n → Bool
  hold : Fin n → Bool

/-- Some container row exists. -/
noncomputable def W.rows {n : Nat} (w : W n) : Bool := by
  classical exact decide (∃ j, w.row j = true)

/-- Some pull in flight pins the layer. -/
noncomputable def W.pinned {n : Nat} (w : W n) : Bool := by
  classical exact decide (∃ j, w.pin j = true)

/-- The hold of some build pins the image. -/
noncomputable def W.held {n : Nat} (w : W n) : Bool := by
  classical exact decide (∃ j, w.hold j = true)

/-- What a step of the actor `i` does to the world (locks are not part of it): each case is the
operation of `store::Op` of that name; the ones that name "the actor's" thing touch only the actor
`i`'s pin, directory or row. -/
def W.apply {n : Nat} (w : W n) (i : Fin n) : store.Op → W n
  | store.Op.Nop => w
  | store.Op.Lock _ _ => w
  | store.Op.TryLock _ _ => w
  | store.Op.Unlock _ => w
  | store.Op.AddNames => w
  | store.Op.Pin => { w with pin := fun j => if j = i then true else w.pin j }
  | store.Op.Unpin => { w with pin := fun j => if j = i then false else w.pin j }
  | store.Op.StoreLayer => { w with layer := true }
  | store.Op.StoreImage => { w with image := true }
  | store.Op.MakeDir => { w with dir := fun j => if j = i then true else w.dir j }
  | store.Op.StoreRow => { w with row := fun j => if j = i then true else w.row j }
  | store.Op.RemoveDir => { w with dir := fun j => if j = i then false else w.dir j }
  | store.Op.DeleteRow => { w with row := fun j => if j = i then false else w.row j }
  | store.Op.DeleteImage => { w with image := false }
  | store.Op.RemoveLayer => { w with layer := false }
  | store.Op.RemoveOrphans => { w with dir := fun j => w.dir j && w.row j }
  | store.Op.PinImage => { w with hold := fun j => if j = i then true else w.hold j }
  | store.Op.UnpinImage => { w with hold := fun j => if j = i then false else w.hold j }

/-- What an actor at `pc` holds of the lock `l`, as `store::held` says. -/
def holds (pc : store.Pc) (l : store.Lock) : Hold :=
  match (store.held pc).match with
  | MatchResult.ok h => (match l with | store.Lock.Lease => h.1 | store.Lock.Store => h.2)
  | _ => Hold.No

/-- The rule of `flock`: a lock is given in the mode asked when what the others hold fits:
anything with no holder, shared with shared; nothing with an exclusive holder. -/
def Grants : Mode → Hold → Prop
  | _, Hold.No => True
  | Mode.Shared, Hold.Shared => True
  | _, _ => False

/-- N actors (`pc i` is where the actor `i` is) and the world. -/
structure G (n : Nat) where
  w : W n
  pc : Fin n → store.Pc

/-- The lock a `TryLock` of the program at `pc` asks for: the sweep asks for the store, the
collection for a lease. -/
def tried : store.Pc → store.Lock
  | store.Pc.UnownedStart => store.Lock.Store
  | _ => store.Lock.Lease

/-- What the actor `i` sees: the world, and whether no other actor holds the lock its next
`TryLock` asks for (a try is given exactly then, whatever the mode: the modes of the tries are
exclusive). -/
noncomputable def G.obs {n : Nat} (g : G n) (i : Fin n) : store.Obs :=
  { image := g.w.image, layer := g.w.layer, rows := g.w.rows, pinned := g.w.pinned,
    free := by classical exact decide (∀ j, j ≠ i → holds (g.pc j) (tried (g.pc i)) = Hold.No),
    image_pinned := g.w.held }

/-- The state after the actor `i` took the step `r`. -/
def G.after {n} (g : G n) (i : Fin n) (r : store.Step) : G n :=
  { w := g.w.apply i r.op, pc := fun j => if j = i then r.next else g.pc j }

/-- One step of one actor: it is not finished, `store::step` gives the step from what it sees,
and a lock it waits for is given by the others (the actor waits otherwise: there is no step; a
`TryLock` never waits: it is a step whichever way it is answered). -/
inductive Move {n : Nat} : G n → G n → Prop where
  | step (g : G n) (i : Fin n) (r : store.Step) :
      g.pc i ≠ store.Pc.Done → store.step (g.pc i) (g.obs i) = ok r →
      (∀ l m, r.op = store.Op.Lock l m → ∀ j, j ≠ i → Grants m (holds (g.pc j) l)) →
      Move g (g.after i r)

/-- Where an actor starts. -/
def AtStart : store.Pc → Prop
  | store.Pc.PullStart | store.Pc.CreateStart | store.Pc.SettleStart _ | store.Pc.RmStart _
  | store.Pc.GcStart | store.Pc.UnownedStart | store.Pc.BuildStart => True
  | _ => False

/-- The world a run starts in: the layer is there when the image is, a container row names an
image that is there (the removal of an image refuses one a container uses), and no pull has
pinned anything, no build either.  Bundle directories may be anywhere (a crash leaves them). -/
def Consistent {n : Nat} (w : W n) : Prop :=
  (w.image = true → w.layer = true) ∧ (∀ j, w.row j = true → w.image = true) ∧
    (∀ j, w.pin j = false) ∧ (∀ j, w.hold j = false)

/-- A state a run can start in: any actors at their starts, any consistent world. -/
def Init {n : Nat} (g : G n) : Prop := (∀ i, AtStart (g.pc i)) ∧ Consistent g.w

/-- The states a run can reach, for every order of the steps. -/
inductive Reach {n : Nat} : G n → Prop where
  | init (g : G n) : Init g → Reach g
  | step {g g' : G n} : Reach g → Move g g' → Reach g'

/-- A pull that holds its pin, from the pin to the drop of the pin. -/
def Pinning : store.Pc → Prop
  | store.Pc.PullPinned _ | store.Pc.PullDownloading _ | store.Pc.PullCommit _
  | store.Pc.PullLayered _ | store.Pc.PullRecorded => True
  | _ => False

/-- A pull that pinned a layer it found stored: the layer stays until the pin is dropped. -/
def Found : store.Pc → Prop
  | store.Pc.PullPinned true | store.Pc.PullDownloading true | store.Pc.PullCommit true
  | store.Pc.PullLayered true => True
  | _ => False

/-- A pull that added the names of an image it found stored and has not let go of the store. -/
def Naming : store.Pc → Prop
  | store.Pc.PullNaming | store.Pc.PullNamed => True
  | _ => False

/-- A pull that recorded its image and has not let go of the store. -/
def Recorded : store.Pc → Prop
  | store.Pc.PullRecorded | store.Pc.PullUnpinned => True
  | _ => False

/-- A build that pinned its image, from the pin to the end of its hold. -/
def Building : store.Pc → Prop
  | store.Pc.BuildPinned | store.Pc.BuildHolding => True
  | _ => False

/-- A collection, from the store it took to the one it lets go. -/
def Collecting : store.Pc → Prop
  | store.Pc.GcStaging | store.Pc.GcStaged | store.Pc.GcLooks | store.Pc.GcRemoving
  | store.Pc.GcEnd => True
  | _ => False

/-- The hold a mode asks for. -/
def Hold.ofMode : Mode → Hold
  | Mode.Shared => Hold.Shared
  | Mode.Exclusive => Hold.Exclusive

/-- A lock is taken by an actor that does not hold it, and the actor holds it in the mode asked,
nothing else changes. -/
def TakesWhatItAsks (pc : store.Pc) (r : store.Step) : Prop :=
  ∀ l m, r.op = store.Op.Lock l m →
    holds pc l = Hold.No ∧ holds r.next l = Hold.ofMode m ∧
      ∀ l', l' ≠ l → holds r.next l' = holds pc l'

/-- A `TryLock` is for a lock the actor does not hold and is the lock `tried` names; it is given
(the actor holds it, exclusive, after) exactly when the answer `free` of the actor is yes, and
nothing else changes. -/
def TriesWhatItAsks (pc : store.Pc) (obs : store.Obs) (r : store.Step) : Prop :=
  ∀ l m, r.op = store.Op.TryLock l m →
    l = tried pc ∧ holds pc l = Hold.No ∧
      (obs.free = true → holds r.next l = Hold.Exclusive) ∧
      (obs.free = false → holds r.next l = Hold.No) ∧
      ∀ l', l' ≠ l → holds r.next l' = holds pc l'

/-- A lock let go is one the actor held, and it holds none of it after; nothing else changes. -/
def LetsGoWhatItUnlocks (pc : store.Pc) (r : store.Step) : Prop :=
  ∀ l, r.op = store.Op.Unlock l →
    holds pc l ≠ Hold.No ∧ holds r.next l = Hold.No ∧ ∀ l', l' ≠ l → holds r.next l' = holds pc l'

/-- Every other step leaves what is held. -/
def KeepsTheRest (pc : store.Pc) (r : store.Step) : Prop :=
  (∀ l m, r.op ≠ store.Op.Lock l m) → (∀ l m, r.op ≠ store.Op.TryLock l m) →
    (∀ l, r.op ≠ store.Op.Unlock l) → ∀ l, holds r.next l = holds pc l

end LockCore.Store
