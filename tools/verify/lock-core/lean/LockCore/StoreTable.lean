-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `store::step` and `store::held` say, program by program, in the
-- terms the proofs of the claims use: every step returns; what an actor holds is what its steps
-- took and let go; the order of the locks; who may change the world; and what each step needs of
-- the world and gives it.
-- Why it is needed: the claims of Spec.lean about every order of N actors are proved from these
-- facts about ONE step of ONE actor.  A change of the Rust that breaks one of them is seen here
-- first.
-- Read before this file: StoreModel.lean, crates/lock-core/src/store.rs.
import LockCore.StoreModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Store

/-- The hold a mode asks for. -/
def Hold.ofMode : Mode → Hold
  | Mode.Shared => Hold.Shared
  | Mode.Exclusive => Hold.Exclusive

/-- Every step returns, for every actor and every world. -/
theorem step_returns (pc : store.Pc) (obs : store.Obs) : ∃ r, store.step pc obs = ok r := by
  rcases obs with ⟨image, layer, rows, pinned, free⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases image <;> cases layer <;> cases rows <;> cases pinned <;> cases free <;>
    simp [store.step, store.go, store.pull_finds, store.create_verdict, store.image_verdict,
      store.layer_verdict, store.store_mode]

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

set_option maxHeartbeats 4000000 in
/-- What an actor holds is what its steps took and let go. -/
theorem held_is_taken (pc : store.Pc) (obs : store.Obs) (r : store.Step)
    (h : store.step pc obs = ok r) :
    TakesWhatItAsks pc r ∧ TriesWhatItAsks pc obs r ∧ LetsGoWhatItUnlocks pc r ∧
      KeepsTheRest pc r := by
  rcases obs with ⟨image, layer, rows, pinned, free⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases image <;> cases layer <;> cases rows <;> cases pinned <;> cases free <;>
    simp [store.step, store.go, store.pull_finds, store.create_verdict, store.image_verdict,
      store.layer_verdict, store.store_mode] at h <;>
    subst h <;>
    simp [TakesWhatItAsks, TriesWhatItAsks, LetsGoWhatItUnlocks, KeepsTheRest, holds, store.held,
      Hold.ofMode, tried] <;>
    (try intro l) <;> (try cases l) <;> simp

/-- The order of the locks: an actor asks for a lock it does not hold; it waits for the lease
only while it holds no store (the store is waited for with the lease held, never the other way),
so the locks wait for each other in one direction only. -/
theorem lock_order (pc : store.Pc) (obs : store.Obs) (r : store.Step)
    (h : store.step pc obs = ok r) (l : store.Lock) (m : Mode) (hl : r.op = store.Op.Lock l m) :
    holds pc l = Hold.No ∧ (l = store.Lock.Lease → holds pc store.Lock.Store = Hold.No) := by
  rcases obs with ⟨image, layer, rows, pinned, free⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases image <;> cases layer <;> cases rows <;> cases pinned <;> cases free <;>
    simp [store.step, store.go, store.pull_finds, store.create_verdict, store.image_verdict,
      store.layer_verdict, store.store_mode] at h <;>
    subst h <;> simp at hl <;> (try obtain ⟨rfl, rfl⟩ := hl) <;> simp [holds, store.held]

/-- Who changes the world: the pin, the layer, the image, a bundle directory and a container row
are written only by an actor that holds the store (shared is enough); the image, the layer and the
directories of others are taken away only by one that holds it exclusive. -/
theorem changes_need_the_lock (pc : store.Pc) (obs : store.Obs) (r : store.Step)
    (h : store.step pc obs = ok r) :
    (r.op = store.Op.Pin ∨ r.op = store.Op.Unpin ∨ r.op = store.Op.StoreLayer ∨
        r.op = store.Op.StoreImage ∨ r.op = store.Op.MakeDir ∨ r.op = store.Op.StoreRow ∨
        r.op = store.Op.RemoveDir ∨ r.op = store.Op.DeleteRow →
      holds pc store.Lock.Store ≠ Hold.No) ∧
    (r.op = store.Op.DeleteImage ∨ r.op = store.Op.RemoveLayer ∨ r.op = store.Op.RemoveOrphans →
      holds pc store.Lock.Store = Hold.Exclusive) := by
  rcases obs with ⟨image, layer, rows, pinned, free⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases image <;> cases layer <;> cases rows <;> cases pinned <;> cases free <;>
    simp [store.step, store.go, store.pull_finds, store.create_verdict, store.image_verdict,
      store.layer_verdict, store.store_mode] at h <;>
    subst h <;> simp [holds, store.held]

/-- What one step does that matters to the invariant, from the program alone. -/
structure Shape (pc : store.Pc) (obs : store.Obs) (r : store.Step) : Prop where
  pin_op : r.op = store.Op.Pin → pc = store.Pc.PullPlans ∧ r.next = store.Pc.PullPinned obs.layer ∧ Pinning r.next
  unpin_op : r.op = store.Op.Unpin → pc = store.Pc.PullRecorded ∧ ¬ Pinning r.next
  pinning_next : Pinning r.next → Pinning pc ∨ r.op = store.Op.Pin
  pinning_stays : Pinning pc → Pinning r.next ∨ r.op = store.Op.Unpin
  found_next : Found r.next → Found pc ∨ (r.op = store.Op.Pin ∧ obs.layer = true)
  layered_next : (∃ b, r.next = store.Pc.PullLayered b) → r.op = store.Op.StoreLayer
  store_image : r.op = store.Op.StoreImage → (∃ b, pc = store.Pc.PullLayered b) ∧ Recorded r.next
  recorded_next : Recorded r.next → r.op = store.Op.StoreImage ∨ Recorded pc
  naming_next : Naming r.next → (pc = store.Pc.PullLooks ∧ obs.image = true ∧ obs.layer = true) ∨ Naming pc
  bundled_next : r.next = store.Pc.CreateBundled → pc = store.Pc.CreateLooks ∧ obs.image = true ∧ r.op = store.Op.MakeDir
  rowed_next : r.next = store.Pc.CreateRowed → pc = store.Pc.CreateBundled ∧ r.op = store.Op.StoreRow
  make_dir : r.op = store.Op.MakeDir → pc = store.Pc.CreateLooks
  store_row : r.op = store.Op.StoreRow → pc = store.Pc.CreateBundled
  own_ops : r.op = store.Op.RemoveDir ∨ r.op = store.Op.DeleteRow →
    pc ≠ store.Pc.CreateBundled ∧ pc ≠ store.Pc.CreateRowed
  delete_image : r.op = store.Op.DeleteImage → obs.image = true ∧ obs.rows = false
  delete_next : r.op = store.Op.DeleteImage →
    ¬ Naming r.next ∧ ¬ Recorded r.next ∧ r.next ≠ store.Pc.CreateBundled
  remove_layer : r.op = store.Op.RemoveLayer → pc = store.Pc.GcRemoving
  removing_next : r.next = store.Pc.GcRemoving →
    pc = store.Pc.GcLooks ∧ obs.layer = true ∧ obs.image = false ∧ obs.rows = false ∧ obs.pinned = false
  removing_ends : pc = store.Pc.GcRemoving → r.next ≠ store.Pc.GcRemoving

set_option maxHeartbeats 4000000 in
theorem shape (pc : store.Pc) (obs : store.Obs) (r : store.Step)
    (h : store.step pc obs = ok r) : Shape pc obs r := by
  rcases obs with ⟨image, layer, rows, pinned, free⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases image <;> cases layer <;> cases rows <;>
    cases pinned <;> cases free <;>
    simp [store.step, store.go, store.pull_finds, store.create_verdict, store.image_verdict,
      store.layer_verdict, store.store_mode] at h <;>
    subst h <;> constructor <;> simp [Pinning, Found, Recorded, Naming]

end LockCore.Store
