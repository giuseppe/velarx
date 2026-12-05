-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `volume::step` and `volume::held` say, program by program, in the
-- terms the proofs of the claims use: every step returns; what an actor holds is what its steps
-- took and let go; the order of the locks; who may change the world.
-- Why it is needed: the claims of Spec.lean about every order of N actors are proved from these
-- facts about ONE step of ONE actor.  A change of the Rust that breaks one of them is seen here
-- first.
-- Read before this file: VolumeModel.lean, crates/lock-core/src/volume.rs.
import LockCore.VolumeModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Volume

/-- The hold a mode asks for. -/
def Hold.ofMode : Mode → Hold
  | Mode.Shared => Hold.Shared
  | Mode.Exclusive => Hold.Exclusive

/-- Every step returns, for every actor and every world. -/
theorem step_returns (pc : volume.Pc) (obs : volume.Obs) : ∃ r, volume.step pc obs = ok r := by
  rcases obs with ⟨row, dir, users⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases row <;> cases dir <;> cases users <;>
    simp [volume.step, volume.go, volume.ensure, volume.verdict, volume.volumes_mode, volume.collection_mode]

/-- A lock is taken by an actor that does not hold it, and the actor holds it in the mode asked,
nothing else changes. -/
def TakesWhatItAsks (pc : volume.Pc) (r : volume.Step) : Prop :=
  ∀ l m, r.op = volume.Op.Lock l m →
    holds pc l = Hold.No ∧ holds r.next l = Hold.ofMode m ∧
      ∀ l', l' ≠ l → holds r.next l' = holds pc l'

def LetsGoWhatItUnlocks (pc : volume.Pc) (r : volume.Step) : Prop :=
  ∀ l, r.op = volume.Op.Unlock l →
    holds pc l ≠ Hold.No ∧ holds r.next l = Hold.No ∧ ∀ l', l' ≠ l → holds r.next l' = holds pc l'

def KeepsTheRest (pc : volume.Pc) (r : volume.Step) : Prop :=
  (∀ l m, r.op ≠ volume.Op.Lock l m) → (∀ l, r.op ≠ volume.Op.Unlock l) →
    ∀ l, holds r.next l = holds pc l


/-- What an actor holds is what its steps took and let go. -/
theorem held_is_taken (pc : volume.Pc) (obs : volume.Obs) (r : volume.Step)
    (h : volume.step pc obs = ok r) :
    TakesWhatItAsks pc r ∧ LetsGoWhatItUnlocks pc r ∧ KeepsTheRest pc r := by
  rcases obs with ⟨row, dir, users⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases row <;> cases dir <;> cases users <;>
    simp [volume.step, volume.go, volume.ensure, volume.verdict, volume.volumes_mode, volume.collection_mode] at h <;>
    subst h <;>
    simp [TakesWhatItAsks, LetsGoWhatItUnlocks, KeepsTheRest, holds, volume.held, Hold.ofMode] <;>
    (try intro l) <;> (try cases l) <;> simp

/-- The order of the locks: an actor that holds the volumes lock asks for nothing more; the store
is asked for by an actor that holds nothing; no lock is asked for twice. -/
theorem lock_order (pc : volume.Pc) (obs : volume.Obs) (r : volume.Step)
    (h : volume.step pc obs = ok r) (l : volume.Lock) (m : Mode) (hl : r.op = volume.Op.Lock l m) :
    holds pc l = Hold.No ∧ holds pc volume.Lock.Volumes = Hold.No := by
  rcases obs with ⟨row, dir, users⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases row <;> cases dir <;> cases users <;>
    simp [volume.step, volume.go, volume.ensure, volume.verdict, volume.volumes_mode, volume.collection_mode] at h <;>
    subst h <;> simp at hl <;> (try obtain ⟨rfl, rfl⟩ := hl) <;> simp [holds, volume.held]

/-- Who changes the world: the directory, the row and the container row only under the volumes
lock; the directory is taken away and the row deleted only under it exclusive. -/
theorem changes_need_the_lock (pc : volume.Pc) (obs : volume.Obs) (r : volume.Step)
    (h : volume.step pc obs = ok r) :
    (r.op = volume.Op.MakeDir ∨ r.op = volume.Op.StoreRow ∨ r.op = volume.Op.InsertUser →
      holds pc volume.Lock.Volumes ≠ Hold.No) ∧
    (r.op = volume.Op.MoveAway ∨ r.op = volume.Op.DeleteRow →
      holds pc volume.Lock.Volumes = Hold.Exclusive) := by
  rcases obs with ⟨row, dir, users⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases row <;> cases dir <;> cases users <;>
    simp [volume.step, volume.go, volume.ensure, volume.verdict, volume.volumes_mode, volume.collection_mode] at h <;>
    subst h <;> simp [holds, volume.held]

/-- A tree is deleted with no lock of the volumes held. -/
theorem tree_without_lock (pc : volume.Pc) (obs : volume.Obs) (r : volume.Step)
    (h : volume.step pc obs = ok r) (hop : r.op = volume.Op.DeleteTree) :
    holds pc volume.Lock.Volumes = Hold.No := by
  rcases obs with ⟨row, dir, users⟩
  cases pc <;> (try (rename_i s; cases s)) <;> cases row <;> cases dir <;> cases users <;>
    simp [volume.step, volume.go, volume.ensure, volume.verdict, volume.volumes_mode, volume.collection_mode] at h <;>
    subst h <;> simp [holds, volume.held] at hop ⊢

end LockCore.Volume
