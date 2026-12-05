-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what ONE step of ONE actor of volume.rs does that matters to the
-- invariants of the volume protocol: which kind of actor holds which lock, and what each step
-- needs of the world and leaves of it (`Shape`), program by program.
-- Why it is needed: the invariants of CrashInv.lean (every order of N actors on M names, with
-- deaths) are proved from these facts about one step, and so are the claims of VolumeInv.lean.
-- Read before this file: VolumeModel.lean, VolumeTable.lean.
import LockCore.VolumeTable
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Volume

/-- What the actors of each kind hold. -/
theorem holds_of_pc (pc : volume.Pc) :
    (Made pc → holds pc volume.Lock.Volumes = Hold.Shared) ∧
    (Holding pc → holds pc volume.Lock.Volumes = Hold.Shared) ∧
    (Moved pc → holds pc volume.Lock.Volumes = Hold.Exclusive) ∧
    (Gone pc → holds pc volume.Lock.Volumes = Hold.Exclusive) := by
  cases pc <;> (try (rename_i s; cases s)) <;> simp [Made, Holding, Moved, Gone, holds, volume.held]

/-- The four kinds of actor are different. -/
theorem kinds_differ (pc : volume.Pc) :
    ¬ (Made pc ∧ Moved pc) ∧ ¬ (Made pc ∧ Gone pc) ∧ ¬ (Made pc ∧ Holding pc) ∧
    ¬ (Moved pc ∧ Gone pc) ∧ ¬ (Moved pc ∧ Holding pc) ∧ ¬ (Gone pc ∧ Holding pc) := by
  cases pc <;> simp [Made, Moved, Gone, Holding]

/-- What one step does that matters to the invariant, from the program alone. -/
structure Shape (pc : volume.Pc) (row dir users : Bool) (r : volume.Step) : Prop where
  made_next : Made r.next → r.op = volume.Op.MakeDir
  make_dir : r.op = volume.Op.MakeDir → row = false ∧ dir = false ∧ Made r.next
  store_row : r.op = volume.Op.StoreRow → Made pc
  moved_next : Moved r.next → r.op = volume.Op.MoveAway
  move_away : r.op = volume.Op.MoveAway → row = true ∧ users = false ∧ Moved r.next
  delete_row : r.op = volume.Op.DeleteRow → Moved pc ∧ Gone r.next
  gone_next : Gone r.next → r.op = volume.Op.DeleteRow
  insert_user : r.op = volume.Op.InsertUser → Holding pc
  holding_next : Holding r.next → Holding pc ∨ Made pc ∨ (row = true ∧ dir = true)
  made_ends : Made pc → ¬ Made r.next ∧ r.op = volume.Op.StoreRow
  moved_ends : Moved pc → ¬ Moved r.next ∧ r.op = volume.Op.DeleteRow
  gone_ends : Gone pc → ¬ Gone r.next
  check_pc : r.op = volume.Op.Check → pc = volume.Pc.CheckHeld

theorem shape (pc : volume.Pc) (row dir users : Bool) (r : volume.Step)
    (h : volume.step pc ⟨row, dir, users⟩ = ok r) : Shape pc row dir users r := by
  cases pc <;> (try (rename_i s; cases s)) <;> cases row <;> cases dir <;> cases users <;>
    simp [volume.step, volume.go, volume.ensure, volume.verdict, volume.volumes_mode, store.store_mode] at h <;>
    subst h <;> constructor <;> simp [Made, Moved, Gone, Holding, holds, volume.held]

theorem holds_done : holds volume.Pc.Done l = Hold.No := by
  cases l <;> simp [holds, volume.held]

/-- What the check leaves of a name: its row is there exactly when its directory is, and no
`.dead-` directory; the directory and the container rows are as they were. -/
theorem check_rests (w : W) :
    w.check.row = w.dir ∧ w.check.dir = w.dir ∧ w.check.users = w.users ∧ w.check.dead = 0 := by
  rcases w with ⟨row, dir, users, dead⟩
  cases row <;> cases dir <;> simp [W.check, volume.repair]

end LockCore.Volume
