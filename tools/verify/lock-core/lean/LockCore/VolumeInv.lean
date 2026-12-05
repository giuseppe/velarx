-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the volume protocol, kept by every step of every
-- actor, and the claims of Spec.lean about every order of the steps of N actors, proved from it.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, VolumeModel.lean, VolumeTable.lean.
import LockCore.VolumeTable
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Volume

structure Inv {n : Nat} (g : G n) : Prop where
  excl : ∀ i j, i ≠ j → ∀ l, holds (g.pc i) l = Hold.Exclusive → holds (g.pc j) l = Hold.No
  made : ∀ i, Made (g.pc i) → g.w.dir = true ∧ g.w.row = false
  made_one : ∀ i j, Made (g.pc i) → Made (g.pc j) → i = j
  moved : ∀ i, Moved (g.pc i) → g.w.dir = false ∧ g.w.row = true ∧ g.w.users = false
  gone : ∀ i, Gone (g.pc i) → g.w.dir = false ∧ g.w.row = false ∧ g.w.users = false
  dir_only : g.w.dir = true → g.w.row = false → ∃ i, Made (g.pc i)
  row_only : g.w.row = true → g.w.dir = false → ∃ i, Moved (g.pc i)
  mounted : g.w.users = true → g.w.dir = true ∧ g.w.row = true
  holding : ∀ i, Holding (g.pc i) → g.w.dir = true ∧ g.w.row = true

theorem inv_init {n : Nat} (g : G n) (h : Init g) : Inv g := by
  obtain ⟨hs, hrd, hur⟩ := h
  have hr : ∀ i, holds (g.pc i) volume.Lock.Storage = Hold.No ∧
      holds (g.pc i) volume.Lock.Volumes = Hold.No ∧ ¬ Made (g.pc i) ∧ ¬ Moved (g.pc i) ∧
      ¬ Gone (g.pc i) ∧ ¬ Holding (g.pc i) := by
    intro i
    have := hs i
    revert this
    cases g.pc i <;> simp [AtStart, holds, volume.held, Made, Moved, Gone, Holding]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i j _ l h; cases l <;> simp_all
  · intro i h; exact absurd h (hr i).2.2.1
  · intro i j h; exact absurd h (hr i).2.2.1
  · intro i h; exact absurd h (hr i).2.2.2.1
  · intro i h; exact absurd h (hr i).2.2.2.2.1
  · intro hd hrow; simp_all
  · intro hrow hd; simp_all
  · intro hu; simp_all
  · intro i h; exact absurd h (hr i).2.2.2.2.2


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
  holding_next : Holding r.next → Holding pc ∨ Made pc ∨ (holds pc volume.Lock.Volumes ≠ Hold.No ∧ row = true)
  made_ends : Made pc → ¬ Made r.next ∧ r.op = volume.Op.StoreRow
  moved_ends : Moved pc → ¬ Moved r.next ∧ r.op = volume.Op.DeleteRow
  gone_ends : Gone pc → ¬ Gone r.next

theorem shape (pc : volume.Pc) (row dir users : Bool) (r : volume.Step)
    (h : volume.step pc ⟨row, dir, users⟩ = ok r) : Shape pc row dir users r := by
  cases pc <;> (try (rename_i s; cases s)) <;> cases row <;> cases dir <;> cases users <;>
    simp [volume.step, volume.go, volume.ensure, volume.verdict, volume.volumes_mode, volume.collection_mode] at h <;>
    subst h <;> constructor <;> simp [Made, Moved, Gone, Holding, holds, volume.held]

theorem inv_move {n : Nat} {g g' : G n} (hI : Inv g) (hm : Move g g') : Inv g' := by
  obtain ⟨i, r, hne, hs, hgr⟩ := hm
  have ⟨hT, hU, hK⟩ := held_is_taken _ _ _ hs
  have hC := changes_need_the_lock _ _ _ hs
  obtain ⟨sMadeNext, sMakeDir, sStoreRow, sMovedNext, sMoveAway, sDeleteRow, sGoneNext, sInsert, sHoldingNext, sMadeEnds, sMovedEnds, sGoneEnds⟩ := shape _ _ _ _ _ hs
  obtain ⟨hex, hmade, hone, hmoved, hgone, hdir, hrow, hmounted, hhold⟩ := hI
  have hpc : ∀ j, (g.after i r).pc j = if j = i then r.next else g.pc j := fun _ => rfl
  have hw : (g.after i r).w = g.w.apply r.op := rfl
  have hof := fun j => holds_of_pc (g.pc j)
  have hdif := kinds_differ
  simp only [TakesWhatItAsks, LetsGoWhatItUnlocks, KeepsTheRest] at hT hU hK
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro a b hab l ha
    simp only [hpc] at ha ⊢
    rcases hop : r.op with _ | ⟨l', m⟩ | l' | _ | _ | _ | _ | _ | _
    · have hk := hK (by simp [hop]) (by simp [hop]); grind
    · obtain ⟨h0, h1, h2⟩ := hT l' m hop
      have hg := hgr l' m hop
      cases m <;> cases l' <;> cases l <;> simp only [Hold.ofMode, Grants] at * <;> grind
    · obtain ⟨h0, h1, h2⟩ := hU l' hop
      cases l' <;> cases l <;> grind
    all_goals (have hk := hK (by simp [hop]) (by simp [hop]); grind)
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro a b ha hb
    simp only [hpc] at ha hb
    grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro hd hrw
    rw [hw] at hd hrw
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro hrw hd
    rw [hw] at hd hrw
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro hu
    rw [hw] at hu ⊢
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind


theorem reach_inv {n : Nat} {g : G n} (h : Reach g) : Inv g := by
  induction h with
  | init g h => exact inv_init g h
  | step _ hm ih => exact inv_move ih hm

theorem holds_done : holds volume.Pc.Done l = Hold.No := by
  cases l <;> simp [holds, volume.held]

/-- No deadlock: some actor can take a step, or all are done. -/
theorem no_deadlock {n : Nat} (g : G n) : (∀ i, g.pc i = volume.Pc.Done) ∨ ∃ g', Move g g' := by
  by_cases hall : ∀ i, g.pc i = volume.Pc.Done
  · exact Or.inl hall
  right
  push Not at hall
  have hr' : ∀ i, ∃ r, volume.step (g.pc i) g.w.obs = ok r := fun i => step_returns _ _
  choose R hR using hr'
  suffices h : ∃ i, g.pc i ≠ volume.Pc.Done ∧
      ∀ l m, (R i).op = volume.Op.Lock l m → ∀ j, j ≠ i → Grants m (holds (g.pc j) l) by
    obtain ⟨i, hi, hg⟩ := h
    exact ⟨_, Move.step g i (R i) hi (hR i) hg⟩
  by_cases hV : ∃ i, g.pc i ≠ volume.Pc.Done ∧ holds (g.pc i) volume.Lock.Volumes ≠ Hold.No
  · obtain ⟨i, hi, hh⟩ := hV
    refine ⟨i, hi, fun l m hop => ?_⟩
    exact absurd (lock_order _ _ _ (hR i) l m hop).2 hh
  push Not at hV
  have hVno : ∀ j, holds (g.pc j) volume.Lock.Volumes = Hold.No := by
    intro j
    by_cases hj : g.pc j = volume.Pc.Done
    · rw [hj]; exact holds_done
    · exact hV j hj
  by_cases hN : ∃ i, g.pc i ≠ volume.Pc.Done ∧ ∀ l m, (R i).op ≠ volume.Op.Lock l m
  · obtain ⟨i, hi, hn⟩ := hN
    exact ⟨i, hi, fun l m h => absurd h (hn l m)⟩
  push Not at hN
  by_cases hVol : ∃ i, g.pc i ≠ volume.Pc.Done ∧ ∃ m, (R i).op = volume.Op.Lock volume.Lock.Volumes m
  · obtain ⟨i, hi, m, hm⟩ := hVol
    refine ⟨i, hi, fun l m' hop j _ => ?_⟩
    rw [hm] at hop
    obtain ⟨rfl, rfl⟩ := volume.Op.Lock.inj hop
    rw [hVno j]; trivial
  push Not at hVol
  obtain ⟨i0, hi0⟩ := hall
  refine ⟨i0, hi0, fun l m hop j _ => ?_⟩
  have hl : l = volume.Lock.Storage := by
    cases l
    · rfl
    · exact absurd hop (hVol i0 hi0 m)
  subst hl
  by_cases hj : g.pc j = volume.Pc.Done
  · rw [hj, holds_done]; trivial
  · obtain ⟨l', m', hl'⟩ := hN j hj
    have hl'' : l' = volume.Lock.Storage := by
      cases l'
      · rfl
      · exact absurd hl' (hVol j hj m')
    subst hl''
    rw [(lock_order _ _ _ (hR j) _ _ hl').1]; trivial

end LockCore.Volume
