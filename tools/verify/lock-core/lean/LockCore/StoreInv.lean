-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the store protocol, kept by every step of every actor,
-- and the claims of Spec.lean about every order of the steps of N actors, proved from it.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, StoreModel.lean, StoreTable.lean.
import LockCore.StoreTable
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Store

/-- `W.rows` is false exactly when no container row exists. -/
theorem rows_false {n : Nat} (w : W n) : w.rows = false ↔ ∀ j, w.row j ≠ true := by
  classical simp [W.rows]

/-- `W.pinned` is false exactly when no pull pins the layer. -/
theorem pinned_false {n : Nat} (w : W n) : w.pinned = false ↔ ∀ j, w.pin j ≠ true := by
  classical simp [W.pinned]

/-- `W.held` is false exactly when no build pins the image. -/
theorem held_false {n : Nat} (w : W n) : w.held = false ↔ ∀ j, w.hold j ≠ true := by
  classical simp [W.held]

/-- A `TryLock` is answered yes exactly when no other actor holds the lock it asks for. -/
theorem free_iff {n : Nat} (g : G n) (i : Fin n) :
    (g.obs i).free = true ↔ ∀ j, j ≠ i → holds (g.pc j) (tried (g.pc i)) = Hold.No := by
  classical simp [G.obs]

/-- The kinds of actor, as places in the programs, do not overlap where the claims need them not
to. -/
theorem kinds_differ (pc : store.Pc) :
    (Found pc → Pinning pc) ∧
    (Pinning pc → pc ≠ store.Pc.GcRemoving ∧ pc ≠ store.Pc.CreateBundled ∧
      pc ≠ store.Pc.CreateRowed ∧ ¬ Naming pc) ∧
    (Naming pc → pc ≠ store.Pc.GcRemoving ∧ ¬ Recorded pc ∧ pc ≠ store.Pc.CreateBundled ∧
      pc ≠ store.Pc.CreateRowed) ∧
    (Recorded pc → pc ≠ store.Pc.GcRemoving ∧ pc ≠ store.Pc.CreateBundled ∧
      pc ≠ store.Pc.CreateRowed) ∧
    (pc = store.Pc.CreateBundled → pc ≠ store.Pc.CreateRowed ∧ pc ≠ store.Pc.GcRemoving) ∧
    (pc = store.Pc.CreateRowed → pc ≠ store.Pc.GcRemoving) ∧
    ((∃ b, pc = store.Pc.PullLayered b) → Pinning pc ∧ pc ≠ store.Pc.GcRemoving) := by
  cases pc <;> (try (rename_i s; cases s)) <;> simp [Found, Pinning, Naming, Recorded]

/-- What the actors of each kind hold of the store. -/
theorem holds_of_pc (pc : store.Pc) :
    (Naming pc → holds pc store.Lock.Store = Hold.Shared) ∧
    (Recorded pc → holds pc store.Lock.Store = Hold.Shared) ∧
    (pc = store.Pc.CreateBundled → holds pc store.Lock.Store = Hold.Shared) ∧
    (pc = store.Pc.CreateRowed → holds pc store.Lock.Store = Hold.Shared) ∧
    ((∃ b, pc = store.Pc.PullLayered b) → holds pc store.Lock.Store = Hold.Shared) ∧
    (Collecting pc → holds pc store.Lock.Store = Hold.Exclusive) := by
  cases pc <;> (try (rename_i s; cases s)) <;> simp [Naming, Recorded, Collecting, holds, store.held]


/-- What holds in every state a run can be in, whatever the order of the steps. -/
structure Inv {n : Nat} (g : G n) : Prop where
  /-- Whoever holds a lock exclusive is the only one that holds it. -/
  excl : ∀ i j, i ≠ j → ∀ l, holds (g.pc i) l = Hold.Exclusive → holds (g.pc j) l = Hold.No
  /-- An image has its layer. -/
  layer_of_image : g.w.image = true → g.w.layer = true
  /-- A container row has its image. -/
  image_of_row : ∀ j, g.w.row j = true → g.w.image = true
  /-- A pin is exactly a pull between its pin and its drop of the pin. -/
  pin_is_pinning : ∀ j, g.w.pin j = true ↔ Pinning (g.pc j)
  /-- A pull that pinned a layer it found stored has the layer. -/
  found_keeps : ∀ j, Found (g.pc j) → g.w.layer = true
  /-- A pull that committed its layer has it, until it has recorded the image. -/
  layered_keeps : ∀ j b, g.pc j = store.Pc.PullLayered b → g.w.layer = true
  /-- A create between its directory and its row has the image and the directory. -/
  bundled : ∀ j, g.pc j = store.Pc.CreateBundled → g.w.image = true ∧ g.w.dir j = true
  /-- A create that wrote its row has the row and the directory, until it lets go. -/
  rowed : ∀ j, g.pc j = store.Pc.CreateRowed → g.w.row j = true ∧ g.w.dir j = true
  /-- A pull that adds the names of an image it found stored has the image and its layer. -/
  naming : ∀ j, Naming (g.pc j) → g.w.image = true ∧ g.w.layer = true
  /-- A pull that recorded its image has it until it lets go of the store. -/
  recorded : ∀ j, Recorded (g.pc j) → g.w.image = true
  /-- A collection about to remove the layer finds it free: no image, no container row, no pin. -/
  removing : ∀ j, g.pc j = store.Pc.GcRemoving →
    g.w.layer = true ∧ g.w.image = false ∧ (∀ k, g.w.row k ≠ true) ∧ (∀ k, g.w.pin k ≠ true)
  /-- The pin of a build is exactly a build between its pin and the end of its hold. -/
  hold_is_building : ∀ j, g.w.hold j = true ↔ Building (g.pc j)

theorem inv_init {n : Nat} (g : G n) (h : Init g) : Inv g := by
  obtain ⟨hs, hli, hri, hp, hh⟩ := h
  have hr : ∀ i, holds (g.pc i) store.Lock.Lease = Hold.No ∧ holds (g.pc i) store.Lock.Store = Hold.No ∧
      ¬ Pinning (g.pc i) ∧ ¬ Found (g.pc i) ∧ g.pc i ≠ store.Pc.CreateBundled ∧
      g.pc i ≠ store.Pc.CreateRowed ∧ ¬ Naming (g.pc i) ∧ ¬ Recorded (g.pc i) ∧
      g.pc i ≠ store.Pc.GcRemoving ∧ (∀ b, g.pc i ≠ store.Pc.PullLayered b) ∧
      ¬ Building (g.pc i) := by
    intro i
    have := hs i
    revert this
    cases g.pc i <;> (try (rename_i s; cases s)) <;>
      simp [AtStart, holds, store.held, Pinning, Found, Naming, Recorded, Building]
  refine ⟨?_, hli, hri, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i j _ l h; have := hr i; cases l <;> simp_all
  · intro j; simp [hp j, (hr j).2.2.1]
  · intro j h; exact absurd h (hr j).2.2.2.1
  · intro j b h; exact absurd h ((hr j).2.2.2.2.2.2.2.2.2.1 b)
  · intro j h; exact absurd h (hr j).2.2.2.2.1
  · intro j h; exact absurd h (hr j).2.2.2.2.2.1
  · intro j h; exact absurd h (hr j).2.2.2.2.2.2.1
  · intro j h; exact absurd h (hr j).2.2.2.2.2.2.2.1
  · intro j h; exact absurd h (hr j).2.2.2.2.2.2.2.2.1
  · intro j; simp [hh j, (hr j).2.2.2.2.2.2.2.2.2.2]


set_option maxHeartbeats 8000000 in
theorem inv_move {n : Nat} {g g' : G n} (hI : Inv g) (hm : Move g g') : Inv g' := by
  obtain ⟨i, r, hne, hs, hgr⟩ := hm
  have ⟨hT, hY, hU, hK⟩ := held_is_taken _ _ _ hs
  have hC := changes_need_the_lock _ _ _ hs
  obtain ⟨sPinOp, sUnpin, sPinningNext, sPinningStays, sFoundNext, sLayeredNext, sStoreImage,
    sRecordedNext, sNamingNext, sBundledNext, sRowedNext, sMakeDir, sStoreRow, sOwn, sDeleteImage,
    sDeleteNext, sRemoveLayer, sRemovingNext, sRemovingEnds, sPinImage, sUnpinImage,
    sBuildingNext, sBuildingStays⟩ := shape _ _ _ hs
  obtain ⟨hex, hli, hri, hpp, hfk, hlk, hbd, hrw, hnm, hrc, hrm, hhb⟩ := hI
  have hpc : ∀ j, (g.after i r).pc j = if j = i then r.next else g.pc j := fun _ => rfl
  have hw : (g.after i r).w = g.w.apply i r.op := rfl
  have hof := fun j => holds_of_pc (g.pc j)
  have hkd := fun j => kinds_differ (g.pc j)
  have hkn := kinds_differ r.next
  have hfree := free_iff g i
  have hobs : (g.obs i).image = g.w.image ∧ (g.obs i).layer = g.w.layer ∧ (g.obs i).rows = g.w.rows ∧
      (g.obs i).pinned = g.w.pinned := ⟨rfl, rfl, rfl, rfl⟩
  have hrows := rows_false g.w
  have hpinned := pinned_false g.w
  have hex' : holds (g.pc i) store.Lock.Store ≠ Hold.No → ∀ j, j ≠ i → g.pc j ≠ store.Pc.GcRemoving := by
    intro hh j hj hg
    have := hex j i hj store.Lock.Store (by simp [hg, holds, store.held])
    exact hh this
  simp only [TakesWhatItAsks, TriesWhatItAsks, LetsGoWhatItUnlocks, KeepsTheRest] at hT hY hU hK
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro a b hab l ha
    simp only [hpc] at ha ⊢
    rcases hop : r.op with _ | ⟨l', m⟩ | ⟨l', m⟩ | l' | _ | _ | _ | _ | _ | _ | _ | _ | _ | _ | _ | _ | _ | _
    · have hk := hK (by simp [hop]) (by simp [hop]) (by simp [hop]); grind
    · obtain ⟨h0, h1, h2⟩ := hT l' m hop
      have hg := hgr l' m hop
      cases m <;> cases l' <;> cases l <;> simp only [Hold.ofMode, Grants] at * <;> grind
    · obtain ⟨hl, h0, h1, h2, h3⟩ := hY l' m hop
      cases l' <;> cases l <;> simp only [tried] at * <;> grind
    · obtain ⟨h0, h1, h2⟩ := hU l' hop
      cases l' <;> cases l <;> grind
    all_goals (have hk := hK (by simp [hop]) (by simp [hop]) (by simp [hop]); grind)
  · intro h
    rw [hw] at h ⊢
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j h
    rw [hw] at h ⊢
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j
    simp only [hpc, hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j b hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j
    simp only [hpc, hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind

theorem reach_inv {n : Nat} {g : G n} (h : Reach g) : Inv g := by
  induction h with
  | init g h => exact inv_init g h
  | step _ hm ih => exact inv_move ih hm

theorem holds_done (l : store.Lock) : holds store.Pc.Done l = Hold.No := by
  cases l <;> simp [holds, store.held]

/-- No deadlock: some actor can take a step, or all are done.  An actor that holds the store asks
for no lock; so if none holds it, whoever asks for the store is given it, and whoever asks for
the lease finds nobody holding it (the lease is asked for by actors that do not hold it, and an
actor that holds it and has not asked for the store would be able to go on). -/
theorem no_deadlock {n : Nat} (g : G n) : (∀ i, g.pc i = store.Pc.Done) ∨ ∃ g', Move g g' := by
  by_cases hall : ∀ i, g.pc i = store.Pc.Done
  · exact Or.inl hall
  right
  push Not at hall
  have hr' : ∀ i, ∃ r, store.step (g.pc i) (g.obs i) = ok r := fun i => step_returns _ _
  choose R hR using hr'
  suffices h : ∃ i, g.pc i ≠ store.Pc.Done ∧
      ∀ l m, (R i).op = store.Op.Lock l m → ∀ j, j ≠ i → Grants m (holds (g.pc j) l) by
    obtain ⟨i, hi, hg⟩ := h
    exact ⟨_, Move.step g i (R i) hi (hR i) hg⟩
  by_cases hS : ∃ i, g.pc i ≠ store.Pc.Done ∧ holds (g.pc i) store.Lock.Store ≠ Hold.No
  · obtain ⟨i, hi, hh⟩ := hS
    refine ⟨i, hi, fun l m hop => ?_⟩
    have ho := lock_order _ _ _ (hR i) l m hop
    cases l
    · exact absurd (ho.2 rfl) hh
    · exact absurd ho.1 hh
  push Not at hS
  have hSno : ∀ j, holds (g.pc j) store.Lock.Store = Hold.No := by
    intro j
    by_cases hj : g.pc j = store.Pc.Done
    · rw [hj]; exact holds_done _
    · exact hS j hj
  by_cases hSt : ∃ i, g.pc i ≠ store.Pc.Done ∧ ∃ m, (R i).op = store.Op.Lock store.Lock.Store m
  · obtain ⟨i, hi, m, hm⟩ := hSt
    refine ⟨i, hi, fun l m' hop j _ => ?_⟩
    rw [hm] at hop
    obtain ⟨rfl, rfl⟩ := store.Op.Lock.inj hop
    rw [hSno j]; trivial
  push Not at hSt
  by_cases hN : ∃ i, g.pc i ≠ store.Pc.Done ∧ ∀ l m, (R i).op ≠ store.Op.Lock l m
  · obtain ⟨i, hi, hn⟩ := hN
    exact ⟨i, hi, fun l m h => absurd h (hn l m)⟩
  push Not at hN
  obtain ⟨i0, hi0⟩ := hall
  refine ⟨i0, hi0, fun l m hop j _ => ?_⟩
  have hl : l = store.Lock.Lease := by
    cases l
    · rfl
    · exact absurd hop (hSt i0 hi0 m)
  subst hl
  by_cases hj : g.pc j = store.Pc.Done
  · rw [hj, holds_done]; trivial
  · obtain ⟨l', m', hl'⟩ := hN j hj
    have hl'' : l' = store.Lock.Lease := by
      cases l'
      · rfl
      · exact absurd hl' (hSt j hj m')
    subst hl''
    rw [(lock_order _ _ _ (hR j) _ _ hl').1]; trivial

end LockCore.Store
