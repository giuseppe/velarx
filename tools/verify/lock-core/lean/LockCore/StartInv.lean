-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the invariant of the start-lock protocol, kept by every step of every
-- actor, and the facts of Spec.lean about every order of the steps of N actors, proved from it.
-- Why it is needed: Theorems.lean ties each claim to its proof here.
-- Read before this file: Spec.lean, StartModel.lean, crates/lock-core/src/start.rs.
import LockCore.StartModel
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Start

/-- Every step returns. -/
theorem step_returns (pc : start.Pc) (obs : start.Obs) : ∃ r, start.step pc obs = ok r := by
  rcases obs with ⟨row, fails⟩
  cases pc <;> cases row <;> cases fails <;>
    simp [start.step, start.go, start.adopt_verdict]

/-- What a step is, from the program alone. -/
structure Shape (pc : start.Pc) (row : start.Row) (r : start.Step) : Prop where
  lock : r.op = start.Op.Lock → heldB pc = false ∧ heldB r.next = true
  unlock : r.op = start.Op.Unlock → heldB pc = true ∧ heldB r.next = false
  same : r.op ≠ start.Op.Lock → r.op ≠ start.Op.Unlock → heldB r.next = heldB pc
  writes : (r.op = start.Op.MakeMonitor ∨ r.op = start.Op.Start ∨ r.op = start.Op.Remove ∨
      r.op = start.Op.EndMonitor) → heldB pc = true
  make : r.op = start.Op.MakeMonitor → row = start.Row.Created ∧ Mid r.next
  start_ : r.op = start.Op.Start → Mid pc
  remove : r.op = start.Op.Remove → Mid pc
  end_ : r.op = start.Op.EndMonitor → Ending pc
  mid_next : Mid r.next → r.op = start.Op.MakeMonitor ∨ (Mid pc ∧ r.op = start.Op.Nop)
  ending_next : Ending r.next → row = start.Row.Created ∧ r.op = start.Op.Nop ∧ ¬ Ending pc
  held_mid : Mid pc → heldB pc = true
  held_ending : Ending pc → heldB pc = true

theorem shape (pc : start.Pc) (row : start.Row) (fails : Bool) (r : start.Step)
    (h : start.step pc ⟨row, fails⟩ = ok r) : Shape pc row r := by
  cases pc <;> cases row <;> cases fails <;>
    simp [start.step, start.go, start.adopt_verdict] at h <;> subst h <;>
    constructor <;> simp [Mid, Ending, heldB, start.held]

structure Inv {n : Nat} (g : G n) : Prop where
  excl : ∀ i j, i ≠ j → heldB (g.pc i) = true → heldB (g.pc j) = false
  mid : ∀ i, Mid (g.pc i) → g.w.monitor = true ∧ g.w.row = start.Row.Created
  ending : ∀ i, Ending (g.pc i) → g.w.row = start.Row.Created

theorem inv_init {n : Nat} (g : G n) (h : Init g) : Inv g := by
  obtain ⟨hs, _⟩ := h
  have hr : ∀ i, heldB (g.pc i) = false ∧ ¬ Mid (g.pc i) ∧ ¬ Ending (g.pc i) := by
    intro i
    have := hs i
    revert this
    cases g.pc i <;> simp [AtStart, heldB, start.held, Mid, Ending]
  refine ⟨?_, ?_, ?_⟩
  · intro i j _ h; simp [(hr i).1] at h
  · intro i h; exact absurd h (hr i).2.1
  · intro i h; exact absurd h (hr i).2.2

theorem inv_move {n : Nat} {g g' : G n} (hI : Inv g) (hm : Move g g') : Inv g' := by
  obtain ⟨i, fails, r, hne, hs, hgr⟩ := hm
  obtain ⟨sLock, sUnlock, sSame, sWrites, sMake, sStart, sRemove, sEnd, sMidNext, sEndingNext,
    sHeldMid, sHeldEnding⟩ := shape _ _ _ _ hs
  obtain ⟨hex, hmid, hending⟩ := hI
  have hpc : ∀ j, (g.after i r).pc j = if j = i then r.next else g.pc j := fun _ => rfl
  have hw : (g.after i r).w = g.w.apply r.op := rfl
  have hMid : ∀ j, Mid (g.pc j) → heldB (g.pc j) = true := by
    intro j; cases g.pc j <;> simp [Mid, heldB, start.held]
  have hEnd : ∀ j, Ending (g.pc j) → heldB (g.pc j) = true := by
    intro j; cases g.pc j <;> simp [Ending, heldB, start.held]
  refine ⟨?_, ?_, ?_⟩
  · intro a b hab ha
    simp only [hpc] at ha ⊢
    by_cases hlock : r.op = start.Op.Lock
    · have := hgr hlock
      grind
    · by_cases hun : r.op = start.Op.Unlock
      · grind
      · have := sSame hlock hun
        grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind
  · intro j hj
    rw [hpc] at hj
    rw [hw]
    cases hop : r.op <;> simp only [W.apply, hop] at * <;> grind

theorem reach_inv {n : Nat} {g : G n} (h : Reach g) : Inv g := by
  induction h with
  | init g h => exact inv_init g h
  | step _ hm ih => exact inv_move ih hm

end LockCore.Start
