-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the claims of Spec.lean about every order of N actors on ONE volume name
-- (VolumeModel.lean), proved from the same claims about N actors on M names with deaths
-- (CrashModel.lean, CrashInv.lean): a run of the first is a run of the second in which nobody
-- dies and every actor works on the name 0.
-- Why it is needed: Theorems.lean ties each claim to its proof in Claims.lean, which uses
-- `reach_inv` and `no_deadlock` here.  The invariant is proved once, for the larger model.
-- Read before this file: Spec.lean, VolumeModel.lean, CrashInv.lean.
import LockCore.CrashInv
open Aeneas Aeneas.Std Result velarx_lock_core
namespace LockCore.Volume

/-- What holds of every state a run of one name can reach (the invariant of CrashInv.lean for one
name and no death). -/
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

/-- The run of the model with deaths and names that is the run `g`: one name (0) and nobody
dead. -/
def Sim {n : Nat} (g : G n) (f : Crash.F n) : Prop :=
  f.ws 0 = g.w ∧ f.pc = g.pc ∧ (∀ i, f.nm i = 0) ∧ (∀ i, f.died i = false)

/-- A move of one name is a move of the larger model on the same state. -/
theorem sim_move {n : Nat} {g g' : G n} {f : Crash.F n} (hs : Sim g f) (hm : Move g g') :
    ∃ f', Crash.Move f f' ∧ Sim g' f' := by
  obtain ⟨hw, hp, hn, hd⟩ := hs
  obtain ⟨i, r, hne, hst, hgr⟩ := hm
  have hobs : f.obs i = g.w.obs := by simp [Crash.F.obs, hn, hw]
  have hh : ∀ j l, f.holds j l = holds (g.pc j) l := by intro j l; simp [Crash.F.holds, hd, hp]
  have hE : f.Enabled i r := by
    refine ⟨hd i, ?_, ?_, ?_⟩
    · simpa [hp] using hne
    · rw [hobs, hp]; exact hst
    · intro l m hop j hji; rw [hh]; exact hgr l m hop j hji
  refine ⟨f.after i r, Crash.Move.step f i r hE, ?_, ?_, fun j => hn j, fun j => hd j⟩
  · show f.apply i r.op 0 = g.w.apply r.op
    cases hop : r.op <;> simp [Crash.F.apply, W.apply, hn, hw]
  · funext j; simp [Crash.F.after, hp, G.after]

/-- Every state a run of one name can reach is the state of a run of the larger model. -/
theorem sim_reach {n : Nat} {g : G n} (h : Reach g) : ∃ f, Crash.Reach f ∧ Sim g f := by
  induction h with
  | init g hg =>
    obtain ⟨hs, hc⟩ := hg
    exact ⟨⟨fun _ => g.w, g.pc, fun _ => 0, fun _ => false⟩,
      Crash.Reach.init _ ⟨hs, fun _ => rfl, fun _ => hc⟩, rfl, rfl, fun _ => rfl, fun _ => rfl⟩
  | step _ hm ih =>
    obtain ⟨f, hf, hs⟩ := ih
    obtain ⟨f', hm', hs'⟩ := sim_move hs hm
    exact ⟨f', Crash.Reach.step hf hm', hs'⟩

/-- Every state a run of one name can reach has the invariant. -/
theorem reach_inv {n : Nat} {g : G n} (h : Reach g) : Inv g := by
  obtain ⟨f, hf, hw, hp, hn, hd⟩ := sim_reach h
  obtain ⟨hex, hmade, hone, hmoved, hgone, hdir, hrow, hmounted, hhold⟩ := Crash.reach_inv hf
  have hh : ∀ j l, f.holds j l = holds (g.pc j) l := by intro j l; simp [Crash.F.holds, hd, hp]
  have hws : ∀ i, f.ws (f.nm i) = g.w := fun i => by rw [hn]; exact hw
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i j hij l hl; rw [← hh] at hl ⊢; exact hex i j hij l hl
  · intro i hi; rw [← hws i]; exact hmade i (hd i) (by rw [hp]; exact hi)
  · intro i j hi hj; exact hone i j (hd i) (hd j) (by rw [hp]; exact hi) (by rw [hp]; exact hj) (by rw [hn, hn])
  · intro i hi; rw [← hws i]; exact hmoved i (hd i) (by rw [hp]; exact hi)
  · intro i hi; rw [← hws i]; exact hgone i (hd i) (by rw [hp]; exact hi)
  · intro hd' hr
    obtain ⟨i, hi, _⟩ := hdir 0 (by rw [hw]; exact hd') (by rw [hw]; exact hr)
    exact ⟨i, by rw [← hp]; exact hi⟩
  · intro hr hd'
    obtain ⟨i, hi, _⟩ := hrow 0 (by rw [hw]; exact hr) (by rw [hw]; exact hd')
    exact ⟨i, by rw [← hp]; exact hi⟩
  · intro hu; rw [← hw]; exact hmounted 0 (by rw [hw]; exact hu)
  · intro i hi; rw [← hws i]; exact hhold i (hd i) (by rw [hp]; exact hi)

/-- No deadlock: in every state, either every actor is done or some actor can take a step. -/
theorem no_deadlock {n : Nat} (g : G n) : (∀ i, g.pc i = volume.Pc.Done) ∨ ∃ g', Move g g' := by
  let f : Crash.F n := ⟨fun _ => g.w, g.pc, fun _ => 0, fun _ => false⟩
  rcases Crash.no_deadlock f with h | ⟨i, r, hd, hne, hst, hgr⟩
  · left; intro i; simpa [f] using h i
  · right
    exact ⟨g.after i r, Move.step g i r hne hst
      (fun l m hop j hji => by simpa [f, Crash.F.holds] using hgr l m hop j hji)⟩

end LockCore.Volume
