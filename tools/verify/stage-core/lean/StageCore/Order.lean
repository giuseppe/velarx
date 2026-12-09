-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the claims about which stages the build makes (`needed`), from what
-- Needed.lean proves of its loops.
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof.
-- Read before this file: Spec.lean, Needed.lean.
-- Notation: as in Spec.lean.
import StageCore.Needed
open Aeneas Aeneas.Std Result ControlFlow velarx_stage_core
namespace StageCore

theorem stages_up_to_the_target_proved : TheStagesUpToTheTarget := by
  intro deps target wf htarget
  apply WP.spec_mono (needed_says deps target false wf htarget)
  intro r ⟨len, marked⟩
  refine ⟨len, fun i hi => ?_⟩
  rw [marked i hi]
  unfold Marked
  constructor
  · rintro (⟨_, le⟩ | is_target | ⟨s, _, s_le, _, uses⟩)
    · exact le
    · omega
    · have := uses1_lt wf uses
      omega
  · intro le
    exact Or.inl ⟨rfl, le⟩

theorem stages_the_target_uses_proved : TheStagesTheTargetUses := by
  intro deps target wf htarget
  apply WP.spec_mono (needed_says deps target true wf htarget)
  intro r ⟨len, marked⟩
  refine ⟨len, fun i hi => ?_⟩
  rw [marked i hi]
  unfold Marked
  constructor
  · rintro (⟨h, _⟩ | is_target | ⟨s, _, _, needs, uses⟩)
    · simp at h
    · rw [is_target]
      exact Needs.target
    · exact Needs.uses needs uses
  · intro needs
    rcases needs_cases needs with is_target | ⟨s, hs, hu⟩
    · exact Or.inr (Or.inl is_target)
    · exact Or.inr (Or.inr ⟨s, Nat.zero_le _, needs_le wf hs, hs, hu⟩)

theorem needed_are_closed_proved : TheNeededAreClosed := by
  intro deps target skip wf htarget
  apply WP.spec_mono (needed_says deps target skip wf htarget)
  intro r ⟨len, marked⟩ i j hi hij
  have i_inside : i < deps.length := by
    have := (List.getElem?_eq_some_iff.mp hi).1
    have h : r.val.length = deps.length := len
    omega
  have lt := uses1_lt wf hij
  have j_inside : j < deps.length := by omega
  rw [marked j j_inside]
  have mi := (marked i i_inside).mp hi
  unfold Marked at mi ⊢
  rcases mi with ⟨sk, le⟩ | is_target | ⟨s, _, s_le, needs, uses⟩
  · exact Or.inl ⟨sk, by omega⟩
  · exact Or.inr (Or.inr ⟨i, Nat.zero_le _, by omega, by rw [is_target]; exact Needs.target, hij⟩)
  · have needs_i := Needs.uses needs uses
    exact Or.inr (Or.inr ⟨i, Nat.zero_le _, needs_le wf needs_i, needs_i, hij⟩)

end StageCore
