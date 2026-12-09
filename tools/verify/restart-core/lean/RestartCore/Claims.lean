-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean: `should_restart` and `delay_ms`
-- return and answer as the rules say.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `scalar_tac` proves a fact about machine numbers by
--    arithmetic; `x.val` is the number a machine integer is.
import Steps
import RestartCore.Spec
open Aeneas Aeneas.Std Result velarx_restart_core
namespace RestartCore

theorem the_restart_rule : TheRestartRule := by
  intro policy max_retries code stop health restarts
  unfold should_restart
  cases stop <;> cases health <;> cases policy <;> simp [WP.spec_ok]
  -- what is left: on-failure, no stop, no health check
  by_cases h1 : code.val = 0
  · simp [h1, WP.spec_ok]
  · by_cases h2 : max_retries = 0#u32
    · simp [h1, h2, WP.spec_ok]
    · have : max_retries.val ≠ 0 := by scalar_tac
      simp [h1, h2, this, WP.spec_ok]

theorem a_stop_is_never_followed : AStopIsNeverFollowed := by
  intro policy max_retries code health restarts
  unfold should_restart
  simp [WP.spec_ok]

theorem on_failure_stops_at_the_limit : OnFailureStopsAtTheLimit := by
  intro max_retries code stop restarts h0 hle
  unfold should_restart
  have h2 : ¬ max_retries = 0#u32 := by
    intro h
    have : max_retries.val = 0 := by scalar_tac
    omega
  have h3 : ¬ restarts.val < max_retries.val := by omega
  cases stop <;> by_cases h1 : code.val = 0 <;> simp [h1, h2, h3, WP.spec_ok]

theorem the_delay : TheDelay := by
  intro n
  unfold delay_ms
  split
  · rename_i lt
    have hn : n.val < 6 := by scalar_tac
    step as ⟨ z, hz, _ ⟩
    have hs : U64.size = 2 ^ 64 := by simp [U64.size_def, U64.numBits]
    rw [hs, Nat.shiftLeft_eq] at hz
    have : n.val = 0 ∨ n.val = 1 ∨ n.val = 2 ∨ n.val = 3 ∨ n.val = 4 ∨ n.val = 5 := by omega
    rcases this with h | h | h | h | h | h <;> simp [h] at hz ⊢ <;> omega
  · simp [WP.spec_ok]
    scalar_tac

theorem the_delay_does_not_fall : TheDelayDoesNotFall := by
  intro a b hab
  obtain ⟨x, hx, ha⟩ := spec_ok_eq (the_delay a)
  obtain ⟨y, hy, hb⟩ := spec_ok_eq (the_delay b)
  rw [hx, WP.spec_ok, hy, WP.spec_ok]
  obtain ⟨_, ha2, ha3, ha4⟩ := ha
  obtain ⟨hb1, _, hb3, hb4⟩ := hb
  by_cases h6 : a.val < 6
  · by_cases h7 : b.val < 6
    · rw [ha3 h6, hb3 h7]
      have := Nat.pow_le_pow_right (show 0 < 2 by omega) hab
      omega
    · have := hb4 (by omega)
      omega
  · have := ha4 (by omega)
    have := hb4 (by omega)
    omega

end RestartCore
