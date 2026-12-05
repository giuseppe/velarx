-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: how many bytes `digits` and `item_len` of crates/toc-core count: the
-- decimal digits of a number, and the bytes `first-last,` that a range adds to a `Range` header
-- (`DecimalDigits` and `HeaderItem` of Spec.lean).
--
-- Why it is needed: `batch_ends` keeps the header of a request within a cap, and the header is made
-- of these items; Batches.lean uses what is said here.
--
-- Read before this file: Spec.lean, Sums.lean, and `digits` and `item_len` of src/lib.rs.
--
-- Notation: `Nat.log 10 v` is the number of times 10 goes in `v` (0 for `v` below 10); the other
-- notation is as in Sums.lean.
import TocCore.Sums

open Aeneas Aeneas.Std Result velarx_toc_core

namespace TocCore

/-- No `u64` has 20 digits more than the largest: `Nat.log 10 v` is less than 20. -/
theorem log_of_u64_is_small (v : Nat) (small : v ≤ Std.U64.max) : Nat.log 10 v < 20 := by
  rcases Nat.eq_zero_or_pos v with zero | positive
  · subst zero; simp
  · rw [Nat.log_lt_iff_lt_pow (by norm_num) (by omega)]
    have : Std.U64.max < 10 ^ 20 := by
      have := u64_max_is'
      omega
    omega

/-- **The loop of `digits` counts the digits of `rest` after the `n` it has.**  It returns, and
its answer is `n` and the number of times 10 goes in `rest`. -/
theorem digits_loop_val (rest : Std.U64) (n : Std.Usize) (room : n.val + 20 ≤ Std.Usize.max) :
    digits_loop rest n ⦃ answer => answer.val = n.val + Nat.log 10 rest.val ⦄ := by
  have small := log_of_u64_is_small rest.val (by scalar_tac)
  unfold digits_loop
  apply loop.spec_decr_nat (fun q => q.1.val)
    (fun q => q.2.val + Nat.log 10 q.1.val = n.val + Nat.log 10 rest.val)
  · rintro ⟨r, m⟩ kept
    simp only at kept ⊢
    unfold digits_loop.body
    split
    · rename_i big
      have big : 10 ≤ r.val := by scalar_tac
      have positive : 0 < Nat.log 10 r.val := Nat.log_pos (by norm_num) big
      have one_less : Nat.log 10 (r.val / 10) = Nat.log 10 r.val - 1 := Nat.log_div_base 10 r.val
      step as ⟨ r1, hr1 ⟩
      step as ⟨ m1, hm1 ⟩
      refine ⟨?_, by scalar_tac⟩
      rw [hr1, hm1]
      omega
    · rename_i small_r
      have small_r : r.val < 10 := by scalar_tac
      have : Nat.log 10 r.val = 0 := Nat.log_of_lt small_r
      simp only [WP.spec_ok]
      omega
  · simp

/-- `digits` counts the digits of a number: `DecimalDigits` (Spec.lean). -/
theorem digits_val (v : Std.U64) : digits v ⦃ n => n.val = DecimalDigits v.val ⦄ := by
  unfold digits
  have := digits_loop_val v 1#usize (by scalar_tac)
  have one : (1#usize).val = 1 := by simp
  exact WP.spec_mono this (fun n h => by simp only [DecimalDigits]; omega)

/-- `item_len` counts the bytes of `first-last,` of a range: `HeaderItem` (Spec.lean). -/
theorem item_len_val (r : Span) : item_len r ⦃ n => n.val = HeaderItem r ⦄ := by
  unfold item_len
  step with digits_val r.start as ⟨ a, ha ⟩
  simp only [lift, Std.bind_ok]
  have difference := saturating_sub_val r.end 1#u64
  step with digits_val (core.num.U64.saturating_sub r.end 1#u64) as ⟨ b, hb ⟩
  have small_a := log_of_u64_is_small r.start.val (by scalar_tac)
  have small_b := log_of_u64_is_small (core.num.U64.saturating_sub r.end 1#u64).val (by scalar_tac)
  simp only [DecimalDigits] at ha hb
  step as ⟨ c, hc ⟩
  step as ⟨ d, hd ⟩
  have one : (1#u64).val = 1 := by simp
  rw [difference, one] at hb
  simp only [HeaderItem, DecimalDigits]
  omega

end TocCore
