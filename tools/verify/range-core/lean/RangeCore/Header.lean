-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `add_range` writes the `a-b` of the `Range` header
-- (`AddRangeWritesTheRange`, Spec.lean): the decimal digits of a number (`push_decimal`) are the
-- digits of that number, with no zero in front, and a range of at least a byte is written as its
-- first byte, a `-` and its last byte.
--
-- Why it is needed: the `Range` header is what the server reads to know which bytes to send.  A
-- digit wrong, or `end - 1` of an empty range wrapping to 2^64 - 1, would ask the server for other
-- bytes than the ones the plan needs.
--
-- Read before this file: Spec.lean and Scan.lean, and `push_decimal` and `add_range` in
-- crates/range-core/src/lib.rs.
--
-- Notation: as in Scan.lean.  `10 ^ j` is ten to the power `j`; `n / 10` is the whole quotient
-- and `n % 10` the remainder.  `Dec ds` (Spec.lean) is the number the digits `ds` write.
import RangeCore.Scan

open Aeneas Aeneas.Std Result velarx_range_core

namespace RangeCore

/-- The loop that finds the largest power of ten that is at most `n / 10`, times ten: it
returns a power of ten `u` with `n / 10 < u`, and `u` is one or at most `n`. -/
theorem push_loop0_spec (n unit0 : Std.U64) (k0 : Nat)
    (start : unit0.val = 10 ^ k0 ∧ (k0 = 0 ∨ unit0.val ≤ n.val)) :
    push_decimal_loop0 n unit0 ⦃ u =>
      ∃ k, u.val = 10 ^ k ∧ n.val / 10 < u.val ∧ (k = 0 ∨ u.val ≤ n.val) ⦄ := by
  unfold push_decimal_loop0
  apply loop.spec_decr_nat (fun u => n.val + 1 - u.val)
    (fun u => ∃ k, u.val = 10 ^ k ∧ (k = 0 ∨ u.val ≤ n.val))
  · rintro unit ⟨k, is_power, small⟩
    unfold push_decimal_loop0.body
    step as ⟨ tenth, is_tenth ⟩
    by_cases more : unit <= tenth
    · rw [if_pos more]
      have positive : 0 < unit.val := by rw [is_power]; positivity
      have more' : unit.val ≤ n.val / 10 := by scalar_tac
      step as ⟨ next, is_next ⟩
      refine ⟨⟨k + 1, ?_, Or.inr (by omega)⟩, by omega⟩
      rw [is_next, is_power, pow_succ]
    · rw [if_neg more]
      refine (WP.spec_ok _).mpr ⟨k, is_power, by scalar_tac, small⟩
  · exact ⟨k0, start.1, start.2⟩

/-- The loop that writes the digits one by one. -/
theorem push_loop1_spec (out0 : alloc.vec.Vec Std.U8) (N K : Nat) (positive : 0 < K)
    (out : alloc.vec.Vec Std.U8) (unit rest : Std.U64) (E : List Std.U8) (j : Nat)
    (is_out : out.val = out0.val ++ E)
    (place : (j = 0 ∧ unit.val = 0) ∨ (0 < j ∧ unit.val * 10 = 10 ^ j))
    (below : rest.val < 10 ^ j) (value : Dec E * 10 ^ j + rest.val = N)
    (digits : ∀ d ∈ E, IsDigit d = true) (count : E.length + j = K)
    (head : ∀ d, E.head? = some d → d.val = 48 + N / 10 ^ (K - 1))
    (room : out.val.length + j ≤ Std.Usize.max) :
    push_decimal_loop1 out unit rest ⦃ out' =>
      ∃ E', out'.val = out0.val ++ E' ∧ (∀ d ∈ E', IsDigit d = true) ∧ Dec E' = N ∧
        E'.length = K ∧ (∀ d, E'.head? = some d → d.val = 48 + N / 10 ^ (K - 1)) ⦄ := by
  unfold push_decimal_loop1
  apply loop.spec_decr_nat (fun q => q.2.1.val)
    (fun q => ∃ (E : List Std.U8) (j : Nat), q.1.val = out0.val ++ E ∧
      ((j = 0 ∧ q.2.1.val = 0) ∨ (0 < j ∧ q.2.1.val * 10 = 10 ^ j)) ∧ q.2.2.val < 10 ^ j ∧
      Dec E * 10 ^ j + q.2.2.val = N ∧ (∀ d ∈ E, IsDigit d = true) ∧ E.length + j = K ∧
      (∀ d, E.head? = some d → d.val = 48 + N / 10 ^ (K - 1)) ∧
      q.1.val.length + j ≤ Std.Usize.max)
  · rintro ⟨out, unit, rest⟩ ⟨E, j, is_out, place, below, value, digits, count, head, room⟩
    simp only at is_out place below value room ⊢
    unfold push_decimal_loop1.body
    by_cases live : unit > 0#u64
    · rw [if_pos live]
      have unit_pos : 0 < unit.val := by scalar_tac
      have j_pos : 0 < j := by
        rcases place with ⟨h, z⟩ | ⟨h, _⟩
        · omega
        · exact h
      have unit_ten : unit.val * 10 = 10 ^ j := by
        rcases place with ⟨_, z⟩ | ⟨_, h⟩
        · omega
        · exact h
      step as ⟨ d, is_d ⟩
      have d_lt : d.val < 10 := by
        rw [is_d]
        apply (Nat.div_lt_iff_lt_mul unit_pos).mpr
        omega
      simp only [lift, Std.bind_ok]
      have d_small : d.val < 2 ^ UScalarTy.U8.numBits := by simp; omega
      have cast_d : (UScalar.cast .U8 d).val = d.val :=
        UScalar.cast_val_mod_pow_of_inBounds_eq .U8 d d_small
      step as ⟨ digit, is_digit ⟩
      have digit_val : digit.val = 48 + d.val := by omega
      step as ⟨ out1, is_out1 ⟩
      step as ⟨ rest1, is_rest1 ⟩
      step as ⟨ unit1, is_unit1 ⟩
      have rest_split : unit.val * d.val + rest1.val = rest.val := by
        rw [is_d, is_rest1]; exact Nat.div_add_mod rest.val unit.val
      have rest1_lt : rest1.val < unit.val := by rw [is_rest1]; exact Nat.mod_lt _ unit_pos
      obtain ⟨m, rfl⟩ : ∃ m, j = m + 1 := ⟨j - 1, by omega⟩
      have unit_is : unit.val = 10 ^ m := by
        rw [pow_succ] at unit_ten
        omega
      have place' : (m = 0 ∧ unit1.val = 0) ∨ (0 < m ∧ unit1.val * 10 = 10 ^ m) := by
        rcases Nat.eq_zero_or_pos m with hm | hm
        · left
          subst hm
          simp at unit_is
          exact ⟨rfl, by omega⟩
        · right
          refine ⟨hm, ?_⟩
          obtain ⟨m', rfl⟩ : ∃ m', m = m' + 1 := ⟨m - 1, by omega⟩
          rw [pow_succ] at unit_is ⊢
          omega
      refine ⟨⟨E ++ [digit], m, ?_, place', ?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩
      · rw [is_out1, is_out]; simp
      · omega
      · have dec_push : Dec (E ++ [digit]) = 10 * Dec E + d.val := by
          simp [Dec, List.foldl_append, digit_val]
        rw [dec_push]
        have : (10 * Dec E + d.val) * 10 ^ m + rest1.val = Dec E * 10 ^ (m + 1) + rest.val := by
          rw [pow_succ, ← unit_is, ← rest_split]
          ring
        rw [this]; exact value
      · intro x hx
        rcases List.mem_append.mp hx with h | h
        · exact digits x h
        · simp at h; subst h
          simp [IsDigit]; omega
      · simp; omega
      · intro x hx
        cases E with
        | nil =>
          simp at hx; subst hx
          have K_eq : K = m + 1 := by simpa using count.symm
          have N_eq : N = rest.val := by simpa [Dec] using value.symm
          rw [digit_val, is_d, unit_is, N_eq, K_eq]
          simp
        | cons y t =>
          simp at hx; subst hx
          exact head _ (by simp)
      · rw [is_out1]; simp; omega
      · rw [is_unit1]; omega
    · rw [if_neg live]
      have unit_zero : unit.val = 0 := by scalar_tac
      have j_zero : j = 0 := by
        rcases place with ⟨h, _⟩ | ⟨h, t⟩
        · exact h
        · rw [unit_zero] at t; simp at t
      subst j_zero
      refine (WP.spec_ok _).mpr ⟨E, is_out, digits, ?_, by omega, head⟩
      have rest_zero : rest.val = 0 := by omega
      simpa [rest_zero] using value
  · exact ⟨E, j, is_out, place, below, value, digits, count, head, room⟩

/-- `push_decimal` appends the decimal digits of `n`: at most 20 of them, with no zero in front. -/
theorem push_decimal_spec (out : alloc.vec.Vec Std.U8) (n : Std.U64)
    (room : out.val.length + 20 ≤ Std.Usize.max) :
    push_decimal out n ⦃ out' =>
      ∃ ds, out'.val = out.val ++ ds ∧ WritesDecimal ds n.val ∧ ds.length ≤ 20 ⦄ := by
  unfold push_decimal
  step with push_loop0_spec n 1#u64 0 ⟨by simp, Or.inl rfl⟩ as ⟨ u, k, is_u, tenth, small ⟩
  have k_le : k ≤ 19 := by
    by_contra big
    have : 10 ^ 20 ≤ 10 ^ k := Nat.pow_le_pow_right (by norm_num) (by omega)
    have n_small : n.val < 2 ^ 64 := by scalar_tac
    rcases small with h | h
    · omega
    · rw [is_u] at h
      omega
  have below : n.val < 10 ^ (k + 1) := by
    rw [pow_succ]
    rw [is_u] at tenth
    omega
  step with push_loop1_spec out n.val (k + 1) (by omega) out u n [] (k + 1) (by simp)
    (Or.inr ⟨by omega, by rw [is_u, pow_succ]⟩) below (by simp [Dec]) (by simp) (by simp)
    (by simp) (by omega) as ⟨ out', E, is_out, digits, value, count, head ⟩
  refine ⟨E, is_out, ⟨?_, digits, value, ?_⟩, by omega⟩
  · intro h; subst h; simp at count
  · rcases small with h | h
    · left; omega
    · right
      intro d hd
      have d_val := head d hd
      have pos : 0 < n.val / 10 ^ (k + 1 - 1) := by
        simp only [Nat.add_sub_cancel]
        apply Nat.div_pos
        · rw [is_u] at h; exact h
        · positivity
      omega

/-- `add_range` writes `a-b` for a range of at least a byte, and nothing for an empty one. -/
theorem add_range_writes_the_range : AddRangeWritesTheRange := by
  intro out start stop room
  unfold add_range
  by_cases empty : start >= stop
  · rw [if_pos empty]
    refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
    · intro lt; scalar_tac
    · intro _; exact ⟨rfl, rfl⟩
  · rw [if_neg empty]
    have lt : start.val < stop.val := by scalar_tac
    have len_is : (alloc.vec.Vec.len out).val = out.val.length := by simp
    dsimp only
    by_cases comma : alloc.vec.Vec.len out > 6#usize
    · rw [if_pos comma]
      have room1 : out.val.length < Std.Usize.max := by omega
      step as ⟨ out1, is_out1 ⟩
      step with push_decimal_spec out1 start (by simp [is_out1]; omega) as ⟨ out2, first, is_out2, wf, lf ⟩
      have room3 : out2.val.length < Std.Usize.max := by simp [is_out2, is_out1]; omega
      step as ⟨ out3, is_out3 ⟩
      step as ⟨ last_n, is_last_n ⟩
      step with push_decimal_spec out3 last_n (by simp [is_out3, is_out2, is_out1]; omega)
        as ⟨ out4, last, is_out4, wl, ll ⟩
      refine ⟨fun _ => ⟨first, last, wf, ?_, ?_⟩, fun h => absurd lt h⟩
      · rw [show last_n.val = stop.val - 1 by scalar_tac] at wl; exact wl
      · have six : 6 < out.val.length := by scalar_tac
        rw [if_pos six, is_out4, is_out3, is_out2, is_out1]
    · rw [if_neg comma]
      simp only [Std.bind_ok]
      step with push_decimal_spec out start (by omega) as ⟨ out2, first, is_out2, wf, lf ⟩
      have room3 : out2.val.length < Std.Usize.max := by simp [is_out2]; omega
      step as ⟨ out3, is_out3 ⟩
      step as ⟨ last_n, is_last_n ⟩
      step with push_decimal_spec out3 last_n (by simp [is_out3, is_out2]; omega)
        as ⟨ out4, last, is_out4, wl, ll ⟩
      refine ⟨fun _ => ⟨first, last, wf, ?_, ?_⟩, fun h => absurd lt h⟩
      · rw [show last_n.val = stop.val - 1 by scalar_tac] at wl; exact wl
      · have six : ¬ 6 < out.val.length := by scalar_tac
        rw [if_neg six, is_out4, is_out3, is_out2]; simp

end RangeCore
