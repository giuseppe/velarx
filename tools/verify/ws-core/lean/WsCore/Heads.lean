-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `length`, the part of `head` that reads the length of the payload,
-- answers: `Need` when the bytes that say it are not all there, `TooLarge` when it is more than
-- 16 MiB, and the length with the place after it otherwise.
--
-- Why it is needed: `head` is built from it; the table of Spec.lean is proved from this one.
--
-- Read before this file: WsCore/Spec.lean and WsCore/Numbers.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `s.drop i` and `s.take i` are the list `s` without its first `i` elements and its
-- first `i` elements.  `step` goes through one line of the Rust function; `scalar_tac` and `omega`
-- prove facts about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at
-- every round, and a MEASURE, a number that falls at every round (the places left), which is why the
-- loop ends.
import WsCore.Bits
open Aeneas Aeneas.Std Result velarx_ws_core
namespace WsCore

set_option maxRecDepth 8192 in
theorem length_answers (buf : Slice Std.U8) (b0 b1 : Std.U8) (rest : List Std.U8)
    (is_buf : buf.val = b0 :: b1 :: rest) :
    length buf ⦃ r =>
        (rest.length < LengthBytes b1 → r = Length.Need) ∧
        (LengthBytes b1 ≤ rest.length → MaxPayload < Declared b1 rest → r = Length.TooLarge) ∧
        (LengthBytes b1 ≤ rest.length → Declared b1 rest ≤ MaxPayload →
          ∃ len at_, r = Length.Is len at_ ∧ len.val = Declared b1 rest ∧
            at_.val = 2 + LengthBytes b1) ⦄ := by
  unfold length
  step as ⟨ x, is_x ⟩
  step as ⟨ n, is_n ⟩
  have is_b1 : x = b1 := by rw [is_x]; simp [is_buf]
  have n_val : n.val = b1.val % 128 := by rw [is_n, ← is_b1, and_127]
  have buf_len : buf.length = rest.length + 2 := by
    have : buf.val.length = rest.length + 2 := by simp [is_buf]
    simpa [Slice.length] using this
  have max_val : MAX_FRAME.val = MaxPayload := by simp [MAX_FRAME, MaxPayload]
  split
  · rename_i is_126
    have n126 : b1.val % 128 = 126 := by rw [← n_val]; rfl
    have lb : LengthBytes b1 = 2 := by simp [LengthBytes, n126]
    by_cases short : buf.len < 4#usize
    · simp only [short, ite_true]
      refine (WP.spec_ok _).mpr ?_
      have : buf.len.val < 4 := by scalar_tac
      simp only [Slice.len_val] at this
      have : rest.length < 2 := by omega
      refine ⟨fun _ => rfl, ?_, ?_⟩ <;> intro h <;> omega
    · simp only [short, ite_false]
      have : 4 ≤ buf.len.val := by scalar_tac
      simp only [Slice.len_val] at this
      have : 2 ≤ rest.length := by omega
      step as ⟨ i2, is_i2, small ⟩
      simp only [lift, Std.bind_ok]
      have declared : Declared b1 rest = i2.val := by
        rw [is_i2]
        simp [Declared, lb, is_buf]
      refine (WP.spec_ok _).mpr ?_
      have small' : i2.val < 65536 := by simpa using small
      have max_big : MaxPayload = 16777216 := rfl
      refine ⟨fun h => by omega, fun _ h => by omega, fun _ _ => ?_⟩
      refine ⟨_, _, rfl, ?_, ?_⟩
      · rw [declared]; exact usize_holds i2 (by omega)
      · rw [lb]; rfl
  · rename_i is_127
    have n127 : b1.val % 128 = 127 := by rw [← n_val]; rfl
    have lb : LengthBytes b1 = 8 := by simp [LengthBytes, n127]
    by_cases short : buf.len < 10#usize
    · simp only [short, ite_true]
      refine (WP.spec_ok _).mpr ?_
      have : buf.len.val < 10 := (UScalar.lt_equiv _ _).mp short
      simp only [Slice.len_val] at this
      have : rest.length < 8 := by omega
      refine ⟨fun _ => rfl, ?_, ?_⟩ <;> intro h <;> omega
    · simp only [short, ite_false]
      have : 10 ≤ buf.len.val := by
        have h : ¬ buf.len.val < 10 := (UScalar.lt_equiv _ _).not.mp short
        omega
      simp only [Slice.len_val] at this
      have : 8 ≤ rest.length := by omega
      step as ⟨ n1, is_n1, small ⟩
      simp only [lift, Std.bind_ok]
      have declared : Declared b1 rest = n1.val := by
        rw [is_n1]
        simp [Declared, lb, is_buf]
      have max_cast : (UScalar.cast .U64 MAX_FRAME).val = MaxPayload := by
        rw [UScalar.cast_val_mod_pow_of_inBounds_eq]
        · exact max_val
        · rw [max_val]; simp [MaxPayload]
      generalize UScalar.cast .U64 MAX_FRAME = c at max_cast ⊢
      by_cases big : n1 > c
      · simp only [big, ite_true]
        refine (WP.spec_ok _).mpr ?_
        have : c.val < n1.val := (UScalar.lt_equiv _ _).mp big
        refine ⟨fun h => by omega, fun _ _ => rfl, fun _ h => by omega⟩
      · simp only [big, ite_false]
        have : ¬ c.val < n1.val := (UScalar.lt_equiv _ _).not.mp big
        have le : n1.val ≤ MaxPayload := by omega
        have max_big : MaxPayload = 16777216 := rfl
        refine (WP.spec_ok _).mpr ?_
        refine ⟨fun h => by omega, fun _ h => by omega, fun _ _ => ?_⟩
        refine ⟨_, _, rfl, ?_, ?_⟩
        · rw [declared]; exact usize_holds n1 (by omega)
        · rw [lb]; rfl
  · rename_i not_126 not_127
    have lb : LengthBytes b1 = 0 := by
      have h1 : ¬ b1.val % 128 = 126 := fun h => not_126 (by apply UScalar.eq_of_val_eq; rw [n_val, h]; rfl)
      have h2 : ¬ b1.val % 128 = 127 := fun h => not_127 (by apply UScalar.eq_of_val_eq; rw [n_val, h]; rfl)
      simp [LengthBytes, h1, h2]
    simp only [lift, Std.bind_ok]
    refine (WP.spec_ok _).mpr ?_
    have declared : Declared b1 rest = b1.val % 128 := by simp [Declared, lb]
    have small_declared : Declared b1 rest < 128 := by rw [declared]; omega
    have max_big : MaxPayload = 16777216 := rfl
    refine ⟨fun h => by omega, fun h => by omega, fun _ _ => ?_⟩
    refine ⟨_, _, rfl, ?_, ?_⟩
    · rw [declared, ← n_val]; exact core.convert.num.FromUsizeU8.from_val_eq n
    · rw [lb]; rfl
