-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs that `parse_header` reads the header of a frame as its layout
-- says (`ParseHeaderIsTheGrammar`, Spec.lean), that `would_exceed` is exact
-- (`WouldExceedIsExact`) and that `answer_of` names the three refusals (`AnswerOfIsExact`).
--
-- Why it is needed: the header comes from a peer that is not trusted; the proof is that no list
-- of bytes makes the reading panic, and that what it gives back is what the bytes say, within the
-- limits.
--
-- Read before this file: Spec.lean, and `parse_header`, `word`, `would_exceed` and `answer_of`
-- in crates/http-core/src/lib.rs.
--
-- Notation: as in Spec.lean.  `step as ⟨ x, hx ⟩` goes through one line of the Rust function and
-- names its answer `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about
-- numbers.
import HttpCore.Scan

open Aeneas Aeneas.Std Result velarx_http_core

namespace HttpCore

/-- The byte at the place `i` of a list that has one is the number it is. -/
theorem byte_of_get (l : List Std.U8) (i : Nat) (inside : i < l.length) :
    Byte l i = (l[i]'inside).val := by
  simp [Byte, List.getElem?_eq_getElem inside]

/-- The number a byte of a list is, when it is named by a place (`j`) that is the place `i`. -/
theorem byte_of_eq (l : List Std.U8) (i j : Nat) (x : Std.U8) (inside : j < l.length)
    (same_place : i = j) (is_x : x = l[j]'inside) : Byte l i = x.val := by
  subst same_place; rw [byte_of_get l i inside, is_x]

/-- `word` reads the four bytes at `at` of a slice that holds them: the answer is the number
`Word` says, and is below 2^32. -/
@[step]
theorem word_spec (b : Slice Std.U8) (at_ : Std.Usize) (inside : at_.val + 4 ≤ b.length) :
    word b at_ ⦃ r => r.val = Word b.val at_.val ∧ r.val < 4294967296 ⦄ := by
  unfold word
  simp only [lift]
  step*
  simp only [core.convert.num.FromU64U8.from_val_eq] at *
  have b0 := byte_of_eq b.val at_.val at_.val i (by scalar_tac) rfl i_post
  have b1 := byte_of_eq b.val (at_.val + 1) i2.val i3 (by scalar_tac) (by omega) i3_post
  have b2 := byte_of_eq b.val (at_.val + 2) i7.val i8 (by scalar_tac) (by omega) i8_post
  have b3 := byte_of_eq b.val (at_.val + 3) i12.val i13 (by scalar_tac) (by omega) i13_post
  have l0 := i.hBounds
  have l1 := i3.hBounds
  have l2 := i8.hBounds
  have l3 := i13.hBounds
  simp only [Word, b0, b1, b2, b3]
  scalar_tac

/-- A number below 2^32 is not changed by the cast to a `usize` (which has at least 32 bits). -/
theorem cast_small (x : Std.U64) (small : x.val < 4294967296) :
    (UScalar.cast UScalarTy.Usize x).val = x.val := by
  rw [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  have : 32 ≤ UScalarTy.Usize.numBits := by
    simp only [UScalarTy.numBits]
    rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> decide
  calc x.val < 2 ^ 32 := by omega
    _ ≤ 2 ^ UScalarTy.Usize.numBits := Nat.pow_le_pow_right (by decide) this

/-- The largest JSON of a frame is the number 4 MiB, 4194304. -/
@[step]
theorem max_json_spec : MAX_JSON ⦃ r => r.val = 4194304 ⦄ := by
  unfold MAX_JSON
  step*

/-- A header of 24 bytes has its first byte, and its bytes 1, 2 and 3, where `IsKind` and
`ReservedZero` look. -/
theorem kind_iff (b : Slice Std.U8) (k : Std.U8) (inside : 4 ≤ b.length)
    (is_k : k = b.val[0]'(by have : b.length = b.val.length := rfl; omega)) :
    IsKind b.val ↔ 1 ≤ k.val ∧ k.val ≤ 6 := by
  have hl : b.length = b.val.length := rfl
  have := byte_of_eq b.val 0 0 k (by omega) rfl is_k
  simp [IsKind, this]

/-- **`ParseHeaderIsTheGrammar`**: `parse_header` is the layout of Spec.lean, test by test. -/
theorem parse_header_is_the_grammar : ParseHeaderIsTheGrammar := by
  intro b max_payload
  unfold parse_header
  have len_b : (Slice.len b).val = b.length := by simp [Slice.len, Slice.length]
  by_cases short : Slice.len b != FRAME_HEADER
  · simp only [short, ite_true]
    refine (WP.spec_ok _).mpr ?_
    simp only [FRAME_HEADER, bne_iff_ne, ne_eq, UScalar.eq_equiv] at short
    show b.length ≠ 24
    scalar_tac
  · simp only [short, ite_false, Bool.false_eq_true]
    have len24 : b.length = 24 := by
      simp only [FRAME_HEADER, bne_iff_ne, ne_eq, not_not, UScalar.eq_equiv] at short
      scalar_tac
    -- the kind
    step as ⟨ k, is_k ⟩
    have kind := kind_iff b k (by omega) is_k
    have kind_lo : KIND_REQUEST.val = 1 := by simp [KIND_REQUEST]
    have kind_hi : KIND_AUTH_REPLY.val = 6 := by simp [KIND_AUTH_REPLY]
    by_cases low : k < KIND_REQUEST
    · simp only [low, ite_true]
      refine (WP.spec_ok _).mpr ⟨len24, ?_⟩
      rw [kind]; scalar_tac
    · simp only [low, ite_false]
      by_cases high : k > KIND_AUTH_REPLY
      · simp only [high, ite_true]
        refine (WP.spec_ok _).mpr ⟨len24, ?_⟩
        rw [kind]; scalar_tac
      · simp only [high, ite_false]
        have is_kind : IsKind b.val := by rw [kind]; scalar_tac
        -- the three zero bytes, one after the other
        have hl : b.length = b.val.length := rfl
        step as ⟨ x, is_x ⟩
        have bx := byte_of_eq b.val 1 (1#usize).val x (by scalar_tac) (by simp) is_x
        by_cases zx : (x != 0#u8) = true
        · simp only [zx, ite_true]
          refine (WP.spec_ok _).mpr ⟨len24, is_kind, ?_⟩
          simp only [ReservedZero, bx]
          simp [UScalar.eq_equiv] at zx
          scalar_tac
        · simp only [zx, Bool.false_eq_true, ite_false]
          step as ⟨ y, is_y ⟩
          have by_ := byte_of_eq b.val 2 (2#usize).val y (by scalar_tac) (by simp) is_y
          by_cases zy : (y != 0#u8) = true
          · simp only [zy, ite_true]
            refine (WP.spec_ok _).mpr ⟨len24, is_kind, ?_⟩
            simp only [ReservedZero, by_]
            simp [UScalar.eq_equiv] at zy
            scalar_tac
          · simp only [zy, Bool.false_eq_true, ite_false]
            step as ⟨ z, is_z ⟩
            have bz := byte_of_eq b.val 3 (3#usize).val z (by scalar_tac) (by simp) is_z
            by_cases zz : (z != 0#u8) = true
            · simp only [zz, ite_true]
              refine (WP.spec_ok _).mpr ⟨len24, is_kind, ?_⟩
              simp only [ReservedZero, bz]
              simp [UScalar.eq_equiv] at zz
              scalar_tac
            · simp only [zz, Bool.false_eq_true, ite_false]
              have zeros : ReservedZero b.val := by
                simp only [ReservedZero, bx, by_, bz]
                simp [UScalar.eq_equiv] at zx zy zz
                scalar_tac
              simp only [lift]
              step as ⟨ w4, hw4, hw4b ⟩
              step as ⟨ w8, hw8, hw8b ⟩
              step as ⟨ top, is_top ⟩
              have c4 := cast_small w4 hw4b
              have c8 := cast_small w8 hw8b
              by_cases big_json : UScalar.cast UScalarTy.Usize w4 > top
              · simp only [big_json, ite_true]
                refine (WP.spec_ok _).mpr ⟨len24, is_kind, zeros, Or.inl ?_⟩
                scalar_tac
              · simp only [big_json, ite_false]
                by_cases big_payload : UScalar.cast UScalarTy.Usize w8 > max_payload
                · simp only [big_payload, ite_true]
                  refine (WP.spec_ok _).mpr ⟨len24, is_kind, zeros, Or.inr ?_⟩
                  scalar_tac
                · simp only [big_payload, ite_false]
                  step as ⟨ w16, hw16, hw16b ⟩
                  step as ⟨ w20, hw20, hw20b ⟩
                  step as ⟨ shifted, is_shifted ⟩
                  step as ⟨ offset, is_offset ⟩
                  step as ⟨ w12, hw12, hw12b ⟩
                  have c12 := cast_small w12 hw12b
                  refine ⟨len24, is_kind, zeros, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
                  · scalar_tac
                  · scalar_tac
                  · have := byte_of_eq b.val 0 0 k (by omega) rfl is_k
                    simp [this]
                  · scalar_tac
                  · scalar_tac
                  · scalar_tac
                  · simp only [Word64]
                    scalar_tac

/-- **`WouldExceedIsExact`**. -/
theorem would_exceed_is_exact : WouldExceedIsExact := by
  intro have_ chunk limit
  unfold would_exceed
  by_cases big : chunk > limit
  · simp only [big, ite_true]
    refine (WP.spec_ok _).mpr ?_
    simp only [decide_true, true_iff]
    scalar_tac
  · simp only [big, ite_false]
    step as ⟨ room, is_room ⟩
    simp only [decide_eq_true_eq]
    scalar_tac

/-- **`AnswerOfIsExact`**. -/
theorem answer_of_is_exact : AnswerOfIsExact := by
  intro code
  unfold answer_of
  by_cases a : code = 401#u16
  · simp only [a, ite_true]
    refine (WP.spec_ok _).mpr ?_
    simp [UScalar.eq_equiv] at a
    simp [a]
  · by_cases b : code = 403#u16
    · simp only [a, b, ite_true, ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp [UScalar.eq_equiv] at a b
      simp [b]
    · by_cases c : code = 404#u16
      · simp only [a, b, c, ite_true, ite_false]
        refine (WP.spec_ok _).mpr ?_
        simp [UScalar.eq_equiv] at a b c
        simp [c]
      · simp only [a, b, c, ite_false]
        refine (WP.spec_ok _).mpr ?_
        simp [UScalar.eq_equiv] at a b c
        simp [a, b, c]

end HttpCore
