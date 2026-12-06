-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `lower`, `starts_with_lower` and `same_lower` answer: the byte with its
-- capital made small, whether a text read without regard to case begins with a literal, and
-- whether it is the literal.
-- Why it is needed: `docker_class` reads a Docker media type through these, so its table (Spec.lean,
-- `DockerOf`) is a statement about the list `Lower` of the bytes.
-- Read before this file: Spec.lean, SameBytes.lean (the loops here are proved as the loop there).
-- Notation: as in SameBytes.lean; `l.map f` applies `f` to each element of the list `l`.
import ManifestCore.SameBytes

open Aeneas Aeneas.Std Result velarx_manifest_core

namespace ManifestCore

/-- A byte with its ASCII capital letter made small, as the number it is. -/
def LowerByte (b : Std.U8) : Nat := if 65 ≤ b.val ∧ b.val ≤ 90 then b.val + 32 else b.val

/-- The text of Spec.lean (`Lower`) of some bytes is the bytes mapped by `LowerByte`. -/
theorem lower_of_bytes (bytes : List Std.U8) : Lower (Bytes bytes) = bytes.map LowerByte := by
  simp [Lower, Bytes, LowerByte, List.map_map, Function.comp_def]

/-- **`lower`** returns, and its answer is the byte with its capital made small (no overflow: only
the letters 65 to 90 are changed, and they stay below 256). -/
@[step]
theorem lower_is (b : Std.U8) : lower b ⦃ r => r.val = LowerByte b ⦄ := by
  unfold lower LowerByte
  split
  · split
    · step as ⟨r, hr⟩
      have : 65 ≤ b.val ∧ b.val ≤ 90 := by scalar_tac
      simp [this, hr]
    · have : ¬ (65 ≤ b.val ∧ b.val ≤ 90) := by scalar_tac
      simp [this]
  · have : ¬ (65 ≤ b.val ∧ b.val ≤ 90) := by scalar_tac
    simp [this]

/-- The first list, with every byte made small, agrees with the second at the place `i` and at every
place after it exactly when it agrees from `i` on: one more place. -/
theorem agree_lower_from_the_next (text lit : Slice Std.U8) (i : Nat) (inside : i < lit.length) :
    (∀ k, i ≤ k → k < lit.length →
        (text.val.map LowerByte)[k]? = (lit.val.map (fun b => b.val))[k]?) ↔
      (text.val.map LowerByte)[i]? = (lit.val.map (fun b => b.val))[i]? ∧
      ∀ k, i + 1 ≤ k → k < lit.length →
        (text.val.map LowerByte)[k]? = (lit.val.map (fun b => b.val))[k]? := by
  constructor
  · intro agree
    exact ⟨agree i (le_refl i) inside, fun k later in_lit => agree k (by omega) in_lit⟩
  · rintro ⟨here, rest⟩ k from_i in_lit
    rcases Nat.eq_or_lt_of_le from_i with same_place | after
    · rw [← same_place]; exact here
    · exact rest k after in_lit

/-- **The loop of `starts_with_lower`** from the place `i`, with the flag `flag`: it answers true
exactly when the flag is true and, at every place from `i` on that is inside `lit`, the text made
small has the byte of `lit`.  The flag may be true only when the text is as long as `lit` (the loop
reads the text at the places of `lit`). -/
theorem starts_loop_answers (text lit : Slice Std.U8) (flag : Bool) (i : Std.Usize)
    (room : flag = true → lit.length ≤ text.length) :
    starts_with_lower_loop text lit flag i ⦃ r =>
      r = true ↔ flag = true ∧ ∀ k, i.val ≤ k → k < lit.length →
        (text.val.map LowerByte)[k]? = (lit.val.map (fun b => b.val))[k]? ⦄ := by
  unfold starts_with_lower_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => lit.length - q.2.val)
    (fun (q : Bool × Std.Usize) =>
      (q.1 = true → lit.length ≤ text.length) ∧
      ((q.1 = true ∧ ∀ k, q.2.val ≤ k → k < lit.length →
          (text.val.map LowerByte)[k]? = (lit.val.map (fun b => b.val))[k]?) ↔
        (flag = true ∧ ∀ k, i.val ≤ k → k < lit.length →
          (text.val.map LowerByte)[k]? = (lit.val.map (fun b => b.val))[k]?)))
  · rintro ⟨flag', i'⟩ ⟨room', answer'⟩
    simp only at room' answer' ⊢
    unfold starts_with_lower_loop.body
    by_cases below : i'.val < lit.length
    · -- the place is inside `lit`
      have below' : i' < Slice.len lit := by scalar_tac
      simp only [below', ite_true]
      by_cases still : flag' = true
      · -- the flag is still true: both bytes are read and compared
        simp only [still, ite_true]
        have inside : i'.val < text.length := by have := room' still; omega
        step as ⟨ x, is_x ⟩
        step as ⟨ small, is_small ⟩
        step as ⟨ y, is_y ⟩
        step as ⟨ i2, is_i2 ⟩
        have at_text : (text.val.map LowerByte)[i'.val]? = some (LowerByte x) := by
          rw [List.getElem?_map, is_x]; simp [List.getElem?_eq_getElem inside]
        have at_lit : (lit.val.map (fun b => b.val))[i'.val]? = some y.val := by
          rw [List.getElem?_map, is_y]; simp [List.getElem?_eq_getElem below]
        have next := agree_lower_from_the_next text lit i'.val below
        have same_byte : (small = y) ↔ LowerByte x = y.val := by
          rw [← is_small]
          exact ⟨congrArg Std.UScalar.val, Std.UScalar.eq_of_val_eq⟩
        refine ⟨fun _ => room' still, ?_, by scalar_tac⟩
        rw [← answer', is_i2, next, at_text, at_lit]
        simp [still, same_byte]
      · -- the flag is false: the loop ends with it
        simp only [still]
        refine (WP.spec_ok _).mpr ?_
        rw [← answer']
        simp [still]
    · -- no place is left: the loop ends with the flag
      have below' : ¬ i' < Slice.len lit := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      rw [← answer']
      have nothing_left : ∀ k, i'.val ≤ k → k < lit.length →
          (text.val.map LowerByte)[k]? = (lit.val.map (fun b => b.val))[k]? := by
        intro k from_i' in_lit; omega
      exact ⟨fun still => ⟨still, nothing_left⟩, fun ⟨still, _⟩ => still⟩
  · exact ⟨room, Iff.rfl⟩

/-- A list is the beginning of another exactly when it is not longer and they agree at each of its
places. -/
theorem prefix_when_agreeing (small big : List Nat) :
    small <+: big ↔ small.length ≤ big.length ∧ ∀ k, k < small.length → big[k]? = small[k]? := by
  rw [List.prefix_iff_getElem?]
  constructor
  · intro h
    refine ⟨?_, fun k inside => ?_⟩
    · exact (List.IsPrefix.length_le (List.prefix_iff_getElem?.mpr h))
    · rw [h k inside]; simp [List.getElem?_eq_getElem inside]
  · rintro ⟨_, h⟩ k inside
    rw [h k inside]; simp [List.getElem?_eq_getElem inside]

/-- **`starts_with_lower`** returns, and answers true exactly when the bytes of `lit` are the
beginning of the text read without regard to case (`Lower`). -/
@[step]
theorem starts_with_lower_is (text lit : Slice Std.U8) :
    starts_with_lower text lit ⦃ r => r = true ↔ Bytes lit.val <+: Lower (Bytes text.val) ⦄ := by
  unfold starts_with_lower
  refine WP.spec_mono (starts_loop_answers text lit _ 0#usize ?_) ?_
  · intro long_enough
    have : (Slice.len lit).val ≤ (Slice.len text).val := by simpa using long_enough
    simp only [Slice.len_val] at this
    simpa [Slice.length] using this
  · intro r answer
    rw [answer, prefix_when_agreeing, lower_of_bytes]
    simp [Bytes, List.getElem?_map, Slice.length]

/-- **`same_lower`** returns, and answers true exactly when the text read without regard to case is
the bytes of `lit`. -/
@[step]
theorem same_lower_is (text lit : Slice Std.U8) :
    same_lower text lit ⦃ r => r = true ↔ Lower (Bytes text.val) = Bytes lit.val ⦄ := by
  unfold same_lower
  by_cases same_length : Slice.len text = Slice.len lit
  · simp only [same_length, ite_true]
    refine WP.spec_mono (starts_with_lower_is text lit) ?_
    intro r answer
    rw [answer]
    have length_eq : text.val.length = lit.val.length := by
      have := congrArg Std.UScalar.val same_length
      simpa [Slice.len_val] using this
    constructor
    · intro prefix_of
      exact (prefix_of.eq_of_length (by simp [Lower, Bytes, length_eq])).symm
    · intro equal
      rw [← equal]
  · simp only [same_length, ite_false]
    refine (WP.spec_ok _).mpr ?_
    have different : text.val.length ≠ lit.val.length := by
      intro length_eq
      exact same_length (Std.UScalar.eq_of_val_eq (by simpa [Slice.len_val] using length_eq))
    simp only [Bool.false_eq_true, false_iff]
    intro equal
    have := congrArg List.length equal
    simp [Lower, Bytes] at this
    exact different this

/-- **A constant against a text**: for a constant `constant` whose bytes are the letters of `word`,
the bytes of `media_type` are those of `constant` exactly when they are those letters. -/
theorem bytes_of_a_constant (media_type constant : Slice Std.U8) (word : String)
    (spelled : Bytes constant.val = Text word) :
    media_type.val = constant.val ↔ Bytes media_type.val = Text word := by
  rw [← spelled]
  constructor
  · intro equal; rw [equal]
  · intro equal
    exact List.map_injective_iff.mpr (fun x y h => Std.UScalar.eq_of_val_eq h) equal

/-- **`same` against a constant, as a value**: for a constant `constant` whose bytes are the letters
of `word`, `same media_type constant` returns some `b`, true exactly when the bytes of `media_type`
are those letters. -/
theorem same_returns (media_type constant : Slice Std.U8) (word : String)
    (spelled : Bytes constant.val = Text word) :
    ∃ b, same media_type constant = ok b ∧ (b = true ↔ Bytes media_type.val = Text word) := by
  have answer := same_is_equal media_type constant
  cases returned : same media_type constant with
  | ret b =>
    rw [returned] at answer
    exact ⟨b, rfl, by rw [← bytes_of_a_constant media_type constant word spelled]; simpa using answer⟩
  | vis e k => rw [returned] at answer; simp at answer
  | div => rw [returned] at answer; simp at answer

end ManifestCore
