-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `WorkedExamples` of SignedCore/Spec.lean: the bytes of one
-- statement of each kind, worked out from the layout (Layout.lean), not by running the code.
-- Read before this file: Spec.lean, Layout.lean.
import SignedCore.Spec
import SignedCore.ClaimsOfStatements
open Aeneas Aeneas.Std Result velarx_signed_core
namespace SignedCore

theorem bytes_of_length (bytes : List Std.U8) (few : bytes.length ≤ 255) (n : Nat)
    (hn : bytes.length = n) :
    UScalar.cast .U64 (BytesOf bytes few).len = ⟨BitVec.ofNat 64 n⟩ := by
  apply UScalar.eq_of_val_eq
  rw [cast_len_val]
  simp [BytesOf, hn, Slice.len]
  simp only [UScalar.val]
  exact (Nat.mod_eq_of_lt (by omega)).symm

/-- The size condition of the examples: a few bytes fit in a `usize`. -/
theorem few_fit (bytes : List Std.U8) (few : bytes.length ≤ 255) :
    (BytesOf bytes few).val.length + 64 ≤ Std.Usize.max := by
  simp only [BytesOf, Slice.from_val]
  scalar_tac

theorem worked_examples : WorkedExamples := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · refine Std.WP.spec_mono (broadcast_layout _ _ _ _ (by
      have := few_fit [97#u8, 98#u8] (by decide)
      have := few_fit [120#u8] (by decide)
      simp only [BytesOf, Slice.from_val] at *; scalar_tac)) ?_
    intro r hr
    rw [hr, bytes_of_length [97#u8, 98#u8] (by decide) 2 rfl,
      bytes_of_length [120#u8] (by decide) 1 rfl, broadcast_label_is]
    simp [Be8, core.num.U64.to_be_bytes, BitVec.toBEBytes, BitVec.toLEBytes, BytesOf]
    decide
  · refine Std.WP.spec_mono (stream_open_layout _ _ (few_fit [115#u8] (by decide))) ?_
    intro r hr
    rw [hr, open_label_is]
    simp [BytesOf]
  · refine Std.WP.spec_mono (stream_answer_layout _ _ _ (few_fit [115#u8] (by decide))) ?_
    intro r hr
    rw [hr, answer_label_is]
    simp [BytesOf]
  · refine Std.WP.spec_mono (enrolment_layout _ (few_fit [5#u8] (by decide))) ?_
    intro r hr
    rw [hr, enrolment_label_is]
    simp [BytesOf]

end SignedCore
