-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `encode` of crates/digest-core says: it writes the two lower-case hex
-- digits of every byte of the digest at the start of the output, and nothing else, and answers how
-- many it wrote.  Then the two round trips: decode after encode and encode after decode.
-- Why it is needed: Spec.lean states EncodeWritesTheDigits and the two identities.
-- Read before this file: Spec.lean, Pieces.lean and ReadDigits.lean.
-- Notation: as in Pieces.lean.
import DigestCore.ReadDigits
open Aeneas Aeneas.Std Result velarx_digest_core
namespace DigestCore

/-- What the loop of `encode` has written after it has done the bytes from `first` up to, not
including, `j`: those bytes are written as digits, and every other place is what `out` had. -/
def EncodedFrom (raw out out' : List Nat) (first j : Nat) : Prop :=
  ∀ d, out'[d]? =
    if 2 * first ≤ d ∧ d < 2 * j
    then some (HexDigitOf (if d % 2 = 0 then raw.getD (d / 2) 0 / 16 else raw.getD (d / 2) 0 % 16))
    else out[d]?

/-- Shifting a byte right by 4 is dividing it by 16, and anding it with 15 is taking the rest. -/
theorem shift_and_are_div_mod (b : Nat) : b >>> 4 = b / 16 ∧ b &&& 15 = b % 16 := by
  refine ⟨by simp [Nat.shiftRight_eq_div_pow], ?_⟩
  have := Nat.and_two_pow_sub_one_eq_mod b 4
  simpa using this

/-- The numbers of a list with one byte set are the numbers with that number set. -/
theorem bytes_set (l : List Std.U8) (k : Nat) (v : Std.U8) :
    Bytes (l.set k v) = (Bytes l).set k v.val := by
  unfold Bytes; rw [List.map_set]

/-- The loop of `encode`, started at the byte `i`, writes the digits of the bytes `i` to `n`. -/
theorem encode_loop_says (raw : Array Std.U8 64#usize) (out : Array Std.U8 128#usize)
    (n i : Std.Usize) (small : n.val ≤ 64) (inside : i.val ≤ n.val) :
    encode_loop raw out n i ⦃ out' =>
      EncodedFrom (Bytes raw.val) (Bytes out.val) (Bytes out'.val) i.val n.val ⦄ := by
  unfold encode_loop
  apply loop.spec_decr_nat (fun (q : Std.Array Std.U8 128#usize × Std.Usize) => n.val - q.2.val)
    (fun (q : Std.Array Std.U8 128#usize × Std.Usize) => q.2.val ≤ n.val ∧ i.val ≤ q.2.val ∧
      EncodedFrom (Bytes raw.val) (Bytes out.val) (Bytes q.1.val) i.val q.2.val)
    (fun (r : Std.Array Std.U8 128#usize) =>
      EncodedFrom (Bytes raw.val) (Bytes out.val) (Bytes r.val) i.val n.val)
  · rintro ⟨out1, j⟩ ⟨j_inside, from_i, written⟩
    simp only at j_inside from_i written ⊢
    unfold encode_loop.body
    split
    · rename_i below
      have below : j.val < n.val := by scalar_tac
      step as ⟨ byte, hbyte ⟩
      have byte_small : byte.val < 256 := by scalar_tac
      step as ⟨ high, hhigh, _ ⟩
      have hhigh' : high.val = byte.val / 16 := by rw [hhigh]; exact (shift_and_are_div_mod _).1
      step as ⟨ high_digit, hhigh_digit ⟩
      step as ⟨ at_high, hat_high ⟩
      step as ⟨ out2, hout2 ⟩
      step as ⟨ low, hlow ⟩
      have hlow' : low.val = byte.val % 16 := by
        rw [hlow, UScalar.val_and]; exact (shift_and_are_div_mod _).2
      have high_small : high.val < 16 := by omega
      have low_small : low.val < 16 := by omega
      step as ⟨ low_digit, hlow_digit ⟩
      step as ⟨ at_low, hat_low ⟩
      step as ⟨ out3, hout3 ⟩
      step as ⟨ next, hnext ⟩
      have j64 : j.val < 64 := by scalar_tac
      have byte_is : (Bytes raw.val).getD j.val 0 = byte.val := by
        have : j.val < raw.val.length := by have := raw.property; scalar_tac
        simp [Bytes, hbyte, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem this]
      refine ⟨by scalar_tac, by scalar_tac, fun d => ?_, by scalar_tac⟩
      have w := written d
      have room_high : at_high.val < (Bytes out1.val).length := by
        have := out1.property; simp [Bytes]; scalar_tac
      have room_low : at_low.val < (Bytes out1.val).length := by
        have := out1.property; simp [Bytes]; scalar_tac
      rw [hout3, hout2, Std.Array.set_val_eq, Std.Array.set_val_eq, bytes_set, bytes_set,
        List.getElem?_set, List.getElem?_set]
      have high_value : high_digit.val = HexDigitOf (byte.val / 16) := by rw [hhigh_digit, hhigh']
      have low_value : low_digit.val = HexDigitOf (byte.val % 16) := by rw [hlow_digit, hlow']
      by_cases at_low_case : at_low.val = d
      · have d_odd : d % 2 = 1 := by omega
        have d_half : d / 2 = j.val := by omega
        have in_range : 2 * i.val ≤ d ∧ d < 2 * next.val := by omega
        have room : d < (((Bytes out1.val).set at_high.val high_digit.val).length) := by
          simp only [List.length_set]; omega
        simp only [at_low_case, in_range, d_odd, d_half, byte_is, low_value, and_self, ite_true,
          room]
        simp
      · by_cases at_high_case : at_high.val = d
        · have d_even : d % 2 = 0 := by omega
          have d_half : d / 2 = j.val := by omega
          have in_range : 2 * i.val ≤ d ∧ d < 2 * next.val := by omega
          simp only [at_low_case, at_high_case, in_range, d_even, d_half, byte_is, high_value,
            and_self, ite_true, ite_false]
          rw [← at_high_case]; simp [room_high]
        · have same_range : (2 * i.val ≤ d ∧ d < 2 * next.val) ↔ (2 * i.val ≤ d ∧ d < 2 * j.val) := by
            omega
          simp only [at_low_case, at_high_case, same_range, ite_false]
          simp only [Bytes, List.getElem?_map] at w ⊢
          exact w
    · rename_i past
      simp only [WP.spec_ok]
      have : j.val = n.val := by scalar_tac
      rw [← this]
      exact written
  · refine ⟨inside, le_refl _, fun d => ?_⟩
    have empty : ¬ (2 * i.val ≤ d ∧ d < 2 * i.val) := by omega
    simp only [empty, ite_false]

/-- `encode` writes the digits of the bytes of an `a` digest and answers how many. -/
theorem encode_says : EncodeWritesTheDigits := by
  intro a raw out
  have bytes_small : AlgBytes a ≤ 64 := by cases a <;> simp [AlgBytes]
  unfold encode
  step as ⟨ n, hn ⟩
  step with encode_loop_says raw out n 0#usize (by scalar_tac) (by simp) as ⟨ out1, written ⟩
  step as ⟨ twice, htwice ⟩
  refine ⟨by scalar_tac, fun d => ?_⟩
  have := written d
  rw [this]
  simp only [Nat.mul_zero, Nat.zero_le, true_and, hn]

end DigestCore
