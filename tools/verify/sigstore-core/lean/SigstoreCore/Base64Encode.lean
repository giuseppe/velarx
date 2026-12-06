-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `encode` of crates/sigstore-core/src/base64.rs writes.  Its loop
-- (`encode_loop`) turns each three bytes into four symbols; `encode_loop_spec` says what it has
-- written when it ends (the base64 text of all the bytes but the last one or two), and
-- `encode_is_b64` that `encode` then writes the last one or two with the padding, so that the
-- whole is `B64` of the data.
--
-- Why it is needed: this is the claim of Spec.lean about the encoder (the base64 text of a
-- signature bundle that the shell writes back), and with the decoder's claims it makes `decode` the
-- inverse of `encode`.
--
-- Read before this file: Spec.lean, Base64Symbols.lean, and `encode` in base64.rs.
--
-- Notation: `loop.spec_decr_nat` proves that a loop returns because a number goes down at each turn
-- and a fact (the invariant) is kept by each turn; `split` makes one case of each `if`; `step as
-- ⟨ x, hx ⟩` runs one Rust line and names its result `x` and what is known of it `hx`; `step with
-- f as ...` runs a line that calls a function whose answer a theorem `f` says;
-- `Std.Usize.max` is the largest `usize` (it is 2^32 - 1 on a 32-bit machine and 2^64 - 1 on a
-- 64-bit one, and the proofs do not need to know which).
import SigstoreCore.Base64Symbols

open Aeneas Aeneas.Std Result velarx_sigstore_core

namespace SigstoreCore

/-- The loop of `encode` ends at a multiple of three `i` with at most two bytes left, and has
written the text of the first `i` bytes (four symbols for each three of them), as long as the whole
text fits in a `usize`. -/
theorem encode_loop_spec (data : Slice Std.U8) (n : Std.Usize) (n_is : n.val = data.length)
    (fits : 4 * ((n.val + 2) / 3) ≤ Std.Usize.max) :
    base64.encode_loop data n (alloc.vec.Vec.new Std.U8) 0#usize ⦃ r =>
      r.2.val % 3 = 0 ∧ r.2.val ≤ n.val ∧ n.val < r.2.val + 3 ∧
      r.1.length = 4 * (r.2.val / 3) ∧
      Bytes r.1.val = B64 ((Bytes data.val).take r.2.val) ⦄ := by
  unfold base64.encode_loop
  apply loop.spec_decr_nat (fun q => n.val - q.2.val)
    (fun q => q.2.val % 3 = 0 ∧ q.2.val ≤ n.val ∧ q.1.length = 4 * (q.2.val / 3) ∧
      Bytes q.1.val = B64 ((Bytes data.val).take q.2.val))
  · rintro ⟨out, i⟩ ⟨i3, i_le, small_out, out_is⟩
    simp only at i3 i_le small_out out_is ⊢
    unfold base64.encode_loop.body
    step as ⟨ rest, h_rest ⟩
    split
    · -- three bytes or more are left: four symbols are written
      rename_i enough
      have in0 : i.val < data.length := by scalar_tac
      have in1 : i.val + 1 < data.length := by scalar_tac
      have in2 : i.val + 2 < data.length := by scalar_tac
      have room : out.length + 4 ≤ Std.Usize.max := by omega
      step as ⟨ x, hx ⟩
      step as ⟨ i2, hi2 ⟩
      step as ⟨ y, hy ⟩
      step as ⟨ i3', hi3 ⟩
      step as ⟨ z, hz ⟩
      step as ⟨ q0, hq0 ⟩
      step with symbol_says as ⟨ s0, hs0 ⟩
      step as ⟨ out1, h1 ⟩
      have l1 : out1.length = out.length + 1 := by simp [alloc.vec.Vec.length, h1]
      step as ⟨ q1, hq1 ⟩
      step as ⟨ q2, hq2 ⟩
      step as ⟨ q3, hq3 ⟩
      step as ⟨ q4, hq4 ⟩
      step with symbol_says as ⟨ s1, hs1 ⟩
      step as ⟨ out2, h2 ⟩
      have l2 : out2.length = out.length + 2 := by simp [alloc.vec.Vec.length, h2, l1]
      step as ⟨ q5, hq5 ⟩
      step as ⟨ q6, hq6 ⟩
      step as ⟨ q7, hq7 ⟩
      step as ⟨ q8, hq8 ⟩
      step with symbol_says as ⟨ s2, hs2 ⟩
      step as ⟨ out3, h3 ⟩
      have l3 : out3.length = out.length + 3 := by simp [alloc.vec.Vec.length, h3, l2]
      step as ⟨ q9, hq9 ⟩
      step with symbol_says as ⟨ s3, hs3 ⟩
      step as ⟨ out4, h4 ⟩
      have l4 : out4.length = out.length + 4 := by simp [alloc.vec.Vec.length, h4, l3]
      step as ⟨ i4, hi4 ⟩
      have take := take3 (Bytes data.val) i.val x.val y.val z.val
        (bytes_at data i.val x in0 hx)
        (bytes_at data (i.val + 1) y in1 (by rw [hy]; simp [hi2]))
        (bytes_at data (i.val + 2) z in2 (by rw [hz]; simp [hi3]))
      have i_len : ((Bytes data.val).take i.val).length = i.val := by
        have dl : data.val.length = data.length := rfl
        rw [List.length_take]; simp only [Bytes, List.length_map]; rw [dl]; omega
      refine ⟨by omega, by omega, by omega, ?_, by omega⟩
      rw [hi4, take, B64_append ((Bytes data.val).take i.val) [x.val, y.val, z.val] (by omega),
        ← out_is]
      simp [Bytes, h4, h3, h2, h1, B64, hs0, hs1, hs2, hs3, hq0, hq9, hq4, hq8, hq1, hq2, hq3,
        hq5, hq6, hq7]
    · -- fewer than three bytes are left: the loop ends
      rename_i short
      refine (WP.spec_ok _).mpr ⟨i3, i_le, by scalar_tac, small_out, out_is⟩
  · refine ⟨by simp, by simp, by simp [alloc.vec.Vec.length, alloc.vec.Vec.new],
      by simp [Bytes, alloc.vec.Vec.new, B64]⟩

/-- `encode` returns the base64 text of `data` (as the text fits in a `usize`).  After the loop one
byte left is written as two symbols and `==`, two bytes as three symbols and `=`. -/
theorem encode_is_b64 (data : Slice Std.U8)
    (fits : 4 * ((data.length + 2) / 3) ≤ Std.Usize.max) :
    base64.encode data ⦃ out => Bytes out.val = B64 (Bytes data.val) ⦄ := by
  have dl : data.val.length = data.length := rfl
  have Llen : (Bytes data.val).length = data.length := by
    simp only [Bytes, List.length_map]
  have n_is : (Slice.len data).val = data.length := by simp
  unfold base64.encode
  step with encode_loop_spec data (Slice.len data) (by simp) (by simpa using fits)
    as ⟨ out, i, i3, i_le, i_near, out_len, out_is ⟩
  step as ⟨ rest, h_rest ⟩
  have i_len : ((Bytes data.val).take i.val).length = i.val := by
    rw [List.length_take]; omega
  split
  · -- one byte left: two symbols and two `=`
    rename_i one
    have one : rest.val = 1 := by simp [one]
    have in0 : i.val < data.length := by omega
    have room : out.length + 4 ≤ Std.Usize.max := by omega
    have whole : (Bytes data.val).take (i.val + 1) = Bytes data.val :=
      List.take_of_length_le (by omega)
    step as ⟨ x, hx ⟩
    have take := take1 (Bytes data.val) i.val x.val (bytes_at data i.val x in0 hx)
    step as ⟨ q0, hq0 ⟩
    step with symbol_says as ⟨ s0, hs0 ⟩
    step as ⟨ out1, h1 ⟩
    have l1 : out1.length = out.length + 1 := by simp [alloc.vec.Vec.length, h1]
    step as ⟨ q1, hq1 ⟩
    step as ⟨ q2, hq2 ⟩
    step with symbol_says as ⟨ s1, hs1 ⟩
    step as ⟨ out2, h2 ⟩
    have l2 : out2.length = out.length + 2 := by simp [alloc.vec.Vec.length, h2, l1]
    step as ⟨ out3, h3 ⟩
    have l3 : out3.length = out.length + 3 := by simp [alloc.vec.Vec.length, h3, l2]
    step as ⟨ out4, h4 ⟩
    rw [← whole, take, B64_append ((Bytes data.val).take i.val) [x.val] (by omega), ← out_is]
    simp [Bytes, h4, h3, h2, h1, B64, hs0, hs1, hq0, hq1, hq2]
  split
  · -- two bytes left: three symbols and one `=`
    rename_i two
    have two : rest.val = 2 := by simp [two]
    have in0 : i.val < data.length := by omega
    have in1 : i.val + 1 < data.length := by omega
    have room : out.length + 4 ≤ Std.Usize.max := by omega
    have whole : (Bytes data.val).take (i.val + 2) = Bytes data.val :=
      List.take_of_length_le (by omega)
    step as ⟨ x, hx ⟩
    step as ⟨ i2, hi2 ⟩
    step as ⟨ y, hy ⟩
    have take := take2 (Bytes data.val) i.val x.val y.val (bytes_at data i.val x in0 hx)
      (bytes_at data (i.val + 1) y in1 (by rw [hy]; simp [hi2]))
    step as ⟨ q0, hq0 ⟩
    step with symbol_says as ⟨ s0, hs0 ⟩
    step as ⟨ out1, h1 ⟩
    have l1 : out1.length = out.length + 1 := by simp [alloc.vec.Vec.length, h1]
    step as ⟨ q1, hq1 ⟩
    step as ⟨ q2, hq2 ⟩
    step as ⟨ q3, hq3 ⟩
    step as ⟨ q4, hq4 ⟩
    step with symbol_says as ⟨ s1, hs1 ⟩
    step as ⟨ out2, h2 ⟩
    have l2 : out2.length = out.length + 2 := by simp [alloc.vec.Vec.length, h2, l1]
    step as ⟨ q5, hq5 ⟩
    step as ⟨ q6, hq6 ⟩
    step with symbol_says as ⟨ s2, hs2 ⟩
    step as ⟨ out3, h3 ⟩
    have l3 : out3.length = out.length + 3 := by simp [alloc.vec.Vec.length, h3, l2]
    step as ⟨ out4, h4 ⟩
    rw [← whole, take, B64_append ((Bytes data.val).take i.val) [x.val, y.val] (by omega),
      ← out_is]
    simp [Bytes, h4, h3, h2, h1, B64, hs0, hs1, hs2, hq0, hq1, hq2, hq3, hq4, hq5, hq6]
  · -- nothing is left
    rename_i not_one not_two
    have all : (Bytes data.val).take i.val = Bytes data.val := by
      apply List.take_of_length_le
      have : ¬ rest.val = 1 := fun h => not_one (UScalar.eq_of_val_eq (by simpa using h))
      have : ¬ rest.val = 2 := fun h => not_two (UScalar.eq_of_val_eq (by simpa using h))
      omega
    refine (WP.spec_ok _).mpr ?_
    rw [out_is, all]

end SigstoreCore
