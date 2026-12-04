-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `ChecksumIsTheSumOfTheBytes` (Spec.lean): `checksum_ok` of
-- crates/tarsplit-header compares the number stored in the checksum field with the sum of the 512
-- bytes of the header, the bytes of the field itself taken as spaces, unsigned or signed.
--
-- Why it is needed: the checksum is what tells a tar header from garbage, and it is read from an
-- archive that is not trusted: that the sums do not overflow, and that the two sums are the ones
-- of the statement, is what the other claims about a header rest on.
--
-- The argument follows the Rust: the loop adds the byte `i` (a space for the bytes 148 to 155) to
-- an unsigned and to a signed sum, one turn for each byte (`checksum_loop_sums`: after `i` bytes
-- the sums are those of the first `i` bytes, which are at most 255 * i and between -128 * i and
-- 127 * i, so nothing overflows); `checksum_ok_is_the_sum` then compares the stored number with
-- the two, the signed one through `i64::try_from`, which refuses what an `i64` cannot hold.
--
-- Read before this file: Reject.lean (`number`, as the statement of the claim reads it) and the
-- statements in Spec.lean.
--
-- Notation: as in Cstr.lean and Number.lean.  `partialUnsigned l k` and `partialSigned l k` are the
-- sums of the first `k` bytes of `l` (the two sums of Spec.lean cut short); `loop.spec_decr_nat`
-- is the rule for a loop of Cstr.lean.
import TarsplitHeader.Reject

open Aeneas Aeneas.Std Result velarx_tarsplit_header

namespace TarsplitHeader

/-- A byte of the checksum is below 256. -/
theorem checksumByte_lt (block : List Std.U8) (i : Nat) : checksumByte block i < 256 := by
  unfold checksumByte
  split
  · omega
  · cases h : block[i]? with
    | none => simp
    | some b => have := b.hBounds; simp [UScalarTy.numBits] at this ⊢; omega

/-- The sum of the first `k` bytes. -/
def partialUnsigned (block : List Std.U8) (k : Nat) : Nat :=
  ((List.range k).map (checksumByte block)).sum

/-- The signed sum of the first `k` bytes. -/
def partialSigned (block : List Std.U8) (k : Nat) : Int :=
  ((List.range k).map (signedByte block)).sum

theorem partialUnsigned_succ (block : List Std.U8) (k : Nat) :
    partialUnsigned block (k + 1) = partialUnsigned block k + checksumByte block k := by
  simp [partialUnsigned, List.range_succ]

theorem partialSigned_succ (block : List Std.U8) (k : Nat) :
    partialSigned block (k + 1) = partialSigned block k + signedByte block k := by
  simp [partialSigned, List.range_succ]

theorem partialUnsigned_le (block : List Std.U8) (k : Nat) :
    partialUnsigned block k ≤ 255 * k := by
  induction k with
  | zero => simp [partialUnsigned]
  | succ k ih =>
    rw [partialUnsigned_succ]
    have := checksumByte_lt block k
    omega

theorem signedByte_bounds (block : List Std.U8) (k : Nat) :
    -128 ≤ signedByte block k ∧ signedByte block k ≤ 127 := by
  unfold signedByte
  have := checksumByte_lt block k
  split <;> omega

theorem partialSigned_bounds (block : List Std.U8) (k : Nat) :
    -128 * (k : Int) ≤ partialSigned block k ∧ partialSigned block k ≤ 127 * (k : Int) := by
  induction k with
  | zero => simp [partialSigned]
  | succ k ih =>
    rw [partialSigned_succ]
    have := signedByte_bounds block k
    push_cast
    omega

/-- `Range<usize>::contains` (Models.lean). -/
theorem contains_usize (r : core.ops.range.Range Std.Usize) (x : Std.Usize) :
    core.ops.range.Range.contains core.cmp.PartialOrdUsize core.cmp.PartialOrdUsize
      core.cmp.PartialOrdUsize r x = ok (decide (r.start.val ≤ x.val ∧ x.val < r.end.val)) := by
  simp only [core.ops.range.Range.contains]
  by_cases hs : r.start.val ≤ x.val <;>
    simp [hs, core.cmp.impls.PartialOrdUsize.le, core.cmp.impls.PartialOrdUsize.lt]

/-- A byte as the sum of old tars takes it: the number a signed byte is (`b as i8`, then wider). -/
theorem signed_byte_val (b : Std.U8) :
    (b.val < 128 → (core.convert.num.FromI64I8.from (UScalar.hcast IScalarTy.I8 b)).val = b.val) ∧
    (128 ≤ b.val → (core.convert.num.FromI64I8.from (UScalar.hcast IScalarTy.I8 b)).val =
      (b.val : Int) - 256) := by
  rw [core.convert.num.FromI64I8.from_val_eq, UScalar.hcast_val_eq]
  have := b.hBounds
  simp only [UScalarTy.numBits] at this
  simp only [IScalarTy.numBits]
  constructor <;> intro h <;> simp [Int.bmod] <;> omega

/-- The loop of `checksum_ok` adds up the bytes. -/
theorem checksum_loop_sums (s : Slice Std.U8) (it : core.slice.iter.Iter Std.U8)
    (hs : it.slice = s) (h0 : it.i = 0) (small : s.length ≤ 512) :
    checksum_ok_loop ⟨it, 0#usize⟩ 0#u64 0#i64 ⦃ r =>
      r.1.val = partialUnsigned s.val s.length ∧ r.2.val = partialSigned s.val s.length ⦄ := by
  unfold checksum_ok_loop
  apply loop.spec_decr_nat (fun p => s.length - p.1.iter.i)
    (fun p => p.1.iter.slice = s ∧ p.1.count.val = p.1.iter.i ∧ p.1.iter.i ≤ s.length ∧
      p.2.1.val = partialUnsigned s.val p.1.iter.i ∧ p.2.2.val = partialSigned s.val p.1.iter.i)
  · rintro ⟨⟨it, count⟩, unsigned, signed⟩ ⟨hs, hc, hi, hu, hg⟩
    simp only at hs hc hi hu hg ⊢
    unfold checksum_ok_loop.body
    simp only [core.iter.adapters.enumerate.IteratorEnumerate.next, core.slice.iter.IteratorSliceIter.next,
      Slice.len]
    split
    · simp only [Std.bind_ok]
      subst hs
      have hlt : it.i < it.slice.val.length := by scalar_tac
      have hlt' : it.i < 512 := by scalar_tac
      have hl : it.slice.length = it.slice.val.length := rfl
      have hu_le := partialUnsigned_le it.slice.val it.i
      have hg_le := partialSigned_bounds it.slice.val it.i
      have hcb : checksumByte it.slice.val it.i =
          if 148 ≤ it.i ∧ it.i < 156 then 32 else it.slice[it.i].val := by
        unfold checksumByte
        rw [List.getElem?_eq_getElem hlt]
        rfl
      step*
      rw [contains_usize]
      simp only [Std.bind_ok]
      have hb : it.slice[it.i].val < 256 := by scalar_tac
      generalize it.slice[it.i] = b at hb hcb ⊢
      have wide : ∀ b : Std.U8, (core.convert.num.FromU64U8.from b).val = b.val := by
        intro b; scalar_tac
      by_cases hr : 148 ≤ count.val ∧ count.val < 156
      · have hr' : 148 ≤ it.i ∧ it.i < 156 := by rw [← hc]; exact hr
        have hcb' : checksumByte it.slice.val it.i = 32 := by rw [hcb]; simp [hr']
        simp only [show (148#usize).val = 148 from rfl, show (156#usize).val = 156 from rfl,
          decide_eq_true_eq, Std.bind_ok, lift]
        rw [ite_eq_left_of_eq_true _ _ (eq_true hr), Std.bind_ok]
        have h1 := signed_byte_val 32#u8
        have h2 := wide 32#u8
        step*
        refine ⟨by omega, by omega, ?_, ?_, by omega⟩
        · rw [unsigned1_post, h2, partialUnsigned_succ, hu, hcb']
          rfl
        · rw [signed1_post, partialSigned_succ, hg, h1.1 (by decide)]
          unfold signedByte
          rw [hcb']
          simp
      · have hr' : ¬(148 ≤ it.i ∧ it.i < 156) := by rw [← hc]; exact hr
        have hcb' : checksumByte it.slice.val it.i = b.val := by rw [hcb]; simp [hr']
        simp only [show (148#usize).val = 148 from rfl, show (156#usize).val = 156 from rfl,
          decide_eq_true_eq, Std.bind_ok, lift]
        rw [ite_eq_right_of_eq_false _ _ (eq_false hr), Std.bind_ok]
        have h1 := signed_byte_val b
        have h2 := wide b
        rcases Nat.lt_or_ge b.val 128 with small | big
        · have h1 := h1.1 small
          step*
          refine ⟨by omega, by omega, ?_, ?_, by omega⟩
          · rw [unsigned1_post, h2, partialUnsigned_succ, hu, hcb']
          · rw [signed1_post, partialSigned_succ, hg, h1]
            unfold signedByte
            rw [hcb']
            simp [small]
        · have h1 := h1.2 big
          step*
          refine ⟨by omega, by omega, ?_, ?_, by omega⟩
          · rw [unsigned1_post, h2, partialUnsigned_succ, hu, hcb']
          · rw [signed1_post, partialSigned_succ, hg, h1]
            unfold signedByte
            rw [hcb']
            simp [show ¬ b.val < 128 by omega]
    · rename_i finished
      subst hs
      have : it.i = it.slice.length := by scalar_tac
      rw [← this]
      simp
      exact ⟨hu, hg⟩
  · refine ⟨hs, by simp [h0], by simp [h0], ?_, ?_⟩ <;>
      simp [h0, partialUnsigned, partialSigned]

/-- `checksum_ok`, as Spec.lean says. -/
theorem checksum_ok_is_the_sum : ChecksumIsTheSumOfTheBytes := by
  intro block field n hfield hn
  unfold checksum_ok
  step as ⟨ s, hs, hlen ⟩
  have same : s = field := by
    apply Slice.ext
    rw [hs, hfield]
    simp [List.slice]
  subst same
  rw [hn]
  cases n with
  | Err e =>
    simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
  | Ok stored =>
    simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok, lift]
    unfold core.iter.traits.iterator.Iterator.enumerate.trait_default
    simp only [core.slice.Slice.iter, core.iter.traits.iterator.Iterator.enumerate.default,
      Std.bind_ok]
    have total : block.to_slice.length = 512 := by simp [Array.to_slice, Slice.length]
    step with checksum_loop_sums block.to_slice ⟨block.to_slice, 0⟩ rfl rfl (by omega) as
      ⟨ unsigned, signed, hu, hg ⟩
    have hU : unsigned.val = unsignedSum block.val := by
      rw [hu]; unfold partialUnsigned unsignedSum; simp [Array.to_slice, Slice.length]
    have hS : signed.val = signedSum block.val := by
      rw [hg]; unfold partialSigned signedSum; simp [Array.to_slice, Slice.length]
    by_cases heq : stored = unsigned
    · subst heq
      simp [hU]
    · have hne : stored.val ≠ unsigned.val := fun h => heq (UScalar.eq_of_val_eq h)
      have hne' : stored.val ≠ unsignedSum block.val := hU ▸ hne
      simp only [heq, ↓reduceIte]
      have bounds := partialSigned_bounds block.val 512
      have blen : block.val.length = 512 := by simp
      have hSS : signedSum block.val = partialSigned block.val 512 := by
        unfold signedSum partialSigned; rw [blen]
      by_cases hle : stored.val ≤ Std.I64.max
      · simp only [I64.Insts.CoreConvertTryFromU64TryFromIntError.try_from, hle, ↓reduceIte,
          Std.bind_ok, core.result.Result.is_ok_and,
          checksum_ok.closure.Insts.CoreOpsFunctionFnOnceTupleI64Bool.call_once, Std.WP.spec_ok]
        have hmax : Std.I64.max = 9223372036854775807 := Std.I64.max_eq
        rw [hmax] at hle
        have hval : (⟨BitVec.ofNat _ stored.val⟩ : Std.I64).val = (stored.val : Int) := by
          have : stored.val < 9223372036854775808 := by omega
          simp only [IScalar.val]
          rw [IScalarTy.I64_numBits_eq]
          have hmod : (BitVec.ofNat 64 stored.val).toNat = stored.val := by
            rw [BitVec.toNat_ofNat]
            exact Nat.mod_eq_of_lt (by omega)
          rw [BitVec.toInt_eq_toNat_of_lt (by rw [hmod]; omega), hmod]
        congr 1
        apply decide_eq_decide.mpr
        constructor
        · intro h
          right
          rw [← hS, ← h, hval]
        · rintro (h | h)
          · exact absurd h hne'
          · exact IScalar.eq_of_val_eq (by rw [hval, hS]; exact h)
      · simp only [I64.Insts.CoreConvertTryFromU64TryFromIntError.try_from, hle, ↓reduceIte,
          Std.bind_ok, core.result.Result.is_ok_and, Std.WP.spec_ok]
        have hmax : Std.I64.max = 9223372036854775807 := Std.I64.max_eq
        rw [hmax] at hle
        congr 1
        symm
        rw [decide_eq_false_iff_not]
        rintro (h | h)
        · exact hne' h
        · rw [hSS] at h
          omega

end TarsplitHeader
