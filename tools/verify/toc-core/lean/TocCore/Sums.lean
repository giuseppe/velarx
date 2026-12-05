-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `sum_within`, `total_bytes` and `batch_target` of crates/toc-core
-- return (the claims `SumWithinIsTheSum`, `TotalBytesIsTheSum` and `BatchTargetIsInTheLimits` of
-- Spec.lean), as facts about natural numbers.
--
-- Why it is needed: these are the sums over what an image says (the sizes of the files of its
-- table, the ranges of its chunks); the proofs say that no sum wraps round and that the answer is
-- the sum.
--
-- Read before this file: Spec.lean, Spans.lean, and the three functions in src/lib.rs.
--
-- Notation: `loop.spec_decr_nat` proves that a loop returns because a number goes down at each
-- turn and a fact (the invariant) is kept by each turn; `l.take i` is the first `i` elements of
-- `l`; `l.sum` the sum of a list of numbers; the other tactics are as in Spans.lean.
import TocCore.Spans

open Aeneas Aeneas.Std Result velarx_toc_core

namespace TocCore

/-- `saturating_add` is the sum, or the largest `u64` if that is more. -/
theorem saturating_add_val (x y : Std.U64) :
    (core.num.U64.saturating_add x y).val = min Std.U64.max (x.val + y.val) := by
  simp only [core.num.U64.saturating_add, UScalar.saturating_add, UScalar.val, BitVec.toNat_ofNat]
  have positive : 0 < 2 ^ UScalarTy.U64.numBits := by positivity
  have same : Std.U64.max = UScalar.max UScalarTy.U64 := by simp [Std.U64.max]
  rw [same]
  apply Nat.mod_eq_of_lt (by simp only [UScalar.max]; omega)

/-- The sum of the first `i` sizes of a list, and one more. -/
theorem sum_take_succ_of_lt (l : List Nat) (i : Nat) (inside : i < l.length) :
    (l.take (i + 1)).sum = (l.take i).sum + l[i] := by
  rw [List.sum_take_succ _ _ inside]

/-- The part of a sum that is read is not more than the whole. -/
theorem sum_take_le (l : List Nat) (i : Nat) : (l.take i).sum ≤ l.sum := by
  have := List.sum_take_add_sum_drop l i
  omega

/-- **The loop of `sum_within` adds the sizes one by one.**  It says yes when every partial sum is
at most the cap, and no, as soon as one is over it, and then the whole sum is over the cap. -/
theorem sum_within_loop_val (sizes : Slice Std.U64) (cap : Std.U64) :
    sum_within_loop sizes cap 0#u64 true 0#usize ⦃ fits =>
      (fits = true ↔ (sizes.val.map (fun x => x.val)).sum ≤ cap.val) ⦄ := by
  unfold sum_within_loop
  apply loop.spec_decr_nat (fun q => sizes.length + 1 - q.2.2.val)
    (fun q => q.2.2.val ≤ sizes.length ∧
      (q.2.1 = true → q.1.val = ((sizes.val.map (fun x => x.val)).take q.2.2.val).sum ∧
        q.1.val ≤ cap.val) ∧
      (q.2.1 = false → cap.val < (sizes.val.map (fun x => x.val)).sum))
  · rintro ⟨sum, ok, i⟩ ⟨i_le, kept, refused⟩
    simp only at i_le kept refused ⊢
    unfold sum_within_loop.body
    dsimp only [Slice.len]
    split
    · rename_i going
      have going : ok = true := by simpa using going
      subst going
      split
      · rename_i below
        have below : i.val < sizes.length := by scalar_tac
        step as ⟨ size, size_post ⟩
        simp only [lift, Std.bind_ok]
        have fits := Std.U64.checked_add_bv_spec sum size
        have kept' := kept rfl
        have size_in : i.val < (sizes.val.map (fun x => x.val)).length := by simpa using below
        have step_sum := sum_take_succ_of_lt (sizes.val.map (fun x => x.val)) i.val size_in
        have size_is : (sizes.val.map (fun x => x.val))[i.val] = size.val := by
          simp [size_post]
        have le_all := sum_take_le (sizes.val.map (fun x => x.val)) (i.val + 1)
        cases total : sum.checked_add size with
        | none =>
          simp only [total] at fits
          simp only [total]
          step as ⟨ i1, hi1 ⟩
          refine ⟨by scalar_tac, by simp, fun _ => ?_, by scalar_tac⟩
          have : cap.val ≤ Std.U64.max := by scalar_tac
          omega
        | some more =>
          simp only [total] at fits
          simp only [total]
          split
          · rename_i within
            have within : more.val ≤ cap.val := by simpa using within
            step as ⟨ i1, hi1 ⟩
            refine ⟨by scalar_tac, fun _ => ⟨?_, by omega⟩, by simp, by scalar_tac⟩
            have k1 := kept'.1
            have k2 := fits.2.1
            rw [hi1, step_sum, size_is]
            omega
          · rename_i over
            have over : cap.val < more.val := by simpa using over
            step as ⟨ i1, hi1 ⟩
            refine ⟨by scalar_tac, by simp, fun _ => ?_, by scalar_tac⟩
            rw [step_sum, size_is] at le_all
            omega
      · rename_i not_below
        have at_end : i.val = sizes.length := by scalar_tac
        simp only [WP.spec_ok]
        have whole : (sizes.val.map (fun x => x.val)).take i.val = sizes.val.map (fun x => x.val) := by
          apply List.take_of_length_le
          simp; scalar_tac
        have kept' := kept rfl
        rw [whole] at kept'
        obtain ⟨sum_is, sum_fits⟩ := kept'
        constructor
        · intro _; omega
        · intro _; trivial
    · rename_i stopped
      have stopped : ok = false := by simpa using stopped
      subst stopped
      simp only [WP.spec_ok]
      have := refused rfl
      constructor
      · intro h; cases h
      · intro h; exact absurd h (by omega)
  · simp

/-- `sum_within`, as the claim `SumWithinIsTheSum` says. -/
theorem sum_within_val : SumWithinIsTheSum :=
  fun sizes cap => by
    unfold sum_within
    exact sum_within_loop_val sizes cap

/-- The bytes of the first `i` ranges. -/
def BytesOfFirst (ranges : List Span) (i : Nat) : Nat :=
  ((ranges.map BytesOf).take i).sum

/-- The bytes of the first `i` ranges are `BytesBetween` from 0. -/
theorem bytes_between_from_zero (ranges : List Span) (i : Nat) :
    BytesBetween ranges 0 i = BytesOfFirst ranges i := by
  simp [BytesBetween, BytesOfFirst, List.map_take]

/-- **The loop of `total_bytes` adds the bytes of the ranges one by one**, cut at the largest
`u64`. -/
theorem total_bytes_loop_val (ranges : Slice Span) :
    total_bytes_loop ranges 0#u64 0#usize ⦃ total =>
      total.val = min (BytesOfFirst ranges.val ranges.length) Std.U64.max ⦄ := by
  unfold total_bytes_loop
  apply loop.spec_decr_nat (fun q => ranges.length + 1 - q.2.val)
    (fun q => q.2.val ≤ ranges.length ∧
      q.1.val = min (BytesOfFirst ranges.val q.2.val) Std.U64.max)
  · rintro ⟨total, i⟩ ⟨i_le, total_is⟩
    simp only at i_le total_is ⊢
    unfold total_bytes_loop.body
    dsimp only [Slice.len]
    split
    · rename_i below
      have below : i.val < ranges.length := by scalar_tac
      step as ⟨ range, range_post ⟩
      simp only [lift, Std.bind_ok]
      have difference := saturating_sub_val range.end range.start
      have sum_is := saturating_add_val total (core.num.U64.saturating_sub range.end range.start)
      step as ⟨ i3, hi3 ⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      have in_map : i.val < (ranges.val.map BytesOf).length := by simpa using below
      have step_sum : BytesOfFirst ranges.val (i.val + 1) =
          BytesOfFirst ranges.val i.val + BytesOf ranges.val[i.val] := by
        simp only [BytesOfFirst]
        rw [sum_take_succ_of_lt _ _ in_map]
        simp
      have is_range : ranges.val[i.val] = range := by rw [range_post]
      rw [sum_is, difference, hi3, step_sum, is_range, total_is]
      simp only [BytesOf]
      have : (range.end).val ≤ Std.U64.max := by scalar_tac
      omega
    · rename_i not_below
      have at_end : i.val = ranges.length := by scalar_tac
      simp only [WP.spec_ok]
      rw [total_is, at_end]
  · simp [BytesOfFirst]

/-- `total_bytes`, as the claim `TotalBytesIsTheSum` says. -/
theorem total_bytes_val : TotalBytesIsTheSum :=
  fun ranges => by
    unfold total_bytes
    step with total_bytes_loop_val ranges as ⟨ total, hr ⟩
    rw [bytes_between_from_zero]
    simpa using hr

/-- The least of a batch: 2 MiB. -/
@[step]
theorem min_batch_bytes_val :
    MIN_BATCH_BYTES ⦃ least => least.val = 2 * 1024 * 1024 ⦄ := by
  unfold MIN_BATCH_BYTES
  step*

/-- The most of a batch: 32 MiB. -/
@[step]
theorem max_batch_bytes_val :
    MAX_BATCH_BYTES ⦃ most => most.val = 32 * 1024 * 1024 ⦄ := by
  unfold MAX_BATCH_BYTES
  step*

/-- `batch_target`, as the claim `BatchTargetIsInTheLimits` says. -/
theorem batch_target_val : BatchTargetIsInTheLimits :=
  fun total concurrency => by
    unfold batch_target
    have requests : (if concurrency = 0#u64 then ok 1#u64 else ok concurrency : Result Std.U64) ⦃
        r => r.val = max concurrency.val 1 ⦄ := by
      split
      · rename_i zero
        have : concurrency.val = 0 := by scalar_tac
        simp [WP.spec_ok, this]
      · rename_i nonzero
        have : concurrency.val ≠ 0 := by scalar_tac
        simp [WP.spec_ok]
        omega
    step with requests as ⟨ requests, hrequests ⟩
    step as ⟨ i, hi ⟩
    step as ⟨ share, hshare ⟩
    have shared : share.val = total.val / (2 * max concurrency.val 1) := by
      rw [hshare, hi, hrequests, Nat.div_div_eq_div_mul, Nat.mul_comm]
    step as ⟨ least, hleast ⟩
    split
    · rename_i small
      have : share.val < least.val := by scalar_tac
      simp only [WP.spec_ok]
      omega
    · rename_i not_small
      have not_small : ¬ share.val < least.val := by scalar_tac
      step as ⟨ most, hmost ⟩
      split
      · rename_i big
        have : most.val < share.val := by scalar_tac
        simp only [WP.spec_ok]
        omega
      · rename_i fits
        have fits : ¬ most.val < share.val := by scalar_tac
        simp only [WP.spec_ok]
        omega

end TocCore
