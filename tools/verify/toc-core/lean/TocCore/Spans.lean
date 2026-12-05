-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `metadata_span` and `metadata_fetch` of crates/toc-core return (the
-- claims `MetadataSpanIsTheRange` and `MetadataFetchIsTheRule` of Spec.lean), as facts about
-- natural numbers.
--
-- Why it is needed: these two functions turn the numbers of an annotation into the range of the
-- blob that is asked of the registry, and decide whether one request holds both the table and
-- the tar-split.
--
-- Read before this file: Spec.lean, and `metadata_span` and `metadata_fetch` of src/lib.rs.
--
-- Notation: `x ⦃ r => P r ⦄` is "the function returns, and its result `r` satisfies `P r`";
-- `step as ⟨ r, hr ⟩` runs one Rust line and names its result `r` and what is known of it `hr`;
-- `split` makes one case of each `if`; `scalar_tac` and `omega` decide facts about sums and
-- comparisons of numbers.
import TocCore.Spec

open Aeneas Aeneas.Std Result velarx_toc_core

namespace TocCore

/-- The largest `u64`, as a number. -/
theorem u64_max_is' : Std.U64.max = 18446744073709551615 := by
  scalar_tac

/-- `saturating_sub` is the difference, or 0 if that is negative. -/
theorem saturating_sub_val (x y : Std.U64) :
    (core.num.U64.saturating_sub x y).val = x.val - y.val := by
  simp only [core.num.U64.saturating_sub, UScalar.saturating_sub, UScalar.val, BitVec.toNat_ofNat]
  have below : x.bv.toNat < 2 ^ UScalarTy.U64.numBits := x.bv.isLt
  have positive : max 0 (x.bv.toNat - y.bv.toNat) = x.bv.toNat - y.bv.toNat := by omega
  rw [positive]
  exact Nat.mod_eq_of_lt (by omega)

/-- The cap of a compressed table, in the Rust source: 64 MiB. -/
@[step]
theorem max_metadata_compressed_val :
    MAX_METADATA_COMPRESSED ⦃ cap => cap.val = 64 * 1024 * 1024 ⦄ := by
  unfold MAX_METADATA_COMPRESSED
  step*

/-- The gap that is read and dropped between two ranges fetched as one: 64 KiB. -/
@[step]
theorem metadata_gap_val : METADATA_GAP ⦃ gap => gap.val = 64 * 1024 ⦄ := by
  unfold METADATA_GAP
  step*

/-- The most of the one request of two ranges: 8 MiB. -/
@[step]
theorem metadata_together_val :
    METADATA_TOGETHER ⦃ most => most.val = 8 * 1024 * 1024 ⦄ := by
  unfold METADATA_TOGETHER
  step*

/-- `metadata_span`, as the claim `MetadataSpanIsTheRange` says. -/
theorem metadata_span_val (offset length : Std.U64) (blob : Option Std.U64) :
    metadata_span offset length blob ⦃ answer =>
      (∀ range, answer = some range →
        range.start.val = offset.val ∧ range.end.val = offset.val + length.val) ∧
      ((∃ range, answer = some range) ↔
        (0 < length.val ∧ length.val ≤ 64 * 1024 * 1024 ∧
         offset.val + length.val ≤ Std.U64.max ∧
         ∀ size, blob = some size → offset.val + length.val ≤ size.val)) ⦄ := by
  unfold metadata_span
  split
  · -- no byte
    rename_i empty
    have : length.val = 0 := by scalar_tac
    simp only [WP.spec_ok]
    refine ⟨by simp, by simp; omega⟩
  · rename_i has_bytes
    step as ⟨ cap, hcap ⟩
    split
    · -- more than the cap
      rename_i too_long
      simp only [WP.spec_ok]
      refine ⟨by simp, by simp; scalar_tac⟩
    · rename_i short
      simp only [lift, Std.bind_ok]
      have fits := Std.U64.checked_add_bv_spec offset length
      cases sum : offset.checked_add length with
      | none =>
        -- the end does not fit in a `u64`
        simp only [sum] at fits
        simp only [WP.spec_ok]
        refine ⟨by simp, ?_⟩
        have : length.val ≠ 0 := by scalar_tac
        have : ¬ offset.val + length.val ≤ Std.U64.max := by scalar_tac
        simp; omega
      | some e =>
        simp only [sum] at fits
        have is_e : e.val = offset.val + length.val := fits.2.1
        have fits_in : offset.val + length.val ≤ Std.U64.max := by omega
        have nonzero : 0 < length.val := by scalar_tac
        have within_cap : length.val ≤ 64 * 1024 * 1024 := by scalar_tac
        cases blob with
        | none =>
          simp only [WP.spec_ok]
          refine ⟨fun range is_range => ?_, ?_⟩
          · cases is_range
            exact ⟨rfl, is_e⟩
          · simp [nonzero, within_cap, fits_in]
        | some size =>
          simp only
          split
          · rename_i past
            simp only [WP.spec_ok]
            have : size.val < e.val := by scalar_tac
            refine ⟨by simp, ?_⟩
            simp only [reduceCtorEq, exists_false, false_iff]
            intro ⟨_, _, _, outside⟩
            have := outside size rfl
            omega
          · rename_i inside
            simp only [WP.spec_ok]
            have : e.val ≤ size.val := by scalar_tac
            refine ⟨fun range is_range => ?_, ?_⟩
            · cases is_range
              exact ⟨rfl, is_e⟩
            · refine ⟨fun _ => ⟨nonzero, within_cap, fits_in, fun size' is_size => ?_⟩,
                fun _ => ⟨_, rfl⟩⟩
              cases is_size
              omega

/-- `metadata_fetch`, as the claim `MetadataFetchIsTheRule` says. -/
theorem metadata_fetch_val (first second : Span) :
    metadata_fetch first second ⦃ how =>
      (how = Fetch.Overlap ↔ second.start.val < first.end.val) ∧
      (how = Fetch.Together ↔
        (first.end.val ≤ second.start.val ∧
         second.start.val ≤ first.end.val + 64 * 1024 ∧
         second.end.val ≤ first.start.val + 8 * 1024 * 1024)) ⦄ := by
  unfold metadata_fetch
  split
  · rename_i overlap
    simp only [WP.spec_ok]
    have : second.start.val < first.end.val := by scalar_tac
    refine ⟨by simp; exact this, by simp; omega⟩
  · rename_i apart
    have apart : first.end.val ≤ second.start.val := by scalar_tac
    step as ⟨ between, hbetween ⟩
    step as ⟨ gap, hgap ⟩
    split
    · rename_i near
      have near : between.val ≤ gap.val := by scalar_tac
      simp only [lift, Std.bind_ok]
      have difference := saturating_sub_val second.end first.start
      step as ⟨ together, htogether ⟩
      split
      · rename_i small
        have small : second.end.val - first.start.val ≤ together.val := by scalar_tac
        simp only [WP.spec_ok]
        refine ⟨by simp; omega, by simp; omega⟩
      · rename_i big
        have big : ¬ second.end.val - first.start.val ≤ together.val := by scalar_tac
        simp only [WP.spec_ok]
        refine ⟨by simp; omega, by simp; omega⟩
    · rename_i far
      have far : ¬ between.val ≤ gap.val := by scalar_tac
      simp only [WP.spec_ok]
      refine ⟨by simp; omega, by simp; omega⟩

end TocCore
