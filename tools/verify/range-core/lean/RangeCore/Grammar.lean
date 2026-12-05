-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `content_range` answers what `ContentRangeOf` says
-- (Spec.lean): a `Content-Range` value is accepted exactly when it is `bytes A-B/T` or
-- `bytes A-B/*`, with the numbers its digits write.
--
-- Why it is needed: the range of a part decides which bytes of the blob the pull keeps.  The
-- proof goes through `content_range_in` one line at a time: each scan (Scan.lean) leaves the text
-- that `ContentRangeOf` has at that step (`CrL2`, `CrL3`, ...), and each way out with none is a
-- guard of `ContentRangeOf` that does not hold.
--
-- Read before this file: Spec.lean and Scan.lean, and `content_range_in` in
-- crates/range-core/src/lib.rs.
--
-- Notation: as in Scan.lean.  `Guards l` is all that `ContentRangeOf` asks of the text `l` (the
-- word, the `-`, the `/`, the digits, the total, the order of the numbers and their size);
-- `ContentRangeOf l` is none unless they all hold.
import RangeCore.Scan

open Aeneas Aeneas.Std Result velarx_range_core

namespace RangeCore

/-- Everything `ContentRangeOf` asks of a text before it answers. -/
def Guards (l : List Std.U8) : Prop :=
  ((CrL1 l).take 5).map (·.val) = [98, 121, 116, 101, 115] ∧
  (CrL3 l).head?.map (·.val) = some 45 ∧
  (CrL5 l).head?.map (·.val) = some 47 ∧
  CrA l ≠ [] ∧ CrB l ≠ [] ∧ TotalOk (CrL6 l) ∧
  Dec (CrA l) ≤ Dec (CrB l) ∧ Dec (CrB l) + 1 < 2 ^ 64

/-- A text that does not satisfy the guards is answered none. -/
theorem ref_none (l : List Std.U8) (h : ¬ Guards l) : ContentRangeOf l = none := by
  unfold ContentRangeOf
  unfold Guards at h
  split_ifs with c1 c2 c3 c4
  · rfl
  · rfl
  · rfl
  · rfl
  · exfalso
    apply h
    simp only [not_not] at c1 c2 c3
    simp only [not_or, not_not, not_lt] at c4
    exact ⟨c1, c2, c3, c4.1, c4.2.1, c4.2.2.1, c4.2.2.2.1, by omega⟩

/-- A text that satisfies the guards is answered the two numbers. -/
theorem ref_some (l : List Std.U8) (h : Guards l) :
    ContentRangeOf l = some (Dec (CrA l), Dec (CrB l) + 1) := by
  obtain ⟨c1, c2, c3, c4, c5, c6, c7, c8⟩ := h
  unfold ContentRangeOf
  have c1' : ¬ ((CrL1 l).take 5).map (·.val) ≠ [98, 121, 116, 101, 115] := by simpa using c1
  have c2' : ¬ (CrL3 l).head?.map (·.val) ≠ some 45 := by simpa using c2
  have c3' : ¬ (CrL5 l).head?.map (·.val) ≠ some 47 := by simpa using c3
  have c4' : ¬ (CrA l = [] ∨ CrB l = [] ∨ ¬ TotalOk (CrL6 l) ∨ Dec (CrB l) < Dec (CrA l) ∨
      2 ^ 64 ≤ Dec (CrB l) + 1) := by
    simp only [not_or, not_not, not_lt]
    exact ⟨c4, c5, c6, c7, by omega⟩
  simp only [c1', c2', c3', c4', if_false]

/-- The digits case of `total_ok`, which the code has twice: a total of digits, and then only
white space. -/
theorem total_digits_case (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length)
    (no_star : ¬ (Win v lo.val hi.val).head?.map (·.val) = some 42) :
    (do
      let total ← digits v lo hi
      if total.end = lo then ok false
      else do
        let i ← skip_space v total.end hi
        ok (decide (i = hi))) ⦃ r => r = true ↔ TotalOk (Win v lo.val hi.val) ⦄ := by
  step as ⟨ total, t1, t2, t3, t4, t5, t6 ⟩
  unfold TotalOk
  rw [if_neg no_star]
  have empty_iff : total.end = lo ↔ (Win v lo.val hi.val).takeWhile IsDigit = [] := by
    rw [← t4, win_nil_iff v lo.val total.end.val t1 (by scalar_tac)]
    simp [UScalar.eq_equiv, eq_comm]
  by_cases e : total.end = lo
  · simp only [e, ite_true]
    refine (WP.spec_ok _).mpr ?_
    simp [empty_iff.mp e]
  · simp only [e, ite_false]
    step as ⟨ i, i1, i2, i3 ⟩
    have after : i = hi ↔ ((Win v lo.val hi.val).dropWhile IsDigit).dropWhile IsSpace = [] := by
      rw [← t3, ← i3, win_nil_iff v i.val hi.val i2 (by scalar_tac)]
      simp [UScalar.eq_equiv]
    simp [mt empty_iff.mpr e, after]

/-- `total_ok` says whether the text from `lo` to `hi` is a total (`TotalOk`). -/
@[step]
theorem total_ok_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    total_ok v lo hi ⦃ r => r = true ↔ TotalOk (Win v lo.val hi.val) ⦄ := by
  unfold total_ok
  by_cases inside_text : lo < hi
  · simp only [inside_text, ite_true]
    step as ⟨ x, is_x ⟩
    have W_cons := win_cons v lo.val hi.val (by scalar_tac) inside x is_x
    by_cases star : x = 42#u8
    · simp only [star, ite_true]
      step as ⟨ i1, is_i1 ⟩
      step as ⟨ i2, h1, h2, w2 ⟩
      have head : (Win v lo.val hi.val).head?.map (·.val) = some 42 := by
        rw [W_cons]; simp [star]
      unfold TotalOk
      rw [if_pos head]
      have drop1 : (Win v lo.val hi.val).drop 1 = Win v i1.val hi.val := by
        rw [W_cons, is_i1]; simp
      rw [drop1, ← w2, win_nil_iff v i2.val hi.val h2 inside]
      simp [UScalar.eq_equiv]
    · simp only [star, ite_false]
      have no_star : ¬ (Win v lo.val hi.val).head?.map (·.val) = some 42 := by
        rw [W_cons]; simp
        intro h
        exact star (by simpa [UScalar.eq_equiv] using h)
      exact total_digits_case v lo hi lo_le inside no_star
  · simp only [inside_text, ite_false]
    have empty : Win v lo.val hi.val = [] := win_end v _ _ (by scalar_tac)
    have no_star : ¬ (Win v lo.val hi.val).head?.map (·.val) = some 42 := by
      rw [empty]; simp
    exact total_digits_case v lo hi lo_le inside no_star

/-- If the guards of `ContentRangeOf` hold, its answer has the first number below the second. -/
theorem ref_some_lt (l : List Std.U8) (s e : Nat) (h : ContentRangeOf l = some (s, e)) : s < e := by
  by_cases g : Guards l
  · rw [ref_some l g] at h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    have := g.2.2.2.2.2.2.1
    omega
  · rw [ref_none l g] at h
    simp at h

/-- The proof of `content_range_in`, line by line. -/
@[step]
theorem content_range_in_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    content_range_in v lo hi ⦃ r =>
      match r with
      | none => ContentRangeOf (Win v lo.val hi.val) = none
      | some (s, e) => ContentRangeOf (Win v lo.val hi.val) = some (s.val, e.val) ⦄ := by
  -- the text is `Win v lo hi`; each line of the code leaves what `ContentRangeOf` has at that step
  have inside' : hi.val ≤ v.val.length := inside
  unfold content_range_in
  step as ⟨ i, i_lo, i_hi, i_win ⟩
  have l1 : Win v i.val hi.val = CrL1 (Win v lo.val hi.val) := i_win
  simp only [lift, Std.bind_ok]
  step with begins_word v i hi 5#usize [98#u8, 121#u8, 116#u8, 101#u8, 115#u8] false (by simp)
    i_hi inside as ⟨ b, is_b ⟩
  by_cases word : b = true
  · simp only [word, ite_true]
    have bytes_ok : ((CrL1 (Win v lo.val hi.val)).take 5).map (·.val) = [98, 121, 116, 101, 115] := by
      have := is_b.mp word
      rw [l1] at this
      simpa [compare_false] using this
    have five : 5 ≤ hi.val - i.val := by
      have := congrArg List.length bytes_ok
      rw [← l1] at this
      simp [Win] at this
      omega
    step as ⟨ i1, is_i1 ⟩
    have w1 : Win v i1.val hi.val = (CrL1 (Win v lo.val hi.val)).drop 5 := by
      rw [is_i1, win_drop, l1]
    step as ⟨ i2, i2_ge, i2_le, i2_win ⟩
    have l2 : Win v i2.val hi.val = CrL2 (Win v lo.val hi.val) := by
      rw [i2_win, w1]; rfl
    step as ⟨ a, a_ge, a_le, a_win, a_take, a_fits, a_value ⟩
    have a_is : Win v i2.val a.end.val = CrA (Win v lo.val hi.val) := by rw [a_take, l2]; rfl
    by_cases no_a : a.end = i2
    · simp only [no_a, ite_true]
      refine (WP.spec_ok _).mpr (ref_none _ (fun g => g.2.2.2.1 ?_))
      rw [← a_is]
      have : a.end.val = i2.val := by simp [no_a]
      rw [this, win_end v _ _ (le_refl _)]
    · simp only [no_a, ite_false]
      step as ⟨ i3, i3_ge, i3_le, i3_win ⟩
      have l3 : Win v i3.val hi.val = CrL3 (Win v lo.val hi.val) := by
        rw [i3_win, a_win, l2]; rfl
      by_cases at_end : i3 >= hi
      · simp only [at_end, ite_true]
        refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
        have : Win v i3.val hi.val = [] := win_end v _ _ (by scalar_tac)
        have := g.2.1
        rw [← l3] at this
        simp_all
      · simp only [at_end, ite_false]
        have before : i3.val < hi.val := by scalar_tac
        step as ⟨ c, is_c ⟩
        have head3 : (CrL3 (Win v lo.val hi.val)).head?.map (·.val) = some c.val := by
          rw [← l3]; exact win_head v i3.val hi.val inside c before is_c
        by_cases dash : c != 45#u8
        · rw [if_pos dash]
          refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
          have := g.2.1
          rw [head3] at this
          simp [UScalar.eq_equiv] at this dash
          omega
        · rw [if_neg dash]
          have is_dash : c.val = 45 := by simpa [UScalar.eq_equiv] using dash
          step as ⟨ i5, is_i5 ⟩
          step as ⟨ i6, i6_ge, i6_le, i6_win ⟩
          have l4 : Win v i6.val hi.val = CrL4 (Win v lo.val hi.val) := by
            rw [i6_win, is_i5, win_drop, l3]; rfl
          step as ⟨ b1, b_ge, b_le, b_win, b_take, b_fits, b_value ⟩
          have b_is : Win v i6.val b1.end.val = CrB (Win v lo.val hi.val) := by
            rw [b_take, l4]; rfl
          by_cases no_b : b1.end = i6
          · simp only [no_b, ite_true]
            refine (WP.spec_ok _).mpr (ref_none _ (fun g => g.2.2.2.2.1 ?_))
            rw [← b_is]
            have : b1.end.val = i6.val := by simp [no_b]
            rw [this, win_end v _ _ (le_refl _)]
          · simp only [no_b, ite_false]
            step as ⟨ i7, i7_ge, i7_le, i7_win ⟩
            have l5 : Win v i7.val hi.val = CrL5 (Win v lo.val hi.val) := by
              rw [i7_win, b_win, l4]; rfl
            by_cases at_end7 : i7 >= hi
            · simp only [at_end7, ite_true]
              refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
              have : Win v i7.val hi.val = [] := win_end v _ _ (by scalar_tac)
              have := g.2.2.1
              rw [← l5] at this
              simp_all
            · simp only [at_end7, ite_false]
              have before7 : i7.val < hi.val := by scalar_tac
              step as ⟨ c7, is_c7 ⟩
              have head5 : (CrL5 (Win v lo.val hi.val)).head?.map (·.val) = some c7.val := by
                rw [← l5]; exact win_head v i7.val hi.val inside c7 before7 is_c7
              by_cases slash : c7 != 47#u8
              · rw [if_pos slash]
                refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
                have := g.2.2.1
                rw [head5] at this
                simp [UScalar.eq_equiv] at this slash
                omega
              · rw [if_neg slash]
                have is_slash : c7.val = 47 := by simpa [UScalar.eq_equiv] using slash
                step as ⟨ i9, is_i9 ⟩
                step as ⟨ i10, i10_ge, i10_le, i10_win ⟩
                have l6 : Win v i10.val hi.val = CrL6 (Win v lo.val hi.val) := by
                  rw [i10_win, is_i9, win_drop, l5]; rfl
                step as ⟨ total, is_total ⟩
                rw [l6] at is_total
                by_cases total_ok : total = true
                · simp only [total_ok, ite_true]
                  have total_good := is_total.mp total_ok
                  -- what is left: the digits fit, in order, and the end is a number
                  have ne_a : CrA (Win v lo.val hi.val) ≠ [] := by
                    intro h
                    apply no_a
                    have : Win v i2.val a.end.val = [] := by rw [a_is, h]
                    have := (win_nil_iff v i2.val a.end.val a_ge (by omega)).mp this
                    exact (UScalar.eq_of_val_eq this).symm
                  have ne_b : CrB (Win v lo.val hi.val) ≠ [] := by
                    intro h
                    apply no_b
                    have : Win v i6.val b1.end.val = [] := by rw [b_is, h]
                    have := (win_nil_iff v i6.val b1.end.val b_ge (by omega)).mp this
                    exact (UScalar.eq_of_val_eq this).symm
                  rw [l2] at a_fits a_value
                  rw [l4] at b_fits b_value
                  have a_fits' : a.fits = true ↔ Dec (CrA (Win v lo.val hi.val)) < 2 ^ 64 := a_fits
                  have a_value' : a.fits = true → a.value.val = Dec (CrA (Win v lo.val hi.val)) := a_value
                  have b_fits' : b1.fits = true ↔ Dec (CrB (Win v lo.val hi.val)) < 2 ^ 64 := b_fits
                  have b_value' : b1.fits = true → b1.value.val = Dec (CrB (Win v lo.val hi.val)) := b_value
                  have max_val : core.num.U64.MAX.val = 2 ^ 64 - 1 := by rfl
                  by_cases af : a.fits = true
                  · simp only [af, ite_true]
                    by_cases bf : b1.fits = true
                    · simp only [bf, ite_true]
                      have a_dec := a_value' af
                      have b_dec := b_value' bf
                      have b_small := b_fits'.mp bf
                      by_cases order : a.value > b1.value
                      · simp only [order, ite_true]
                        refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
                        have := g.2.2.2.2.2.2.1
                        scalar_tac
                      · simp only [order, ite_false]
                        by_cases maxed : b1.value = core.num.U64.MAX
                        · simp only [maxed, ite_true]
                          refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
                          have := g.2.2.2.2.2.2.2
                          scalar_tac
                        · simp only [maxed, ite_false]
                          step as ⟨ i11, is_i11 ⟩
                          have guards : Guards (Win v lo.val hi.val) := by
                            refine ⟨bytes_ok, ?_, ?_, ne_a, ne_b, total_good, ?_, ?_⟩
                            · rw [head3, is_dash]
                            · rw [head5, is_slash]
                            · scalar_tac
                            · scalar_tac
                          rw [ref_some _ guards]
                          simp only [Option.some.injEq, Prod.mk.injEq]
                          constructor <;> scalar_tac
                    · simp only [bf, ite_false]
                      have b_big : ¬ Dec (CrB (Win v lo.val hi.val)) < 2 ^ 64 := fun h => bf (b_fits'.mpr h)
                      refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
                      have := g.2.2.2.2.2.2.2
                      omega
                  · simp only [af, ite_false]
                    have a_big : ¬ Dec (CrA (Win v lo.val hi.val)) < 2 ^ 64 := fun h => af (a_fits'.mpr h)
                    refine (WP.spec_ok _).mpr (ref_none _ (fun g => ?_))
                    have := g.2.2.2.2.2.2.1
                    have := g.2.2.2.2.2.2.2
                    omega
                · simp only [total_ok, ite_false]
                  have not_total : ¬ TotalOk (CrL6 (Win v lo.val hi.val)) := fun h => total_ok (is_total.mpr h)
                  exact (WP.spec_ok _).mpr (ref_none _ (fun g => not_total g.2.2.2.2.2.1))
  · simp only [word, ite_false]
    refine (WP.spec_ok _).mpr (ref_none _ (fun g => word ?_))
    rw [is_b, l1]
    simpa [compare_false] using g.1

/-- `content_range` answers what `ContentRangeOf` says. -/
theorem content_range_is_the_grammar : ContentRangeIsTheGrammar := by
  intro v
  unfold content_range
  have len_is : (Slice.len v).val = v.length := by simp [Slice.len, Slice.length]
  step with content_range_in_spec v 0#usize (Slice.len v) (by scalar_tac) (by scalar_tac)
    as ⟨ r, post ⟩
  rw [len_is, win_all] at post
  exact post

/-- An accepted range begins below where it ends. -/
theorem content_range_is_never_empty : ContentRangeIsNeverEmpty := by
  intro v
  refine WP.spec_mono (content_range_is_the_grammar v) ?_
  intro r post s e h
  subst h
  exact ref_some_lt _ _ _ post

end RangeCore
