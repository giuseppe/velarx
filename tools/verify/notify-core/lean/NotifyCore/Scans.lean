-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the small loops of crates/notify-core answer, as plain statements
-- about lists: `same` (are two byte strings the same), `has_control` (is a byte of a value a
-- control byte), `equals` (the place of the first `=`) and `line_end` (the place of the first
-- newline from a place).
--
-- Why it is needed: `allowed` and `filter` are built from these four, so what they say of a line
-- or a message is read from what these say of lists: each is proved, once, to answer as a
-- statement about lists.
--
-- Read before this file: NotifyCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `s.drop i` is the list `s` without its first `i` elements.  `step` goes
-- through one line of the Rust function; `scalar_tac` and `omega` prove facts about numbers by
-- arithmetic.  A loop is proved with an INVARIANT, a statement true at every round (what the loop
-- has read so far still gives the answer asked for), and a MEASURE, a number that falls at every
-- round (the places left), which is why the loop ends.
import NotifyCore.Spec
open Aeneas Aeneas.Std Result velarx_notify_core
namespace NotifyCore

/-- The loop of `same` from the place `i`. -/
theorem same_loop_answers (a b : Slice Std.U8) (i0 : Std.Usize)
    (same_len : a.length = b.length) (inside : i0.val ≤ a.length) :
    same_loop a b i0 ⦃ r => r = true ↔ a.val.drop i0.val = b.val.drop i0.val ⦄ := by
  unfold same_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => a.length - i.val)
    (fun (i : Std.Usize) =>
      i.val ≤ a.length ∧ (a.val.drop i.val = b.val.drop i.val ↔ a.val.drop i0.val = b.val.drop i0.val))
  · intro i ⟨inside_i, same_answer⟩
    unfold same_loop.body
    by_cases below : i.val < a.length
    · have below' : i < Slice.len a := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ x, is_x ⟩
      step as ⟨ y, is_y ⟩
      have left_a : a.val.drop i.val = x :: a.val.drop (i.val + 1) := by
        rw [List.drop_eq_getElem_cons (by simpa using below), is_x]
      have left_b : b.val.drop i.val = y :: b.val.drop (i.val + 1) := by
        rw [List.drop_eq_getElem_cons (by have ha : a.val.length = a.length := rfl; have hb : b.val.length = b.length := rfl; omega), is_y]
      by_cases same_xy : x = y
      · have : ¬ x != y := by simp [same_xy]
        simp only [this, Bool.false_eq_true, ↓reduceIte]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [← same_answer, left_a, left_b, same_xy]
        simp [is_next]
      · have : x != y := by simpa using same_xy
        simp only [this, ite_true]
        refine (WP.spec_ok _).mpr ?_
        simp only
        rw [← same_answer, left_a, left_b]
        simp [same_xy]
    · have below' : ¬ i < Slice.len a := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      rw [← same_answer]
      have : i.val = a.length := by omega
      simp [this, same_len]
  · exact ⟨inside, Iff.rfl⟩


/-- `same` answers whether the two slices hold the same bytes. -/
@[step]
theorem same_answers (a b : Slice Std.U8) :
    same a b ⦃ r => r = true ↔ a.val = b.val ⦄ := by
  unfold same
  by_cases same_len : a.length = b.length
  · have eq : ¬ (a.len != b.len) = true := by simp [Slice.len, same_len]
    simp only [eq, Bool.false_eq_true, ↓reduceIte]
    refine WP.spec_mono (same_loop_answers a b 0#usize same_len (by simp)) ?_
    intro r answer
    simpa using answer
  · have ne : (a.len != b.len) = true := by
      simp only [bne_iff_ne, ne_eq]
      intro h
      apply same_len
      have := congrArg Aeneas.Std.UScalar.val h
      scalar_tac
    simp only [ne, ↓reduceIte]
    refine (WP.spec_ok _).mpr ?_
    simp only [Bool.false_eq_true, false_iff]
    intro h
    exact same_len (by simp [Slice.length, h])


/-- The loop of `has_control` from the place `i`: true exactly when a byte from `i` on is a
control byte. -/
theorem has_control_loop_answers (value : Slice Std.U8) (i0 : Std.Usize)
    (inside : i0.val ≤ value.length) :
    has_control_loop value i0 ⦃ r => r = true ↔ ∃ c ∈ value.val.drop i0.val, Control c ⦄ := by
  unfold has_control_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => value.length - i.val)
    (fun (i : Std.Usize) =>
      i.val ≤ value.length ∧
        ((∃ c ∈ value.val.drop i.val, Control c) ↔ ∃ c ∈ value.val.drop i0.val, Control c))
  · intro i ⟨inside_i, same_answer⟩
    unfold has_control_loop.body
    by_cases below : i.val < value.length
    · have below' : i < Slice.len value := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ c, is_c ⟩
      have left : value.val.drop i.val = c :: value.val.drop (i.val + 1) := by
        rw [List.drop_eq_getElem_cons (by simpa using below), is_c]
      by_cases control : Control c
      · by_cases zero : c = 0#u8
        · simp only [zero, ite_true]
          refine (WP.spec_ok _).mpr ?_
          simp only [true_iff]
          rw [← same_answer, left]
          exact ⟨c, by simp, control⟩
        · have small_not_tab : c < 32#u8 ∧ c != 9#u8 := by
            unfold Control at control
            rcases control with z | ⟨small, not_tab⟩
            · exact absurd (by scalar_tac) zero
            · refine ⟨by scalar_tac, ?_⟩
              simp only [bne_iff_ne, ne_eq]
              intro h
              exact not_tab (by rw [h]; rfl)
          simp only [zero, small_not_tab.1, small_not_tab.2, ite_true, ite_false]
          refine (WP.spec_ok _).mpr ?_
          simp only [true_iff]
          rw [← same_answer, left]
          exact ⟨c, by simp, control⟩
      · have ok_c : ¬ c = 0#u8 ∧ (c < 32#u8 → ¬ c != 9#u8) := by
          unfold Control at control
          refine ⟨fun h => control (Or.inl (by rw [h]; rfl)), fun small => ?_⟩
          simp only [bne_iff_ne, ne_eq, not_not]
          by_contra not_tab
          exact control (Or.inr ⟨by scalar_tac, fun h => not_tab (by scalar_tac)⟩)
        have step_ok : (if c = 0#u8 then ok (ControlFlow.done true)
            else if c < 32#u8 then
              if c != 9#u8 then ok (ControlFlow.done true)
              else do let i2 ← i + 1#usize; ok (ControlFlow.cont i2)
            else do let i2 ← i + 1#usize; ok (ControlFlow.cont i2) : Result (ControlFlow Std.Usize Bool))
            = (do let i2 ← i + 1#usize; ok (ControlFlow.cont i2)) := by
          by_cases small : c < 32#u8
          · simp [ok_c.1, small, ok_c.2 small]
          · simp [ok_c.1, small]
        rw [step_ok]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, ?_, by scalar_tac⟩
        rw [← same_answer, left]
        simp [is_next, control]
    · have below' : ¬ i < Slice.len value := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only [Bool.false_eq_true, false_iff]
      rw [← same_answer]
      have : i.val = value.length := by omega
      simp [this, Slice.length]
  · exact ⟨inside, Iff.rfl⟩


/-- The loop of `equals` from the place `i`: it ends at a place `r` from `i` on, with no `61` in
the places from `i` up to `r`, and either `r` is the length or the byte at `r` is a `61`. -/
theorem equals_loop_answers (line : Slice Std.U8) (i0 : Std.Usize)
    (inside : i0.val ≤ line.length) :
    equals_loop line i0 ⦃ r =>
      i0.val ≤ r.val ∧ r.val ≤ line.length ∧
      (∀ k, i0.val ≤ k → k < r.val → ∀ b, line.val[k]? = some b → b ≠ 61#u8) ∧
      (r.val < line.length → line.val[r.val]? = some 61#u8) ⦄ := by
  unfold equals_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => line.length - i.val)
    (fun (i : Std.Usize) =>
      i0.val ≤ i.val ∧ i.val ≤ line.length ∧
        ∀ k, i0.val ≤ k → k < i.val → ∀ b, line.val[k]? = some b → b ≠ 61#u8)
  · rintro i ⟨from_start, inside_i, read⟩
    unfold equals_loop.body
    by_cases below : i.val < line.length
    · have below' : i < Slice.len line := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ b, is_b ⟩
      have at_i : line.val[i.val]? = some b := by rw [is_b]; simp [below]
      by_cases is_byte : b = 61#u8
      · have : ¬ b != 61#u8 := by simp [is_byte]
        simp only [this, Bool.false_eq_true, ↓reduceIte]
        refine (WP.spec_ok _).mpr ?_
        simp only
        refine ⟨from_start, inside_i, read, ?_⟩
        intro _
        rw [at_i, is_byte]
      · have : b != 61#u8 := by simpa using is_byte
        simp only [this, ite_true]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        intro k from_start_k before_next m is_m
        rcases Nat.eq_or_lt_of_le (show k ≤ i.val by scalar_tac) with same_place | before
        · rw [same_place, at_i] at is_m
          cases is_m
          exact is_byte
        · exact read k from_start_k before m is_m
    · have below' : ¬ i < Slice.len line := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      exact ⟨from_start, inside_i, read, fun small => absurd small below⟩
  · exact ⟨le_refl _, inside, fun k from_start before => absurd before (by omega)⟩

/-- The loop of `line_end` from the place `i`: it ends at a place `r` from `i` on, with no `10` in
the places from `i` up to `r`, and either `r` is the length or the byte at `r` is a `10`. -/
theorem line_end_loop_answers (data : Slice Std.U8) (i0 : Std.Usize)
    (inside : i0.val ≤ data.length) :
    line_end_loop data i0 ⦃ r =>
      i0.val ≤ r.val ∧ r.val ≤ data.length ∧
      (∀ k, i0.val ≤ k → k < r.val → ∀ b, data.val[k]? = some b → b ≠ 10#u8) ∧
      (r.val < data.length → data.val[r.val]? = some 10#u8) ⦄ := by
  unfold line_end_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => data.length - i.val)
    (fun (i : Std.Usize) =>
      i0.val ≤ i.val ∧ i.val ≤ data.length ∧
        ∀ k, i0.val ≤ k → k < i.val → ∀ b, data.val[k]? = some b → b ≠ 10#u8)
  · rintro i ⟨from_start, inside_i, read⟩
    unfold line_end_loop.body
    by_cases below : i.val < data.length
    · have below' : i < Slice.len data := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ b, is_b ⟩
      have at_i : data.val[i.val]? = some b := by rw [is_b]; simp [below]
      by_cases is_byte : b = 10#u8
      · have : ¬ b != 10#u8 := by simp [is_byte]
        simp only [this, Bool.false_eq_true, ↓reduceIte]
        refine (WP.spec_ok _).mpr ?_
        simp only
        refine ⟨from_start, inside_i, read, ?_⟩
        intro _
        rw [at_i, is_byte]
      · have : b != 10#u8 := by simpa using is_byte
        simp only [this, ite_true]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        intro k from_start_k before_next m is_m
        rcases Nat.eq_or_lt_of_le (show k ≤ i.val by scalar_tac) with same_place | before
        · rw [same_place, at_i] at is_m
          cases is_m
          exact is_byte
        · exact read k from_start_k before m is_m
    · have below' : ¬ i < Slice.len data := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only
      exact ⟨from_start, inside_i, read, fun small => absurd small below⟩
  · exact ⟨le_refl _, inside, fun k from_start before => absurd before (by omega)⟩

/-- `has_control` answers whether a byte of the value is a control byte. -/
@[step]
theorem has_control_answers (value : Slice Std.U8) :
    has_control value ⦃ r => r = true ↔ ∃ c ∈ value.val, Control c ⦄ := by
  unfold has_control
  refine WP.spec_mono (has_control_loop_answers value 0#usize (by simp)) ?_
  intro r answer
  simpa using answer

/-- `equals` answers the place of the first `=`, or the length. -/
@[step]
theorem equals_answers (line : Slice Std.U8) :
    equals line ⦃ r =>
      r.val ≤ line.length ∧
      (∀ k, k < r.val → ∀ b, line.val[k]? = some b → b ≠ 61#u8) ∧
      (r.val < line.length → line.val[r.val]? = some 61#u8) ⦄ := by
  unfold equals
  refine WP.spec_mono (equals_loop_answers line 0#usize (by simp)) ?_
  rintro r ⟨_, fits, before, here⟩
  exact ⟨fits, fun k below => before k (by simp) below, here⟩

/-- `line_end` answers the place of the first newline from `from`, or the length. -/
@[step]
theorem line_end_answers (data : Slice Std.U8) (start : Std.Usize) (inside : start.val ≤ data.length) :
    line_end data start ⦃ r =>
      start.val ≤ r.val ∧ r.val ≤ data.length ∧
      (∀ k, start.val ≤ k → k < r.val → ∀ b, data.val[k]? = some b → b ≠ 10#u8) ∧
      (r.val < data.length → data.val[r.val]? = some 10#u8) ⦄ := by
  unfold line_end
  exact line_end_loop_answers data start inside

end NotifyCore
