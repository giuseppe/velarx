-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `parse_index` reads a number as `Reads` says: a text of
-- digits, with a `+` before them if it likes, that fits a `usize`.
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof; `stage_before` uses this one.
-- Read before this file: Spec.lean, Scan.lean.
-- Notation: as in Spec.lean; `ds.take k` is the first `k` elements of the list `ds`, `ds.drop k` the
-- list without them.
import Steps
import Lists
import StageCore.Scan
import StageCore.Spec
open Aeneas Aeneas.Std Result ControlFlow velarx_stage_core
namespace StageCore

/-- The byte at the place `k` of the text is a digit. -/
def DigitAt (text : Slice Std.U8) (k : Nat) : Prop :=
  ∃ b, text.val[k]? = some b ∧ IsDigit b

/-- A turn of the first loop of `parse_index`, which looks for the first place that is no digit. -/
theorem digit_turn (text : Slice Std.U8) (i : Std.Usize) (inside : i.val ≤ text.length) :
    parse_index_loop0.body text i ⦃ c =>
      match c with
      | .cont j => i.val < text.length ∧ ¬ ¬ DigitAt text i.val ∧ j.val = i.val + 1
      | .done j => j = i ∧ (text.length ≤ i.val ∨ ¬ DigitAt text i.val) ⦄ := by
  unfold parse_index_loop0.body
  dsimp only
  split
  · rename_i below
    have below : i.val < text.length := by scalar_tac
    step as ⟨ x, hx ⟩
    have at_i : text.val[i.val]? = some x := by rw [List.getElem?_eq_getElem below, hx]
    split
    · rename_i ge48
      split
      · rename_i le57
        step as ⟨ j, hj ⟩
        have : DigitAt text i.val := ⟨x, at_i, by scalar_tac, by scalar_tac⟩
        exact ⟨below, not_not.mpr this, hj⟩
      · rename_i gt57
        simp only [WP.spec_ok]
        refine ⟨trivial, Or.inr ?_⟩
        rintro ⟨b, hb, h1, h2⟩
        rw [at_i, Option.some.injEq] at hb
        subst hb
        scalar_tac
    · rename_i lt48
      simp only [WP.spec_ok]
      refine ⟨trivial, Or.inr ?_⟩
      rintro ⟨b, hb, h1, h2⟩
      rw [at_i, Option.some.injEq] at hb
      subst hb
      scalar_tac
  · rename_i past
    simp only [WP.spec_ok]
    exact ⟨trivial, Or.inl (by scalar_tac)⟩

/-- The first loop of `parse_index` stops at the first place from `i` that is no digit, or at the end. -/
theorem digit_loop_says (text : Slice Std.U8) (i : Std.Usize) (inside : i.val ≤ text.length) :
    parse_index_loop0 text i ⦃ r =>
      i.val ≤ r.val ∧ r.val ≤ text.length ∧ (∀ k, i.val ≤ k → k < r.val → ¬ ¬ DigitAt text k) ∧
      (r.val < text.length → ¬ DigitAt text r.val) ⦄ := by
  unfold parse_index_loop0
  exact scan_says text.length (fun k => ¬ DigitAt text k) (fun j => parse_index_loop0.body text j)
    (fun j hj => digit_turn text j hj) i inside

/-- Digits written after each other: a digit puts the number so far one place up. -/
theorem value_snoc (ds : List Std.U8) (d : Std.U8) :
    Value (ds ++ [d]) = 10 * Value ds + (d.val - 48) := by
  simp [Value, List.foldl_append]

/-- `Usize::MAX` is the largest `usize`. -/
theorem usize_max_val : core.num.Usize.MAX.val = Std.Usize.max := rfl

/-- The second loop of `parse_index`, from the first digit with nothing read, answers whether the
number the digits write fits a `usize`, and that number if it does.  All the digits of the text from
`start` are digits (the first loop checked). -/
theorem value_loop_says (text : Slice Std.U8) (start : Std.Usize) (ds : List Std.U8)
    (hds : ds = text.val.drop start.val) (hstart : start.val ≤ text.length)
    (digits : ∀ b ∈ ds, IsDigit b) :
    parse_index_loop1 text start 0#usize true ⦃ r =>
      (r.2 = true ↔ Value ds ≤ Std.Usize.max) ∧ (r.2 = true → r.1.val = Value ds) ⦄ := by
  have ds_length : ds.length = text.length - start.val := by
    rw [hds]; simp [Slice.length]
  unfold parse_index_loop1
  apply loop.spec_decr_nat
    (fun (q : Std.Usize × Std.Usize × Bool) => text.length - q.1.val)
    (fun (q : Std.Usize × Std.Usize × Bool) => start.val ≤ q.1.val ∧ q.1.val ≤ text.length ∧
      (q.2.2 = true ↔ Value (ds.take (q.1.val - start.val)) ≤ Std.Usize.max) ∧
      (q.2.2 = true → q.2.1.val = Value (ds.take (q.1.val - start.val))))
    (fun (r : Std.Usize × Bool) =>
      (r.2 = true ↔ Value ds ≤ Std.Usize.max) ∧ (r.2 = true → r.1.val = Value ds))
  · rintro ⟨i, value, fits⟩ ⟨from_start, inside, fits_iff, value_is⟩
    simp only at from_start inside fits_iff value_is ⊢
    unfold parse_index_loop1.body
    dsimp only
    split
    · rename_i below
      have below : i.val < text.length := by scalar_tac
      have in_ds : i.val - start.val < ds.length := by omega
      step as ⟨ x, hx ⟩
      have x_is : x = ds[i.val - start.val] := by
        rw [hx]; simp only [hds, List.getElem_drop]; congr 1; omega
      have x_digit : IsDigit x := digits x (by rw [x_is]; exact List.getElem_mem in_ds)
      have x_range : 48 ≤ x.val ∧ x.val ≤ 57 := x_digit
      have take_next : ds.take (i.val + 1 - start.val) = ds.take (i.val - start.val) ++ [x] := by
        have : i.val + 1 - start.val = (i.val - start.val) + 1 := by omega
        rw [this, take_one_more ds _ in_ds, x_is]
      step as ⟨ i3, hi3 ⟩
      step as ⟨ digit, hdigit ⟩
      have digit_is : digit.val = x.val - 48 := by rw [hdigit]; simp [hi3]
      have next_value : Value (ds.take (i.val + 1 - start.val)) =
          10 * Value (ds.take (i.val - start.val)) + digit.val := by
        rw [take_next, value_snoc, digit_is]
      have digit_small : digit.val ≤ 9 := by scalar_tac
      have max_big : 9 ≤ Std.Usize.max := by scalar_tac
      have now : fits = true ↔ Value (ds.take (i.val - start.val)) ≤ Std.Usize.max := fits_iff
      by_cases hf : fits = true
      · simp only [hf, ite_true]
        have fits_now : Value (ds.take (i.val - start.val)) ≤ Std.Usize.max := now.mp hf
        have v_is := value_is hf
        step as ⟨ i4, h4 ⟩
        step as ⟨ i5, h5 ⟩
        split
        · rename_i fit
          step as ⟨ i6, h6 ⟩
          step as ⟨ value2, h7 ⟩
          step as ⟨ j, hj ⟩
          refine ⟨by omega, by omega, ?_, ?_, by omega⟩
          · have hjs : j.val - start.val = i.val + 1 - start.val := by omega
            rw [hjs, next_value]
            simp only [true_iff]
            scalar_tac
          · intro _
            have hjs : j.val - start.val = i.val + 1 - start.val := by omega
            rw [hjs, next_value]
            omega
        · rename_i nofit
          step as ⟨ j, hj ⟩
          refine ⟨by omega, by omega, ?_, ?_, by omega⟩
          · have hjs : j.val - start.val = i.val + 1 - start.val := by omega
            rw [hjs, next_value]
            simp only [Bool.false_eq_true, false_iff]
            scalar_tac
          · intro h; exact absurd h (by simp)
      · simp only [hf, Bool.false_eq_true, ite_false]
        have big : ¬ Value (ds.take (i.val - start.val)) ≤ Std.Usize.max := fun h => hf (now.mpr h)
        step as ⟨ j, hj ⟩
        refine ⟨by omega, by omega, ?_, ?_, by omega⟩
        · have hjs : j.val - start.val = i.val + 1 - start.val := by omega
          rw [hjs, next_value]
          simp only [Bool.false_eq_true, false_iff]
          omega
        · intro h; exact absurd h (by simp)
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = text.length := by scalar_tac
      have all : ds.take (i.val - start.val) = ds := by
        apply List.take_of_length_le; omega
      rw [all] at fits_iff value_is
      exact ⟨fits_iff, value_is⟩
  · refine ⟨le_refl _, hstart, ?_, ?_⟩
    · simp [Value]
    · simp [Value]

/-- A text written with no sign, or with a `+`, is the digits after the first `start` bytes
(`start` is 0 or 1 as the first byte says): it is read as the number of those digits when there are
some and they are all digits. -/
theorem reads_drop (text : List Std.U8) (start v : Nat)
    (h : (start = 0 ∧ text[0]? ≠ some 43#u8) ∨ (start = 1 ∧ text[0]? = some 43#u8)) :
    Reads text v ↔
      (text.drop start ≠ [] ∧ (∀ d ∈ text.drop start, IsDigit d) ∧ Value (text.drop start) = v) := by
  rcases h with ⟨rfl, no_plus⟩ | ⟨rfl, plus⟩
  · simp only [List.drop_zero]
    constructor
    · rintro ⟨ds, same | same, non_empty, digits, value⟩
      · subst same; exact ⟨non_empty, digits, value⟩
      · subst same; simp at no_plus
    · rintro ⟨non_empty, digits, value⟩
      exact ⟨text, Or.inl rfl, non_empty, digits, value⟩
  · cases text with
    | nil => simp at plus
    | cons c rest =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at plus
      subst plus
      simp only [List.drop_succ_cons, List.drop_zero]
      constructor
      · rintro ⟨ds, same | same, non_empty, digits, value⟩
        · exfalso
          subst same
          have := digits 43#u8 (List.mem_cons_self ..)
          unfold IsDigit at this
          scalar_tac
        · simp only [List.cons.injEq, true_and] at same
          subst same; exact ⟨non_empty, digits, value⟩
      · rintro ⟨non_empty, digits, value⟩
        exact ⟨rest, Or.inr rfl, non_empty, digits, value⟩

/-- The sign of `parse_index`: where the digits start. -/
theorem start_says (text : Slice Std.U8) :
    (do
      let i := Slice.len text
      if 0#usize < i then
        do
          let i1 ← Slice.index_usize text 0#usize
          if i1 = 43#u8 then ok 1#usize else ok 0#usize
      else ok 0#usize : Result Std.Usize) ⦃ s =>
      (s.val = 0 ∧ text.val[0]? ≠ some 43#u8) ∨ (s.val = 1 ∧ text.val[0]? = some 43#u8) ⦄ := by
  dsimp only
  split
  · rename_i nonempty
    have below : 0 < text.length := by scalar_tac
    step as ⟨ x, hx ⟩
    have at_0 : text.val[0]? = some x := by rw [List.getElem?_eq_getElem below, hx]
    split
    · rename_i plus
      simp only [WP.spec_ok]
      exact Or.inr ⟨rfl, by rw [at_0, plus]⟩
    · rename_i no_plus
      simp only [WP.spec_ok]
      exact Or.inl ⟨rfl, by rw [at_0]; simpa using no_plus⟩
  · rename_i empty
    simp only [WP.spec_ok]
    have : text.length = 0 := by scalar_tac
    have : text.val = [] := List.eq_nil_of_length_eq_zero this
    exact Or.inl ⟨rfl, by simp [this]⟩

/-- **`parse_index` reads a number as `Reads` says.** -/
theorem parse_index_says : TheNumberRule := by
  intro text
  unfold parse_index
  refine WP.spec_bind (Pₘ := fun (s : Std.Usize) =>
    (s.val = 0 ∧ text.val[0]? ≠ some 43#u8) ∨ (s.val = 1 ∧ text.val[0]? = some 43#u8)) ?_ ?_
  · exact start_says text
  · intro start hstart
    have start_le : start.val ≤ text.length := by
      rcases hstart with ⟨h, _⟩ | ⟨h, plus⟩
      · omega
      · have : 0 < text.length := by
          by_contra empty
          have h0 : text.val = [] := List.eq_nil_of_length_eq_zero (show text.length = 0 by omega)
          simp [h0] at plus
        omega
    have reads := fun v => reads_drop text.val start.val v hstart
    step with digit_loop_says text start start_le as
      ⟨ stop, from_start, stop_inside, digits_before, at_stop ⟩
    split
    · rename_i empty
      simp only [WP.spec_ok]
      have ds_nil : text.val.drop start.val = [] := by
        apply List.drop_eq_nil_of_le
        scalar_tac
      refine ⟨fun v => ?_, ?_⟩
      · simp [reads, ds_nil]
      · simp [reads, ds_nil]
    · rename_i has_digits
      split
      · rename_i stopped
        simp only [WP.spec_ok]
        have below : stop.val < text.length := by scalar_tac
        have no_digits : ¬ ∀ d ∈ text.val.drop start.val, IsDigit d := by
          intro every
          apply at_stop below
          have in_drop : (text.val.drop start.val)[stop.val - start.val]? = text.val[stop.val]? := by
            rw [List.getElem?_drop]; congr 1; omega
          obtain ⟨x, hx⟩ : ∃ x, text.val[stop.val]? = some x :=
            ⟨_, List.getElem?_eq_getElem below⟩
          exact ⟨x, hx, every x (List.mem_of_getElem? (by rw [in_drop]; exact hx))⟩
        refine ⟨fun v => ?_, ?_⟩
        · simp only [reduceCtorEq, false_iff, reads]
          exact fun ⟨_, digits, _⟩ => no_digits digits
        · simp only [true_iff, reads]
          exact fun v ⟨_, digits, _⟩ => no_digits digits
      · rename_i reached
        have stop_end : stop.val = text.length := by scalar_tac
        have non_empty : text.val.drop start.val ≠ [] := by
          intro h
          have := congrArg List.length h
          simp only [List.length_drop, List.length_nil] at this
          have : text.length ≤ start.val := by
            have h2 : text.val.length = text.length := rfl
            omega
          scalar_tac
        have every : ∀ d ∈ text.val.drop start.val, IsDigit d := by
          intro d hd
          obtain ⟨k, hk⟩ := List.mem_iff_getElem?.mp hd
          have in_text : text.val[start.val + k]? = some d := by
            rw [List.getElem?_drop] at hk; exact hk
          have inside_k : start.val + k < text.length := by
            have := (List.getElem?_eq_some_iff.mp in_text).1
            exact this
          obtain ⟨b, hb, hdigit⟩ := not_not.mp (digits_before (start.val + k) (by omega) (by omega))
          rw [in_text, Option.some.injEq] at hb
          rw [hb]; exact hdigit
        step with value_loop_says text start (text.val.drop start.val) rfl start_le every as
          ⟨ value, fits, fits_iff, value_is ⟩
        split
        · rename_i fitted
          simp only [WP.spec_ok]
          have is_value := (value_is fitted).symm
          refine ⟨fun v => ?_, ?_⟩
          · simp only [Option.some.injEq, reads]
            constructor
            · rintro rfl; exact ⟨non_empty, every, is_value⟩
            · rintro ⟨_, _, same⟩
              exact UScalar.eq_of_val_eq (by omega)
          · simp only [reduceCtorEq, false_iff, reads]
            intro h
            have := h value
            exact this ⟨non_empty, every, is_value⟩
        · rename_i not_fitted
          simp only [WP.spec_ok]
          have big : ¬ Value (text.val.drop start.val) ≤ Std.Usize.max :=
            fun h => not_fitted (fits_iff.mpr h)
          refine ⟨fun v => ?_, ?_⟩
          · simp only [reduceCtorEq, false_iff, reads]
            rintro ⟨_, _, same⟩
            have := v.hmax
            apply big
            rw [same]
            scalar_tac
          · simp only [true_iff, reads]
            rintro v ⟨_, _, same⟩
            apply big
            rw [same]
            scalar_tac

end StageCore
