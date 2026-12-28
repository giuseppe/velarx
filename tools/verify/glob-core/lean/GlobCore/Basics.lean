-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the constants of the crate hold, and facts about the reference of
-- Spec.lean (`Match`): how it reads the start of a pattern, and what a run without a `*` does.
-- Read before this file: Spec.lean.
import GlobCore.Spec
import Steps
open Aeneas Aeneas.Std Result velarx_glob_core
set_option linter.unusedSimpArgs false
namespace GlobCore

@[step] theorem slash_spec : SLASH ⦃ x => x.val = 47 ⦄ := by simp [SLASH, UScalar.cast_val_eq]
@[step] theorem star_spec : STAR ⦃ x => x.val = 42 ⦄ := by simp [STAR, UScalar.cast_val_eq]
@[step] theorem query_spec : QUERY ⦃ x => x.val = 63 ⦄ := by simp [QUERY, UScalar.cast_val_eq]
@[step] theorem open_spec : OPEN ⦃ x => x.val = 91 ⦄ := by simp [OPEN, UScalar.cast_val_eq]
@[step] theorem close_spec : CLOSE ⦃ x => x.val = 93 ⦄ := by simp [CLOSE, UScalar.cast_val_eq]
@[step] theorem caret_spec : CARET ⦃ x => x.val = 94 ⦄ := by simp [CARET, UScalar.cast_val_eq]
@[step] theorem dash_spec : DASH ⦃ x => x.val = 45 ⦄ := by simp [DASH, UScalar.cast_val_eq]
@[step] theorem escape_spec : ESCAPE ⦃ x => x.val = 92 ⦄ := by simp [ESCAPE, UScalar.cast_val_eq]
@[step] theorem dot_spec : DOT ⦃ x => x.val = 46 ⦄ := by simp [DOT, UScalar.cast_val_eq]

/-! ## The classes -/

/-- Where a class ends does not depend on the character asked about. -/
theorem items_rest (c d : Nat) (t : List Nat) :
    (Items c t).map Prod.snd = (Items d t).map Prod.snd := by
  fun_induction Items c t <;> simp_all [Items, Option.map_map, Function.comp_def]

theorem first_item_rest (c d : Nat) (t : List Nat) :
    (FirstItem c t).map Prod.snd = (FirstItem d t).map Prod.snd := by
  unfold FirstItem
  split
  · rfl
  · split <;> simp [Option.map_map, Function.comp_def] <;> exact items_rest c d _
  · simp [Option.map_map, Function.comp_def]; exact items_rest c d _

theorem class_of_rest (c d : Nat) (t : List Nat) :
    (ClassOf c t).map Prod.snd = (ClassOf d t).map Prod.snd := by
  unfold ClassOf
  split
  · simp [Option.map_map, Function.comp_def]; exact first_item_rest c d _
  · exact first_item_rest c d _

/-- What is left of a pattern after one character does not depend on the character. -/
theorem one_rest {classes : Bool} {c d : Nat} {p r r' : List Nat}
    (h : One classes c p = some r) (h' : One classes d p = some r') : r = r' := by
  cases p with
  | nil => simp [One] at h
  | cons x t =>
    by_cases h63 : x = 63
    · subst h63
      simp_all [One]
    by_cases h91 : x = 91
    · subst h91
      cases classes
      · simp [One] at h h'
        simp_all
      · simp [One] at h h'
        have same := class_of_rest c d t
        split at h <;> split at h' <;> simp_all
    by_cases h92 : x = 92
    · subst h92
      cases t with
      | nil =>
        simp [One] at h h'
        simp_all
      | cons y t =>
        simp [One] at h h'
        simp_all
    · simp [One, h63, h91, h92] at h h'
      simp_all

/-! ## `Match` -/

theorem match_nil_name {classes : Bool} {p : List Nat} :
    Match classes p [] ↔ ∀ x ∈ p, x = 42 := by
  constructor
  · intro h
    generalize e : ([] : List Nat) = s at h
    induction h with
    | nil => simp
    | starNone _ ih => simpa using ih e
    | starMore => simp at e
    | one => simp at e
  · intro h
    induction p with
    | nil => exact .nil
    | cons x p ih =>
      have : x = 42 := h x (by simp)
      subst this
      exact .starNone (ih (fun y hy => h y (by simp [hy])))

theorem match_nil_pattern {classes : Bool} {s : List Nat} : Match classes [] s ↔ s = [] := by
  constructor
  · intro h
    cases h with
    | nil => rfl
    | one _ one _ => simp [One] at one
  · rintro rfl; exact .nil

/-- A start that is not a `*` takes exactly one character. -/
theorem match_one {classes : Bool} {p s : List Nat} {c : Nat} (h : p.head? ≠ some 42) :
    Match classes p (c :: s) ↔ ∃ r, One classes c p = some r ∧ Match classes r s := by
  constructor
  · intro m
    cases m with
    | starNone => simp at h
    | starMore => simp at h
    | one _ one m => exact ⟨_, one, m⟩
  · rintro ⟨r, one, m⟩
    exact .one h one m

theorem match_star {classes : Bool} {q s : List Nat} {c : Nat} :
    Match classes (42 :: q) (c :: s) ↔ Match classes q (c :: s) ∨ Match classes (42 :: q) s := by
  constructor
  · intro m
    cases m with
    | starNone m => exact .inl m
    | starMore m => exact .inr m
    | one h _ _ => simp at h
  · rintro (m | m)
    · exact .starNone m
    · exact .starMore m

/-- A `*` takes any characters in front. -/
theorem match_star_more {classes : Bool} {q s : List Nat} (a : List Nat)
    (m : Match classes (42 :: q) s) : Match classes (42 :: q) (a ++ s) := by
  induction a with
  | nil => simpa using m
  | cons x a ih => exact .starMore ih

/-- A `*` matches a name exactly when the rest of the pattern matches some end of it. -/
theorem match_star_end {classes : Bool} {q s : List Nat} :
    Match classes (42 :: q) s ↔ ∃ a u, s = a ++ u ∧ Match classes q u := by
  constructor
  · intro m
    induction s with
    | nil =>
      refine ⟨[], [], rfl, ?_⟩
      exact match_nil_name.2 (fun x hx => (match_nil_name.1 m) x (by simp [hx]))
    | cons c s ih =>
      rcases match_star.1 m with m | m
      · exact ⟨[], c :: s, rfl, m⟩
      · obtain ⟨a, u, e, mu⟩ := ih m
        exact ⟨c :: a, u, by simp [e], mu⟩
  · rintro ⟨a, u, rfl, m⟩
    exact match_star_more a (.starNone m)

/-- From the pattern `p` and the name `t`, the pattern takes one character at a time, with no `*`,
and is at `p'` and `t'`. -/
inductive Run (classes : Bool) : List Nat → List Nat → List Nat → List Nat → Prop
  | refl (p t : List Nat) : Run classes p t p t
  | step {p r p' t t' : List Nat} {c : Nat} : p.head? ≠ some 42 → One classes c p = some r →
      Run classes r t p' t' → Run classes p (c :: t) p' t'

theorem run_snoc {classes : Bool} {p t p' t' r : List Nat} {c : Nat}
    (run : Run classes p t p' (c :: t')) (h : p'.head? ≠ some 42)
    (one : One classes c p' = some r) : Run classes p t r t' := by
  generalize e : c :: t' = u at run
  induction run with
  | refl p t => subst e; exact .step h one (.refl _ _)
  | step h' one' _ ih => exact .step h' one' (ih h one e)

/-- A run is deterministic. -/
theorem run_match {classes : Bool} {p t p' t' : List Nat} (run : Run classes p t p' t') :
    Match classes p t ↔ Match classes p' t' := by
  induction run with
  | refl => rfl
  | step h one _ ih => rw [match_one h, ← ih]; simp [one]

/-- The same pattern takes as many characters of any name it matches. -/
theorem run_other {classes : Bool} {p t p' t' u : List Nat} (run : Run classes p t p' t')
    (m : Match classes p u) :
    ∃ a u', u = a ++ u' ∧ a.length + t'.length = t.length ∧ Match classes p' u' := by
  induction run generalizing u with
  | refl => exact ⟨[], u, rfl, by simp, m⟩
  | @step p r p' t t' c h one _ ih =>
    cases u with
    | nil =>
      have all := match_nil_name.1 m
      cases p with
      | nil => simp [One] at one
      | cons x p => exact absurd (all x (by simp)) (by simpa using h)
    | cons d u =>
      obtain ⟨r', one', m'⟩ := (match_one h).1 m
      obtain rfl := one_rest one one'
      obtain ⟨a, u', e, len, mu⟩ := ih m'
      exact ⟨d :: a, u', by simp [e], by simp; omega, mu⟩

/-- A second `*` makes the first one forgotten: only the last can matter. -/
theorem match_star_run_star {classes : Bool} {q rest t t' : List Nat} (suffix : ∃ a, t = a ++ t')
    (run : Run classes q t (42 :: rest) t') :
    Match classes (42 :: q) t ↔ Match classes (42 :: rest) t' := by
  constructor
  · intro m
    obtain ⟨b, u, e, mu⟩ := match_star_end.1 m
    obtain ⟨a, u', e', len, mu'⟩ := run_other run mu
    obtain ⟨d, ht⟩ := suffix
    -- `u'` is an end of `t'`
    have lens : t.length = b.length + u.length := by rw [e]; simp
    have lenu : u.length = a.length + u'.length := by rw [e']; simp
    have both : t = d ++ t' := ht
    have end' : (b ++ a) ++ u' = d ++ t' := by rw [← both, e, e']; simp
    have le : d.length ≤ (b ++ a).length := by
      have := congrArg List.length end'
      simp at this ⊢
      omega
    obtain ⟨w, hw⟩ : ∃ w, t' = w ++ u' := by
      rcases List.append_eq_append_iff.1 end' with ⟨x, h1, h2⟩ | ⟨x, h1, h2⟩
      · have : x = [] := by
          have := congrArg List.length h1
          simp at this le
          exact List.eq_nil_of_length_eq_zero (by omega)
        subst this
        exact ⟨[], by simpa using h2.symm⟩
      · exact ⟨x, h2⟩
    rw [hw]
    exact match_star_more w mu'
  · intro m
    exact .starNone ((run_match run).2 m)

/-- At the end of the name, going back to a later place finds nothing. -/
theorem match_star_run_end {classes : Bool} {q p' t : List Nat} {c : Nat}
    (run : Run classes q (c :: t) p' []) :
    Match classes (42 :: q) (c :: t) ↔ ∀ x ∈ p', x = 42 := by
  constructor
  · intro m
    obtain ⟨b, u, e, mu⟩ := match_star_end.1 m
    obtain ⟨a, u', e', len, mu'⟩ := run_other run mu
    have h1 := congrArg List.length e
    have h2 := congrArg List.length e'
    simp at h1 h2 len
    have b0 : b = [] := List.eq_nil_of_length_eq_zero (by omega)
    have u0 : u' = [] := List.eq_nil_of_length_eq_zero (by omega)
    subst u0
    exact match_nil_name.1 mu'
  · intro all
    exact .starNone ((run_match run).2 (match_nil_name.2 all))

end GlobCore
