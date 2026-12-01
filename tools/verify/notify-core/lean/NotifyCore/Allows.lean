-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `allowed` answers true exactly for the lines of `Allowed`
-- (Spec.lean), and that no line that begins with a name of the engine is one of them.
--
-- Why it is needed: `allowed` cuts the line at its first `=` and compares the name with each of
-- the names in turn.  The proof says the same of the list: a line cut at its first `=` has one
-- name and one value (`cut_at_first`), the name is on the list or it is not, and each comparison
-- of the code is the comparison of Spec.lean.
--
-- Read before this file: NotifyCore/Spec.lean and NotifyCore/Scans.lean.
--
-- Notation: as in Scans.lean; `rcases` splits a statement of "or" into its cases, `by_cases` makes
-- two cases of a question, `simp` simplifies a statement with the facts it is given and `decide`
-- settles a statement about concrete lists by computing it.
import NotifyCore.Scans
open Aeneas Aeneas.Std Result velarx_notify_core
namespace NotifyCore

/-- The part of `Allowed` that is about the name and its value. -/
def Names (key value : List Std.U8) : Prop :=
  ((key ∈ [Text "READY", Text "STOPPING", Text "RELOADING"] ∧ value = Text "1") ∨
   (key = Text "WATCHDOG" ∧ (value = Text "1" ∨ value = Text "trigger")) ∨
   key ∈ [Text "STATUS", Text "MONOTONIC_USEC", Text "ERRNO", Text "BUSERROR",
          Text "WATCHDOG_USEC"])

/-- A list cut at a first `=` is cut in one way only. -/
theorem cut_at_first {c cur r t : List Std.U8} (no : 61#u8 ∉ c) (no' : 61#u8 ∉ cur)
    (same : c ++ 61#u8 :: r = cur ++ 61#u8 :: t) : c = cur ∧ r = t := by
  induction c generalizing cur with
  | nil =>
    cases cur with
    | nil => simpa using same
    | cons x xs =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
      exact absurd (by rw [← same.1]; exact List.mem_cons_self) no'
  | cons x xs ih =>
    cases cur with
    | nil =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
      exact absurd (by rw [same.1]; exact List.mem_cons_self) no
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at same
      have rest := ih (fun h => no (List.mem_cons_of_mem _ h))
        (fun h => no' (List.mem_cons_of_mem _ h)) same.2
      rw [same.1, rest.1]
      exact ⟨rfl, rest.2⟩

/-- A line cut at its first `=` is allowed exactly when its value is short, has no control byte and
the name takes it. -/
theorem allowed_of_cut {key value : List Std.U8} (no : 61#u8 ∉ key) :
    Allowed (key ++ 61#u8 :: value) ↔
      value.length ≤ 4096 ∧ (∀ c ∈ value, ¬ Control c) ∧ Names key value := by
  constructor
  · rintro ⟨k, v, cut, no_k, short, plain, names⟩
    have := cut_at_first no no_k cut
    obtain ⟨rfl, rfl⟩ := this
    exact ⟨short, plain, names⟩
  · rintro ⟨short, plain, names⟩
    exact ⟨key, value, rfl, no, short, plain, names⟩

/-- A line with no `=` is not allowed. -/
theorem not_allowed_without_equals {line : List Std.U8} (no : 61#u8 ∉ line) : ¬ Allowed line := by
  rintro ⟨k, v, cut, _⟩
  apply no
  rw [cut]
  simp

@[step]
theorem allowed_answers (line : Slice Std.U8) :
    allowed line ⦃ r => r = true ↔ Allowed line.val ⦄ := by
  unfold allowed
  step as ⟨ at_, fits, before, here ⟩
  by_cases none : at_ = Slice.len line
  · have none' : at_ = Slice.len line := none
    simp only [none', ite_true]
    refine (WP.spec_ok _).mpr ?_
    simp only [Bool.false_eq_true, false_iff]
    apply not_allowed_without_equals
    intro mem
    obtain ⟨k, below, is_k⟩ := List.mem_iff_getElem.mp mem
    have := before k (by have : at_.val = line.length := by scalar_tac
                         simp only [Slice.length] at this; omega) 61#u8
      (by simp [below, is_k])
    exact this rfl
  · have none' : ¬ (at_ = Slice.len line) := none
    simp only [none', ite_false]
    have inside : at_.val < line.length := by
      have : at_.val ≠ line.length := fun h => none' (by scalar_tac)
      omega
    have at_equals := here inside
    step as ⟨ key, is_key ⟩
    step as ⟨ i1, is_i1 ⟩
    step as ⟨ value, is_value, value_len ⟩
    have vl : value.length = value.val.length := rfl
    -- the line is the key, the `=` and the value
    have cut : line.val = key.val ++ 61#u8 :: value.val := by
      have l_at : line.val[at_.val]? = some 61#u8 := at_equals
      have lt : at_.val < line.val.length := inside
      have get : line.val[at_.val] = 61#u8 := by simpa [lt] using l_at
      rw [is_key, is_value, is_i1]
      simp only [List.slice, Nat.sub_zero, List.drop_zero]
      conv => lhs; rw [← List.take_append_drop at_.val line.val]
      rw [List.drop_eq_getElem_cons lt, get]
    have no_equals : 61#u8 ∉ key.val := by
      intro mem
      have key_val : key.val = line.val.take at_.val := by
        rw [is_key]; simp [List.slice]
      rw [key_val] at mem
      obtain ⟨k, is_k⟩ := List.mem_iff_getElem?.mp mem
      rw [List.getElem?_take] at is_k
      split at is_k
      · exact before k (by omega) 61#u8 is_k rfl
      · simp at is_k
    rw [cut, allowed_of_cut no_equals]
    have max_val : MAX_VALUE.val = 4096 := by simp [MAX_VALUE]
    by_cases big : value.len > MAX_VALUE
    · simp only [big, ite_true]
      refine (WP.spec_ok _).mpr ?_
      have : 4096 < value.val.length := by
        have : value.len.val > MAX_VALUE.val := by simpa using big
        simp only [Slice.len_val] at this
        omega
      simp only [Bool.false_eq_true, false_iff]
      rintro ⟨short, _⟩
      omega
    · have short : value.val.length ≤ 4096 := by
        have : ¬ value.len.val > MAX_VALUE.val := by simpa using big
        simp only [Slice.len_val] at this
        omega
      simp only [big, ite_false]
      step as ⟨ ctl, is_ctl ⟩
      by_cases c : ctl = true
      · simp only [c, ite_true]
        refine (WP.spec_ok _).mpr ?_
        simp only [Bool.false_eq_true, false_iff]
        rintro ⟨_, plain, _⟩
        obtain ⟨x, mem, control⟩ := is_ctl.mp c
        exact plain x mem control
      · simp only [c, Bool.false_eq_true, ↓reduceIte]
        have plain : ∀ x ∈ value.val, ¬ Control x := by
          intro x mem control
          exact c (is_ctl.mpr ⟨x, mem, control⟩)
        simp only [short, true_and]
        simp only [lift, Std.bind_ok]
        refine WP.spec_mono (P₀ := fun r => r = true ↔ Names key.val value.val) ?_ ?_
        · -- the name is READY, STOPPING or RELOADING and the value `1`, or WATCHDOG and `1` or `trigger`,
          -- or one of the five that take any value
          step as ⟨ b1, is_b1 ⟩
          have t1 : b1 = true ↔ key.val = Text "READY" := is_b1
          by_cases e1 : b1 = true
          · simp only [e1, ite_true]
            have k := t1.mp e1
            step as ⟨ r, is_r0 ⟩
            have is_r : r = true ↔ value.val = Text "1" := is_r0
            rw [is_r, k]
            simp (config := {decide := true}) [Names]
          · simp only [e1, Bool.false_eq_true, ↓reduceIte]
            have n1 : ¬ key.val = Text "READY" := fun h => e1 (t1.mpr h)
            step as ⟨ b2, is_b2 ⟩
            have t2 : b2 = true ↔ key.val = Text "STOPPING" := is_b2
            by_cases e2 : b2 = true
            · simp only [e2, ite_true]
              have k := t2.mp e2
              step as ⟨ r, is_r0 ⟩
              have is_r : r = true ↔ value.val = Text "1" := is_r0
              rw [is_r, k]
              simp (config := {decide := true}) [Names]
            · simp only [e2, Bool.false_eq_true, ↓reduceIte]
              have n2 : ¬ key.val = Text "STOPPING" := fun h => e2 (t2.mpr h)
              step as ⟨ b3, is_b3 ⟩
              have t3 : b3 = true ↔ key.val = Text "RELOADING" := is_b3
              by_cases e3 : b3 = true
              · simp only [e3, ite_true]
                have k := t3.mp e3
                step as ⟨ r, is_r0 ⟩
                have is_r : r = true ↔ value.val = Text "1" := is_r0
                rw [is_r, k]
                simp (config := {decide := true}) [Names]
              · simp only [e3, Bool.false_eq_true, ↓reduceIte]
                have n3 : ¬ key.val = Text "RELOADING" := fun h => e3 (t3.mpr h)
                step as ⟨ b4, is_b4 ⟩
                have t4 : b4 = true ↔ key.val = Text "WATCHDOG" := is_b4
                by_cases e4 : b4 = true
                · simp only [e4, ite_true]
                  have k := t4.mp e4
                  step as ⟨ r1, is_r10 ⟩
                  have is_r1 : r1 = true ↔ value.val = Text "1" := is_r10
                  by_cases f : r1 = true
                  · simp only [f, ite_true]
                    refine (WP.spec_ok _).mpr ?_
                    simp only [true_iff]
                    right; left; exact ⟨k, Or.inl (is_r1.mp f)⟩
                  · simp only [f, Bool.false_eq_true, ↓reduceIte]
                    step as ⟨ r2, is_r20 ⟩
                    have is_r2 : r2 = true ↔ value.val = Text "trigger" := is_r20
                    rw [is_r2, k]
                    have : ¬ value.val = Text "1" := fun h => f (is_r1.mpr h)
                    simp (config := {decide := true}) [Names, this]
                · simp only [e4, Bool.false_eq_true, ↓reduceIte]
                  have n4 : ¬ key.val = Text "WATCHDOG" := fun h => e4 (t4.mpr h)
                  step as ⟨ b5, is_b5 ⟩
                  have t5 : b5 = true ↔ key.val = Text "STATUS" := is_b5
                  by_cases e5 : b5 = true
                  · simp only [e5, ite_true]
                    refine (WP.spec_ok _).mpr ?_
                    simp only [true_iff]
                    right; right; rw [t5.mp e5]; simp (config := {decide := true})
                  · simp only [e5, Bool.false_eq_true, ↓reduceIte]
                    have n5 : ¬ key.val = Text "STATUS" := fun h => e5 (t5.mpr h)
                    step as ⟨ b6, is_b6 ⟩
                    have t6 : b6 = true ↔ key.val = Text "MONOTONIC_USEC" := is_b6
                    by_cases e6 : b6 = true
                    · simp only [e6, ite_true]
                      refine (WP.spec_ok _).mpr ?_
                      simp only [true_iff]
                      right; right; rw [t6.mp e6]; simp (config := {decide := true})
                    · simp only [e6, Bool.false_eq_true, ↓reduceIte]
                      have n6 : ¬ key.val = Text "MONOTONIC_USEC" := fun h => e6 (t6.mpr h)
                      step as ⟨ b7, is_b7 ⟩
                      have t7 : b7 = true ↔ key.val = Text "ERRNO" := is_b7
                      by_cases e7 : b7 = true
                      · simp only [e7, ite_true]
                        refine (WP.spec_ok _).mpr ?_
                        simp only [true_iff]
                        right; right; rw [t7.mp e7]; simp (config := {decide := true})
                      · simp only [e7, Bool.false_eq_true, ↓reduceIte]
                        have n7 : ¬ key.val = Text "ERRNO" := fun h => e7 (t7.mpr h)
                        step as ⟨ b8, is_b8 ⟩
                        have t8 : b8 = true ↔ key.val = Text "BUSERROR" := is_b8
                        by_cases e8 : b8 = true
                        · simp only [e8, ite_true]
                          refine (WP.spec_ok _).mpr ?_
                          simp only [true_iff]
                          right; right; rw [t8.mp e8]; simp (config := {decide := true})
                        · simp only [e8, Bool.false_eq_true, ↓reduceIte]
                          have n8 : ¬ key.val = Text "BUSERROR" := fun h => e8 (t8.mpr h)
                          step as ⟨ b9, is_b9 ⟩
                          have t9 : b9 = true ↔ key.val = Text "WATCHDOG_USEC" := is_b9
                          rw [t9]
                          constructor
                          · intro k
                            rw [k]
                            simp (config := {decide := true}) [Names]
                          · intro names
                            simp only [Names, List.mem_cons, List.not_mem_nil, or_false] at names
                            rcases names with ⟨h | h | h, _⟩ | ⟨h, _⟩ | h | h | h | h | h
                            · exact absurd h n1
                            · exact absurd h n2
                            · exact absurd h n3
                            · exact absurd h n4
                            · exact absurd h n5
                            · exact absurd h n6
                            · exact absurd h n7
                            · exact absurd h n8
                            · exact h
        · intro r h
          rw [h]
          exact ⟨fun n => ⟨plain, n⟩, fun p => p.2⟩

/-- **`allowed` answers exactly for the lines of `Allowed`.** -/
theorem allowed_is_what_it_says : AllowedIsWhatItSays := allowed_answers

/-- A name that is not on the list gives no allowed line. -/
theorem name_not_listed {word : String} (value : List Std.U8)
    (no_equals : 61#u8 ∉ Text word) (not_listed : ¬ Names (Text word) value) :
    ¬ Allowed (Text word ++ 61#u8 :: value) := by
  rw [allowed_of_cut no_equals]
  exact fun h => not_listed h.2.2

theorem the_engines_names_are_never_allowed : TheEnginesNamesAreNeverAllowed := by
  intro value
  have a : Text "MAINPID=" ++ value = Text "MAINPID" ++ 61#u8 :: value := by
    rw [show Text "MAINPID=" = Text "MAINPID" ++ [61#u8] by decide]; simp
  have b : Text "FDSTORE=" ++ value = Text "FDSTORE" ++ 61#u8 :: value := by
    rw [show Text "FDSTORE=" = Text "FDSTORE" ++ [61#u8] by decide]; simp
  have c : Text "NOTIFYACCESS=" ++ value = Text "NOTIFYACCESS" ++ 61#u8 :: value := by
    rw [show Text "NOTIFYACCESS=" = Text "NOTIFYACCESS" ++ [61#u8] by decide]; simp
  have d : Text "FDNAME=" ++ value = Text "FDNAME" ++ 61#u8 :: value := by
    rw [show Text "FDNAME=" = Text "FDNAME" ++ [61#u8] by decide]; simp
  rw [a, b, c, d]
  refine ⟨?_, ?_, ?_, ?_⟩
  all_goals exact name_not_listed value (by decide) (by simp (config := {decide := true}) [Names])

end NotifyCore
