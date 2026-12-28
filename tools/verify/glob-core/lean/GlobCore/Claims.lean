-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims of Spec.lean, from the facts of Glob.lean,
-- Parts.lean, Back.lean and Clean.lean.
-- Why it is needed: Theorems.lean ties each claim to its proof.
-- Read before this file: Spec.lean.
import Steps
import GlobCore.Back
import GlobCore.Clean
open Aeneas Aeneas.Std Result velarx_glob_core
set_option linter.unusedSimpArgs false
namespace GlobCore

theorem class_returns : ClassReturns := fun p c =>
  WP.spec_mono (class_spec p c) (fun _ _ => trivial)

theorem glob_returns : GlobReturns := fun p n classes =>
  WP.spec_mono (glob_spec p n classes) (fun _ _ => trivial)

theorem glob_is_the_reference : GlobIsTheReference := glob_spec

theorem the_class_is_gos : TheClassIsGos := by
  intro p c
  refine WP.spec_mono (class_spec p c) (fun r h => ?_)
  match r, h with
  | none, h => exact h
  | some (_, _), h => exact ⟨h.1, h.2.1⟩

/-- A pattern that is one class matches a name of one character as the class holds it. -/
theorem match_one_class (t : List Nat) (c : Nat) (m : Bool)
    (class_ : ClassOf c t = some (m, [])) : Match true (91 :: t) [c] ↔ m = true := by
  rw [match_one (by simp)]
  cases m <;> simp [One, class_, match_nil_name]

theorem an_exclamation_mark_is_a_member : AnExclamationMarkIsAMember := by
  intro p n x c hp hn h93
  refine WP.spec_mono (glob_spec p n true) (fun r h => ?_)
  have class_ : ClassOf c [33, x, 93] = some (decide (33 = c) || decide (x = c), []) := by
    by_cases h45 : x = 45
    · subst h45
      simp [ClassOf, FirstItem, Items]
    · simp [ClassOf, FirstItem, Items, h45, h93]
  rw [h, hp, hn, match_one_class _ c _ class_]
  simp only [Bool.or_eq_true, decide_eq_true_eq]
  omega

theorem a_first_bracket_is_a_member : AFirstBracketIsAMember := by
  intro p n c hp hn
  refine WP.spec_mono (glob_spec p n true) (fun r h => ?_)
  have class_ : ClassOf c [93, 93] = some (decide (93 = c), []) := by
    simp [ClassOf, FirstItem, Items]
  rw [h, hp, hn, match_one_class _ c _ class_]
  simp only [decide_eq_true_eq]
  exact eq_comm

theorem a_caret_negates : ACaretNegates := by
  intro p n x c hp hn
  refine WP.spec_mono (glob_spec p n true) (fun r h => ?_)
  have class_ : ClassOf c [94, x, 93] = some (!decide (x = c), []) := by
    simp [ClassOf, FirstItem, Items]
  rw [h, hp, hn, match_one_class _ c _ class_]
  simp only [Bool.not_eq_true', decide_eq_false_iff_not]
  exact ne_comm

theorem without_classes_a_bracket_is_itself : WithoutClassesABracketIsItself := by
  intro p n q hp
  refine WP.spec_mono (glob_spec p n false) (fun r h => ?_)
  rw [h, hp]
  cases hn : Codes n with
  | nil => simp [match_nil_name]
  | cons c t =>
    rw [match_one (by simp)]
    by_cases e : 91 = c
    · subst e
      simp [One]
    · simp [One, e, Ne.symm e]

theorem match_parts_is_the_reference : MatchPartsIsTheReference := match_parts_spec

theorem ignored_is_the_reference : IgnoredIsTheReference := ignored_spec

theorem may_take_back_returns : MayTakeBackReturns := fun patterns dir =>
  WP.spec_mono (may_take_back_spec patterns dir) (fun _ _ => trivial)

theorem nothing_taken_back_is_missed : NothingTakenBackIsMissed := by
  intro patterns dir path below short is out back
  have lens : path.length = dir.length + below.length := by
    have := congrArg List.length is
    simpa [texts_length] using this
  obtain ⟨o, oe, o_is⟩ := spec_ok_eq (ignored_spec patterns dir (by omega))
  rw [out] at oe
  have o_true : true = o := by simpa using oe
  subst o_true
  obtain ⟨b, be, b_is⟩ := spec_ok_eq (ignored_spec patterns path short)
  rw [back] at be
  have b_false : false = b := by simpa using be
  subst b_false
  have dir_out : Ignored (Patterns patterns) (Texts dir) := o_is.1 rfl
  have path_in : ¬ Ignored (Patterns patterns) (Texts dir ++ below) := by
    rw [← is]
    exact fun h => Bool.false_ne_true (b_is.2 h)
  obtain ⟨may, me, may_is⟩ := spec_ok_eq (may_take_back_spec patterns dir)
  rw [me]
  cases may
  swap
  · rfl
  exfalso
  obtain ⟨pat, mem, hit, not⟩ := taken_back _ _ _ dir_out path_in
  obtain ⟨x, xm, xe⟩ := List.mem_map.1 mem
  simp only [Prod.mk.injEq] at xe
  obtain ⟨xp, xn⟩ := xe
  obtain ⟨lits, tail, e, t, lit, start⟩ := may_is rfl x xm xn
  rw [xp] at e
  have nonempty : Texts dir ≠ [] := by
    obtain ⟨_, p0, _, _, ⟨k, pos, le, _⟩, _⟩ := dir_out
    intro h
    rw [h] at le
    simp at le
    omega
  obtain ⟨k, pos, le, m⟩ := hit
  have longer : (Texts dir).length < k := by
    apply Nat.lt_of_not_le
    intro h
    exact not ⟨k, pos, h, by rwa [List.take_append_of_le_length h] at m⟩
  rw [e] at m not
  exact start nonempty (hit_below t k nonempty longer le (List.prefix_append _ _) m not lit)

theorem a_dot_dot_only_leads : ADotDotOnlyLeads := pattern_components_spec

end GlobCore
