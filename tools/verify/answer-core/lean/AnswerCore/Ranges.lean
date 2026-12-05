-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the small functions of crates/answer-core (the mapping, the label, the flags of the monitor, the
-- width of a mount) and the ranges: `fits`, `overlap` and `followers`.
--
-- Why it is needed: each is proved once as a statement of Spec.lean, or as a fact the places and the clash are proved
-- from.
--
-- Read before this file: AnswerCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`.  `step as ⟨ a, h ⟩` goes through one line of the Rust function
-- that calls a function proved before, and names what it says; `scalar_tac` and `omega` prove facts
-- about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at every round,
-- and a MEASURE, a number that falls at every round, which is why the loop ends.
import AnswerCore.Spec
open Aeneas Aeneas.Std Result velarx_answer_core
namespace AnswerCore

theorem check_idmap_answers (ask : AskedIds) (plan_maps : Bool) (idmap : Idmap) (labelled : Bool) :
    check_idmap ask plan_maps idmap labelled ⦃ r =>
      r = core.result.Result.Ok () ↔
        (labelled = true → ask.label = true) ∧
        (idmap = Idmap.Mount → ask.idmap_mount = true ∧ plan_maps = true) ∧
        (idmap = Idmap.None → ask.mapped = false ∧ plan_maps = false) ∧
        (idmap = Idmap.Applied → ask.mapped = true ∧ plan_maps = false) ⦄ := by
  unfold check_idmap
  obtain ⟨mapped, idmap_mount, label⟩ := ask
  cases mapped <;> cases idmap_mount <;> cases label <;> cases plan_maps <;> cases idmap <;>
    cases labelled <;>
    simp [Idmap.Insts.CoreCmpPartialEqIdmap.eq, Idmap.read_discriminant]

/-- **`plan_idmap`**: true exactly for `Mount`. -/
theorem plan_idmap_answers (idmap : Idmap) :
    plan_idmap idmap ⦃ r => r = true ↔ idmap = Idmap.Mount ⦄ := by
  unfold plan_idmap
  cases idmap <;> simp [Idmap.Insts.CoreCmpPartialEqIdmap.eq, Idmap.read_discriminant]

theorem label_missing_answers (asked labelled : Bool) :
    label_missing asked labelled ⦃ r => r = true ↔ asked = true ∧ labelled = false ⦄ := by
  unfold label_missing
  cases asked <;> cases labelled <;> simp

theorem way_of_answers (v : Verity) :
    way_of v ⦃ w => (w.kernel_verity = true ↔ v ≠ Verity.None) ∧ (w.on_open = true ↔ v = Verity.OnOpen) ⦄ := by
  unfold way_of
  cases v <;> simp [Verity.Insts.CoreCmpPartialEqVerity.eq, Verity.read_discriminant,
    core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default]

theorem server_missing_answers (on_open server : Bool) :
    server_missing on_open server ⦃ r => r = true ↔ on_open = true ∧ server = false ⦄ := by
  unfold server_missing
  cases on_open <;> cases server <;> simp

/-- **`width`** is 1 and one for a server and one for a lease; it always returns. -/
@[step]
theorem width_answers (server lease : Bool) :
    width server lease ⦃ r => r.val = widthOf server lease ⦄ := by
  unfold width
  cases server <;> cases lease <;> simp [widthOf] <;> step*

@[step]
theorem fits_answers (index : Std.U32) (server lease : Bool) (max : Std.U32) :
    fits index server lease max ⦃ r => r = true ↔ index.val + widthOf server lease ≤ max.val ⦄ := by
  unfold fits
  step*

theorem widthOf_pos (server lease : Bool) : 1 ≤ widthOf server lease := by
  cases server <;> cases lease <;> simp [widthOf]

/-- Two ranges share a place exactly when each starts before the other ends. -/
theorem shares_iff (a b : Range) :
    Shares a b ↔ a.index.val < b.index.val + widthOf b.server b.lease ∧
      b.index.val < a.index.val + widthOf a.server a.lease := by
  have wa := widthOf_pos a.server a.lease
  have wb := widthOf_pos b.server b.lease
  constructor
  · rintro ⟨p, h1, h2, h3, h4⟩
    omega
  · rintro ⟨h1, h2⟩
    exact ⟨max a.index.val b.index.val, by omega, by omega, by omega, by omega⟩

@[step]
theorem overlap_answers (a b : Range) :
    overlap a b ⦃ r => r = true ↔ Shares a b ⦄ := by
  unfold overlap
  step*
  all_goals
    rw [shares_iff]
    simp only [decide_eq_true_eq, Bool.false_eq_true, false_iff]
    scalar_tac

theorem followers_answers (index : Std.U32) (server lease : Bool) (max : Std.U32) :
    followers index server lease max ⦃ r =>
      (r = none ↔ ¬ index.val + widthOf server lease ≤ max.val) ∧
      ∀ f, r = some f →
        (f.server = none ∧ server = false ∨ ∃ p, f.server = some p ∧ server = true ∧ p.val = index.val + 1) ∧
        (f.lease = none ∧ lease = false ∨
          ∃ p, f.lease = some p ∧ lease = true ∧
            p.val = index.val + 1 + (if server then 1 else 0)) ⦄ := by
  unfold followers
  step as ⟨ b, is_b ⟩
  by_cases fit : index.val + widthOf server lease ≤ max.val
  · have b_true : b = true := is_b.mpr fit
    simp only [b_true, ite_true]
    cases server <;> cases lease <;> simp [widthOf] at fit <;> step* <;> simp_all [widthOf] <;> step* <;> simp_all
  · have b_false : b = false := by
      cases h : b
      · rfl
      · exact absurd (is_b.mp h) fit
    simp only [b_false, Bool.false_eq_true, ite_false]
    refine (WP.spec_ok _).mpr ⟨by simp [fit], fun f is_f => by cases is_f⟩

end AnswerCore
