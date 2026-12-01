-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `first_clash` answers: the two nested loops that look for the first mount that shares a
-- descriptor with one before it.
--
-- Why it is needed: the monitor refuses a plan with two mounts that share a descriptor; the claims say it finds one
-- exactly when there is one, and names the first.
--
-- Read before this file: AnswerCore/Spec.lean, AnswerCore/TheRanges.lean (`overlap`) and AnswerCore/ThePlaces.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`.  `step as ⟨ a, h ⟩` goes through one line of the Rust function
-- that calls a function proved before, and names what it says; `scalar_tac` and `omega` prove facts
-- about numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at every round,
-- and a MEASURE, a number that falls at every round, which is why the loop ends.
import AnswerCore.ThePlaces
open Aeneas Aeneas.Std Result velarx_answer_core
namespace AnswerCore

/-- No two ranges of the first `n` places of the list share a descriptor. -/
def NoShare (ranges : List Range) (n : Nat) : Prop :=
  ∀ (i j : Nat) (a b : Range), i < j → j < n → ranges[i]? = some a → ranges[j]? = some b →
    ¬ Shares a b

/-- What a clash `c` says of the list. -/
def ClashProps (ranges : List Range) (c : Clash) : Prop :=
  c.earlier.val < c.later.val ∧
  (∃ (a b : Range), ranges[c.earlier.val]? = some a ∧ ranges[c.later.val]? = some b ∧ Shares a b) ∧
  NoShare ranges c.later.val ∧
  ∀ (i : Nat) (a b : Range), i < c.earlier.val → ranges[i]? = some a →
    ranges[c.later.val]? = some b → ¬ Shares a b

theorem first_clash_inner_answers (ranges : Slice Range) (later earlier0 : Std.Usize)
    (inside : later.val < ranges.length) (start : earlier0.val ≤ later.val) :
    first_clash_loop0_loop0 ranges later earlier0 ⦃ r =>
      earlier0.val ≤ r.val ∧ r.val ≤ later.val ∧
      (∀ (k : Nat) (a b : Range), earlier0.val ≤ k → k < r.val → ranges.val[k]? = some a →
        ranges.val[later.val]? = some b → ¬ Shares a b) ∧
      (r.val < later.val → ∃ (a b : Range), ranges.val[r.val]? = some a ∧
        ranges.val[later.val]? = some b ∧ Shares a b) ⦄ := by
  unfold first_clash_loop0_loop0
  apply loop.spec_decr_nat (fun (e : Std.Usize) => later.val - e.val)
    (fun (e : Std.Usize) =>
      earlier0.val ≤ e.val ∧ e.val ≤ later.val ∧
      ∀ (k : Nat) (a b : Range), earlier0.val ≤ k → k < e.val → ranges.val[k]? = some a →
        ranges.val[later.val]? = some b → ¬ Shares a b)
  · rintro e ⟨from_start, below_later, read⟩
    unfold first_clash_loop0_loop0.body
    by_cases below : e.val < later.val
    · have below' : e < later := by scalar_tac
      simp only [below', ite_true]
      step as ⟨ a, is_a ⟩
      step as ⟨ b, is_b ⟩
      have at_a : ranges.val[e.val]? = some a := by
        rw [is_a]; have : e.val < ranges.val.length := by scalar_tac
        simp [this]
      have at_b : ranges.val[later.val]? = some b := by
        rw [is_b]; have : later.val < ranges.val.length := by scalar_tac
        simp [this]
      step as ⟨ shared, is_shared ⟩
      by_cases yes : shared = true
      · simp only [yes, ite_true]
        refine (WP.spec_ok _).mpr ⟨from_start, below_later, read, fun _ => ⟨a, b, at_a, at_b, is_shared.mp yes⟩⟩
      · obtain rfl : shared = false := by simpa using yes
        simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨ next, is_next ⟩
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        intro k a' b' from_k before_next is_a' is_b'
        rcases Nat.eq_or_lt_of_le (show k ≤ e.val by scalar_tac) with same | before
        · rw [same, at_a] at is_a'
          rw [at_b] at is_b'
          cases is_a'; cases is_b'
          intro sh; exact absurd (is_shared.mpr sh) (by simp)
        · exact read k a' b' from_k before is_a' is_b'
    · have below' : ¬ e < later := by scalar_tac
      simp only [below', ite_false]
      refine (WP.spec_ok _).mpr ⟨from_start, below_later, read, fun small => absurd small below⟩
  · exact ⟨le_refl _, start, fun k a b from_k before => absurd before (by omega)⟩

theorem first_clash_outer_answers (ranges : Slice Range) (later0 : Std.Usize) (found0 : Option Clash)
    (start : (found0 = none ∧ NoShare ranges.val later0.val) ∨
      ∃ c, found0 = some c ∧ ClashProps ranges.val c) :
    first_clash_loop0 ranges later0 found0 ⦃ r =>
      (r = none ∧ NoShare ranges.val ranges.length) ∨ ∃ c, r = some c ∧ ClashProps ranges.val c ⦄ := by
  unfold first_clash_loop0
  apply loop.spec_decr_nat (fun (q : Std.Usize × Option Clash) => ranges.length - q.1.val)
    (fun (q : Std.Usize × Option Clash) =>
      (q.2 = none ∧ NoShare ranges.val q.1.val) ∨ ∃ c, q.2 = some c ∧ ClashProps ranges.val c)
  · rintro ⟨later, found⟩ state
    simp only at state ⊢
    unfold first_clash_loop0.body
    rcases state with ⟨is_none, no_share⟩ | ⟨c, is_some, props⟩
    · subst is_none
      simp only [core.option.Option.is_none, Option.isNone_none, ↓reduceIte]
      by_cases below : later.val < ranges.length
      · have below' : later < Slice.len ranges := by scalar_tac
        simp only [below', ite_true]
        have from_zero : (0#usize).val ≤ later.val := by simp
        step with first_clash_inner_answers ranges later 0#usize below from_zero as ⟨ earlier, from_start, before_later, read, here ⟩
        by_cases clash : earlier < later
        · simp only [clash, ↓reduceIte]
          step as ⟨ next, is_next ⟩
          refine ⟨Or.inr ⟨{ earlier := earlier, later := later }, rfl, ?_⟩, by scalar_tac⟩
          obtain ⟨a, b, ha, hb, sh⟩ := here clash
          refine ⟨clash, ⟨a, b, ha, hb, sh⟩, no_share, ?_⟩
          intro i a' b' lt is_a' is_b'
          exact read i a' b' (Nat.zero_le _) lt is_a' is_b'
        · simp only [clash, ↓reduceIte]
          step as ⟨ next, is_next ⟩
          refine ⟨Or.inl ?_, by scalar_tac⟩
          have same : earlier.val = later.val := by scalar_tac
          intro i j a b lt in_next is_a is_b
          rw [is_next] at in_next
          rcases Nat.eq_or_lt_of_le (show j ≤ later.val by omega) with same_j | before
          · subst same_j
            exact read i a b (Nat.zero_le _) (by omega) is_a is_b
          · exact no_share i j a b lt before is_a is_b
      · have below' : ¬ later < Slice.len ranges := by scalar_tac
        simp only [below', ite_false]
        refine (WP.spec_ok _).mpr (Or.inl ⟨rfl, fun i j a b lt in_len => no_share i j a b lt (by omega)⟩)
    · subst is_some
      simp only [core.option.Option.is_none, Option.isNone_some, Bool.false_eq_true, ↓reduceIte]
      refine (WP.spec_ok _).mpr (Or.inr ⟨c, rfl, props⟩)
  · exact start

/-- **`first_clash` answers** a clash, with the properties of `AClashIsTheFirstOne`, or nothing
exactly when no two ranges share a descriptor. -/
theorem first_clash_answers (ranges : Slice Range) :
    first_clash ranges ⦃ r =>
      (r = none ∧ NoShare ranges.val ranges.length) ∨ ∃ c, r = some c ∧ ClashProps ranges.val c ⦄ := by
  unfold first_clash
  refine first_clash_outer_answers ranges 1#usize none (Or.inl ⟨rfl, ?_⟩)
  intro i j a b lt in_one
  simp at in_one; omega

end AnswerCore
