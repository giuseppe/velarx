-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `compare` answers the order of two keys: `Less` exactly when
-- the first is `Before` the second, `Equal` exactly when they are the same bytes, `Greater` exactly
-- when the second is before the first.
--
-- Why it is needed: `difference` and `verdict` decide on the answer of `compare`; what they do is
-- right only if `compare` says what `Before` says.  The loop walks both keys from their beginning
-- while the bytes are the same; the proof keeps, at every round, that what was walked is the same
-- in both, so that the keys compare as what is left of them.
--
-- Read before this file: ReconcileCore/Spec.lean and ReconcileCore/Order.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `l.take i` is the first `i` bytes of `l`, `l.drop i` is `l` without them.
-- `step` goes through one line of the Rust function; `scalar_tac` and `omega` prove facts about
-- numbers by arithmetic.  A loop is proved with an INVARIANT, a statement true at every round, and
-- a MEASURE, a number that falls at every round, which is why the loop ends.
import ReconcileCore.Order
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- What `compare` says: of the first key and the second, which is before. -/
def Says (r : Order) (a b : List Std.U8) : Prop :=
  (r = Order.Less ↔ Before a b) ∧ (r = Order.Equal ↔ a = b) ∧ (r = Order.Greater ↔ Before b a)

/-- Two keys that begin with the same `i` bytes are in the order of what is left of them. -/
theorem before_of_rest (a b : List Std.U8) (i : Nat) (same : a.take i = b.take i) :
    Before a b ↔ Before (a.drop i) (b.drop i) := by
  calc Before a b
      ↔ Before (a.take i ++ a.drop i) (b.take i ++ b.drop i) := by
        rw [List.take_append_drop, List.take_append_drop]
    _ ↔ Before (a.take i ++ a.drop i) (a.take i ++ b.drop i) := by rw [same]
    _ ↔ Before (a.drop i) (b.drop i) := before_append _

/-- Two keys that begin with the same `i` bytes are the same exactly when what is left is. -/
theorem eq_of_rest (a b : List Std.U8) (i : Nat) (same : a.take i = b.take i) :
    a = b ↔ a.drop i = b.drop i := by
  constructor
  · intro h; rw [h]
  · intro h
    rw [← List.take_append_drop i a, ← List.take_append_drop i b, same, h]

/-- Two keys that begin with the same `i` bytes compare as what is left of them. -/
theorem says_of_rest (a b : List Std.U8) (i : Nat) (same : a.take i = b.take i) (r : Order)
    (rest : Says r (a.drop i) (b.drop i)) : Says r a b := by
  obtain ⟨less, equal, greater⟩ := rest
  exact ⟨less.trans (before_of_rest a b i same).symm, equal.trans (eq_of_rest a b i same).symm,
    greater.trans (before_of_rest b a i same.symm).symm⟩

/-- What `compare` says of the leftovers whose first bytes differ, or one of which is empty. -/
theorem says_ends_empty_empty : Says Order.Equal ([] : List Std.U8) [] := by
  refine ⟨⟨(fun h => by cases h), (fun h => by cases h)⟩, by simp,
    ⟨(fun h => by cases h), (fun h => by cases h)⟩⟩

theorem says_ends_shorter (y : Std.U8) (ys : List Std.U8) : Says Order.Less [] (y :: ys) := by
  refine ⟨by simp [Before.shorter], by simp, ?_⟩
  simp only [reduceCtorEq, false_iff]
  intro h
  cases h

theorem says_ends_longer (x : Std.U8) (xs : List Std.U8) : Says Order.Greater (x :: xs) [] := by
  refine ⟨⟨(fun h => by cases h), (fun h => by cases h)⟩, by simp,
    ⟨(fun _ => Before.shorter x xs), (fun _ => rfl)⟩⟩

theorem says_ends_smaller (x y : Std.U8) (xs ys : List Std.U8) (lt : x.val < y.val) :
    Says Order.Less (x :: xs) (y :: ys) := by
  refine ⟨by simp [Before.smaller x y xs ys lt], ?_, ?_⟩
  · simp only [reduceCtorEq, false_iff]
    intro h
    injection h with hxy
    rw [hxy] at lt
    exact Nat.lt_irrefl _ lt
  · simp only [reduceCtorEq, false_iff]
    intro h
    exact before_asymm (Before.smaller x y xs ys lt) h

theorem says_ends_greater (x y : Std.U8) (xs ys : List Std.U8) (lt : y.val < x.val) :
    Says Order.Greater (x :: xs) (y :: ys) := by
  refine ⟨?_, ?_, by simp [Before.smaller y x ys xs lt]⟩
  · simp only [reduceCtorEq, false_iff]
    intro h
    exact before_asymm (Before.smaller y x ys xs lt) h
  · simp only [reduceCtorEq, false_iff]
    intro h
    injection h with hxy
    rw [hxy] at lt
    exact Nat.lt_irrefl _ lt

/-- The loop of `compare` from the place `i0`, where the two keys begin with the same bytes: what it
answers is what `compare` says of the two keys. -/
theorem compare_loop_answers (a b : Slice Std.U8) (i0 : Std.Usize)
    (inside_a : i0.val ≤ a.length) (inside_b : i0.val ≤ b.length)
    (same : a.val.take i0.val = b.val.take i0.val) :
    compare_loop a b i0 ⦃ r => Says r a.val b.val ⦄ := by
  unfold compare_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => a.length - i.val)
    (fun (i : Std.Usize) =>
      i.val ≤ a.length ∧ i.val ≤ b.length ∧ a.val.take i.val = b.val.take i.val)
  · intro i ⟨inside_a, inside_b, same⟩
    unfold compare_loop.body
    have la : a.val.length = a.length := rfl
    have lb : b.val.length = b.length := rfl
    by_cases below_a : i.val < a.length
    · have below_a' : i < Slice.len a := by scalar_tac
      simp only [below_a', ite_true]
      by_cases below_b : i.val < b.length
      · have below_b' : i < Slice.len b := by scalar_tac
        simp only [below_b', ite_true]
        step as ⟨ x, is_x ⟩
        step as ⟨ y, is_y ⟩
        have left_a : a.val.drop i.val = x :: a.val.drop (i.val + 1) := by
          rw [List.drop_eq_getElem_cons (by omega), is_x]
        have left_b : b.val.drop i.val = y :: b.val.drop (i.val + 1) := by
          rw [List.drop_eq_getElem_cons (by omega), is_y]
        by_cases smaller : x < y
        · simp only [smaller, ite_true]
          refine (WP.spec_ok _).mpr ?_
          apply says_of_rest a.val b.val i.val same
          rw [left_a, left_b]
          exact says_ends_smaller x y _ _ (by scalar_tac)
        · simp only [smaller, ite_false]
          by_cases greater : x > y
          · simp only [greater, ite_true]
            refine (WP.spec_ok _).mpr ?_
            apply says_of_rest a.val b.val i.val same
            rw [left_a, left_b]
            exact says_ends_greater x y _ _ (by scalar_tac)
          · simp only [greater, ite_false]
            step as ⟨ next, is_next ⟩
            have xy : x = y := by
              apply UScalar.eq_of_val_eq
              scalar_tac
            refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
            rw [is_next, List.take_add_one, List.take_add_one, same]
            simp only [List.getElem?_eq_getElem (show i.val < a.val.length by omega),
              List.getElem?_eq_getElem (show i.val < b.val.length by omega), ← is_x, ← is_y, xy]
      · have below_b' : ¬ i < Slice.len b := by scalar_tac
        simp only [below_b', ite_false]
        have at_b : i.val = b.length := by omega
        have rest_b : b.val.drop i.val = [] := List.drop_eq_nil_of_le (by omega)
        have left_a : a.val.drop i.val = a.val[i.val] :: a.val.drop (i.val + 1) :=
          List.drop_eq_getElem_cons (by omega)
        have gt : ¬ Slice.len a < Slice.len b := by simp [Slice.len]; omega
        simp only [gt, ite_false]
        have gt2 : Slice.len a > Slice.len b := by simp [Slice.len]; omega
        simp only [gt2, ite_true]
        refine (WP.spec_ok _).mpr ?_
        apply says_of_rest a.val b.val i.val same
        rw [left_a, rest_b]
        exact says_ends_longer _ _
    · have below_a' : ¬ i < Slice.len a := by scalar_tac
      simp only [below_a', ite_false]
      have at_a : i.val = a.length := by omega
      have rest_a : a.val.drop i.val = [] := List.drop_eq_nil_of_le (by omega)
      by_cases below_b : i.val < b.length
      · have left_b : b.val.drop i.val = b.val[i.val] :: b.val.drop (i.val + 1) := by
          rw [List.drop_eq_getElem_cons (by omega)]
        have lt : Slice.len a < Slice.len b := by simp [Slice.len]; omega
        simp only [lt, ite_true]
        refine (WP.spec_ok _).mpr ?_
        apply says_of_rest a.val b.val i.val same
        rw [rest_a, left_b]
        exact says_ends_shorter _ _
      · have at_b : i.val = b.length := by omega
        have rest_b : b.val.drop i.val = [] := List.drop_eq_nil_of_le (by omega)
        have lt : ¬ Slice.len a < Slice.len b := by simp [Slice.len]; omega
        have gt : ¬ Slice.len a > Slice.len b := by simp [Slice.len]; omega
        simp only [lt, gt, ite_false]
        refine (WP.spec_ok _).mpr ?_
        apply says_of_rest a.val b.val i.val same
        rw [rest_a, rest_b]
        exact says_ends_empty_empty
  · exact ⟨inside_a, inside_b, same⟩

/-- **`compare` says which of two keys is before the other**: `Less`, `Equal` or `Greater`, as
`Before` does. -/
@[step]
theorem compare_says (a b : Slice Std.U8) :
    velarx_reconcile_core.compare a b ⦃ r => Says r a.val b.val ⦄ := by
  unfold velarx_reconcile_core.compare
  exact compare_loop_answers a b 0#usize (by simp) (by simp) (by simp)

end ReconcileCore
