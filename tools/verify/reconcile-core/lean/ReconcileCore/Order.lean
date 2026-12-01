-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that `Before`, the order of keys of Spec.lean, is an order: no key is
-- before itself, `Before` goes on from a key to the next (it is transitive), no two keys are
-- before each other, and of two keys one is before the other or they are the same.
--
-- Why it is needed: `difference` walks two sets in order and takes a key away from the first when
-- it finds it in the second.  That is exact only because each set is increasing: what is behind
-- the place in one set is before what is ahead in the other.  The proofs of ReconcileCore/Compare.lean
-- and ReconcileCore/Difference.lean use these four facts, and `before_append` (a common beginning
-- changes nothing).
--
-- Read before this file: ReconcileCore/Spec.lean.
--
-- Notation: `induction l generalizing m` proves a statement for every list `l` from the same
-- statement for the shorter list, for every `m`; `cases h` takes the ways a fact `h` can be true
-- apart; `a :: l` is the list `l` with `a` before it.
import ReconcileCore.Spec
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- The empty key is before every other. -/
theorem before_empty {l : List Std.U8} (not_empty : l ≠ []) : Before [] l := by
  cases l with
  | nil => exact absurd rfl not_empty
  | cons b bs => exact Before.shorter b bs

/-- **No key is before itself.** -/
theorem before_irrefl : ∀ (l : List Std.U8), ¬ Before l l := by
  intro l
  induction l with
  | nil => intro h; cases h
  | cons a xs ih =>
    intro h
    cases h with
    | smaller _ _ _ _ lt => exact absurd lt (Nat.lt_irrefl _)
    | same _ _ _ rest => exact ih rest

/-- **`Before` is transitive.** -/
theorem before_trans : ∀ {a b c : List Std.U8}, Before a b → Before b c → Before a c := by
  intro a b c ab bc
  induction ab generalizing c with
  | shorter x xs =>
    cases bc with
    | smaller _ z _ zs _ => exact Before.shorter z zs
    | same _ _ zs _ => exact Before.shorter x zs
  | smaller x y xs ys lt =>
    cases bc with
    | smaller _ z _ zs lt2 => exact Before.smaller x z xs zs (Nat.lt_trans lt lt2)
    | same _ _ zs _ => exact Before.smaller x y xs zs lt
  | same x xs ys rest ih =>
    cases bc with
    | smaller _ z _ zs lt => exact Before.smaller x z xs zs lt
    | same _ _ zs rest2 => exact Before.same x xs zs (ih rest2)

/-- **No two keys are before each other.** -/
theorem before_asymm {a b : List Std.U8} (ab : Before a b) : ¬ Before b a :=
  fun ba => before_irrefl a (before_trans ab ba)

/-- **Of two keys, one is before the other, or they are the same.** -/
theorem before_total : ∀ (a b : List Std.U8), a = b ∨ Before a b ∨ Before b a := by
  intro a
  induction a with
  | nil =>
    intro b
    cases b with
    | nil => exact Or.inl rfl
    | cons y ys => exact Or.inr (Or.inl (Before.shorter y ys))
  | cons x xs ih =>
    intro b
    cases b with
    | nil => exact Or.inr (Or.inr (Before.shorter x xs))
    | cons y ys =>
      by_cases same : x = y
      · subst same
        rcases ih ys with rest | rest | rest
        · exact Or.inl (by rw [rest])
        · exact Or.inr (Or.inl (Before.same x xs ys rest))
        · exact Or.inr (Or.inr (Before.same x ys xs rest))
      · have : x.val < y.val ∨ y.val < x.val := by
          have : x.val ≠ y.val := fun h => same (UScalar.eq_of_val_eq h)
          omega
        rcases this with lt | lt
        · exact Or.inr (Or.inl (Before.smaller x y xs ys lt))
        · exact Or.inr (Or.inr (Before.smaller y x ys xs lt))

/-- **A common beginning changes nothing**: two keys that begin with the same bytes are in the
order of what follows. -/
theorem before_append (pre : List Std.U8) {a b : List Std.U8} :
    Before (pre ++ a) (pre ++ b) ↔ Before a b := by
  induction pre with
  | nil => simp
  | cons x xs ih =>
    constructor
    · intro h
      cases h with
      | smaller _ _ _ _ lt => exact absurd lt (Nat.lt_irrefl _)
      | same _ _ _ rest => exact ih.mp rest
    · intro h
      exact Before.same x _ _ (ih.mpr h)

end ReconcileCore
