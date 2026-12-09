-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: facts about the table of the options of `-v` that no option breaks: an
-- option is at one place of the table only, and an option that is at a place that takes a value is
-- no propagation, runtime option or ignored one.
-- Why it is needed: `option_item` acts on the first place the option matches, and the claim is
-- about all the places.
-- Read before this file: Spec.lean.
import VolspecCore.Spec
open Aeneas Aeneas.Std Result velarx_volspec_core
namespace VolspecCore

set_option maxRecDepth 100000

private theorem exact_exact : ∀ a, a < 6 → ∀ b, b < 6 → OptionTable[a]! = OptionTable[b]! → a = b := by
  decide
private theorem exact_prefix : ∀ a, a < 6 → ∀ b, 6 ≤ b → b < 9 → ¬ (OptionTable[b]! <+: OptionTable[a]!) := by
  decide
private theorem exact_fold : ∀ a, a < 6 → ∀ b, 9 ≤ b → b < 16 → (OptionTable[a]!).map Fold ≠ OptionTable[b]! := by
  decide
private theorem prefix_prefix : ∀ a, 6 ≤ a → a < 9 → ∀ b, 6 ≤ b → b < 9 →
    (OptionTable[a]! <+: OptionTable[b]! ∨ OptionTable[b]! <+: OptionTable[a]!) → a = b := by
  decide
private theorem prefix_fold : ∀ a, 6 ≤ a → a < 9 → ∀ b, 9 ≤ b → b < 16 →
    ¬ ((OptionTable[a]!).map Fold <+: OptionTable[b]!) := by
  decide
private theorem fold_fold : ∀ a, 9 ≤ a → a < 16 → ∀ b, 9 ≤ b → b < 16 →
    OptionTable[a]! = OptionTable[b]! → a = b := by
  decide
private theorem prefix_other : ∀ a, 6 ≤ a → a < 9 →
    ∀ w ∈ PropagationWords ++ RuntimeWords ++ IgnoredWords,
      ¬ ((OptionTable[a]!).map Fold <+: w) := by
  decide

private theorem uq_ee {a b : Nat} {p : List Nat} (a6 : a < 6) (ha : p = OptionTable[a]!) (b6 : b < 6)
    (hb : p = OptionTable[b]!) : a = b := exact_exact a a6 b b6 (ha.symm.trans hb)

private theorem uq_ep {a b : Nat} {p r : List Nat} (a6 : a < 6) (ha : p = OptionTable[a]!) (b6 : 6 ≤ b)
    (b9 : b < 9) (hb : p = OptionTable[b]! ++ r) : False :=
  exact_prefix a a6 b b6 b9 ⟨r, (ha.symm.trans hb).symm⟩

private theorem uq_ef {a b : Nat} {p : List Nat} (a6 : a < 6) (ha : p = OptionTable[a]!) (b9 : 9 ≤ b)
    (b16 : b < 16) (hb : p.map Fold = OptionTable[b]!) : False :=
  exact_fold a a6 b b9 b16 (by rw [← ha]; exact hb)

private theorem uq_pp {a b : Nat} {p r r' : List Nat} (a6 : 6 ≤ a) (a9 : a < 9) (ha : p = OptionTable[a]! ++ r)
    (b6 : 6 ≤ b) (b9 : b < 9) (hb : p = OptionTable[b]! ++ r') : a = b := by
  have p1 : OptionTable[a]! <+: p := ⟨r, ha.symm⟩
  have p2 : OptionTable[b]! <+: p := ⟨r', hb.symm⟩
  exact prefix_prefix a a6 a9 b b6 b9 (List.prefix_or_prefix_of_prefix p1 p2)

private theorem uq_pf {a b : Nat} {p r : List Nat} (a6 : 6 ≤ a) (a9 : a < 9) (ha : p = OptionTable[a]! ++ r)
    (b9 : 9 ≤ b) (b16 : b < 16) (hb : p.map Fold = OptionTable[b]!) : False := by
  apply prefix_fold a a6 a9 b b9 b16
  refine ⟨r.map Fold, ?_⟩
  rw [← hb, ha, List.map_append]

private theorem uq_ff {a b : Nat} {p : List Nat} (a9 : 9 ≤ a) (a16 : a < 16) (ha : p.map Fold = OptionTable[a]!)
    (b9 : 9 ≤ b) (b16 : b < 16) (hb : p.map Fold = OptionTable[b]!) : a = b :=
  fold_fold a a9 a16 b b9 b16 (ha.symm.trans hb)

/-- The options of `-v` are at one place of the table only. -/
theorem optmatch_unique {a b : Nat} {p : List Nat} (ha : OptMatch a p) (hb : OptMatch b p) : a = b := by
  rcases ha with ⟨a6, ha⟩ | ⟨a6, a9, r, ha⟩ | ⟨a9, a16, ha⟩ <;>
  rcases hb with ⟨b6, hb⟩ | ⟨b6, b9, r', hb⟩ | ⟨b9, b16, hb⟩
  · exact uq_ee a6 ha b6 hb
  · exact (uq_ep a6 ha b6 b9 hb).elim
  · exact (uq_ef a6 ha b9 b16 hb).elim
  · exact (uq_ep b6 hb a6 a9 ha).elim
  · exact uq_pp a6 a9 ha b6 b9 hb
  · exact (uq_pf a6 a9 ha b9 b16 hb).elim
  · exact (uq_ef b6 hb a9 a16 ha).elim
  · exact (uq_pf b6 b9 hb a9 a16 ha).elim
  · exact uq_ff a9 a16 ha b9 b16 hb

/-- The `k`-th element of a list that has one is in it. -/
theorem getb_mem (l : List (List Nat)) (k : Nat) (h : k < l.length) : l[k]! ∈ l := by
  have : l[k]! = l[k] := by simp [getElem!_pos, h]
  rw [this]; exact List.getElem_mem h

/-- An option at a place that takes a value is no propagation, runtime option or ignored one. -/
theorem optmatch_prefix_not_other {a : Nat} {p : List Nat} (a6 : 6 ≤ a) (a9 : a < 9)
    (ha : OptMatch a p) : ¬ OtherOption p := by
  obtain ⟨r, e⟩ : ∃ r, p = OptionTable[a]! ++ r := by
    rcases ha with ⟨h, _⟩ | ⟨_, _, r, e⟩ | ⟨h, _⟩
    · omega
    · exact ⟨r, e⟩
    · omega
  have pre : (OptionTable[a]!).map Fold <+: p.map Fold := ⟨r.map Fold, by rw [e, List.map_append]⟩
  rintro (⟨k, hk, h⟩ | ⟨k, hk, h⟩ | ⟨k, hk, h⟩) <;> rw [h] at pre <;>
  refine prefix_other a a6 a9 _ ?_ pre
  · simp only [List.mem_append]
    exact Or.inl (Or.inl (getb_mem _ _ (by simp [PropagationWords]; omega)))
  · simp only [List.mem_append]
    exact Or.inl (Or.inr (getb_mem _ _ (by simp [RuntimeWords]; omega)))
  · simp only [List.mem_append]
    exact Or.inr (getb_mem _ _ (by simp [IgnoredWords]; omega))



theorem optmatch_lt {k : Nat} {p : List Nat} (h : OptMatch k p) : k < 16 := by
  rcases h with ⟨h, _⟩ | ⟨_, h, _⟩ | ⟨_, h, _⟩ <;> omega

/-- An option that first matches the place `k` is a table option exactly when the value that place
takes (if it does) has no `,`. -/
theorem table_option_first {k : Nat} {p : List Nat} (hk : OptMatch k p) :
    TableOption p ↔ (6 ≤ k → k < 9 → 44 ∉ p) := by
  constructor
  · rintro (⟨i, _, hi, c⟩ | other)
    · rw [optmatch_unique hk hi]; exact c
    · intro h6 h9; exact absurd other (optmatch_prefix_not_other h6 h9 hk)
  · intro c
    exact Or.inl ⟨k, optmatch_lt hk, hk, c⟩

/-- An option that matches no place of the table is a table option exactly when it is a propagation,
a runtime option or an ignored one. -/
theorem table_option_none {p : List Nat} (h : ∀ k, k < 16 → ¬ OptMatch k p) :
    TableOption p ↔ OtherOption p := by
  constructor
  · rintro (⟨i, hi, m, _⟩ | other)
    · exact absurd m (h i hi)
    · exact other
  · exact Or.inr

/-- An option that first matches the place `k` is `bind` or `rbind` exactly when `k` is 14 or 15. -/
theorem isrec_first {k : Nat} {p : List Nat} (hk : OptMatch k p) : IsRecursion p ↔ (k = 14 ∨ k = 15) := by
  constructor
  · rintro (h | h)
    · exact Or.inl (optmatch_unique hk h)
    · exact Or.inr (optmatch_unique hk h)
  · rintro (rfl | rfl)
    · exact Or.inl hk
    · exact Or.inr hk

theorem not_isrec_none {p : List Nat} (h : ∀ k, k < 16 → ¬ OptMatch k p) : ¬ IsRecursion p := by
  rintro (m | m)
  · exact h 14 (by omega) m
  · exact h 15 (by omega) m

end VolspecCore
