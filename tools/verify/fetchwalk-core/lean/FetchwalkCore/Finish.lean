-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of the claim about `finish`, how the walk of a batch ends.
-- Why it is needed: the pull must succeed exactly when every file is given, and name the first
-- file that is not.
-- Read before this file: Spec.lean, Wanted.lean.
-- Notation: as in Spec.lean and Wanted.lean.
import Steps
import Lists
import FetchwalkCore.Spec
import FetchwalkCore.Wanted
open Aeneas Aeneas.Std Result ControlFlow velarx_fetchwalk_core
namespace FetchwalkCore

theorem mem_below (handed : List Bool) (n k : Nat) : k ∈ Below handed n ↔ k < n ∧ Off handed k := by
  unfold Below
  simp [List.mem_filter, List.mem_range]

theorem mem_not_handed (handed : List Bool) (k : Nat) :
    k ∈ NotHanded handed ↔ k < handed.length ∧ Off handed k := by
  simp [NotHanded, List.mem_filter, List.mem_range]

theorem off_not_on (handed : List Bool) (k : Nat) : Off handed k → ¬ On handed k := by
  intro h h'
  unfold Off at h
  unfold On at h'
  rw [h] at h'
  cases h'

/-- Every flag is set exactly when no place is left. -/
theorem not_handed_nil_iff (handed : List Bool) :
    NotHanded handed = [] ↔ ∀ i, i < handed.length → On handed i := by
  constructor
  · intro nil i inside
    have flag : handed[i]? = some handed[i] := List.getElem?_eq_getElem inside
    cases hb : handed[i] with
    | true => unfold On; rw [flag, hb]
    | false =>
      have : i ∈ NotHanded handed := by
        rw [mem_not_handed]
        refine ⟨inside, ?_⟩
        unfold Off; rw [flag, hb]
      rw [nil] at this
      cases this
  · intro all
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro k mem
    rw [mem_not_handed] at mem
    exact off_not_on handed k mem.2 (all k mem.1)

/-- The first place not handed is the head of the places not handed. -/
theorem head_is_first (handed : List Bool) (x : Nat) (rest : List Nat)
    (h : NotHanded handed = x :: rest) : FirstNotHanded handed x := by
  have mem : x ∈ NotHanded handed := by rw [h]; simp
  rw [mem_not_handed] at mem
  refine ⟨mem.2, fun k below => ?_⟩
  have sorted : (NotHanded handed).Pairwise (· < ·) := by
    unfold NotHanded
    exact List.Pairwise.filter _ List.pairwise_lt_range
  rw [h] at sorted
  have inside : k < handed.length := by have := mem.1; omega
  have flag : handed[k]? = some handed[k] := List.getElem?_eq_getElem inside
  cases hb : handed[k] with
  | true => unfold On; rw [flag, hb]
  | false =>
    exfalso
    have mk : k ∈ NotHanded handed := by
      rw [mem_not_handed]
      refine ⟨inside, ?_⟩
      unfold Off; rw [flag, hb]
    rw [h] at mk
    rcases List.mem_cons.mp mk with e | inrest
    · omega
    · have := (List.pairwise_cons.mp sorted).1 k inrest
      omega

theorem first_unique (handed : List Bool) (a b : Nat) (ha : FirstNotHanded handed a)
    (hb : FirstNotHanded handed b) : a = b := by
  rcases Nat.lt_trichotomy a b with lt | eq | gt
  · exact absurd (hb.2 a lt) (off_not_on handed a ha.1)
  · exact eq
  · exact absurd (ha.2 b gt) (off_not_on handed b hb.1)

theorem finish_says : TheEndOfABatch := by
  intro handed failed tripped1
  unfold finish
  apply WP.spec_bind (wanted_says handed)
  intro missing hm
  try dsimp only
  by_cases hz : alloc.vec.Vec.len missing = 0#usize
  · have empty := hz
    simp only [hz, ↓reduceIte]
    have h0 : missing.length = 0 := by
      have := alloc.vec.Vec.len_val missing
      scalar_tac
    have hnil : NotHanded handed.val = [] := by
      rw [← hm]
      have : missing.val = [] := List.length_eq_zero_iff.mp h0
      rw [this]; rfl
    have hall := (not_handed_nil_iff handed.val).mp hnil
    have nofirst : ∀ i : Std.Usize, ¬ FirstNotHanded handed.val i.val := by
      intro i ⟨off, _⟩
      have inside : i.val < handed.val.length := (List.getElem?_eq_some_iff.mp off).1
      exact off_not_on _ _ off (hall i.val inside)
    refine (WP.spec_ok _).mpr ?_
    refine ⟨⟨fun _ => hall, fun _ => rfl⟩, ?_, ?_, ?_⟩ <;> intro i <;> simp [nofirst i]
  · have nonempty := hz
    simp only [hz, ↓reduceIte]
    have pos : 0 < missing.length := by
      have := alloc.vec.Vec.len_val missing
      scalar_tac
    step as ⟨ i1, hi1 ⟩
    obtain ⟨x, rest, hx⟩ : ∃ x rest, missing.val = x :: rest :=
      List.exists_cons_of_ne_nil (List.ne_nil_of_length_pos pos)
    have hi1x : i1 = x := by rw [hi1]; simp [hx]
    have hhead : NotHanded handed.val = i1.val :: rest.map (fun i => i.val) := by
      rw [← hm, hx, hi1x]; rfl
    have first1 := head_is_first handed.val i1.val _ hhead
    have hfirst : ∀ i : Std.Usize, FirstNotHanded handed.val i.val ↔ i1 = i := fun i =>
      ⟨fun h => UScalar.val_eq_imp _ _ (first_unique _ _ _ first1 h), fun h => h ▸ first1⟩
    have hnot : ¬ ∀ i, i < handed.length → On handed.val i := by
      intro all
      have inside : i1.val < handed.val.length := (List.getElem?_eq_some_iff.mp first1.1).1
      exact off_not_on _ _ first1.1 (all i1.val inside)
    cases failed <;> cases tripped1 <;> simp [WP.spec_ok, hfirst, hnot]

end FetchwalkCore
