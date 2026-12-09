-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about `offer`: what an event naming an object
-- of a call comes to, and that a file is offered once.
-- Why it is needed: the walk gives each file to the pull once, and this is where it decides it.
-- Read before this file: Spec.lean, Wanted.lean.
-- Notation: as in Spec.lean and Wanted.lean.
import Steps
import FetchwalkCore.Spec
import FetchwalkCore.Wanted
open Aeneas Aeneas.Std Result ControlFlow velarx_fetchwalk_core
namespace FetchwalkCore

theorem offer_says : TheOffer := by
  intro wanted handed taking object bound
  unfold offer
  dsimp only
  split
  · rename_i past
    simp only [WP.spec_ok]
    have past : wanted.length ≤ object.val := by scalar_tac
    refine ⟨fun _ => by simp, ?_, ?_⟩
    · intro i hi
      rw [List.getElem?_eq_none (by omega)] at hi
      simp at hi
    · intro i hi
      rw [List.getElem?_eq_none (by omega)] at hi
      simp at hi
  · rename_i inside
    have below : object.val < wanted.length := by scalar_tac
    step as ⟨ i1, hi1 ⟩
    have at_k : wanted.val[object.val]? = some i1 := by
      rw [List.getElem?_eq_getElem below]; simp [hi1]
    have ⟨bh, bt⟩ := bound i1 (by rw [hi1]; exact List.getElem_mem below)
    step as ⟨ b, hb ⟩
    have flag_h := flag_is handed i1.val bh b hb
    have same : ∀ i : Std.Usize, wanted.val[object.val]? = some i → i1 = i := by
      intro i hi; rw [at_k] at hi; exact Option.some.inj hi
    split
    · rename_i h
      simp only [WP.spec_ok]
      refine ⟨fun h => by omega, ?_, ?_⟩
      · intro i hi _; simp
      · intro i hi nh _
        have := same i hi
        subst this
        exact absurd (flag_h.2.mp h) nh
    · rename_i h
      step as ⟨ b1, hb1 ⟩
      have flag_t := flag_is taking i1.val bt b1 hb1
      split
      · rename_i h1
        simp only [WP.spec_ok]
        refine ⟨fun h => by omega, ?_, ?_⟩
        · intro i hi _; simp
        · intro i hi _ nt
          have := same i hi
          subst this
          exact absurd (flag_t.2.mp h1) nt
      · rename_i h1
        step as ⟨ t1, ht1 ⟩
        refine ⟨fun h => by omega, ?_, ?_⟩
        · intro i hi on
          have := same i hi
          subst this
          rcases on with on | on
          · exact absurd (flag_h.2.mpr on) h
          · exact absurd (flag_t.2.mpr on) h1
        · intro i hi _ _
          have := same i hi
          subst this
          exact ⟨rfl, by rw [ht1, Slice.set_val_eq]⟩

theorem a_file_is_taken_once_proved : AFileIsTakenOnce := by
  intro wanted handed taking taking' object i bound h
  have s1 := offer_says wanted handed taking object bound
  rw [h, WP.spec_ok] at s1
  obtain ⟨c1, c2, c3⟩ := s1
  dsimp only at c1 c2 c3
  have inside : object.val < wanted.length := by
    by_contra hn
    have := (c1 (by omega)).1
    simp at this
  obtain ⟨i0, hi0⟩ : ∃ i0, wanted.val[object.val]? = some i0 :=
    ⟨_, List.getElem?_eq_getElem inside⟩
  have nh : ¬ On handed.val i0.val := fun hh => by
    have := (c2 i0 hi0 (Or.inl hh)).1
    simp at this
  have nt : ¬ On taking.val i0.val := fun hh => by
    have := (c2 i0 hi0 (Or.inr hh)).1
    simp at this
  obtain ⟨e1, e2⟩ := c3 i0 hi0 nh nt
  have same : i = i0 := by
    have := e1
    simp at this
    exact this
  subst same
  have bt0 : i.val < taking.val.length := (bound i (List.mem_of_getElem? hi0)).2
  have hlen : taking'.length = taking.length := by
    show taking'.val.length = taking.val.length
    rw [e2]; simp
  have bound' : ∀ x ∈ wanted.val, x.val < handed.length ∧ x.val < taking'.length := by
    intro x hx
    have := bound x hx
    exact ⟨this.1, by omega⟩
  have on_taken : On taking'.val i.val := by
    unfold On
    rw [e2]
    simp [bt0]
  have s2 := offer_says wanted handed taking' object bound'
  exact WP.spec_mono s2 (fun r ⟨_, c2', _⟩ => by
    obtain ⟨a, b⟩ := c2' i hi0 (Or.inr on_taken)
    exact Prod.ext a b)

end FetchwalkCore
