-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `propagation` and `propagation_word` are inverse on the eight words: what
-- `propagation` finds is the propagation whose word the text is (`propagation_is`), the word of each
-- propagation is found as that propagation, and the eight words are different.
-- Why it is needed: `propagation_says` (Found.lean) only says when `propagation` finds nothing; a
-- `propagation` that answered `Rprivate` for `private` would pass it.
-- Read before this file: Spec.lean, Words.lean, Found.lean.
import VolspecCore.Found
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
set_option linter.unusedTactic false
namespace VolspecCore

/-- The eight words are different. -/
theorem propagation_words_differ : ∀ k, k < 8 → ∀ k', k' < 8 →
    PropagationWords[k]! = PropagationWords[k']! → k = k' := by
  decide +kernel

/-- **What `propagation` finds is the propagation of the word it is given**: when it answers nothing the
word is none of the eight, and when it answers `p` the word is the one at a place of the table whose
propagation is `p`. -/
theorem propagation_is (w : Slice Std.U8) :
    propagation w ⦃ r => (r = none ↔ ∀ k, k < 8 → Bytes w.val ≠ PropagationWords[k]!) ∧
      ∀ p, r = some p → ∃ k : Std.U8, k.val < 8 ∧ propagation_at k = ok p ∧
        Bytes w.val = PropagationWords[k.val]! ⦄ := by
  unfold propagation propagation_loop
  have len_eq : (Slice.len w).val = w.length := by simp [Slice.len, Slice.length]
  apply loop.spec_decr_nat
    (fun (q : Option Propagation × Std.U8) => if q.1.isNone then 9 - q.2.val else 0)
    (fun (q : Option Propagation × Std.U8) => q.2.val ≤ 8 ∧
      (q.1 = none ↔ ∀ k, k < q.2.val → Bytes w.val ≠ PropagationWords[k]!) ∧
      ∀ p, q.1 = some p → ∃ k : Std.U8, k.val < q.2.val ∧ propagation_at k = ok p ∧
        Bytes w.val = PropagationWords[k.val]!)
  · rintro ⟨found, i⟩ ⟨i_le, iff, named⟩
    simp only at i_le iff named
    unfold propagation_loop.body
    dsimp only
    split
    · rename_i is_none
      have found_none : found = none := by simpa using is_none
      split
      · rename_i below
        have below' : i.val < 8 := by simpa [UScalar.lt_equiv] using below
        obtain ⟨p, ww, e1, e2, e3⟩ := propagation_word_says i (by omega)
        rw [e1]; simp only [Std.bind_ok]
        rw [e2]; simp only [Std.bind_ok]
        have lit := is_lit_says w { start := 0#usize, «end» := Slice.len w } ww (by simp) (by simp [len_eq])
        apply Std.WP.spec_bind lit
        intro b1 b1_post
        have whole : Piece (Bytes w.val) 0 (Slice.len w) = Bytes w.val := by
          have : (Slice.len w).val = (Bytes w.val).length := by simp [len_eq, Slice.length]
          simp [Piece, this]
        have z : (0#usize).val = 0 := by scalar_tac
        rw [z] at b1_post
        rw [whole, e3] at b1_post
        cases b1
        · simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨ i2, i2_post ⟩
          refine ⟨by omega, ?_, ?_, ?_⟩
          · rw [found_none]
            constructor
            · intro _ k hk
              by_cases same : k = i.val
              · subst same; intro eq; exact absurd (b1_post.mpr eq) (by simp)
              · exact iff.mp found_none k (by omega)
            · intro _; rfl
          · rw [found_none]
            intro q hq; cases hq
          · simp [found_none]; omega
        · simp only [↓reduceIte, Std.bind_ok]
          step as ⟨ i2, i2_post ⟩
          have eq := b1_post.mp rfl
          refine ⟨by omega, ?_, ?_, by simp [found_none]; omega⟩
          · constructor
            · intro h; cases h
            · intro all
              exact absurd eq (all i.val (by omega))
          · intro q hq
            have : p = q := by simpa using hq
            subst this
            exact ⟨i, by omega, e1, eq⟩
      · rename_i not_below
        have i8 : i.val = 8 := by
          have : ¬ i.val < 8 := by simpa [UScalar.lt_equiv] using not_below
          omega
        simp only [WP.spec_ok]
        rw [i8] at iff named
        refine ⟨iff, ?_⟩
        intro q hq
        rw [found_none] at hq; cases hq
    · rename_i not_none
      simp only [WP.spec_ok]
      have found_some : found ≠ none := by simpa using not_none
      refine ⟨?_, fun q hq => ?_⟩
      · constructor
        · intro h; exact absurd h found_some
        · intro all
          exact absurd (iff.mpr fun k hk => all k (by omega)) found_some
      · obtain ⟨k, hk, e1, e2⟩ := named q hq
        exact ⟨k, by omega, e1, e2⟩
  · refine ⟨by simp, by simp, fun p h => by cases h⟩

/-- **The words of the propagations are their names.**  `propagation_word` gives each propagation its
word, and `propagation` of that word is that propagation (whatever case the propagation is); and when
`propagation` of any word answers a propagation, the word is the word of that propagation, byte for
byte. -/
theorem the_propagation_words_are_their_names : ThePropagationWordsAreTheirNames := by
  unfold ThePropagationWordsAreTheirNames
  constructor
  · intro p
    -- the place of the table that gives `p`
    have place : ∃ i : Std.U8, i.val < 8 ∧ propagation_at i = ok p := by
      cases p
      · exact ⟨0#u8, by decide, rfl⟩
      · exact ⟨1#u8, by decide, rfl⟩
      · exact ⟨2#u8, by decide, rfl⟩
      · exact ⟨3#u8, by decide, rfl⟩
      · exact ⟨4#u8, by decide, rfl⟩
      · exact ⟨5#u8, by decide, rfl⟩
      · exact ⟨6#u8, by decide, rfl⟩
      · exact ⟨7#u8, by decide, rfl⟩
    obtain ⟨i, hi, at_i⟩ := place
    obtain ⟨p', w, e1, e2, e3⟩ := propagation_word_says i hi
    rw [at_i] at e1
    have same : p = p' := by simpa using e1
    subst same
    refine ⟨w, e2, ?_⟩
    refine Std.WP.spec_mono (propagation_is w) ?_
    rintro r ⟨none_iff, named⟩
    have not_none : r ≠ none := fun h =>
      (none_iff.mp h) i.val hi e3
    obtain ⟨q, hq⟩ := Option.ne_none_iff_exists'.mp not_none
    obtain ⟨k, hk, e4, e5⟩ := named q hq
    have ki : k.val = i.val := propagation_words_differ _ hk _ hi (e5.symm.trans e3)
    have ki' : k = i := by
      apply UScalar.eq_of_val_eq; exact ki
    subst ki'
    rw [at_i] at e4
    have : p = q := by simpa using e4
    rw [hq, this]
  · intro w
    refine Std.WP.spec_mono (propagation_is w) ?_
    rintro r ⟨_, named⟩ p hp
    obtain ⟨k, hk, e1, e2⟩ := named p hp
    obtain ⟨p', w', f1, f2, f3⟩ := propagation_word_says k hk
    rw [e1] at f1
    have : p = p' := by simpa using f1
    subst this
    exact ⟨w', f2, by rw [f3, e2]⟩

end VolspecCore
