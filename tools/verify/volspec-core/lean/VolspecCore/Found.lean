-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the searches in the tables say: `passthrough` finds the runtime
-- option a piece is, `is_ignored` says whether the piece is an ignored one, `propagation` and
-- `propagation_fold` find the propagation, `option_index` finds the first word of the table of
-- `-v` that the option is.
-- Why it is needed: `parse_options` accepts what these find and nothing else.
-- Read before this file: Spec.lean, Words.lean, Lits.lean.
import VolspecCore.Words
import VolspecCore.Lits
open Aeneas Aeneas.Std Result velarx_volspec_core
set_option linter.unusedSimpArgs false
namespace VolspecCore

theorem passthrough_val : PASSTHROUGH.val = 22 := by simp [PASSTHROUGH]
theorem ignored_val : IGNORED.val = 4 := by simp [IGNORED]
theorem o_words_val : O_WORDS.val = 16 := by simp [O_WORDS]
theorem o_whole_val : O_WHOLE.val = 6 := by simp [O_WHOLE]
theorem o_prefix_val : O_PREFIX.val = 9 := by simp [O_PREFIX]

/-- The piece, with its letters in lower case when `fold` says so. -/
def Folded (fold : Bool) (p : List Nat) : List Nat := if fold then p.map Fold else p



/-- **`passthrough`** finds a runtime option the piece is: when it answers `some id`, the id is one
of the first twenty-two and the piece (in lower case when `fold`) is the word of that id; when it
answers `none`, the piece is none of the twenty-two words. -/
@[step] theorem passthrough_says (text : Slice Std.U8) (s : Span) (fold : Bool)
    (ordered : s.start.val ≤ s.end.val) (inside : s.end.val ≤ text.length) :
    passthrough text s fold ⦃ r =>
      (∀ id, r = some id → id.val < 22 ∧ Folded fold (Piece (Bytes text.val) s.start s.end) =
        RuntimeWords[id.val]!) ∧
      (r = none ↔ ∀ k, k < 22 → Folded fold (Piece (Bytes text.val) s.start s.end) ≠
        RuntimeWords[k]!) ⦄ := by
  unfold passthrough passthrough_loop
  apply loop.spec_decr_nat
    (fun (q : Option Std.U8 × Std.U8) => if q.1.isNone then 23 - q.2.val else 0)
    (fun (q : Option Std.U8 × Std.U8) => q.2.val ≤ 22 ∧
      (∀ id, q.1 = some id → id.val < 22 ∧ Folded fold (Piece (Bytes text.val) s.start s.end) =
        RuntimeWords[id.val]!) ∧
      (q.1 = none → ∀ k, k < q.2.val → Folded fold (Piece (Bytes text.val) s.start s.end) ≠
        RuntimeWords[k]!))
  · rintro ⟨found, id⟩ ⟨id_le, some_ok, none_ok⟩
    simp only at id_le some_ok none_ok
    unfold passthrough_loop.body
    dsimp only
    split
    · rename_i is_none
      have found_none : found = none := by simpa using is_none
      split
      · rename_i below
        have below' : id.val < 22 := by simpa [UScalar.lt_equiv, passthrough_val] using below
        cases fold <;>
        · try simp only [Bool.false_eq_true, ↓reduceIte]
          step as ⟨ w, w_post ⟩
          step as ⟨ hit, hit_post ⟩
          simp only [Folded, Bool.false_eq_true, ↓reduceIte] at hit_post some_ok none_ok ⊢
          rw [w_post] at hit_post
          cases hit
          · simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
            step as ⟨ id1, id1_post ⟩
            refine ⟨by omega, ?_, ?_, ?_⟩
            · intro k hk; subst found_none; cases hk
            · intro _ k hk
              by_cases same : k = id.val
              · subst same; intro eq
                exact absurd (hit_post.mpr eq) (by simp)
              · exact none_ok found_none k (by omega)
            · simp [found_none]; omega
          · simp only [↓reduceIte, Std.bind_ok]
            step as ⟨ id1, id1_post ⟩
            refine ⟨by omega, ?_, ?_, ?_⟩
            · intro k hk
              simp only [Option.some.injEq] at hk
              subst hk
              exact ⟨below', hit_post.mp rfl⟩
            · intro h; cases h
            · simp [found_none]; omega
      · rename_i not_below
        have id20 : id.val = 22 := by
          have : ¬ id.val < 22 := by simpa [UScalar.lt_equiv, passthrough_val] using not_below
          omega
        simp only [WP.spec_ok]
        refine ⟨some_ok, ?_⟩
        constructor
        · intro h; subst h; exact fun k hk => none_ok rfl k (by omega)
        · intro all
          cases found with
          | none => rfl
          | some k => exact absurd (some_ok k rfl).2 (all k.val (some_ok k rfl).1)
    · rename_i not_none
      simp only [WP.spec_ok]
      refine ⟨some_ok, ?_⟩
      have : found ≠ none := by simpa using not_none
      constructor
      · intro h; exact absurd h this
      · intro all
        cases found with
        | none => rfl
        | some k => exact absurd (some_ok k rfl).2 (all k.val (some_ok k rfl).1)
  · refine ⟨by simp, ?_, ?_⟩
    · intro id h; simp at h
    · intro _ k hk; simp at hk



/-- **`is_ignored`** says that the piece (in lower case when `fold`) is the word of an ignored
option. -/
@[step] theorem is_ignored_says (text : Slice Std.U8) (s : Span) (fold : Bool)
    (ordered : s.start.val ≤ s.end.val) (inside : s.end.val ≤ text.length) :
    is_ignored text s fold ⦃ r =>
      (r = true ↔ ∃ k, k < 4 ∧ Folded fold (Piece (Bytes text.val) s.start s.end) =
        IgnoredWords[k]!) ⦄ := by
  unfold is_ignored is_ignored_loop
  apply loop.spec_decr_nat
    (fun (q : Bool × Std.U8) => if q.1 = true then 0 else 5 - q.2.val)
    (fun (q : Bool × Std.U8) => q.2.val ≤ 4 ∧
      (q.1 = true ↔ ∃ k, k < q.2.val ∧ Folded fold (Piece (Bytes text.val) s.start s.end) =
        IgnoredWords[k]!))
  · rintro ⟨hit, i⟩ ⟨i_le, iff⟩
    simp only at i_le iff
    unfold is_ignored_loop.body
    dsimp only
    split
    · rename_i got
      simp only [WP.spec_ok]
      rw [got] at iff ⊢
      obtain ⟨k, hk, e⟩ := iff.mp rfl
      exact ⟨fun _ => ⟨k, by omega, e⟩, fun _ => rfl⟩
    · rename_i not_got
      have hit_false : hit = false := by simpa using not_got
      subst hit_false
      split
      · rename_i below
        have below' : i.val < 4 := by simpa [UScalar.lt_equiv, ignored_val] using below
        have none_before : ¬ ∃ k, k < i.val ∧ Folded fold (Piece (Bytes text.val) s.start s.end) =
            IgnoredWords[k]! := fun h => by simpa using iff.mpr h
        cases fold <;>
        · try simp only [Bool.false_eq_true, ↓reduceIte]
          step as ⟨ w, w_post ⟩
          step as ⟨ hit1, hit1_post ⟩
          step as ⟨ i1, i1_post ⟩
          simp only [Folded, Bool.false_eq_true, ↓reduceIte] at hit1_post none_before ⊢
          rw [w_post] at hit1_post
          refine ⟨by omega, ?_, ?_⟩
          · constructor
            · intro h
              exact ⟨i.val, by omega, hit1_post.mp h⟩
            · rintro ⟨k, hk, e⟩
              by_cases same : k = i.val
              · subst same; exact hit1_post.mpr e
              · exact absurd ⟨k, by omega, e⟩ none_before
          · cases hit1 <;> simp <;> omega
      · rename_i not_below
        have i4 : i.val = 4 := by
          have : ¬ i.val < 4 := by simpa [UScalar.lt_equiv, ignored_val] using not_below
          omega
        simp only [WP.spec_ok]
        rw [i4] at iff
        exact iff
  · refine ⟨by simp, by simp⟩



/-- **`propagation`** answers `none` exactly when the word is none of the eight propagations. -/
@[step] theorem propagation_says (w : Slice Std.U8) :
    propagation w ⦃ r => (r = none ↔ ∀ k, k < 8 → Bytes w.val ≠ PropagationWords[k]!) ⦄ := by
  unfold propagation propagation_loop
  have len_eq : (Slice.len w).val = w.length := by simp [Slice.len, Slice.length]
  apply loop.spec_decr_nat
    (fun (q : Option Propagation × Std.U8) => if q.1.isNone then 9 - q.2.val else 0)
    (fun (q : Option Propagation × Std.U8) => q.2.val ≤ 8 ∧
      (q.1 = none ↔ ∀ k, k < q.2.val → Bytes w.val ≠ PropagationWords[k]!))
  · rintro ⟨found, i⟩ ⟨i_le, iff⟩
    simp only at i_le iff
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
          refine ⟨by omega, ?_, ?_⟩
          · rw [found_none]
            constructor
            · intro _ k hk
              by_cases same : k = i.val
              · subst same; intro eq; exact absurd (b1_post.mpr eq) (by simp)
              · exact iff.mp found_none k (by omega)
            · intro _; rfl
          · simp [found_none]; omega
        · simp only [↓reduceIte, Std.bind_ok]
          step as ⟨ i2, i2_post ⟩
          refine ⟨by omega, ?_, by simp [found_none]; omega⟩
          constructor
          · intro h; cases h
          · intro all
            exact absurd (b1_post.mp rfl) (all i.val (by omega))
      · rename_i not_below
        have i8 : i.val = 8 := by
          have : ¬ i.val < 8 := by simpa [UScalar.lt_equiv] using not_below
          omega
        simp only [WP.spec_ok]
        rw [i8] at iff
        exact iff
    · rename_i not_none
      simp only [WP.spec_ok]
      have : found ≠ none := by simpa using not_none
      constructor
      · intro h; exact absurd h this
      · intro all
        exact absurd (iff.mpr fun k hk => all k (by omega)) this
  · refine ⟨by simp, by simp⟩



/-- The loop of `propagation_fold` copies the piece with its letters in lower case. -/
theorem propagation_fold_loop_says (text : Slice Std.U8) (a e : Std.Usize) (ordered : a.val ≤ e.val)
    (inside : e.val ≤ text.length) (room : text.length < Std.Usize.max) :
    propagation_fold_loop text e (alloc.vec.Vec.new Std.U8) a ⦃ low =>
      Bytes low.val = (Piece (Bytes text.val) a e).map Fold ⦄ := by
  unfold propagation_fold_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => e.val - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => a.val ≤ q.2.val ∧ q.2.val ≤ e.val ∧
      Bytes q.1.val = (Piece (Bytes text.val) a q.2).map Fold)
  · rintro ⟨low, i⟩ ⟨a_le, i_le, inv⟩
    simp only at a_le i_le inv
    unfold propagation_fold_loop.body
    dsimp only
    split
    · rename_i below
      have below' : i.val < e.val := by simpa [UScalar.lt_equiv] using below
      step as ⟨ x, x_post ⟩
      step as ⟨ y, y_post ⟩
      have tl : text.length = text.val.length := rfl
      have low_len : low.val.length = i.val - a.val := by
        have := congrArg List.length inv
        rw [List.length_map, piece_length _ _ _ a_le (by simp [Bytes]; omega)] at this
        simpa using this
      have room' : low.val.length < Std.Usize.max := by omega
      step as ⟨ low1, low1_post ⟩
      step as ⟨ i2, i2_post ⟩
      have x_at := bytes_at text i x (by omega) x_post
      refine ⟨by omega, by omega, ?_, by omega⟩
      rw [i2_post, piece_snoc _ _ _ _ a_le x_at, List.map_append, ← inv, low1_post]
      simp [Bytes, y_post]
    · rename_i not_below
      simp only [WP.spec_ok]
      have : i.val = e.val := by
        have : ¬ i.val < e.val := by simpa [UScalar.lt_equiv] using not_below
        omega
      rw [this] at inv
      exact inv
  · refine ⟨le_rfl, ordered, ?_⟩
    simp [Bytes, piece_empty]

/-- **`propagation_fold`** answers `none` exactly when the piece, in lower case, is none of the
eight propagations. -/
@[step] theorem propagation_fold_says (text : Slice Std.U8) (s : Span) (ordered : s.start.val ≤ s.end.val)
    (inside : s.end.val ≤ text.length) (room : text.length < Std.Usize.max) :
    propagation_fold text s ⦃ r =>
      (r = none ↔ ∀ k, k < 8 → (Piece (Bytes text.val) s.start s.end).map Fold ≠
        PropagationWords[k]!) ⦄ := by
  unfold propagation_fold
  apply Std.WP.spec_bind (propagation_fold_loop_says text s.start s.end ordered inside room)
  intro low hlow
  have := propagation_says (alloc.vec.Vec.deref low)
  apply Std.WP.spec_mono this
  intro r hr
  rw [hr]
  have same : Bytes low.deref.val = Bytes low.val := by simp [alloc.vec.Vec.deref, Bytes]
  rw [same, hlow]



/-- The test of the word at the place `i` of the table. -/
theorem option_hit_says (text : Slice Std.U8) (o : Span) (i : Std.U8)
    (ordered : o.start.val ≤ o.end.val) (inside : o.end.val ≤ text.length) (hi : i.val < 16) :
    (if i < O_WHOLE then (do let s ← option_word i; is_lit text o s)
     else if i < O_PREFIX then (do let s ← option_word i; has_prefix text o s)
     else (do let s ← option_word i; is_lit_fold text o s) : Result Bool) ⦃ hit =>
      (hit = true ↔ OptMatch i.val (Piece (Bytes text.val) o.start o.end)) ⦄ := by
  split
  · rename_i whole
    have whole' : i.val < 6 := by simpa [UScalar.lt_equiv, o_whole_val] using whole
    step as ⟨ w, w_post ⟩
    step as ⟨ hit, hit_post ⟩
    rw [hit_post, w_post]
    simp only [OptMatch]
    constructor
    · intro h; exact Or.inl ⟨whole', h⟩
    · rintro (⟨_, h⟩ | ⟨h, _⟩ | ⟨h, _⟩)
      · exact h
      · omega
      · omega
  · rename_i not_whole
    have not_whole' : ¬ i.val < 6 := by simpa [UScalar.lt_equiv, o_whole_val] using not_whole
    split
    · rename_i pre
      have pre' : i.val < 9 := by simpa [UScalar.lt_equiv, o_prefix_val] using pre
      step as ⟨ w, w_post ⟩
      step as ⟨ hit, hit_post ⟩
      rw [hit_post, w_post]
      simp only [OptMatch]
      constructor
      · intro h; exact Or.inr (Or.inl ⟨by omega, pre', h⟩)
      · rintro (⟨h, _⟩ | ⟨_, _, h⟩ | ⟨h, _⟩)
        · omega
        · exact h
        · omega
    · rename_i not_pre
      have not_pre' : ¬ i.val < 9 := by simpa [UScalar.lt_equiv, o_prefix_val] using not_pre
      step as ⟨ w, w_post ⟩
      step as ⟨ hit, hit_post ⟩
      rw [hit_post, w_post]
      simp only [OptMatch]
      constructor
      · intro h; exact Or.inr (Or.inr ⟨by omega, hi, h⟩)
      · rintro (⟨h, _⟩ | ⟨_, h, _⟩ | ⟨_, _, h⟩)
        · omega
        · omega
        · exact h

/-- **`option_index`** finds the first place of the table that the option matches, or 16. -/
@[step] theorem option_index_says (text : Slice Std.U8) (o : Span) (ordered : o.start.val ≤ o.end.val)
    (inside : o.end.val ≤ text.length) :
    option_index text o ⦃ r =>
      r.val ≤ 16 ∧
      (r.val < 16 → OptMatch r.val (Piece (Bytes text.val) o.start o.end) ∧
        ∀ k, k < r.val → ¬ OptMatch k (Piece (Bytes text.val) o.start o.end)) ∧
      (r.val = 16 → ∀ k, k < 16 → ¬ OptMatch k (Piece (Bytes text.val) o.start o.end)) ⦄ := by
  unfold option_index option_index_loop
  apply loop.spec_decr_nat
    (fun (q : Std.U8 × Std.U8) => if q.2 = O_WORDS then 17 - q.1.val else 0)
    (fun (q : Std.U8 × Std.U8) => q.1.val ≤ 16 ∧ q.2.val ≤ 16 ∧
      (q.2.val < 16 → OptMatch q.2.val (Piece (Bytes text.val) o.start o.end) ∧
        ∀ k, k < q.2.val → ¬ OptMatch k (Piece (Bytes text.val) o.start o.end)) ∧
      (q.2.val = 16 → ∀ k, k < q.1.val → ¬ OptMatch k (Piece (Bytes text.val) o.start o.end)))
  · rintro ⟨i, found⟩ ⟨i_le, found_le, found_some, found_none⟩
    simp only at i_le found_le found_some found_none
    unfold option_index_loop.body
    dsimp only
    split
    · rename_i searching
      have found16 : found.val = 16 := by simpa [UScalar.eq_equiv, o_words_val] using searching
      split
      · rename_i below
        have below' : i.val < 16 := by simpa [UScalar.lt_equiv, o_words_val] using below
        have none_before := found_none found16
        apply Std.WP.spec_bind (option_hit_says text o i ordered inside below')
        intro hit hit_post
        cases hit
        · simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨ i1, i1_post ⟩
          have not_here : ¬ OptMatch i.val (Piece (Bytes text.val) o.start o.end) :=
            fun h => by simpa using hit_post.mpr h
          refine ⟨by omega, by omega, ?_, ?_, ?_⟩
          · intro h; rw [found16] at h; omega
          · intro _ k hk
            by_cases same : k = i.val
            · subst same; exact not_here
            · exact none_before k (by omega)
          · simp [searching]; omega
        · simp only [↓reduceIte, Std.bind_ok]
          step as ⟨ i1, i1_post ⟩
          refine ⟨by omega, by omega, ?_, ?_, ?_⟩
          · intro _
            exact ⟨hit_post.mp rfl, none_before⟩
          · intro h; omega
          · have ne : i ≠ O_WORDS := by
              intro h; have := congrArg UScalar.val h; simp [o_words_val] at this; omega
            simp [ne]; omega
      · rename_i not_below
        have i16 : i.val = 16 := by
          have : ¬ i.val < 16 := by simpa [UScalar.lt_equiv, o_words_val] using not_below
          omega
        simp only [WP.spec_ok]
        refine ⟨by omega, ?_, ?_⟩
        · intro h; omega
        · intro _; exact fun k hk => found_none found16 k (by omega)
    · rename_i not_searching
      have found_ne : found.val ≠ 16 := by simpa [UScalar.eq_equiv, o_words_val] using not_searching
      simp only [WP.spec_ok]
      refine ⟨by omega, fun h => found_some (by omega), fun h => absurd h found_ne⟩
  · refine ⟨by simp, by simp [o_words_val], ?_, ?_⟩
    · simp [o_words_val]
    · intro _ k hk; simp at hk

end VolspecCore
