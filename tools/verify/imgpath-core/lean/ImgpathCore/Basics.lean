-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the pieces of a list of bytes (the bytes between two places), the facts
-- about them that the loops of the crate need, and what `find` does: it goes to the first place
-- of a byte, or to the end of the piece.
-- Why it is needed: the walk cuts its text with `find`, so each claim about a component goes
-- through it.  (The same facts as volspec-core's, for the Span of this crate.)
-- Read before this file: Spec.lean.
-- Notation: `loop.spec_decr_nat` proves that a loop returns because a number goes down at each
-- turn while a fact (the invariant) is kept by each turn; `step as ⟨ x, hx ⟩` runs one line of a
-- Rust function and names its result `x` and what is known of it `hx`.
import ImgpathCore.Spec
open Aeneas Aeneas.Std Result velarx_imgpath_core
set_option linter.deprecated false
set_option linter.unusedSimpArgs false
namespace ImgpathCore


/-- The number a literal `n#uscalar` of a `u8` holds. -/
@[simp] theorem lit8 (n : BitVec 8) : (UScalar.mk n : Std.U8).val = n.toNat := rfl

/-- The bytes of a slice have its length. -/
@[simp] theorem bytes_length (l : List Std.U8) : (Bytes l).length = l.length := by simp [Bytes]

/-- Nothing is between a place and itself. -/
theorem piece_empty (text : List Nat) (start : Nat) : Piece text start start = [] := by
  simp [Piece]

/-- One more byte after a piece is the piece up to the next place. -/
theorem piece_snoc (text : List Nat) (start stop x : Nat) (_after : start ≤ stop)
    (there : text[stop]? = some x) : Piece text start (stop + 1) = Piece text start stop ++ [x]
        := by
  have width : stop + 1 - start = (stop - start) + 1 := by omega
  have place : start + (stop - start) = stop := by omega
  simp only [Piece, width, List.take_add_one, List.getElem?_drop, place, there]
  rfl

/-- A piece between two places of a text has the length between them. -/
theorem piece_length (text : List Nat) (start stop : Nat) (_after : start ≤ stop)
    (inside : stop ≤ text.length) : (Piece text start stop).length = stop - start := by
  simp [Piece]
  omega

/-- The beginning of a piece is the piece up to an earlier place. -/
theorem piece_take (text : List Nat) (start stop mid : Nat) (before : start ≤ mid)
    (earlier : mid ≤ stop) : (Piece text start stop).take (mid - start) = Piece text start mid := by
  simp only [Piece, List.take_take]
  congr 1
  omega

/-- A piece is the piece up to a place in it, and the piece from there. -/
theorem piece_append (text : List Nat) (start mid stop : Nat) (before : start ≤ mid)
    (earlier : mid ≤ stop) : Piece text start stop = Piece text start mid ++ Piece text mid stop
        := by
  simp only [Piece]
  have width : stop - start = (mid - start) + (stop - mid) := by omega
  rw [width, List.take_add, List.drop_drop]
  congr 3
  omega

/-- A piece of one byte. -/
theorem piece_one (text : List Nat) (place x : Nat) (there : text[place]? = some x) :
    Piece text place (place + 1) = [x] := by
  have := piece_snoc text place place x (le_refl _) there
  rwa [piece_empty, List.nil_append] at this

/-- The last byte of a piece that is not empty is the byte before its end. -/
theorem piece_last (text : List Nat) (start stop x : Nat) (before : start < stop)
    (there : text[stop - 1]? = some x) : (Piece text start stop).getLast? = some x := by
  have snoc := piece_snoc text start (stop - 1) x (by omega) there
  rw [show stop - 1 + 1 = stop by omega] at snoc
  rw [snoc]
  simp

/-- The piece from the first place to the last is the whole text. -/
theorem piece_whole (text : List Nat) : Piece text 0 text.length = text := by
  simp [Piece]

/-- A piece that begins with a byte is that byte and the piece after it. -/
theorem piece_cons (text : List Nat) (start stop x : Nat) (before : start < stop)
    (there : text[start]? = some x) : Piece text start stop = x :: Piece text (start + 1) stop := by
  rw [piece_append text start (start + 1) stop (by omega) before, piece_one text start x there]
  rfl

/-- A byte of the text between two places is in the piece between them. -/
theorem piece_contains (text : List Nat) (start stop place x : Nat) (after : start ≤ place)
    (before : place < stop) (there : text[place]? = some x) : x ∈ Piece text start stop := by
  rw [piece_append text start place stop after before.le,
    piece_cons text place stop x before there]
  simp

/-- A piece between two bytes that are in it: the first byte, what is between, the second byte and
what follows. -/
theorem piece_around (text : List Nat) (start mid stop a b : Nat) (first : start < mid)
    (second : mid < stop) (first_is : text[start]? = some a) (second_is : text[mid]? = some b) :
    Piece text start stop = [a] ++ Piece text (start + 1) mid ++ [b] ++ Piece text (mid + 1) stop
        := by
  rw [piece_cons text start stop a (by omega) first_is,
    piece_append text (start + 1) mid stop (by omega) (by omega),
    piece_cons text mid stop b second second_is]
  simp

/-- What is in a piece is in a longer piece with the same beginning. -/
theorem piece_mem_of_shorter (text : List Nat) (start mid stop x : Nat) (before : start ≤ mid)
    (earlier : mid ≤ stop) (found : x ∈ Piece text start mid) : x ∈ Piece text start stop := by
  rw [← piece_take text start stop mid before earlier] at found
  exact List.mem_of_mem_take found

/-- A fact about every byte of a list and one byte more is a fact about the list and the byte. -/
theorem forall_snoc (l : List Nat) (y : Nat) (P : Nat → Prop) :
    (∀ x ∈ l ++ [y], P x) ↔ (∀ x ∈ l, P x) ∧ P y := by
  simp only [List.mem_append, List.mem_singleton]
  constructor
  · exact fun all => ⟨fun x inside => all x (Or.inl inside), all y (Or.inr rfl)⟩
  · rintro ⟨old, new⟩ x (inside | same)
    · exact old x inside
    · rw [same]; exact new

/-- The byte `x` that Rust reads at the place `i` of a slice is the number at that place of
`Bytes`. -/
theorem bytes_at (s : Slice Std.U8) (i : Std.Usize) (x : Std.U8) (inside : i.val < s.length)
    (read : x = s.val[i.val]) : (Bytes s.val)[i.val]? = some x.val := by
  simp [Bytes, read, inside]

/-- `find` goes to the first `b` of the piece, or to its end: before that place there is no `b`,
and at it there is one. -/
@[step] theorem find_looks_for_the_byte (s : Slice Std.U8) (start stop : Std.Usize) (b : Std.U8)
    (ordered : start.val ≤ stop.val) (inside : stop.val ≤ s.length) :
    find s start stop b ⦃ r =>
      start.val ≤ r.val ∧ r.val ≤ stop.val ∧
      (∀ x ∈ Piece (Bytes s.val) start r, x ≠ b.val) ∧
      (r.val < stop.val → (Bytes s.val)[r.val]? = some b.val) ⦄ := by
  unfold find find_loop
  apply loop.spec_decr_nat (fun (i : Std.Usize) => stop.val - i.val)
    (fun (i : Std.Usize) => start.val ≤ i.val ∧ i.val ≤ stop.val ∧ ∀ x ∈ Piece
        (Bytes s.val) start i, x ≠ b.val)
  · intro i ⟨after_start, before_stop, none_so_far⟩
    unfold find_loop.body
    split
    · rename_i below
      step as ⟨ x, x_post ⟩
      split
      · rename_i different
        step as ⟨ next, next_post ⟩
        have x_at := bytes_at s i x (by scalar_tac) x_post
        have not_it : x.val ≠ b.val := by simpa [UScalar.eq_equiv] using different
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        rw [next_post, piece_snoc _ _ _ _ after_start x_at]
        intro y y_in
        rcases List.mem_append.mp y_in with before | here
        · exact none_so_far y before
        · rw [List.mem_singleton.mp here]
          exact not_it
      · rename_i same
        have x_at := bytes_at s i x (by scalar_tac) x_post
        have is_it : x.val = b.val := by simpa [UScalar.eq_equiv] using same
        simp only [WP.spec_ok]
        exact ⟨after_start, before_stop, none_so_far, fun _ => by rw [← is_it]; exact x_at⟩
    · rename_i not_below
      simp only [WP.spec_ok]
      exact ⟨after_start, before_stop, none_so_far, fun below => by scalar_tac⟩
  · exact ⟨by scalar_tac, ordered, by simp [piece_empty]⟩

theorem take_succ_snoc {α : Type} (l : List α) (i : Nat) (h : i < l.length) :
    l.take (i + 1) = l.take i ++ [l[i]] := by
  rw [List.take_succ]
  simp [List.getElem?_eq_getElem h]




/-- `is_dotdot` says whether the piece is the two bytes `..`. -/
theorem is_dotdot_says (text : Slice Std.U8) (s : Span) (ordered : s.start.val ≤ s.end.val)
    (inside : s.end.val ≤ text.length) :
    is_dotdot text s ⦃ r => (r = true ↔ Piece (Bytes text.val) s.start s.end = [46, 46]) ⦄ := by
  unfold is_dotdot
  step as ⟨ width, width_post ⟩
  split
  · rename_i two
    have w2 : s.end.val = s.start.val + 2 := by
      have : width.val = 2 := by simpa [UScalar.eq_equiv] using two
      omega
    step as ⟨ x, x_post ⟩
    have x_at := bytes_at text s.start x (by omega) x_post
    split
    · rename_i first
      have x46 : x.val = 46 := by simpa [UScalar.eq_equiv] using first
      step as ⟨ s1, s1_post ⟩
      step as ⟨ y, y_post ⟩
      have y_at := bytes_at text s1 y (by omega) y_post
      have s1v : s1.val = s.start.val + 1 := by omega
      have piece2 : Piece (Bytes text.val) s.start s.end =
          [x.val, y.val] := by
        rw [w2, piece_append _ s.start.val (s.start.val + 1) (s.start.val + 2) (by omega) (by omega),
          piece_one _ _ _ x_at]
        rw [s1v] at y_at
        rw [piece_one _ _ _ y_at]; rfl
      rw [piece2, x46]
      constructor
      · intro h
        have : y.val = 46 := by simpa [UScalar.eq_equiv] using h
        rw [this]
      · intro h
        have : y.val = 46 := by simpa using (List.cons.inj (List.cons.inj h).2).1
        simpa [UScalar.eq_equiv] using this
    · rename_i not_first
      have x46 : x.val ≠ 46 := by simpa [UScalar.eq_equiv] using not_first
      have piece2 : Piece (Bytes text.val) s.start s.end = x.val :: Piece (Bytes text.val) (s.start.val + 1) s.end :=
        piece_cons _ _ _ _ (by omega) x_at
      simp only [WP.spec_ok]
      constructor
      · intro h; cases h
      · intro h; rw [piece2] at h; exact absurd (List.cons.inj h).1 x46
  · rename_i not_two
    simp only [WP.spec_ok]
    constructor
    · intro h; cases h
    · intro h
      have := congrArg List.length h
      rw [piece_length _ _ _ ordered (by simpa using inside)] at this
      simp at this
      exfalso
      apply not_two
      simp [UScalar.eq_equiv]
      omega



/-- `is_dot` says whether the piece is the byte `.`. -/
theorem is_dot_says (text : Slice Std.U8) (s : Span) (ordered : s.start.val ≤ s.end.val)
    (inside : s.end.val ≤ text.length) :
    is_dot text s ⦃ r => (r = true ↔ Piece (Bytes text.val) s.start s.end = [46]) ⦄ := by
  unfold is_dot
  step as ⟨ width, width_post ⟩
  split
  · rename_i one
    have w1 : s.end.val = s.start.val + 1 := by
      have : width.val = 1 := by simpa [UScalar.eq_equiv] using one
      omega
    step as ⟨ x, x_post ⟩
    have x_at := bytes_at text s.start x (by omega) x_post
    have piece1 : Piece (Bytes text.val) s.start s.end = [x.val] := by
      rw [w1]; exact piece_one _ _ _ x_at
    rw [piece1]
    simp only [WP.spec_ok, decide_eq_true_eq, List.cons.injEq, and_true, UScalar.eq_equiv]
    simp
  · rename_i not_one
    simp only [WP.spec_ok]
    constructor
    · intro h; cases h
    · intro h
      have := congrArg List.length h
      rw [piece_length _ _ _ ordered (by simpa using inside)] at this
      simp at this
      exfalso
      apply not_one
      simp [UScalar.eq_equiv]
      omega

end ImgpathCore
