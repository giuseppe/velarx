-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the comparisons of a piece of the text with a word say: `is_lit` (the
-- piece is the word), `is_lit_fold` (it is the word once the letters `A` to `Z` are lower case),
-- `has_prefix` (the word begins the piece), and the small tests `no_comma`, `is_empty`, `is_abs`.
-- Why it is needed: the options and the keys are found by comparing the text with a table.
-- Read before this file: Spec.lean, Basics.lean.
import VolspecCore.Basics
open Aeneas Aeneas.Std Result velarx_volspec_core
namespace VolspecCore

/-- The byte at a place of a piece. -/
theorem piece_getElem? (t : List Nat) (a b k : Nat) :
    (Piece t a b)[k]? = if k < b - a then t[a + k]? else none := by
  simp [Piece, List.getElem?_take, List.getElem?_drop]

/-- A piece is a list exactly when it has its length and each byte is the byte of the list. -/
theorem piece_eq_iff (t : List Nat) (a b : Nat) (l : List Nat) (inside : b ≤ t.length) :
    Piece t a b = l ↔ b - a = l.length ∧ ∀ k, k < l.length → t[a + k]? = l[k]? := by
  constructor
  · intro h
    subst h
    refine ⟨by simp [Piece]; omega, fun k hk => ?_⟩
    have := piece_getElem? t a b k
    rw [if_pos (by simp [Piece] at hk; omega)] at this
    exact this.symm
  · rintro ⟨width, same⟩
    apply List.ext_getElem?
    intro k
    rw [piece_getElem?]
    by_cases hk : k < l.length
    · rw [if_pos (by omega)]
      exact same k hk
    · rw [if_neg (by omega)]
      simp only [List.getElem?_eq_none (by omega : l.length ≤ k)]

/-- The first `k` bytes are the same when the text of a piece of the width is read. -/
theorem is_lit_loop_says (text lit : Slice Std.U8) (a e : Std.Usize) (ordered : a.val ≤ e.val)
    (inside : e.val ≤ text.length) (ok1 : Bool) (i1 : Std.Usize) (le : i1.val ≤ lit.length)
    (inv : ok1 = true ↔ (e.val - a.val = lit.length ∧
      ∀ k, k < i1.val → (Bytes text.val)[a.val + k]? = (Bytes lit.val)[k]?)) :
    is_lit_loop text a lit ok1 i1 ⦃ r =>
      (r = true ↔ (e.val - a.val = lit.length ∧
        ∀ k, k < lit.length → (Bytes text.val)[a.val + k]? = (Bytes lit.val)[k]?)) ⦄ := by
  unfold is_lit_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => if q.1 = true then lit.length + 1 - q.2.val else 0)
    (fun (q : Bool × Std.Usize) => q.2.val ≤ lit.length ∧
      (q.1 = true ↔ (e.val - a.val = lit.length ∧
        ∀ k, k < q.2.val → (Bytes text.val)[a.val + k]? = (Bytes lit.val)[k]?)))
  · rintro ⟨ok, j⟩ ⟨j_le, iff⟩
    simp only at j_le iff
    unfold is_lit_loop.body
    dsimp only
    split
    · rename_i going
      have ok_true : ok = true := going
      obtain ⟨width, so_far⟩ := iff.mp ok_true
      have len_eq : (Slice.len lit).val = lit.length := by simp [Slice.len, Slice.length]
      split
      · rename_i below
        have below' : j.val < lit.length := by
          have := below; simp [UScalar.lt_equiv, len_eq] at this; exact this
        step as ⟨ i3, i3_post ⟩
        step as ⟨ x, x_post ⟩
        step as ⟨ y, y_post ⟩
        step as ⟨ j2, j2_post ⟩
        have x_at := bytes_at text i3 x (by scalar_tac) x_post
        have y_at := bytes_at lit j y (by scalar_tac) y_post
        have i3v : i3.val = a.val + j.val := by scalar_tac
        rw [i3v] at x_at
        refine ⟨by scalar_tac, ?_, by split <;> scalar_tac⟩
        constructor
        · intro h
          have h' : x.val = y.val := by simpa [UScalar.eq_equiv] using h
          refine ⟨width, fun k hk => ?_⟩
          by_cases same : k = j.val
          · subst same; rw [x_at, y_at, h']
          · exact so_far k (by omega)
        · rintro ⟨_, all⟩
          have := all j.val (by scalar_tac)
          rw [x_at, y_at] at this
          have : x.val = y.val := by simpa using this
          simpa [UScalar.eq_equiv] using this
      · rename_i at_end
        simp only [WP.spec_ok]
        have : j.val = lit.length := by
          have h := at_end; simp [UScalar.lt_equiv, len_eq] at h; have hl : lit.length = lit.val.length := rfl; omega
        rw [this] at iff
        exact iff
    · rename_i stopped
      simp only [WP.spec_ok]
      have ok_false : ok = false := by simpa using stopped
      constructor
      · intro h; rw [ok_false] at h; cases h
      · rintro ⟨w, all⟩
        have := iff.mpr ⟨w, fun k hk => all k (by omega)⟩
        rw [ok_false] at this; cases this
  · exact ⟨le, inv⟩



/-- **`is_lit`** says that the piece is the word. -/
@[step] theorem is_lit_says (text : Slice Std.U8) (s : Span) (lit : Slice Std.U8)
    (ordered : s.start.val ≤ s.end.val) (inside : s.end.val ≤ text.length) :
    is_lit text s lit ⦃ r => (r = true ↔ Piece (Bytes text.val) s.start s.end = Bytes lit.val) ⦄ := by
  unfold is_lit
  step as ⟨ width, width_post ⟩
  have len_eq : (Slice.len lit).val = lit.length := by simp [Slice.len, Slice.length]
  have := is_lit_loop_says text lit s.start s.end ordered inside (width = Slice.len lit) 0#usize (by simp)
    (by
      have z : (0#usize).val = 0 := by scalar_tac
      simp [UScalar.eq_equiv, width_post, len_eq, z])
  apply Std.WP.spec_mono this
  intro r hr
  rw [hr, piece_eq_iff _ _ _ _ (by simpa using inside)]
  simp [Bytes]

/-- `lower` is `Fold`. -/
@[step] theorem lower_says (b : Std.U8) : lower b ⦃ r => r.val = Fold b.val ⦄ := by
  unfold lower
  step as ⟨ i, i_post ⟩
  have hb : b.val < 256 := b.hBounds
  have hi : i.val = (b.val + 191) % 256 := by
    rw [i_post]
    simp [core.num.U8.wrapping_sub, UScalar.wrapping_sub, BitVec.toNat_sub]
    omega
  split
  · rename_i lt
    have h : i.val < 26 := by simpa [UScalar.lt_equiv] using lt
    step as ⟨ r, r_post ⟩
    have : 65 ≤ b.val ∧ b.val ≤ 90 := by omega
    simp only [Fold, this, and_self, if_true]
    omega
  · rename_i ge
    have h : ¬ i.val < 26 := by simpa [UScalar.lt_equiv] using ge
    simp only [WP.spec_ok]
    have : ¬ (65 ≤ b.val ∧ b.val ≤ 90) := by omega
    simp [Fold, this]



/-- The loop of `is_lit_fold`: as `is_lit_loop_says`, with the letters of the text in lower case. -/
theorem is_lit_fold_loop_says (text lit : Slice Std.U8) (a e : Std.Usize) (ordered : a.val ≤ e.val)
    (inside : e.val ≤ text.length) (ok1 : Bool) (i1 : Std.Usize) (le : i1.val ≤ lit.length)
    (inv : ok1 = true ↔ (e.val - a.val = lit.length ∧
      ∀ k, k < i1.val → ((Bytes text.val).map Fold)[a.val + k]? = (Bytes lit.val)[k]?)) :
    is_lit_fold_loop text a lit ok1 i1 ⦃ r =>
      (r = true ↔ (e.val - a.val = lit.length ∧
        ∀ k, k < lit.length → ((Bytes text.val).map Fold)[a.val + k]? = (Bytes lit.val)[k]?)) ⦄ := by
  unfold is_lit_fold_loop
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => if q.1 = true then lit.length + 1 - q.2.val else 0)
    (fun (q : Bool × Std.Usize) => q.2.val ≤ lit.length ∧
      (q.1 = true ↔ (e.val - a.val = lit.length ∧
        ∀ k, k < q.2.val → ((Bytes text.val).map Fold)[a.val + k]? = (Bytes lit.val)[k]?)))
  · rintro ⟨ok, j⟩ ⟨j_le, iff⟩
    simp only at j_le iff
    unfold is_lit_fold_loop.body
    dsimp only
    split
    · rename_i going
      have ok_true : ok = true := going
      obtain ⟨width, so_far⟩ := iff.mp ok_true
      have len_eq : (Slice.len lit).val = lit.length := by simp [Slice.len, Slice.length]
      split
      · rename_i below
        have below' : j.val < lit.length := by
          have := below; simp [UScalar.lt_equiv, len_eq] at this; exact this
        step as ⟨ i3, i3_post ⟩
        step as ⟨ x, x_post ⟩
        step as ⟨ x2, x2_post ⟩
        step as ⟨ y, y_post ⟩
        step as ⟨ j2, j2_post ⟩
        have x_at := bytes_at text i3 x (by scalar_tac) x_post
        have y_at := bytes_at lit j y (by scalar_tac) y_post
        have i3v : i3.val = a.val + j.val := by scalar_tac
        rw [i3v] at x_at
        have x_fold : ((Bytes text.val).map Fold)[a.val + j.val]? = some (Fold x.val) := by
          simp [List.getElem?_map, x_at]
        refine ⟨by scalar_tac, ?_, by split <;> scalar_tac⟩
        constructor
        · intro h
          have h' : x2.val = y.val := by simpa [UScalar.eq_equiv] using h
          refine ⟨width, fun k hk => ?_⟩
          by_cases same : k = j.val
          · subst same; rw [x_fold, y_at, ← h', x2_post]
          · exact so_far k (by omega)
        · rintro ⟨_, all⟩
          have := all j.val (by scalar_tac)
          rw [x_fold, y_at] at this
          have : Fold x.val = y.val := by simpa using this
          simpa [UScalar.eq_equiv, x2_post] using this
      · rename_i at_end
        simp only [WP.spec_ok]
        have : j.val = lit.length := by
          have h := at_end; simp [UScalar.lt_equiv, len_eq] at h
          have hl : lit.length = lit.val.length := rfl
          omega
        rw [this] at iff
        exact iff
    · rename_i stopped
      simp only [WP.spec_ok]
      have ok_false : ok = false := by simpa using stopped
      constructor
      · intro h; rw [ok_false] at h; cases h
      · rintro ⟨w, all⟩
        have := iff.mpr ⟨w, fun k hk => all k (by omega)⟩
        rw [ok_false] at this; cases this
  · exact ⟨le, inv⟩

/-- A piece of the text with its letters in lower case is the piece of the text so changed. -/
theorem piece_map (t : List Nat) (f : Nat → Nat) (a b : Nat) :
    (Piece t a b).map f = Piece (t.map f) a b := by
  simp [Piece, List.map_take, List.map_drop]

/-- **`is_lit_fold`** says that the piece is the word once its letters are in lower case. -/
@[step] theorem is_lit_fold_says (text : Slice Std.U8) (s : Span) (lit : Slice Std.U8)
    (ordered : s.start.val ≤ s.end.val) (inside : s.end.val ≤ text.length) :
    is_lit_fold text s lit ⦃ r =>
      (r = true ↔ (Piece (Bytes text.val) s.start s.end).map Fold = Bytes lit.val) ⦄ := by
  unfold is_lit_fold
  step as ⟨ width, width_post ⟩
  have len_eq : (Slice.len lit).val = lit.length := by simp [Slice.len, Slice.length]
  have := is_lit_fold_loop_says text lit s.start s.end ordered inside (width = Slice.len lit) 0#usize (by simp)
    (by
      have z : (0#usize).val = 0 := by scalar_tac
      simp [UScalar.eq_equiv, width_post, len_eq, z])
  apply Std.WP.spec_mono this
  intro r hr
  rw [hr, piece_map, piece_eq_iff _ _ _ _ (by simpa using inside)]
  simp [Bytes]

/-- **`has_prefix`** says that the word begins the piece. -/
@[step] theorem has_prefix_says (text : Slice Std.U8) (s : Span) (lit : Slice Std.U8)
    (ordered : s.start.val ≤ s.end.val) (inside : s.end.val ≤ text.length) :
    has_prefix text s lit ⦃ r =>
      (r = true ↔ ∃ rest, Piece (Bytes text.val) s.start s.end = Bytes lit.val ++ rest) ⦄ := by
  unfold has_prefix
  step as ⟨ width, width_post ⟩
  have len_eq : (Slice.len lit).val = lit.length := by simp [Slice.len, Slice.length]
  have tl : text.length = text.val.length := rfl
  have ll : lit.length = lit.val.length := rfl
  split
  · rename_i long
    have long' : lit.length ≤ s.end.val - s.start.val := by
      have := long; simp [UScalar.le_equiv, width_post, len_eq] at this; omega
    step as ⟨ e', e'_post ⟩
    have h := is_lit_says text { s with «end» := e' } lit (by simp; omega) (by simp; omega)
    apply Std.WP.spec_mono h
    intro r hr
    simp only at hr
    rw [hr]
    have split_piece : Piece (Bytes text.val) s.start s.end =
        Piece (Bytes text.val) s.start e' ++ Piece (Bytes text.val) e' s.end :=
      piece_append _ _ _ _ (by omega) (by omega)
    constructor
    · intro eq
      exact ⟨_, by rw [split_piece, eq]⟩
    · rintro ⟨rest, eq⟩
      have len_piece : (Piece (Bytes text.val) s.start e').length = lit.length := by
        rw [piece_length _ _ _ (by omega) (by simp [Bytes]; omega)]
        simp; omega
      have : Piece (Bytes text.val) s.start e' = Bytes lit.val := by
        rw [split_piece] at eq
        have := List.append_inj eq (by simpa using len_piece)
        exact this.1
      exact this
  · rename_i short
    simp only [WP.spec_ok]
    constructor
    · intro h; cases h
    · rintro ⟨rest, eq⟩
      have := congrArg List.length eq
      rw [piece_length _ _ _ ordered (by simpa using inside)] at this
      simp at this
      have : ¬ (lit.length ≤ s.end.val - s.start.val) := by
        intro h; apply short; simp [UScalar.le_equiv, width_post, len_eq]; omega
      simp at this ⊢
      omega

end VolspecCore
