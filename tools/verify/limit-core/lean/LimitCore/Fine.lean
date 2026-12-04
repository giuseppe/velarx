-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what a part of a list of CPUs that is as it should be (`PartIsFine`) looks like once the loops of `cpuset_mask` have read its digits: the shape of the part, and the numbers it writes, are the ones those loops compute.
-- Why it is needed: a good list must never be refused.  A part is refused when the loops stop before the end of the part or find a number that is too large; here such a part is shown not to be fine, so a list that is fine is never refused.
-- Read before this file: Segments.lean.
-- Notation: `l[k]?` is the element `k` of a list, if there is one; `l ++ l'` is `l` and then `l'`; `x :: l` is `l` with `x` before it.
import LimitCore.Segments
open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result velarx_limit_core
namespace LimitCore

/-- A list cut at a byte that is in neither side is cut in one place only. -/
theorem split_unique (c : Std.U8) : ∀ (x x' y y' : List Std.U8), c ∉ x → c ∉ x' →
    x ++ c :: y = x' ++ c :: y' → x = x' ∧ y = y' := by
  intro x
  induction x with
  | nil =>
    intro x' y y' _ h2 h
    cases x' with
    | nil => simpa using h
    | cons a t =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at h
      exact absurd (h.1 ▸ List.mem_cons_self) h2
  | cons a t ih =>
    intro x' y y' h1 h2 h
    cases x' with
    | nil =>
      simp only [List.cons_append, List.nil_append, List.cons.injEq] at h
      exact absurd (h.1 ▸ List.mem_cons_self) h1
    | cons b u =>
      simp only [List.cons_append, List.cons.injEq] at h
      obtain ⟨rfl, h⟩ := h
      have := ih u y y' (fun m => h1 (List.mem_cons_of_mem _ m)) (fun m => h2 (List.mem_cons_of_mem _ m)) h
      exact ⟨by rw [this.1], this.2⟩

/-- If `p ++ c :: q` is `x ++ 45 :: y`, `p` has no 45 and `c` is not 45, then `x` goes on after `p`. -/
theorem proper_prefix (c : Std.U8) (hc : c ≠ 45#u8) : ∀ (p q x y : List Std.U8), 45#u8 ∉ p →
    p ++ c :: q = x ++ 45#u8 :: y → ∃ x2, x = p ++ c :: x2 := by
  intro p
  induction p with
  | nil =>
    intro q x y _ h
    cases x with
    | nil =>
      simp only [List.nil_append, List.cons.injEq] at h
      exact absurd h.1 hc
    | cons b t =>
      simp only [List.nil_append, List.cons_append, List.cons.injEq] at h
      exact ⟨t, by rw [h.1]; rfl⟩
  | cons a p' ih =>
    intro q x y h1 h
    cases x with
    | nil =>
      simp only [List.cons_append, List.nil_append, List.cons.injEq] at h
      exact absurd (h.1 ▸ List.mem_cons_self) h1
    | cons b t =>
      simp only [List.cons_append, List.cons.injEq] at h
      obtain ⟨rfl, h⟩ := h
      obtain ⟨x2, hx2⟩ := ih q t y (fun m => h1 (List.mem_cons_of_mem _ m)) h
      exact ⟨x2, by rw [hx2]; rfl⟩

/-- A piece is the piece up to a place and the piece from there. -/
theorem seg_append (list : List Std.U8) (pos i e : Nat) (h1 : pos ≤ i) (h2 : i ≤ e)
    (he : e ≤ list.length) : Seg list pos e = Seg list pos i ++ Seg list i e := by
  apply List.ext_getElem?
  intro k
  have hl : (Seg list pos i).length = i - pos := seg_length list pos i (by omega)
  rw [seg_getElem?]
  by_cases lt : k < i - pos
  · rw [List.getElem?_append_left (by omega), seg_getElem?]
    simp only [show k < e - pos by omega, lt, ↓reduceIte]
  · rw [List.getElem?_append_right (by omega), seg_getElem?, hl]
    by_cases lt2 : k < e - pos
    · simp only [lt2, show k - (i - pos) < e - i by omega, ↓reduceIte]
      congr 1
      omega
    · simp only [lt2, show ¬ k - (i - pos) < e - i by omega, ↓reduceIte]

/-- The number a piece writes is not above the number a longer piece with the same start writes. -/
theorem number_of_seg_le (list : List Std.U8) (pos i e : Nat) (h1 : pos ≤ i) (h2 : i ≤ e)
    (he : e ≤ list.length) : NumberOf (Seg list pos i) ≤ NumberOf (Seg list pos e) := by
  rw [seg_append list pos i e h1 h2 he]
  exact number_of_append_ge _ _

/-- A piece of digits, the byte at a place of it is a digit. -/
theorem digits_seg_get (list : List Std.U8) (i j : Nat) (hj : j ≤ list.length)
    (h : Digits (Seg list i j)) (k : Nat) (hk1 : i ≤ k) (hk2 : k < j) :
    ∃ c, list[k]? = some c ∧ IsDigit c := by
  have hk : k < list.length := by omega
  refine ⟨list[k], List.getElem?_eq_getElem hk, h.2 _ ?_⟩
  have : (Seg list i j)[k - i]? = some list[k] := by
    rw [seg_getElem?]
    simp only [show k - i < j - i by omega, ↓reduceIte, show i + (k - i) = k by omega]
    exact List.getElem?_eq_getElem hk
  exact List.mem_of_getElem? this

/-- Dash is not a digit. -/
theorem dash_not_digit : ¬ IsDigit 45#u8 := by
  unfold IsDigit
  intro h
  have := h.1
  scalar_tac

/-- A part that is one number to its end, and fine, writes a number below 8192. -/
theorem plain_fine_below (list : List Std.U8) (pos e : Nat) (he : e ≤ list.length) (hlt : pos < e)
    (hdig : ∀ k, pos ≤ k → k < e → ∃ c, list[k]? = some c ∧ IsDigit c)
    (fine : PartIsFine (Seg list pos e)) : NumberOf (Seg list pos e) < 8192 := by
  rcases fine with h | ⟨a, b, hn, hab, hb⟩
  · have := seg_length list pos e he
    rw [h] at this
    simp at this
    omega
  · rcases hn with ⟨_, ha, hb'⟩ | ⟨x, y, hxy, _, _, _, _⟩
    · omega
    · have hmem : 45#u8 ∈ Seg list pos e := by rw [hxy]; simp
      obtain ⟨k, hk1, hk2, hk⟩ := seg_mem _ _ _ _ hmem
      obtain ⟨c, hc, hd⟩ := hdig k hk1 hk2
      rw [hk] at hc
      cases hc
      exact absurd hd dash_not_digit

/-- A fine part with a dash at `i1`, before which are digits: the two sides of the dash are digits,
the first number is not above the second, and the second is below 8192. -/
theorem fine_dash (list : List Std.U8) (pos i1 e : Nat) (he : e ≤ list.length) (h1 : pos ≤ i1)
    (h2 : i1 < e) (hdash : list[i1]? = some 45#u8)
    (hdig : ∀ k, pos ≤ k → k < i1 → ∃ c, list[k]? = some c ∧ IsDigit c)
    (fine : PartIsFine (Seg list pos e)) :
    Digits (Seg list pos i1) ∧ Digits (Seg list (i1 + 1) e) ∧
      NumberOf (Seg list pos i1) ≤ NumberOf (Seg list (i1 + 1) e) ∧
      NumberOf (Seg list (i1 + 1) e) < 8192 := by
  rcases fine with h | ⟨a, b, hn, hab, hb⟩
  · have := seg_length list pos e he
    rw [h] at this
    simp at this
    omega
  · rcases hn with ⟨hd, _, _⟩ | ⟨x, y, hxy, hx, hy, ha, hb'⟩
    · obtain ⟨c, hc, hd'⟩ := digits_seg_get list pos e he hd i1 h1 h2
      rw [hdash] at hc
      cases hc
      exact absurd hd' dash_not_digit
    · have hsplit := seg_split list pos i1 e 45#u8 h1 h2 he hdash
      have hnot : 45#u8 ∉ Seg list pos i1 := by
        intro m
        obtain ⟨k, hk1, hk2, hk⟩ := seg_mem _ _ _ _ m
        obtain ⟨c, hc, hd'⟩ := hdig k hk1 hk2
        rw [hk] at hc
        cases hc
        exact dash_not_digit hd'
      have hnotx : 45#u8 ∉ x := fun m => dash_not_digit (hx.2 _ m)
      obtain ⟨rfl, rfl⟩ := split_unique 45#u8 x (Seg list pos i1) y (Seg list (i1 + 1) e) hnotx hnot
        (by rw [← hxy, hsplit])
      exact ⟨hx, hy, by omega, by omega⟩

/-- A fine part whose byte at `i1`, after digits, is not a dash: that byte is a digit and the number
of the digits before it is below 8192. -/
theorem fine_nondash (list : List Std.U8) (pos i1 e : Nat) (c : Std.U8) (he : e ≤ list.length)
    (h1 : pos ≤ i1) (h2 : i1 < e) (hc : list[i1]? = some c) (hne : c ≠ 45#u8)
    (hdig : ∀ k, pos ≤ k → k < i1 → ∃ c, list[k]? = some c ∧ IsDigit c)
    (fine : PartIsFine (Seg list pos e)) : IsDigit c ∧ NumberOf (Seg list pos i1) < 8192 := by
  rcases fine with h | ⟨a, b, hn, hab, hb⟩
  · have := seg_length list pos e he
    rw [h] at this
    simp at this
    omega
  · have hle := number_of_seg_le list pos i1 e h1 h2.le he
    rcases hn with ⟨hd, ha, hb'⟩ | ⟨x, y, hxy, hx, hy, ha, hb'⟩
    · obtain ⟨c', hc', hd'⟩ := digits_seg_get list pos e he hd i1 h1 h2
      rw [hc] at hc'
      cases hc'
      exact ⟨hd', by omega⟩
    · have hsplit := seg_split list pos i1 e c h1 h2 he hc
      have hnot : 45#u8 ∉ Seg list pos i1 := by
        intro m
        obtain ⟨k, hk1, hk2, hk⟩ := seg_mem _ _ _ _ m
        obtain ⟨c', hc', hd'⟩ := hdig k hk1 hk2
        rw [hk] at hc'
        cases hc'
        exact dash_not_digit hd'
      obtain ⟨x2, hx2⟩ := proper_prefix c hne (Seg list pos i1) (Seg list (i1 + 1) e) x y hnot
        (by rw [← hsplit, hxy])
      have hcx : c ∈ x := by rw [hx2]; simp
      have := number_of_append_ge (Seg list pos i1) (c :: x2)
      rw [← hx2] at this
      exact ⟨hx.2 _ hcx, by omega⟩

/-- The digits after a dash, when they stop before the end of the part, stop for a reason that a
fine part does not have: the number is below 8192, and every byte is a digit. -/
theorem second_number_runs_to_the_end (list : List Std.U8) (i3 i4 e b : Nat) (he : e ≤ list.length)
    (h1 : i3 ≤ i4) (h2 : i4 < e) (hy : Digits (Seg list i3 e)) (below : NumberOf (Seg list i3 e) < 8192)
    (hb : b = NumberOf (Seg list i3 i4))
    (stop : i4 = e ∨ 8192 ≤ b ∨ ∃ c, list[i4]? = some c ∧ ¬ IsDigit c) : False := by
  have hle := number_of_seg_le list i3 i4 e h1 h2.le he
  rcases stop with h | h | ⟨c, hc, hnd⟩
  · omega
  · omega
  · obtain ⟨c', hc', hd⟩ := digits_seg_get list i3 e he hy i4 h1 h2
    rw [hc] at hc'
    cases hc'
    exact hnd hd

end LimitCore
