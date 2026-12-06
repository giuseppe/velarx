-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the small scanning functions of crates/http-core answer
-- (`is_space`, `lower`, `skip_space`, `trim_end`, `find_byte`, `begins`, `same`):
-- the place a scan stops at, in terms of the list of bytes left to read (`Win`, Spec.lean).
--
-- Why it is needed: every claim of Spec.lean is about a parser made of these scans; the proofs of
-- the parsers (Challenge.lean, Link.lean) go through each scan by the
-- facts below instead of by its loop.  A scan is said as the list functions `dropWhile` and
-- `takeWhile`: after `skip_space v lo hi` the text left, `Win v r hi`, is the text from `lo` with
-- its white space dropped.
--
-- Read before this file: Spec.lean and the scans in the middle of crates/http-core/src/lib.rs (the
-- proofs of the ones that crates/range-core also has are those of tools/verify/range-core).
--
-- Notation: `f x ⦃ r => P r ⦄` as in Spec.lean.  A loop is proved with an INVARIANT, a statement
-- true at every round, and a MEASURE, a number that falls at every round (the places left), which
-- is why the loop ends.  `step as ⟨ x, hx ⟩` goes through one line of the Rust function and names
-- its answer `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about numbers.
import HttpCore.Spec

open Aeneas Aeneas.Std Result velarx_http_core

namespace HttpCore

/-- The whole text is what is left to read from its beginning. -/
theorem win_all (v : Slice Std.U8) : Win v 0 v.length = v.val := by
  simp [Win, Slice.length]

/-- The bytes from `i` to `j` are those from `i` to `k` and then those from `k` to `j`. -/
theorem win_append (v : Slice Std.U8) (i k j : Nat) (ik : i ≤ k) (kj : k ≤ j) :
    Win v i k ++ Win v k j = Win v i j := by
  simp only [Win, List.drop_take]
  have : j - i = (k - i) + (j - k) := by omega
  rw [this, List.take_add, List.drop_drop]
  congr 3 <;> omega

/-- Nothing is left to read at the end (or beyond it). -/
theorem win_end (v : Slice Std.U8) (i j : Nat) (h : j ≤ i) : Win v i j = [] := by
  unfold Win
  apply List.drop_eq_nil_of_le
  simp
  omega

/-- The byte at the place `i`, before the bytes from `i + 1`, when `i` is before the end. -/
theorem win_cons (v : Slice Std.U8) (i j : Nat) (before : i < j) (inside : j ≤ v.val.length)
    (x : Std.U8) (isx : x = v.val[i]'(by omega)) :
    Win v i j = x :: Win v (i + 1) j := by
  subst isx
  simp only [Win, List.drop_take]
  have : j - i = (j - (i + 1)) + 1 := by omega
  rw [this, List.drop_eq_getElem_cons (by omega), List.take_succ_cons]

/-- `is_space` is `IsSpace`. -/
@[step]
theorem is_space_spec (b : Std.U8) : is_space b ⦃ r => r = IsSpace b ⦄ := by
  unfold is_space IsSpace
  split_ifs <;> simp_all [UScalar.eq_equiv]
  rw [← Bool.decide_and, decide_eq_decide]
  omega

/-- `lower` is `Lower`. -/
@[step]
theorem lower_spec (b : Std.U8) : lower b ⦃ r => r.val = Lower b ⦄ := by
  unfold lower Lower
  split_ifs <;> simp_all [UScalar.eq_equiv]
  · step as ⟨ r, hr ⟩
    omega

/-- If the first byte is not one that `p` says yes to, or there is none, `dropWhile` drops
nothing. -/
theorem drop_nothing (p : Std.U8 → Bool) (l : List Std.U8) (stops : ∀ x t, l = x :: t → p x = false) :
    l.dropWhile p = l := by
  cases l with
  | nil => rfl
  | cons x t => simp [List.dropWhile_cons, stops x t rfl]

/-- `skip_space` returns the place `r` where the white space of `lo` to `hi` ends: the text from
`r` is the text from `lo` with its leading white space dropped. -/
@[step]
theorem skip_space_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    skip_space v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      Win v r.val hi.val = (Win v lo.val hi.val).dropWhile IsSpace ⦄ := by
  unfold skip_space skip_space_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧
      (Win v lo.val hi.val).dropWhile IsSpace = (Win v i.val hi.val).dropWhile IsSpace)
  · intro i ⟨from_lo, to_hi, same⟩
    unfold skip_space_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      step as ⟨ space, is_space ⟩
      by_cases yes : space = true
      · simp only [yes, ite_true]
        step as ⟨ next, is_next ⟩
        have cons := win_cons v i.val hi.val below' inside b is_b
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        rw [same, cons, is_next]
        simp [List.dropWhile_cons, ← is_space, yes]
      · simp only [yes, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
        rw [same, win_cons v i.val hi.val below' inside b is_b]
        simp [List.dropWhile_cons, ← is_space, yes]
    · have above : ¬ i.val < hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
      rw [same, win_end v i.val hi.val (by omega)]
      simp
  · exact ⟨le_refl _, lo_le, rfl⟩

/-- `find_byte` returns the first place of `lo` to `hi` that holds `byte`, or `hi`: the bytes before
it are not `byte`, and the text from there is empty or begins with `byte`. -/
@[step]
theorem find_byte_spec (v : Slice Std.U8) (lo hi : Std.Usize) (byte : Std.U8)
    (lo_le : lo.val ≤ hi.val) (inside : hi.val ≤ v.length) :
    find_byte v lo hi byte ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      Win v r.val hi.val = (Win v lo.val hi.val).dropWhile (fun b => b != byte) ⦄ := by
  unfold find_byte find_byte_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧
      (Win v lo.val hi.val).dropWhile (fun b => b != byte) =
        (Win v i.val hi.val).dropWhile (fun b => b != byte))
  · intro i ⟨from_lo, to_hi, same⟩
    unfold find_byte_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      by_cases yes : b != byte
      · simp only [yes, ite_true]
        step as ⟨ next, is_next ⟩
        have cons := win_cons v i.val hi.val below' inside b is_b
        refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
        rw [same, cons, is_next]
        simp [List.dropWhile_cons, yes]
      · simp only [yes, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
        rw [same, win_cons v i.val hi.val below' inside b is_b]
        simp [List.dropWhile_cons, yes]
    · have above : ¬ i.val < hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
      rw [same, win_end v i.val hi.val (by omega)]
      simp
  · exact ⟨le_refl _, lo_le, rfl⟩


/-- The byte `b` as `begins` compares it: as a small letter when `fold` is on, as it is else. -/
def Compare (fold : Bool) (b : Std.U8) : Nat := if fold then Lower b else b.val

/-- With `fold` off a byte is compared as the number it is. -/
theorem compare_false : Compare false = fun b : Std.U8 => b.val := by
  funext b; simp [Compare]

/-- The first `n` bytes of `w`, taken as numbers by `f`, are the list `p` of `n` numbers exactly
when each place below `n` of `w` holds a byte of which `f` says the number of `p`. -/
theorem take_map_iff (w : List Std.U8) (f : Std.U8 → Nat) (p : List Nat) (n : Nat)
    (len : p.length = n) :
    (w.take n).map f = p ↔ ∀ k, k < n → (w[k]?).map f = p[k]? := by
  rw [List.ext_getElem?_iff]
  constructor
  · intro h k hk
    have := h k
    simpa [List.getElem?_map, List.getElem?_take, hk] using this
  · intro h k
    by_cases hk : k < n
    · simpa [List.getElem?_map, List.getElem?_take, hk] using h k hk
    · have : p[k]? = none := by simp; omega
      simp [List.getElem?_map, List.getElem?_take, hk, this]

/-- The places of `v` from `i` to `j`: the one `k` of them is the place `i + k` of `v`. -/
theorem win_get (v : Slice Std.U8) (i j k : Nat) :
    (Win v i j)[k]? = if i + k < j then v.val[i + k]? else none := by
  simp only [Win, List.getElem?_drop, List.getElem?_take]

/-- `begins` of the loop: from the place `j` of the pattern, the answer says whether the bytes of
`pat` match those of `v` at `at_`, as far as `n`. -/
theorem begins_loop_spec (v : Slice Std.U8) (at_ hi : Std.Usize) (pat : Slice Std.U8)
    (fold : Bool) (n j0 : Std.Usize) (same0 : Bool) (n_is : n.val = pat.length)
    (room : at_.val + n.val ≤ hi.val) (inside : hi.val ≤ v.length) (j0_le : j0.val ≤ n.val)
    (so_far : same0 = true → ∀ k, k < j0.val →
      ((Win v at_.val hi.val)[k]?).map (Compare fold) = (pat.val.map (·.val))[k]?)
    (differs : same0 = false → ¬ ∀ k, k < n.val →
      ((Win v at_.val hi.val)[k]?).map (Compare fold) = (pat.val.map (·.val))[k]?) :
    begins_loop v at_ pat fold n j0 same0 ⦃ r => r = true ↔ ∀ k, k < n.val →
      ((Win v at_.val hi.val)[k]?).map (Compare fold) = (pat.val.map (·.val))[k]? ⦄ := by
  unfold begins_loop
  apply loop.spec_decr_nat (fun q => n.val - q.1.val + (if q.2 then 1 else 0))
    (fun q => q.1.val ≤ n.val ∧
      (q.2 = true → ∀ k, k < q.1.val →
        ((Win v at_.val hi.val)[k]?).map (Compare fold) = (pat.val.map (·.val))[k]?) ∧
      (q.2 = false → ¬ ∀ k, k < n.val →
        ((Win v at_.val hi.val)[k]?).map (Compare fold) = (pat.val.map (·.val))[k]?))
  · rintro ⟨j, same⟩ ⟨j_le, so_far, differs⟩
    simp only at j_le so_far differs ⊢
    unfold begins_loop.body
    by_cases below : j < n
    · have below' : j.val < n.val := by scalar_tac
      simp only [below, ite_true]
      by_cases still : same = true
      · simp only [still, ite_true]
        have pat_in : j.val < pat.length := by omega
        have here : at_.val + j.val < hi.val := by omega
        have v_at : at_.val + j.val < v.length := by omega
        have win_j : (Win v at_.val hi.val)[j.val]? = some (v.val[at_.val + j.val]'v_at) := by
          rw [win_get]
          simp [here]
        have pat_j : (pat.val.map (·.val))[j.val]? = some (pat.val[j.val]'pat_in).val := by
          rw [List.getElem?_map, List.getElem?_eq_getElem pat_in]; rfl
        have mismatch : ∀ b : Std.U8, b.val = Compare fold (v.val[at_.val + j.val]'v_at) →
            ∀ p : Std.U8, p = pat.val[j.val]'pat_in → (b != p) = true →
            ¬ ∀ k, k < n.val → ((Win v at_.val hi.val)[k]?).map (Compare fold) =
              (pat.val.map (·.val))[k]? := by
          intro b is_b p is_p differ all
          have := all j.val below'
          rw [win_j, pat_j] at this
          simp only [Option.map_some, Option.some.injEq] at this
          subst is_p
          have : b.val = (pat.val[j.val]'pat_in).val := by rw [is_b]; exact this
          simp [UScalar.eq_equiv, this] at differ
        have agree : ∀ b : Std.U8, b.val = Compare fold (v.val[at_.val + j.val]'v_at) →
            ∀ p : Std.U8, p = pat.val[j.val]'pat_in → ¬ ((b != p) = true) →
            ∀ k, k < j.val + 1 → ((Win v at_.val hi.val)[k]?).map (Compare fold) =
              (pat.val.map (·.val))[k]? := by
          intro b is_b p is_p same_byte k hk
          by_cases hkj : k < j.val
          · exact so_far still k hkj
          · have : k = j.val := by omega
            subst this
            rw [win_j, pat_j]
            subst is_p
            simp only [Option.map_some, Option.some.injEq]
            have : b = pat.val[j.val]'pat_in := by
              apply UScalar.eq_of_val_eq; simpa using same_byte
            rw [← is_b, this]
        by_cases fold_on : fold = true
        · subst fold_on
          simp only [ite_true]
          step as ⟨ i, is_i ⟩
          step as ⟨ x, is_x ⟩
          step as ⟨ b, is_b ⟩
          step as ⟨ p, is_p ⟩
          have is_b' : b.val = Compare true (v.val[at_.val + j.val]'v_at) := by
            simp [Compare, is_b, is_x, is_i]
          by_cases differ : b != p
          · rw [if_pos differ]
            refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_, ?_, ?_⟩
            · intro h; simp at h
            · intro _; exact mismatch b is_b' p is_p differ
            · simp [still]
          · rw [if_neg differ]
            step as ⟨ next, is_next ⟩
            refine ⟨by scalar_tac, ?_, ?_, ?_⟩
            · intro _ k hk; exact agree b is_b' p is_p differ k (by scalar_tac)
            · intro h; simp at h
            · simp [still]; scalar_tac
        · have fold_off : fold = false := by simpa using fold_on
          subst fold_off
          simp only [ite_false, Bool.false_eq_true]
          step as ⟨ i, is_i ⟩
          step as ⟨ b, is_b ⟩
          step as ⟨ p, is_p ⟩
          have is_b' : b.val = Compare false (v.val[at_.val + j.val]'v_at) := by
            simp [Compare, is_b, is_i]
          by_cases differ : b != p
          · rw [if_pos differ]
            refine (WP.spec_ok _).mpr ⟨by scalar_tac, ?_, ?_, ?_⟩
            · intro h; simp at h
            · intro _; exact mismatch b is_b' p is_p differ
            · simp [still]
          · rw [if_neg differ]
            step as ⟨ next, is_next ⟩
            refine ⟨by scalar_tac, ?_, ?_, ?_⟩
            · intro _ k hk; exact agree b is_b' p is_p differ k (by scalar_tac)
            · intro h; simp at h
            · simp [still]; scalar_tac
      · simp only [still, ite_false]
        have gone : same = false := by simpa using still
        refine (WP.spec_ok _).mpr ?_
        simp only [gone]
        constructor
        · intro h; simp at h
        · intro all; exact absurd all (differs gone)
    · have at_n : j.val = n.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ?_
      cases same with
      | true =>
        simp only [true_iff]
        intro k hk
        exact so_far rfl k (by omega)
      | false =>
        simp only [Bool.false_eq_true, false_iff]
        exact differs rfl
  · exact ⟨j0_le, so_far, differs⟩

/-- `begins` answers whether the bytes of `pat` match the bytes of `v` from `at_` (compared by
`Compare fold`), for a text read up to `hi`. -/
@[step]
theorem begins_spec (v : Slice Std.U8) (at_ hi : Std.Usize) (pat : Slice Std.U8) (fold : Bool)
    (at_le : at_.val ≤ hi.val) (inside : hi.val ≤ v.length) :
    begins v at_ hi pat fold ⦃ r => r = true ↔
      ((Win v at_.val hi.val).take pat.length).map (Compare fold) = pat.val.map (·.val) ⦄ := by
  have as_all : ((Win v at_.val hi.val).take pat.length).map (Compare fold) = pat.val.map (·.val)
      ↔ ∀ k, k < pat.length → ((Win v at_.val hi.val)[k]?).map (Compare fold) =
        (pat.val.map (·.val))[k]? := take_map_iff _ _ _ _ (by simp)
  rw [as_all]
  unfold begins
  have len_v : (Slice.len v).val = v.length := by simp [Slice.len, Slice.length]
  have len_pat : (Slice.len pat).val = pat.length := by simp [Slice.len, Slice.length]
  by_cases past : hi > Slice.len v
  · scalar_tac
  · simp only [past, ite_false]
    by_cases back : at_ > hi
    · scalar_tac
    · simp only [back, ite_false]
      step as ⟨ gap, is_gap ⟩
      by_cases short : gap < Slice.len pat
      · simp only [short, ite_true]
        refine (WP.spec_ok _).mpr ?_
        constructor
        · intro h; simp at h
        · intro all
          have := all (hi.val - at_.val) (by scalar_tac)
          rw [win_get] at this
          have none_left : ¬ at_.val + (hi.val - at_.val) < hi.val := by omega
          simp only [none_left, ite_false, Option.map_none] at this
          rw [List.getElem?_eq_getElem (by simp; scalar_tac)] at this
          simp at this
      · simp only [short, ite_false]
        refine WP.spec_mono (begins_loop_spec v at_ hi pat fold (Slice.len pat) 0#usize true
          (by scalar_tac) (by scalar_tac) inside (by scalar_tac) (by simp) (by simp)) ?_
        intro r h
        simpa [len_pat] using h

/-- Nothing is left to read exactly at the end. -/
theorem win_nil_iff (v : Slice Std.U8) (i j : Nat) (le : i ≤ j) (inside : j ≤ v.val.length) :
    Win v i j = [] ↔ i = j := by
  simp only [Win, List.drop_eq_nil_iff, List.length_take]
  omega

/-- The bytes `k` places on. -/
theorem win_drop (v : Slice Std.U8) (i k j : Nat) :
    Win v (i + k) j = (Win v i j).drop k := by
  simp [Win, List.drop_drop, Nat.add_comm]

/-- What the first byte of a text left to read is: its number, or nothing at the end. -/
theorem win_head (v : Slice Std.U8) (i j : Nat) (inside : j ≤ v.val.length) (x : Std.U8)
    (before : i < j) (isx : x = v.val[i]'(by omega)) :
    (Win v i j).head?.map (·.val) = some x.val := by
  rw [win_cons v i j before inside x isx]
  rfl

/-- The window `i` to `j` of a text that is read up to `j` has `j - i` bytes (none when `j` is
not above `i`). -/
theorem win_length (v : Slice Std.U8) (i j : Nat) (inside : j ≤ v.val.length) :
    (Win v i j).length = j - i := by
  simp [Win]
  omega

/-- The byte at the place `i`, after the bytes up to it: reading to `i + 1` is reading to `i`
and then the byte. -/
theorem win_snoc (v : Slice Std.U8) (lo i : Nat) (above : lo ≤ i) (inside : i + 1 ≤ v.val.length)
    (x : Std.U8) (isx : x = v.val[i]'(by omega)) :
    Win v lo (i + 1) = Win v lo i ++ [x] := by
  subst isx
  simp only [Win]
  rw [List.take_succ, List.drop_append_of_le_length (by simp; omega)]
  simp [List.getElem?_eq_getElem (show i < v.val.length by omega)]

/-- A text that ends in a byte that is not white space is not changed by dropping the white space
at its end. -/
theorem trim_stable (front : List Std.U8) (x : Std.U8) (nospace : IsSpace x = false) :
    (((front ++ [x]).reverse).dropWhile IsSpace).reverse = front ++ [x] := by
  simp [List.reverse_append, List.dropWhile_cons, nospace]

/-- `trim_end` returns the place `r` where the text of `lo` to `hi` ends once its white space at the
end is dropped: the text from `lo` to `r` is that text with its trailing white space dropped. -/
@[step]
theorem trim_end_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    trim_end v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      Win v lo.val r.val = ((Win v lo.val hi.val).reverse.dropWhile IsSpace).reverse ⦄ := by
  have hl : v.length = v.val.length := rfl
  unfold trim_end trim_end_loop
  apply loop.spec_decr_nat (fun i => i.val - lo.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧
      ((Win v lo.val hi.val).reverse.dropWhile IsSpace).reverse =
        ((Win v lo.val i.val).reverse.dropWhile IsSpace).reverse)
  · intro i ⟨from_lo, to_hi, same⟩
    unfold trim_end_loop.body
    by_cases above : i > lo
    · have above' : lo.val < i.val := by scalar_tac
      simp only [above, ite_true]
      step as ⟨ prev, is_prev ⟩
      step as ⟨ b, is_b ⟩
      step as ⟨ space, is_space ⟩
      have snoc := win_snoc v lo.val prev.val (by omega) (by omega) b is_b
      have back : prev.val + 1 = i.val := by omega
      rw [back] at snoc
      by_cases yes : space = true
      · simp only [yes, ite_true]
        refine (WP.spec_ok _).mpr ⟨by omega, by omega, ?_, by omega⟩
        rw [same, snoc]
        simp [List.reverse_append, List.dropWhile_cons, ← is_space, yes]
      · simp only [yes, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
        rw [same, snoc, trim_stable _ b (by simpa [← is_space] using yes)]
    · have below : i.val = lo.val := by scalar_tac
      simp only [above, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
      rw [same, below, win_end v lo.val lo.val le_rfl]
      rfl
  · exact ⟨lo_le, le_refl _, rfl⟩

/-- `same` answers whether the bytes of `at_` to `to` of `v` are exactly the bytes of `pat` (each
compared by `Compare fold`): the window is inside the text, and the two lists agree. -/
@[step]
theorem same_spec (v : Slice Std.U8) (at_ hi : Std.Usize) (pat : Slice Std.U8) (fold : Bool) :
    same v at_ hi pat fold ⦃ r => r = true ↔ hi.val ≤ v.length ∧ at_.val ≤ hi.val ∧
      (Win v at_.val hi.val).map (Compare fold) = pat.val.map (·.val) ⦄ := by
  have hl : v.length = v.val.length := rfl
  have len_v : (Slice.len v).val = v.length := by simp [Slice.len, Slice.length]
  have len_pat : (Slice.len pat).val = pat.length := by simp [Slice.len, Slice.length]
  unfold same
  by_cases inside : hi ≤ Slice.len v
  · simp only [inside, ite_true]
    by_cases front : at_ ≤ hi
    · simp only [front, ite_true]
      step as ⟨ gap, is_gap ⟩
      by_cases fits : gap = Slice.len pat
      · simp only [fits, ite_true]
        have gap_len : (Win v at_.val hi.val).length = pat.length := by
          rw [win_length v _ _ (by scalar_tac)]
          scalar_tac
        step as ⟨ r, is_r ⟩
        rw [is_r]
        have take_all : (Win v at_.val hi.val).take pat.length = Win v at_.val hi.val := by
          rw [← gap_len]; simp
        rw [take_all]
        constructor
        · intro h; exact ⟨by scalar_tac, by scalar_tac, h⟩
        · intro ⟨_, _, h⟩; exact h
      · simp only [fits, ite_false]
        refine (WP.spec_ok _).mpr ?_
        simp only [Bool.false_eq_true, false_iff, not_and]
        intro _ _ eq
        have := congrArg List.length eq
        rw [List.length_map, List.length_map, win_length v at_.val hi.val (by scalar_tac)] at this
        have hp : pat.length = pat.val.length := rfl
        have : gap = Slice.len pat := by
          apply UScalar.eq_of_val_eq
          scalar_tac
        exact fits this
    · simp only [front, ite_false]
      refine (WP.spec_ok _).mpr ?_
      simp only [Bool.false_eq_true, false_iff, not_and]
      intro _ f
      scalar_tac
  · simp only [inside, ite_false]
    refine (WP.spec_ok _).mpr ?_
    simp only [Bool.false_eq_true, false_iff, not_and]
    intro i
    scalar_tac

end HttpCore
