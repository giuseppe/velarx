-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what the small scanning functions of crates/range-core answer
-- (`is_space`, `is_digit`, `lower`, `skip_space`, `find_byte`, `find_crlf`, `begins`, `digits`):
-- the place a scan stops at, in terms of the list of bytes left to read (`Win`, Spec.lean).
--
-- Why it is needed: every claim of Spec.lean is about a parser made of these scans; the proofs of
-- the parsers (Grammar.lean, Boundary.lean, Lines.lean, Steps.lean) go through each scan by the
-- facts below instead of by its loop.  A scan is said as the list functions `dropWhile` and
-- `takeWhile`: after `skip_space v lo hi` the text left, `Win v r hi`, is the text from `lo` with
-- its white space dropped.
--
-- Read before this file: Spec.lean and the scans at the top of crates/range-core/src/lib.rs.
--
-- Notation: `f x ⦃ r => P r ⦄` as in Spec.lean.  A loop is proved with an INVARIANT, a statement
-- true at every round, and a MEASURE, a number that falls at every round (the places left), which
-- is why the loop ends.  `step as ⟨ x, hx ⟩` goes through one line of the Rust function and names
-- its answer `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about numbers.
import RangeCore.Spec

open Aeneas Aeneas.Std Result velarx_range_core

namespace RangeCore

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

/-- `is_digit` is `IsDigit`. -/
@[step]
theorem is_digit_spec (b : Std.U8) : is_digit b ⦃ r => r = IsDigit b ⦄ := by
  unfold is_digit IsDigit
  split_ifs <;> simp_all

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

/-- The run of digits `lo` to `end`, and the number it writes when it fits in 64 bits. -/
theorem digits_loop_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.val.length) :
    digits_loop v hi lo 0#u64 true ⦃ r =>
      lo.val ≤ r.1.val ∧ r.1.val ≤ hi.val ∧
      Win v r.1.val hi.val = (Win v lo.val hi.val).dropWhile IsDigit ∧
      Win v lo.val r.1.val = (Win v lo.val hi.val).takeWhile IsDigit ∧
      (r.2.2 = true → r.2.1.val = Dec (Win v lo.val r.1.val) ∧ Dec (Win v lo.val r.1.val) < 2 ^ 64) ∧
      (r.2.2 = false → 2 ^ 64 ≤ Dec (Win v lo.val r.1.val)) ⦄ := by
  unfold digits_loop
  apply loop.spec_decr_nat (fun q => hi.val - q.1.val)
    (fun q => lo.val ≤ q.1.val ∧ q.1.val ≤ hi.val ∧
      (Win v lo.val hi.val).dropWhile IsDigit = (Win v q.1.val hi.val).dropWhile IsDigit ∧
      (Win v lo.val hi.val).takeWhile IsDigit =
        Win v lo.val q.1.val ++ (Win v q.1.val hi.val).takeWhile IsDigit ∧
      (∀ x ∈ Win v lo.val q.1.val, IsDigit x = true) ∧
      (q.2.2 = true → q.2.1.val = Dec (Win v lo.val q.1.val) ∧ Dec (Win v lo.val q.1.val) < 2 ^ 64) ∧
      (q.2.2 = false → 2 ^ 64 ≤ Dec (Win v lo.val q.1.val)))
  · rintro ⟨i, value, fits⟩ ⟨from_lo, to_hi, drops, takes, digits_so_far, fits_ok, overflow⟩
    simp only at from_lo to_hi drops takes digits_so_far fits_ok overflow ⊢
    unfold digits_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      step as ⟨ is_dig, is_is_dig ⟩
      have cons := win_cons v i.val hi.val below' inside b is_b
      by_cases yes : is_dig = true
      · have digit : IsDigit b = true := by rw [← is_is_dig]; exact yes
        have bounds : 48 ≤ b.val ∧ b.val ≤ 57 := by simpa [IsDigit] using digit
        simp only [yes, ite_true]
        step as ⟨ z, is_z ⟩
        simp only [lift, Std.bind_ok]
        generalize is_d : core.convert.num.FromU64U8.from z = d
        have d_val : d.val = b.val - 48 := by
          have := core.convert.num.FromU64U8.from_val_eq z
          rw [is_d] at this
          omega
        have snoc : Win v lo.val (i.val + 1) = Win v lo.val i.val ++ [b] := by
          have := win_append v lo.val i.val (i.val + 1) from_lo (by omega)
          rw [← this, win_cons v i.val (i.val + 1) (by omega) (by omega) b is_b,
            win_end v (i.val + 1) (i.val + 1) (le_refl _)]
        have dec_snoc : Dec (Win v lo.val (i.val + 1)) = 10 * Dec (Win v lo.val i.val) + d.val := by
          rw [snoc, d_val]
          simp [Dec, List.foldl_append]
        -- the new bytes are those of a digit after the ones read
        have take_next : (Win v lo.val hi.val).takeWhile IsDigit =
            Win v lo.val (i.val + 1) ++ (Win v (i.val + 1) hi.val).takeWhile IsDigit := by
          rw [takes, cons, snoc]
          simp [List.takeWhile_cons, digit]
        have drop_next : (Win v lo.val hi.val).dropWhile IsDigit =
            (Win v (i.val + 1) hi.val).dropWhile IsDigit := by
          rw [drops, cons]
          simp [List.dropWhile_cons, digit]
        have all_next : ∀ x ∈ Win v lo.val (i.val + 1), IsDigit x = true := by
          rw [snoc]
          intro x hx
          rcases List.mem_append.mp hx with h | h
          · exact digits_so_far x h
          · simp at h; subst h; exact digit
        by_cases fits_on : fits = true
        · simp only [fits_on, ite_true]
          obtain ⟨value_is, value_small⟩ := fits_ok fits_on
          have max_val : core.num.U64.MAX.val = 2 ^ 64 - 1 := by rfl
          have d_small : d.val ≤ 9 := by omega
          step as ⟨ room, is_room ⟩
          step as ⟨ limit, is_limit ⟩
          by_cases big : value > limit
          · simp only [big, ite_true]
            step as ⟨ next, is_next ⟩
            refine ⟨by scalar_tac, by scalar_tac, ?_, ?_, ?_, by simp, ?_, by scalar_tac⟩
            · rw [drop_next, is_next]
            · rw [take_next, is_next]
            · rw [is_next]; exact all_next
            · intro h
              have too_big : 2 ^ 64 ≤ 10 * Dec (Win v lo.val i.val) + d.val := by
                have : core.num.U64.MAX.val = 2 ^ 64 - 1 := by rfl
                scalar_tac
              rw [is_next, dec_snoc]
              exact too_big
          · simp only [big, ite_false]
            step as ⟨ scaled, is_scaled ⟩
            step as ⟨ value2, is_value2 ⟩
            step as ⟨ next, is_next ⟩
            refine ⟨by scalar_tac, by scalar_tac, ?_, ?_, ?_, ?_, by simp, by scalar_tac⟩
            · rw [drop_next, is_next]
            · rw [take_next, is_next]
            · rw [is_next]; exact all_next
            · intro _
              have : core.num.U64.MAX.val = 2 ^ 64 - 1 := by rfl
              rw [is_next, dec_snoc]
              constructor <;> scalar_tac
        · have fits_off : fits = false := by simpa using fits_on
          simp only [fits_off, Bool.false_eq_true, ite_false]
          step as ⟨ next, is_next ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, ?_, ?_, by simp [fits_off], ?_, by scalar_tac⟩
          · rw [drop_next, is_next]
          · rw [take_next, is_next]
          · rw [is_next]; exact all_next
          · intro _
            rw [is_next, dec_snoc]
            have := overflow fits_off
            omega
      · have no_digit : IsDigit b = false := by rw [← is_is_dig]; simpa using yes
        simp only [yes, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_, ?_, fits_ok, overflow⟩
        · rw [drops, cons]
          simp [List.dropWhile_cons, no_digit]
        · have : (Win v lo.val hi.val).takeWhile IsDigit = Win v lo.val i.val := by
            rw [takes, cons]
            simp [List.takeWhile_cons, no_digit]
          rw [this]
    · have at_end : i.val = hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_, ?_, fits_ok, overflow⟩
      · rw [drops, at_end, win_end v hi.val hi.val (le_refl _)]
        simp
      · rw [takes, at_end, win_end v hi.val hi.val (le_refl _)]
        simp
  · refine ⟨le_refl _, lo_le, rfl, ?_, by simp [win_end v lo.val lo.val (le_refl _)], ?_, by simp⟩
    · rw [win_end v lo.val lo.val (le_refl _)]; simp
    · intro _
      simp [win_end v lo.val lo.val (le_refl _), Dec]

/-- `digits` finds the run of decimal digits at `lo` to `hi`: where it ends, the number it writes
if that is below 2^64 (`fits`), and that it does not fit otherwise. -/
@[step]
theorem digits_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    digits v lo hi ⦃ d =>
      lo.val ≤ d.end.val ∧ d.end.val ≤ hi.val ∧
      Win v d.end.val hi.val = (Win v lo.val hi.val).dropWhile IsDigit ∧
      Win v lo.val d.end.val = (Win v lo.val hi.val).takeWhile IsDigit ∧
      (d.fits = true ↔ Dec ((Win v lo.val hi.val).takeWhile IsDigit) < 2 ^ 64) ∧
      (d.fits = true → d.value.val = Dec ((Win v lo.val hi.val).takeWhile IsDigit)) ⦄ := by
  unfold digits
  step with digits_loop_spec v lo hi lo_le inside as ⟨ i, value, fits, h1, h2, h3, h4, h5, h6 ⟩
  refine ⟨h1, h2, h3, h4, ?_, ?_⟩
  · rw [← h4]
    cases fits
    · simpa using h6 rfl
    · simpa using (h5 rfl).2
  · intro f
    rw [← h4]
    exact (h5 f).1

/-- A literal word of the code (`bytes`) is what `begins` compares the text with. -/
theorem begins_word (v : Slice Std.U8) (at_ hi : Std.Usize) (n : Std.Usize) (word : List Std.U8)
    (fold : Bool) (long : word.length = n.val) (at_le : at_.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    begins v at_ hi (Array.to_slice (Array.make n word (by simpa using long))) fold ⦃ r =>
      r = true ↔ ((Win v at_.val hi.val).take word.length).map (Compare fold) =
        word.map (·.val) ⦄ := by
  step as ⟨ r, is_r ⟩
  simpa using is_r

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

end RangeCore
