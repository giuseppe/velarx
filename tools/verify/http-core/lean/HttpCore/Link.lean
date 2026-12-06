-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `next_page` returns for every header and, when it names a
-- path, that the path is one of the list asked for, with no `#` or space in it, and ends where the
-- target of the link ends (`NextPageNamesAPathOfTheList`, Spec.lean).
--
-- Why it is needed: the `Link` header of a listing comes from the registry, and the client asks
-- the next page of that path.  The proof is that what it asks is a path that begins with the
-- listing it was reading, never another host and never another resource.
--
-- Read before this file: Spec.lean and Scan.lean, and `link_path` and `next_page` in
-- crates/http-core/src/lib.rs.
--
-- Notation: as in Scan.lean.
import HttpCore.Params

open Aeneas Aeneas.Std Result velarx_http_core

namespace HttpCore

/-- Comparing with the case folded is reading the byte as a small letter. -/
theorem compare_true : Compare true = Lower := by
  funext b
  simp [Compare]

/-- When a list that is `dropWhile p` of another begins with a byte, `p` says no to that byte. -/
theorem dropWhile_head_stops (p : Std.U8 → Bool) :
    ∀ (l : List Std.U8) (x : Std.U8) (t : List Std.U8), l.dropWhile p = x :: t → p x = false
  | [], x, t, h => by simp at h
  | y :: l, x, t, h => by
    simp only [List.dropWhile_cons] at h
    split at h
    · exact dropWhile_head_stops p l x t h
    · rename_i py
      have : y = x := (List.cons.inj h).1
      subst this
      simpa using py

/-- A scan for a byte (`find_byte`, or what `link_path_loop` does) that stopped at `r` before `hi`
stopped on a byte `p` says no to: `r` holds it, as a number. -/
theorem stop_byte (v : Slice Std.U8) (lo hi r : Nat) (p : Std.U8 → Bool) (r_lt : r < hi)
    (inside : hi ≤ v.val.length)
    (found : Win v r hi = (Win v lo hi).dropWhile p) :
    ∃ x, v.val[r]? = some x ∧ p x = false := by
  have hr : r < v.val.length := by omega
  refine ⟨v.val[r], List.getElem?_eq_getElem hr, ?_⟩
  have cons := win_cons v r hi r_lt inside v.val[r] rfl
  rw [cons] at found
  exact dropWhile_head_stops p _ _ _ found.symm

/-- A parameter of a link is `rel=next` when what is left of the text of `s` to `e` after its
white space is dropped at the two ends is the text asked: the facts `skip_space` and `trim_end`
give. -/
theorem is_rel_next_of (v : Slice Std.U8) (s a z e : Nat)
    (skipped : Win v a e = (Win v s e).dropWhile IsSpace)
    (trimmed : Win v a z = ((Win v a e).reverse.dropWhile IsSpace).reverse)
    (txt : List Nat) (mem : txt ∈ RelNextTexts) (same : (Win v a z).map (·.val) = txt) :
    IsRelNext (Win v s e) := by
  unfold IsRelNext
  rw [← skipped, ← trimmed, same]
  exact mem

/-- What `has_rel_next` says when it answers yes: one of the parameters of the text from `lo` to `hi`
(between `lo` or a `;`, and a `;` or `hi`) is `rel="next"` or `rel=next`. -/
def RelFacts (v : Slice Std.U8) (lo hi : Nat) : Prop :=
  ∃ s0 e0, lo ≤ s0 ∧ s0 ≤ e0 ∧ e0 ≤ hi ∧ (s0 = lo ∨ v.val[s0 - 1]? = some 59#u8) ∧
    (e0 = hi ∨ v.val[e0]? = some 59#u8) ∧ IsRelNext (Win v s0 e0)

/-- `has_rel_next` returns for every part of a header, and when it says yes the part has a parameter
that is `rel="next"` or `rel=next`: its loop over the parameters ends. -/
@[step]
theorem has_rel_next_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) (room : v.length < Std.Usize.max) :
    has_rel_next v lo hi ⦃ r => r = true → RelFacts v lo.val hi.val ⦄ := by
  have hl : v.length = v.val.length := rfl
  unfold has_rel_next has_rel_next_loop
  apply loop.spec_decr_nat (fun (x : Std.Usize × Bool) => hi.val + 1 - x.1.val)
    (fun (x : Std.Usize × Bool) => lo.val ≤ x.1.val ∧ x.1.val ≤ hi.val + 1 ∧
      (x.1.val ≤ hi.val → x.1.val = lo.val ∨ v.val[x.1.val - 1]? = some 59#u8) ∧
      (x.2 = true → RelFacts v lo.val hi.val))
  · rintro ⟨s, yes⟩ ⟨from_lo, to_hi, before, facts⟩
    simp only at from_lo to_hi before facts
    unfold has_rel_next_loop.body
    by_cases below : s ≤ hi
    · have below' : s.val ≤ hi.val := by scalar_tac
      simp only [below, ite_true]
      by_cases found : yes = true
      · simp only [found, ite_true]
        refine (WP.spec_ok _).mpr (fun _ => facts found)
      · simp only [found, Bool.false_eq_true, ite_false]
        simp only [lift]
        step as ⟨ e, e1, e2, e3 ⟩
        step as ⟨ a, a1, a2, a3 ⟩
        step as ⟨ z, z1, z2, z3 ⟩
        step as ⟨ b, hb ⟩
        have open_e : e.val = hi.val ∨ v.val[e.val]? = some 59#u8 := by
          by_cases at_end : e.val = hi.val
          · exact Or.inl at_end
          · obtain ⟨x, hx, px⟩ := stop_byte v s.val hi.val e.val _ (by omega) (by omega) e3
            right
            have : x = 59#u8 := by simpa using px
            rw [hx, this]
        have next_ok : e.val + 1 ≤ hi.val → e.val + 1 = lo.val ∨ v.val[e.val + 1 - 1]? = some 59#u8 := by
          intro le
          have lt : e.val < hi.val := by omega
          right
          rcases open_e with h | h
          · omega
          · simpa using h
        have mk : ∀ (txt : List Nat), txt ∈ RelNextTexts → (Win v a.val z.val).map (·.val) = txt →
            RelFacts v lo.val hi.val := by
          intro txt mem eq
          exact ⟨s.val, e.val, from_lo, by omega, e2, before below', open_e,
            is_rel_next_of v s.val a.val z.val e.val a3 z3 txt mem eq⟩
        by_cases got : b = true
        · simp only [got, ite_true]
          step as ⟨ next, is_next ⟩
          have same := (hb.mp got).2.2
          simp only [compare_false] at same
          refine ⟨by omega, by omega, fun le => by rw [is_next]; exact next_ok (by omega),
            fun _ => mk [114, 101, 108, 61, 34, 110, 101, 120, 116, 34] (by simp [RelNextTexts]) ?_, by omega⟩
          rw [same]; rfl
        · simp only [got, Bool.false_eq_true, ite_false]
          step as ⟨ y, hy ⟩
          step as ⟨ next, is_next ⟩
          refine ⟨by omega, by omega, fun le => by rw [is_next]; exact next_ok (by omega),
            fun yes_y => mk [114, 101, 108, 61, 110, 101, 120, 116] (by simp [RelNextTexts]) ?_, by omega⟩
          have same := (hy.mp yes_y).2.2
          simp only [compare_false] at same
          rw [same]; rfl
    · have above : ¬ s.val ≤ hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr facts
  · exact ⟨le_refl _, show lo.val ≤ hi.val + 1 by omega, fun _ => Or.inl rfl, fun h => by cases h⟩

/-- The scan that looks for the end of the host of a link (the first `/`, `?` or `#`): it stays inside the text it is given, and the bytes it went over are
none of `/`, `?` and `#`. -/
@[step]
theorem path_start_loop0_spec (v : Slice Std.U8) (hi i : Std.Usize) (i_le : i.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    path_start_loop0 v hi i ⦃ r => i.val ≤ r.val ∧ r.val ≤ hi.val ∧
      ∀ b ∈ Win v i.val r.val, b.val ≠ 47 ∧ b.val ≠ 63 ∧ b.val ≠ 35 ⦄ := by
  have hl : v.length = v.val.length := rfl
  unfold path_start_loop0
  apply loop.spec_decr_nat (fun (x : Std.Usize) => hi.val - x.val)
    (fun (x : Std.Usize) => i.val ≤ x.val ∧ x.val ≤ hi.val ∧
      ∀ b ∈ Win v i.val x.val, b.val ≠ 47 ∧ b.val ≠ 63 ∧ b.val ≠ 35)
  · intro j ⟨from_i, to_hi, clean⟩
    unfold path_start_loop0.body
    by_cases below : j < hi
    · have below' : j.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      by_cases p1 : (b != 47#u8) = true
      · by_cases p2 : (b != 63#u8) = true
        · by_cases p3 : (b != 35#u8) = true
          · simp only [p1, p2, p3, ite_true]
            step as ⟨ next, is_next ⟩
            refine ⟨by omega, by omega, ?_, by omega⟩
            have snoc := win_snoc v i.val j.val from_i (by omega) b is_b
            rw [is_next, snoc]
            intro x hx
            rcases List.mem_append.mp hx with hx | hx
            · exact clean x hx
            · rw [List.mem_singleton.mp hx]
              exact ⟨by simpa [bne_iff_ne, UScalar.eq_equiv] using p1,
                by simpa [bne_iff_ne, UScalar.eq_equiv] using p2,
                by simpa [bne_iff_ne, UScalar.eq_equiv] using p3⟩
          · simp only [p1, p2, p3, Bool.false_eq_true, ite_true, ite_false]
            refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
        · simp only [p1, p2, Bool.false_eq_true, ite_true, ite_false]
          refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
      · simp only [p1, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
  · exact ⟨le_refl _, i_le, fun b hb => by rw [win_end v i.val i.val le_rfl] at hb; simp at hb⟩

/-- The same scan for the targets that begin with `http://` (the other of the two loops of `path_start`): it stays inside the text it is given, and the bytes it went over are
none of `/`, `?` and `#`. -/
@[step]
theorem path_start_loop1_spec (v : Slice Std.U8) (hi i : Std.Usize) (i_le : i.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    path_start_loop1 v hi i ⦃ r => i.val ≤ r.val ∧ r.val ≤ hi.val ∧
      ∀ b ∈ Win v i.val r.val, b.val ≠ 47 ∧ b.val ≠ 63 ∧ b.val ≠ 35 ⦄ := by
  have hl : v.length = v.val.length := rfl
  unfold path_start_loop1
  apply loop.spec_decr_nat (fun (x : Std.Usize) => hi.val - x.val)
    (fun (x : Std.Usize) => i.val ≤ x.val ∧ x.val ≤ hi.val ∧
      ∀ b ∈ Win v i.val x.val, b.val ≠ 47 ∧ b.val ≠ 63 ∧ b.val ≠ 35)
  · intro j ⟨from_i, to_hi, clean⟩
    unfold path_start_loop1.body
    by_cases below : j < hi
    · have below' : j.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      by_cases p1 : (b != 47#u8) = true
      · by_cases p2 : (b != 63#u8) = true
        · by_cases p3 : (b != 35#u8) = true
          · simp only [p1, p2, p3, ite_true]
            step as ⟨ next, is_next ⟩
            refine ⟨by omega, by omega, ?_, by omega⟩
            have snoc := win_snoc v i.val j.val from_i (by omega) b is_b
            rw [is_next, snoc]
            intro x hx
            rcases List.mem_append.mp hx with hx | hx
            · exact clean x hx
            · rw [List.mem_singleton.mp hx]
              exact ⟨by simpa [bne_iff_ne, UScalar.eq_equiv] using p1,
                by simpa [bne_iff_ne, UScalar.eq_equiv] using p2,
                by simpa [bne_iff_ne, UScalar.eq_equiv] using p3⟩
          · simp only [p1, p2, p3, Bool.false_eq_true, ite_true, ite_false]
            refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
        · simp only [p1, p2, Bool.false_eq_true, ite_true, ite_false]
          refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
      · simp only [p1, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
    · simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_i, to_hi, clean⟩
  · exact ⟨le_refl _, i_le, fun b hb => by rw [win_end v i.val i.val le_rfl] at hb; simp at hb⟩

/-- When `begins` says the window starts with a word of `n` bytes, the window has at least `n`. -/
theorem begins_room (v : Slice Std.U8) (lo hi n : Nat) (lo_le : lo ≤ hi) (inside : hi ≤ v.length) (fold : Bool)
    (word : List Nat)
    (len : word.length = n)
    (same : ((Win v lo hi).take n).map (Compare fold) = word) : lo + n ≤ hi := by
  have hl : v.length = v.val.length := rfl
  have := congrArg List.length same
  simp only [List.length_map, List.length_take, win_length v lo hi (by omega), len] at this
  omega

/-- The host of a link: what `path_start` skips of the target `lo` to `hi`, when it skips anything: a
scheme (`http://` or `https://`, `n` bytes, in any case) and then a host, which holds no `/`, `?`
or `#`. -/
def HostFacts (v : Slice Std.U8) (lo hi r : Nat) : Prop :=
  r = lo ∨ ∃ n, (n = 7 ∨ n = 8) ∧
    ((Win v lo hi).take n).map Lower =
      (if n = 8 then [104, 116, 116, 112, 115, 58, 47, 47] else [104, 116, 116, 112, 58, 47, 47]) ∧
    lo + n ≤ r ∧ ∀ b ∈ Win v (lo + n) r, b.val ≠ 47 ∧ b.val ≠ 63 ∧ b.val ≠ 35

/-- **`path_start` finds a place of the target**: the place where the path begins is not before the
target and not after its end, and what is before it is a scheme and a host (`HostFacts`), or
nothing. -/
@[step]
theorem path_start_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) (room : v.length < Std.Usize.max) :
    path_start v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧ HostFacts v lo.val hi.val r.val ⦄ := by
  unfold path_start
  simp only [lift]
  step as ⟨ b, hb ⟩
  by_cases https : b = true
  · simp only [https, ite_true]
    have taken : ((Win v lo.val hi.val).take 8).map (Compare true) = [104, 116, 116, 112, 115, 58, 47, 47] := by
      simpa using hb.mp https
    have fits := begins_room v lo.val hi.val 8 (by omega) (by omega) true [104, 116, 116, 112, 115, 58, 47, 47] (by simp) taken
    step as ⟨ after, is_after ⟩
    step as ⟨ r, r1, r2, r3 ⟩
    refine ⟨by omega, r2, Or.inr ⟨8, Or.inr rfl, ?_, by omega, ?_⟩⟩
    · rw [← compare_true]; simpa using taken
    · rw [show lo.val + 8 = after.val by omega]; exact r3
  · simp only [https, Bool.false_eq_true, ite_false]
    step as ⟨ b1, hb1 ⟩
    by_cases http : b1 = true
    · simp only [http, ite_true]
      have taken : ((Win v lo.val hi.val).take 7).map (Compare true) = [104, 116, 116, 112, 58, 47, 47] := by
        simpa using hb1.mp http
      have fits := begins_room v lo.val hi.val 7 (by omega) (by omega) true [104, 116, 116, 112, 58, 47, 47] (by simp) taken
      step as ⟨ after, is_after ⟩
      step as ⟨ r, r1, r2, r3 ⟩
      refine ⟨by omega, r2, Or.inr ⟨7, Or.inl rfl, ?_, by omega, ?_⟩⟩
      · rw [← compare_true]; simpa using taken
      · rw [show lo.val + 7 = after.val by omega]; exact r3
    · simp only [http, Bool.false_eq_true, ite_false]
      refine (WP.spec_ok _).mpr ⟨le_refl _, lo_le, Or.inl rfl⟩

/-- `link_path_loop` returns the place where the first `#` or space of `lo` to `hi` is, or `hi`:
the text from there is the text from `lo` without its first bytes that are neither. -/
@[step]
theorem link_path_loop_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    link_path_loop v hi lo ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      Win v r.val hi.val = (Win v lo.val hi.val).dropWhile
        (fun b => decide (b.val ≠ 35 ∧ b.val ≠ 32)) ⦄ := by
  have hl : v.length = v.val.length := rfl
  unfold link_path_loop
  apply loop.spec_decr_nat (fun (x : Std.Usize) => hi.val - x.val)
    (fun (x : Std.Usize) => lo.val ≤ x.val ∧ x.val ≤ hi.val ∧
      (Win v lo.val hi.val).dropWhile (fun b => decide (b.val ≠ 35 ∧ b.val ≠ 32)) =
        (Win v x.val hi.val).dropWhile (fun b => decide (b.val ≠ 35 ∧ b.val ≠ 32)))
  · intro i ⟨from_lo, to_hi, same⟩
    unfold link_path_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      simp only [below, ite_true]
      step as ⟨ b, is_b ⟩
      have cons := win_cons v i.val hi.val below' (by omega) b is_b
      by_cases p1 : (b != 35#u8) = true
      · by_cases p2 : (b != 32#u8) = true
        · simp only [p1, p2, ite_true]
          step as ⟨ next, is_next ⟩
          refine ⟨by omega, by omega, ?_, by omega⟩
          rw [same, cons, is_next]
          have : decide (b.val ≠ 35 ∧ b.val ≠ 32) = true := by
            have h1 : b.val ≠ 35 := by simpa [bne_iff_ne, UScalar.eq_equiv] using p1
            have h2 : b.val ≠ 32 := by simpa [bne_iff_ne, UScalar.eq_equiv] using p2
            simp [h1, h2]
          simp only [List.dropWhile_cons, this, ite_true]
        · simp only [p1, p2, Bool.false_eq_true, ite_true, ite_false]
          refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
          rw [same, cons]
          have h2 : b.val = 32 := by simpa [bne_iff_ne, UScalar.eq_equiv] using p2
          simp [List.dropWhile_cons, h2]
      · simp only [p1, Bool.false_eq_true, ite_false]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
        rw [same, cons]
        have h1 : b.val = 35 := by simpa [bne_iff_ne, UScalar.eq_equiv] using p1
        simp [List.dropWhile_cons, h1]
    · have above : ¬ i.val < hi.val := by scalar_tac
      simp only [below, ite_false]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
      rw [same, win_end v i.val hi.val (by omega)]
      simp
  · exact ⟨le_refl _, lo_le, rfl⟩

/-- If nothing is left after `dropWhile p`, every byte of the list satisfied `p`. -/
theorem all_of_dropWhile_nil (p : Std.U8 → Bool) (l : List Std.U8) (empty : l.dropWhile p = []) :
    ∀ x ∈ l, p x = true := by
  induction l with
  | nil => simp
  | cons y t ih =>
    simp only [List.dropWhile_cons] at empty
    split at empty
    · rename_i py
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact py
      · exact ih empty x hx
    · simp at empty

/-- What `link_path` says of the path it names: it is inside the part of the header it read, begins
with the list and a `?` and has more after it, holds no `#` and no space, and is followed by the `>`
that closes the target of the link. -/
def PathFacts (v list : Slice Std.U8) (lo hi : Nat) (r : Next) : Prop :=
  ∀ s e, r = Next.Page s e → lo ≤ s.val ∧ s.val + list.length < e.val ∧ e.val < hi ∧ hi ≤ v.length ∧
    v.val[e.val]? = some 62#u8 ∧
    ((Win v s.val e.val).map (·.val)).take (list.length + 1) = list.val.map (·.val) ++ [63] ∧
    (∀ b ∈ Win v s.val e.val, b.val ≠ 35 ∧ b.val ≠ 32)

/-- The bytes after the last one of a text that the trimming at the end (`trim_end`) leaves are
white space. -/
theorem split_trailing (L : List Std.U8) :
    L = (L.reverse.dropWhile IsSpace).reverse ++ (L.reverse.takeWhile IsSpace).reverse := by
  have h := List.takeWhile_append_dropWhile (p := IsSpace) (l := L.reverse)
  have := congrArg List.reverse h
  rw [List.reverse_reverse, List.reverse_append] at this
  exact this.symm

/-- What `trim_end` leaves out of the text `lo` to `hi`, from its answer `z` to `hi`, is white space. -/
theorem trim_tail (v : Slice Std.U8) (lo z hi : Nat) (lz : lo ≤ z) (zh : z ≤ hi)
    (trimmed : Win v lo z = ((Win v lo hi).reverse.dropWhile IsSpace).reverse) :
    ∀ b ∈ Win v z hi, IsSpace b = true := by
  have app := win_append v lo z hi lz zh
  have e := split_trailing (Win v lo hi)
  have e2 : Win v lo z ++ Win v z hi =
      Win v lo z ++ ((Win v lo hi).reverse.takeWhile IsSpace).reverse := by
    rw [app]
    conv_lhs => rw [e]
    rw [trimmed]
  have e3 := List.append_cancel_left e2
  intro b hb
  rw [e3] at hb
  exact List.all_eq_true.mp List.all_takeWhile b (List.mem_reverse.mp hb)

/-- What `find_byte` goes over, from `lo` to its answer `r`, is bytes it did not stop at. -/
theorem before_stop (v : Slice Std.U8) (lo r hi : Nat) (p : Std.U8 → Bool) (lr : lo ≤ r)
    (rh : r ≤ hi) (found : Win v r hi = (Win v lo hi).dropWhile p) :
    ∀ b ∈ Win v lo r, p b = true := by
  have app := win_append v lo r hi lr rh
  have h := List.takeWhile_append_dropWhile (p := p) (l := Win v lo hi)
  rw [← found] at h
  have : Win v lo r = (Win v lo hi).takeWhile p := by
    apply List.append_cancel_right (bs := Win v r hi)
    rw [app, h]
  intro b hb
  rw [this] at hb
  exact List.all_eq_true.mp List.all_takeWhile b hb

/-- What `link_path` says of a link it takes for a page, besides `PathFacts`: its part is
`<target>`, then white space and a `;` (at `semi`), with a parameter `rel="next"` or `rel=next` after
it, and the host of the target is skipped (`HostFacts`).  The part is the text `lo` to `hi`. -/
def PartFacts (v : Slice Std.U8) (lo hi : Nat) (r : Next) : Prop :=
  ∀ s e, r = Next.Page s e → ∃ a semi s0 e0 : Nat,
    lo ≤ a ∧ a < s.val ∧ v.val[a]? = some 60#u8 ∧ e.val < semi ∧ semi < hi ∧
    v.val[semi]? = some 59#u8 ∧ (∀ b ∈ Win v (e.val + 1) semi, IsSpace b = true) ∧
    semi < s0 ∧ s0 ≤ e0 ∧ e0 ≤ hi ∧ v.val[s0 - 1]? = some 59#u8 ∧
    (e0 = hi ∨ v.val[e0]? = some 59#u8) ∧ IsRelNext (Win v s0 e0) ∧
    HostFacts v (a + 1) e.val s.val

/-- **`link_path` names only a path of the list**: for a part `lo` to `hi` of a header, it answers
`End`, `Unusable`, or a page that satisfies `PathFacts` and `PartFacts`. -/
@[step]
theorem link_path_spec (v list : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) (room : v.length < Std.Usize.max) :
    link_path v lo hi list ⦃ r => PathFacts v list lo.val hi.val r ∧ PartFacts v lo.val hi.val r ⦄ := by
  have hl : v.length = v.val.length := rfl
  have none_of : ∀ r : Next, (∀ s e, r ≠ Next.Page s e) →
      PathFacts v list lo.val hi.val r ∧ PartFacts v lo.val hi.val r :=
    fun r h => ⟨fun s e hh => absurd hh (h s e), fun s e hh => absurd hh (h s e)⟩
  unfold link_path
  step as ⟨ a, a1, a2, a3 ⟩
  step as ⟨ semi, m1, m2, m3 ⟩
  by_cases stop : semi = hi
  · simp only [stop, ite_true]
    exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
  · simp only [stop, ite_false]
    have semi_lt : semi.val < hi.val := by
      have : semi.val ≠ hi.val := fun e => stop (UScalar.eq_of_val_eq e)
      omega
    obtain ⟨semi_x, semi_at, semi_is⟩ := stop_byte v a.val hi.val semi.val _ semi_lt inside m3
    have semi_59 : v.val[semi.val]? = some 59#u8 := by
      have : semi_x = 59#u8 := by simpa using semi_is
      rw [semi_at, this]
    step as ⟨ i, is_i ⟩
    step as ⟨ rel, hrel ⟩
    by_cases has_rel : rel = true
    · simp only [has_rel, ite_true]
      obtain ⟨s0, e0, s0_lo, s0_e0, e0_hi, s0_open, e0_close, is_rel⟩ := hrel has_rel
      have s0_after : semi.val < s0 := by omega
      have s0_semi : v.val[s0 - 1]? = some 59#u8 := by
        rcases s0_open with h | h
        · rw [h, is_i]; simpa using semi_59
        · exact h
      step as ⟨ z, z1, z2, z3 ⟩
      step as ⟨ width, is_width ⟩
      by_cases short : width < 2#usize
      · simp only [short, ite_true]
        exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
      · simp only [short, Bool.false_eq_true, ite_false]
        have wide : 2 ≤ z.val - a.val := by scalar_tac
        step as ⟨ open_b, is_open ⟩
        by_cases not_open : open_b != 60#u8
        · simp only [not_open, ite_true]
          exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
        · simp only [not_open, Bool.false_eq_true, ite_false]
          step as ⟨ close_at, is_close_at ⟩
          step as ⟨ close_b, is_close ⟩
          by_cases not_close : close_b != 62#u8
          · simp only [not_close, ite_true]
            exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
          · simp only [not_close, Bool.false_eq_true, ite_false]
            have wide' : a.val + 1 ≤ close_at.val := by omega
            step as ⟨ i5, is_i5 ⟩
            step as ⟨ start, st1, st2, st3 ⟩
            step as ⟨ b1, hb1 ⟩
            by_cases begun : b1 = true
            · simp only [begun, ite_true]
              have fits : start.val + list.length ≤ close_at.val := by
                have := begins_room v start.val close_at.val list.length (by omega) (by omega) false
                  (list.val.map (·.val)) (by simp [Slice.length]) (hb1.mp begun)
                omega
              have len_list : (Slice.len list).val = list.length := by simp [Slice.len, Slice.length]
              step as ⟨ i7, is_i7 ⟩
              by_cases far : i7 ≥ close_at
              · simp only [far, ite_true]
                exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
              · simp only [far, Bool.false_eq_true, ite_false]
                have far' : start.val + list.length < close_at.val := by scalar_tac
                step as ⟨ i9, is_i9 ⟩
                step as ⟨ i10, is_i10 ⟩
                by_cases not_q : i10 != 63#u8
                · simp only [not_q, ite_true]
                  exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
                · simp only [not_q, Bool.false_eq_true, ite_false]
                  step as ⟨ last, l1, l2, l3 ⟩
                  by_cases bad : last < close_at
                  · simp only [bad, ite_true]
                    exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
                  · simp only [bad, Bool.false_eq_true, ite_false]
                    have close_62 : close_b = 62#u8 := UScalar.eq_of_val_eq (by simpa [bne_iff_ne, UScalar.eq_equiv] using not_close)
                    have q63 : i10 = 63#u8 := UScalar.eq_of_val_eq (by simpa [bne_iff_ne, UScalar.eq_equiv] using not_q)
                    have last_eq : last = close_at := by
                      apply UScalar.eq_of_val_eq; scalar_tac
                    subst last_eq
                    have inside_win : (Win v start.val last.val)[list.length]? = some i10 := by
                      rw [win_get]
                      have : start.val + list.length < last.val := far'
                      simp only [this, ite_true]
                      rw [List.getElem?_eq_getElem (by omega), is_i10]
                      congr 2; omega
                    refine (WP.spec_ok _).mpr ⟨?_, ?_⟩
                    · intro s e h
                      simp only [Next.Page.injEq] at h
                      obtain ⟨rfl, rfl⟩ := h
                      refine ⟨by omega, far', by omega, inside, ?_, ?_, ?_⟩
                      · rw [List.getElem?_eq_getElem (by omega)]
                        simp only [Option.some.injEq]
                        rw [← is_close, close_62]
                      · have same := hb1.mp begun
                        rw [compare_false] at same
                        rw [← List.map_take, List.take_succ, inside_win, List.map_append]
                        simp only [Option.toList_some, List.map_cons, List.map_nil]
                        rw [same, q63]
                        simp
                      · have none_left : (Win v last.val last.val) = [] := win_end v _ _ le_rfl
                        rw [none_left] at l3
                        intro b hb
                        have := all_of_dropWhile_nil _ _ l3.symm b hb
                        simpa using this
                    · intro s e h
                      simp only [Next.Page.injEq] at h
                      obtain ⟨rfl, rfl⟩ := h
                      have back : last.val + 1 = z.val := by omega
                      refine ⟨a.val, semi.val, s0, e0, by omega, by omega, ?_, by omega, semi_lt,
                        semi_59, ?_, s0_after, s0_e0, e0_hi, s0_semi, e0_close, is_rel, ?_⟩
                      · rw [List.getElem?_eq_getElem (by omega)]
                        simp only [Option.some.injEq]
                        rw [← is_open]
                        exact UScalar.eq_of_val_eq (by simpa [bne_iff_ne, UScalar.eq_equiv] using not_open) 
                      · rw [back]
                        exact trim_tail v a.val z.val semi.val z1 z2 z3
                      · rw [is_i5] at st3; exact st3
            · simp only [begun, Bool.false_eq_true, ite_false]
              exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))
    · simp only [has_rel, Bool.false_eq_true, ite_false]
      exact (WP.spec_ok _).mpr (none_of _ (by intro s e; simp))

/-- What `next_page` says of a page it names: `PathFacts` for the whole header, and the part of the
header it comes from (`lo` to `hi`, a part between commas, with none inside) satisfies `PartFacts`. -/
def PageFacts (link list : Slice Std.U8) (r : Next) : Prop :=
  PathFacts link list 0 link.length r ∧ ∀ s e, r = Next.Page s e → ∃ lo hi : Nat,
    hi ≤ link.length ∧ (∀ b ∈ Win link lo hi, b.val ≠ 44) ∧ PartFacts link lo hi r

/-- `next_page` returns for every header, and what it names satisfies `PageFacts`. -/
theorem next_page_facts (link list : Slice Std.U8) (room : link.length < Std.Usize.max) :
    next_page link list ⦃ r => PageFacts link list r ⦄ := by
  have len_h : (Slice.len link).val = link.length := by simp [Slice.len, Slice.length]
  have hl : link.length = link.val.length := rfl
  unfold next_page next_page_loop
  apply loop.spec_decr_nat
    (fun (x : Std.Usize × Next) => link.length + 1 - x.1.val)
    (fun (x : Std.Usize × Next) => x.1.val ≤ link.length + 1 ∧ PageFacts link list x.2)
  · rintro ⟨s, found⟩ ⟨s_le, facts⟩
    simp only at s_le facts
    unfold next_page_loop.body
    by_cases within : s ≤ Slice.len link
    · have within' : s.val ≤ link.length := by scalar_tac
      simp only [within, ite_true]
      cases found with
      | End =>
        simp only [Std.bind_ok, ite_true]
        step as ⟨ e, e1, e2, e3 ⟩
        step as ⟨ found1, hpath, hpart ⟩
        step as ⟨ next, is_next ⟩
        refine ⟨by omega, ⟨?_, ?_⟩, by omega⟩
        · intro s' e' h
          obtain ⟨c1, c2, c3, c4, c5, c6, c7⟩ := hpath s' e' h
          exact ⟨by omega, c2, by omega, by omega, c5, c6, c7⟩
        · intro s' e' h
          refine ⟨s.val, e.val, by omega, ?_, hpart⟩
          intro b hb
          have := before_stop link s.val e.val link.length (fun b => b != 44#u8) e1 (by omega) e3 b hb
          simpa [bne_iff_ne, UScalar.eq_equiv] using this
      | Page x y =>
        simp only [Std.bind_ok, Bool.false_eq_true, ite_false]
        exact (WP.spec_ok _).mpr facts
      | Unusable =>
        simp only [Std.bind_ok, Bool.false_eq_true, ite_false]
        exact (WP.spec_ok _).mpr facts
    · simp only [within, ite_false]
      exact (WP.spec_ok _).mpr facts
  · refine ⟨by simp, ⟨?_, ?_⟩⟩
    · intro s e h; cases h
    · intro s e h; cases h

/-- **`NextPageNamesAPathOfTheList`**: `next_page` returns, and the path it names is one of the list
asked for. -/
theorem next_page_names_a_path_of_the_list : NextPageNamesAPathOfTheList := by
  intro link list room
  refine WP.spec_mono (next_page_facts link list room) ?_
  intro r facts s e h
  obtain ⟨c1, c2, c3, c4, c5, c6, c7⟩ := facts.1 s e h
  exact ⟨c2, c3, c5, c6, c7⟩

/-- **`NextPageIsTheRelNextLinkOfAPart`**: a page named by `next_page` comes from a part of the header
with a `rel=next` parameter, and the host of its link is skipped. -/
theorem next_page_is_the_rel_next_link_of_a_part : NextPageIsTheRelNextLinkOfAPart := by
  intro link list room
  refine WP.spec_mono (next_page_facts link list room) ?_
  intro r facts s e h
  obtain ⟨lo, hi, hi_le, commas, part⟩ := facts.2 s e h
  obtain ⟨_, long, _⟩ := facts.1 s e h
  obtain ⟨a, semi, s0, e0, lo_a, a_s, open_a, e_semi, semi_hi, semi_59, spaces, s0_after, s0_e0, e0_hi,
    s0_semi, e0_close, rel, host⟩ := part s e h
  refine ⟨a, semi, hi, s0, e0, a_s, open_a, e_semi, semi_hi, hi_le, semi_59, spaces, ?_, s0_after,
    s0_e0, e0_hi, s0_semi, e0_close, rel, host⟩
  intro b hb
  apply commas b
  have app := win_append link lo a hi lo_a (by omega)
  rw [← app]
  exact List.mem_append_right _ hb

end HttpCore
