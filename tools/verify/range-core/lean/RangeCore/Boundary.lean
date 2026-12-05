-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof that `boundary_of` answers the places of the value that
-- `BoundaryOf` (Spec.lean) reads in a `multipart/byteranges` content type.
--
-- Why it is needed: the boundary decides where the parts of the body are cut.  A value of no
-- bytes, or more than 200, or a quote that is never closed, must be refused, and the places
-- returned must be inside the text: the pull slices the content type with them.
--
-- Read before this file: Spec.lean and Scan.lean, and `boundary_of` in
-- crates/range-core/src/lib.rs.
--
-- Notation: as in Scan.lean.  `KeyAt w` says the text `w` begins with `boundary=` in any case.
import RangeCore.Scan

open Aeneas Aeneas.Std Result velarx_range_core

namespace RangeCore

/-- The text begins with `boundary=`, in any case. -/
def KeyAt (w : List Std.U8) : Prop :=
  (w.take 9).map Lower = [98, 111, 117, 110, 100, 97, 114, 121, 61]

/-- A text shorter than the key does not begin with it. -/
theorem key_short {w : List Std.U8} (short : w.length < 9) : ¬ KeyAt w := by
  intro h
  have := congrArg List.length h
  simp at this
  omega

/-- If no place of the text from `p` begins with the key, `AfterKey` finds none. -/
theorem after_key_none (v : Slice Std.U8) (p : Nat) (inside : p ≤ v.length)
    (none_here : ∀ q, p ≤ q → q ≤ v.length → ¬ KeyAt (Win v q v.length)) :
    AfterKey (Win v p v.length) = none := by
  induction h : v.length - p generalizing p with
  | zero =>
    have : p = v.length := by omega
    subst this
    rw [win_end v _ _ (le_refl _)]
    rfl
  | succ d ih =>
    have before : p < v.length := by omega
    rw [win_cons v p v.length before (le_refl _) _ rfl]
    unfold AfterKey
    rw [← win_cons v p v.length before (le_refl _) _ rfl]
    have not_here := none_here p (le_refl _) inside
    simp only [KeyAt] at not_here
    rw [if_neg not_here]
    exact ih (p + 1) (by omega) (fun q hq hq' => none_here q (by omega) hq') (by omega)

/-- If the first place of the text from `p` that begins with the key is `q`, `AfterKey` answers
what follows the key there. -/
theorem after_key_some (v : Slice Std.U8) (p q : Nat) (le : p ≤ q) (inside : q ≤ v.length)
    (before : ∀ k, p ≤ k → k < q → ¬ KeyAt (Win v k v.length))
    (here : KeyAt (Win v q v.length)) :
    AfterKey (Win v p v.length) = some ((Win v q v.length).drop 9) := by
  induction h : q - p generalizing p with
  | zero =>
    have : p = q := by omega
    subst this
    have long : p < v.length := by
      by_contra out
      have : Win v p v.length = [] := win_end v _ _ (by omega)
      rw [this] at here
      exact key_short (by simp) here
    rw [win_cons v p v.length long (le_refl _) _ rfl]
    unfold AfterKey
    rw [← win_cons v p v.length long (le_refl _) _ rfl]
    simp only [KeyAt] at here
    rw [if_pos here]
  | succ d ih =>
    have long : p < v.length := by omega
    rw [win_cons v p v.length long (le_refl _) _ rfl]
    unfold AfterKey
    rw [← win_cons v p v.length long (le_refl _) _ rfl]
    have not_here := before p (le_refl _) (by omega)
    simp only [KeyAt] at not_here
    rw [if_neg not_here]
    exact ih (p + 1) (by omega) (fun k hk hk' => before k (by omega) hk') (by omega)

/-- `token_end` returns the first place from `lo` of white space or a `;`, or `hi`. -/
@[step]
theorem token_end_spec (v : Slice Std.U8) (lo hi : Std.Usize) (lo_le : lo.val ≤ hi.val)
    (inside : hi.val ≤ v.length) :
    token_end v lo hi ⦃ r => lo.val ≤ r.val ∧ r.val ≤ hi.val ∧
      Win v r.val hi.val = (Win v lo.val hi.val).dropWhile (fun b => !(EndsToken b)) ⦄ := by
  have inside' : hi.val ≤ v.val.length := inside
  unfold token_end token_end_loop
  apply loop.spec_decr_nat (fun i => hi.val - i.val)
    (fun i => lo.val ≤ i.val ∧ i.val ≤ hi.val ∧
      (Win v lo.val hi.val).dropWhile (fun b => !(EndsToken b)) =
        (Win v i.val hi.val).dropWhile (fun b => !(EndsToken b)))
  · intro i ⟨from_lo, to_hi, same⟩
    unfold token_end_loop.body
    by_cases below : i < hi
    · have below' : i.val < hi.val := by scalar_tac
      rw [if_pos below]
      step as ⟨ b, is_b ⟩
      step as ⟨ space, is_space ⟩
      have cons := win_cons v i.val hi.val below' inside' b is_b
      by_cases sp : space = true
      · rw [if_pos sp]
        refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
        rw [same, cons]
        simp [List.dropWhile_cons, EndsToken, ← is_space, sp]
      · rw [if_neg sp]
        by_cases semi : b != 59#u8
        · rw [if_pos semi]
          step as ⟨ next, is_next ⟩
          refine ⟨by scalar_tac, by scalar_tac, ?_, by scalar_tac⟩
          rw [same, cons, is_next]
          have not_space : space = false := by simpa using sp
          have not_semi : ¬ b.val = 59 := by simpa [UScalar.eq_equiv] using semi
          simp [List.dropWhile_cons, EndsToken, ← is_space, not_space, not_semi]
        · rw [if_neg semi]
          refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
          rw [same, cons]
          have not_space : space = false := by simpa using sp
          have is_semi : b.val = 59 := by simpa [UScalar.eq_equiv] using semi
          simp [List.dropWhile_cons, EndsToken, ← is_space, not_space, is_semi]
    · have at_end : i.val = hi.val := by scalar_tac
      rw [if_neg below]
      refine (WP.spec_ok _).mpr ⟨from_lo, to_hi, ?_⟩
      rw [same, at_end, win_end v hi.val hi.val (le_refl _)]
      simp
  · exact ⟨le_refl _, lo_le, rfl⟩

/-- The loop of `boundary_of` that looks for `boundary=`: it finds the first place from `p0`
that has it (and none of the places before has), or there is none. -/
theorem boundary_loop_spec (ct : Slice Std.U8) (p0 : Std.Usize) (p0_le : p0.val ≤ ct.length) :
    boundary_of_loop ct (Slice.len ct) p0 false ⦃ r =>
      (r.2 = true → p0.val ≤ r.1.val ∧ r.1.val ≤ ct.length ∧ KeyAt (Win ct r.1.val ct.length) ∧
        ∀ q, p0.val ≤ q → q < r.1.val → ¬ KeyAt (Win ct q ct.length)) ∧
      (r.2 = false → ∀ q, p0.val ≤ q → q ≤ ct.length → ¬ KeyAt (Win ct q ct.length)) ⦄ := by
  have len_is : (Slice.len ct).val = ct.length := by simp [Slice.len, Slice.length]
  have inside' : ct.length ≤ ct.val.length := le_refl _
  have sl : ct.length = ct.val.length := rfl
  have key_iff : ∀ w : List Std.U8, ((w.take 9).map (Compare true) =
      [98#u8, 111#u8, 117#u8, 110#u8, 100#u8, 97#u8, 114#u8, 121#u8, 61#u8].map (·.val)) ↔ KeyAt w := by
    intro w
    have : Compare true = Lower := by funext b; simp [Compare]
    simp [KeyAt, this]
  unfold boundary_of_loop
  apply loop.spec_decr_nat (fun q => ct.length - q.1.val + (if q.2 then 0 else 1))
    (fun q => p0.val ≤ q.1.val ∧ q.1.val ≤ ct.length ∧
      (q.2 = true → KeyAt (Win ct q.1.val ct.length) ∧
        ∀ k, p0.val ≤ k → k < q.1.val → ¬ KeyAt (Win ct k ct.length)) ∧
      (q.2 = false → ∀ k, p0.val ≤ k → k < q.1.val → ¬ KeyAt (Win ct k ct.length)))
  · rintro ⟨p, found⟩ ⟨from_p0, to_len, when_found, when_not⟩
    simp only at from_p0 to_len when_found when_not ⊢
    unfold boundary_of_loop.body
    step as ⟨ gap, is_gap ⟩
    by_cases room : gap >= 9#usize
    · rw [if_pos room]
      by_cases was : found = true
      · rw [if_pos was]
        refine (WP.spec_ok _).mpr ⟨fun _ => ⟨from_p0, to_len, (when_found was).1, (when_found was).2⟩, by simp [was]⟩
      · rw [if_neg was]
        have not_found : found = false := by simpa using was
        simp only [lift, Std.bind_ok]
        step with begins_word ct p (Slice.len ct) 9#usize
          [98#u8, 111#u8, 117#u8, 110#u8, 100#u8, 97#u8, 114#u8, 121#u8, 61#u8] true (by simp)
          (by scalar_tac) (by scalar_tac) as ⟨ b, is_b ⟩
        have here : b = true ↔ KeyAt (Win ct p.val ct.length) := by
          rw [is_b]
          simpa [len_is] using key_iff (Win ct p.val ct.length)
        by_cases found_here : b = true
        · rw [if_pos found_here]
          refine (WP.spec_ok _).mpr ⟨by scalar_tac, by scalar_tac, ?_, ?_, ?_⟩
          · intro _; exact ⟨here.mp found_here, when_not not_found⟩
          · intro h; simp at h
          · simp [not_found]
        · rw [if_neg found_here]
          step as ⟨ next, is_next ⟩
          have not_key : ¬ KeyAt (Win ct p.val ct.length) := fun h => found_here (here.mpr h)
          refine ⟨by scalar_tac, by scalar_tac, ?_, ?_, ?_⟩
          · intro h; exact absurd h was
          · intro _ k hk hk'
            by_cases below : k < p.val
            · exact when_not not_found k hk below
            · have : k = p.val := by scalar_tac
              subst this; exact not_key
          · simp [not_found]; scalar_tac
    · rw [if_neg room]
      refine (WP.spec_ok _).mpr ⟨fun f => ⟨from_p0, to_len, (when_found f).1, (when_found f).2⟩, ?_⟩
      intro f k hk hk'
      by_cases below : k < p.val
      · exact when_not f k hk below
      · have short : (Win ct k ct.length).length < 9 := by
          simp [Win]
          scalar_tac
        exact key_short short
  · exact ⟨by scalar_tac, p0_le, by simp, fun _ k hk hk' => absurd hk' (by simp; omega)⟩

/-- What `boundary_of` answers for the value that follows `boundary=`, which begins at `after`:
none, or the places of the value, which `BoundaryValue` finds there. -/
def ValuePost (ct : Slice Std.U8) (after : Nat) (r : Option (Std.Usize × Std.Usize)) : Prop :=
  match r with
  | none => BoundaryValue (Win ct after ct.length) = none
  | some (s, e) => s.val < e.val ∧ e.val ≤ ct.length ∧
      BoundaryValue (Win ct after ct.length) = some (Win ct s.val e.val)

/-- What the scan from `mid` leaves before it, it takes: the run of a text before the place where
`dropWhile` stops is its `takeWhile`. -/
theorem take_of_drop (v : Slice Std.U8) (lo mid hi : Nat) (p : Std.U8 → Bool) (h1 : lo ≤ mid)
    (h2 : mid ≤ hi) (h : Win v mid hi = (Win v lo hi).dropWhile p) :
    Win v lo mid = (Win v lo hi).takeWhile p := by
  have a := win_append v lo mid hi h1 h2
  have b := List.takeWhile_append_dropWhile (p := p) (l := Win v lo hi)
  rw [← h] at b
  exact List.append_cancel_right (a.trans b.symm)

/-- The length of what is read from `i` to `j`. -/
theorem win_length (v : Slice Std.U8) (i j : Nat) (inside : j ≤ v.val.length) :
    (Win v i j).length = j - i := by
  simp [Win]
  omega

/-- The value that does not begin with a quote. -/
theorem unquoted_spec (ct : Slice Std.U8) (after : Std.Usize) (le : after.val ≤ ct.length)
    (unquoted : ¬ (Win ct after.val ct.length).head?.map (·.val) = some 34) :
    (do
      let start ← skip_space ct after (Slice.len ct)
      let «end» ← token_end ct start (Slice.len ct)
      if «end» > start then
        do
        let i1 ← «end» - start
        if i1 <= MAX_BOUNDARY then ok (some (start, «end»)) else ok none
      else ok none) ⦃ r => ValuePost ct after.val r ⦄ := by
  have len_is : (Slice.len ct).val = ct.length := by simp [Slice.len, Slice.length]
  have cap : MAX_BOUNDARY.val = 200 := by simp [MAX_BOUNDARY]
  have sl : ct.length = ct.val.length := rfl
  step as ⟨ start, s_lo, s_hi, s_win ⟩
  step as ⟨ e, e_lo, e_hi, e_win ⟩
  rw [len_is] at s_win e_win s_hi e_hi
  have taken : Win ct start.val e.val = ((Win ct after.val ct.length).dropWhile IsSpace).takeWhile
      (fun b => !(EndsToken b)) := by
    rw [← s_win]
    exact take_of_drop ct start.val e.val ct.length _ e_lo e_hi e_win
  have value_is : BoundaryValue (Win ct after.val ct.length) =
      (if Win ct start.val e.val ≠ [] ∧ (Win ct start.val e.val).length ≤ 200 then
        some (Win ct start.val e.val) else none) := by
    unfold BoundaryValue
    rw [taken]
    simp [unquoted]
  have length_is := win_length ct start.val e.val (by omega)
  by_cases nonempty : e > start
  · rw [if_pos nonempty]
    step as ⟨ n, is_n ⟩
    by_cases small : n <= MAX_BOUNDARY
    · rw [if_pos small]
      have small' : n.val ≤ 200 := by scalar_tac
      refine (WP.spec_ok _).mpr ⟨by scalar_tac, by scalar_tac, ?_⟩
      rw [value_is, if_pos]
      have nonempty' : start.val < e.val := by scalar_tac
      refine ⟨?_, by omega⟩
      intro h
      rw [h] at length_is
      simp at length_is
      omega
    · rw [if_neg small]
      have big : 200 < n.val := by scalar_tac
      refine (WP.spec_ok _).mpr ?_
      show BoundaryValue _ = none
      rw [value_is, if_neg]
      omega
  · rw [if_neg nonempty]
    refine (WP.spec_ok _).mpr ?_
    show BoundaryValue _ = none
    rw [value_is, if_neg]
    have : Win ct start.val e.val = [] := by
      apply (win_nil_iff ct start.val e.val (by scalar_tac) (by omega)).mpr
      scalar_tac
    simp [this]

/-- The value that begins with a quote: it ends at the next one. -/
theorem quoted_spec (ct : Slice Std.U8) (after : Std.Usize) (before_end : after.val < ct.length)
    (quoted : (Win ct after.val ct.length).head?.map (·.val) = some 34) :
    (do
      let start ← after + 1#usize
      let «end» ← find_byte ct start (Slice.len ct) 34#u8
      if «end» = Slice.len ct then ok none
      else
        if «end» > start then
          do
          let i1 ← «end» - start
          if i1 <= MAX_BOUNDARY then ok (some (start, «end»)) else ok none
        else ok none) ⦃ r => ValuePost ct after.val r ⦄ := by
  have len_is : (Slice.len ct).val = ct.length := by simp [Slice.len, Slice.length]
  have cap : MAX_BOUNDARY.val = 200 := by simp [MAX_BOUNDARY]
  have sl : ct.length = ct.val.length := rfl
  have hmax := ct.property
  step as ⟨ start, is_start ⟩
  step as ⟨ e, e_lo, e_hi, e_win ⟩
  rw [len_is] at e_win e_hi
  have e_win' : Win ct e.val ct.length = (Win ct start.val ct.length).dropWhile
      (fun b => decide (b.val ≠ 34)) := by
    rw [e_win]
    congr 1
  have drop1 : (Win ct after.val ct.length).drop 1 = Win ct start.val ct.length := by
    rw [win_cons ct after.val ct.length before_end (by omega) _ rfl, is_start]
    simp
  have taken : Win ct start.val e.val = (Win ct start.val ct.length).takeWhile
      (fun b => decide (b.val ≠ 34)) := take_of_drop ct start.val e.val ct.length _ e_lo e_hi e_win'
  have value_is : BoundaryValue (Win ct after.val ct.length) =
      (if e.val = ct.length then none
       else if Win ct start.val e.val ≠ [] ∧ (Win ct start.val e.val).length ≤ 200 then
         some (Win ct start.val e.val) else none) := by
    have closed : (Win ct start.val ct.length).dropWhile (fun b => decide (b.val ≠ 34)) = [] ↔
        e.val = ct.length := by
      rw [← e_win', win_nil_iff ct e.val ct.length e_hi (by omega)]
    unfold BoundaryValue
    simp only [quoted, if_true, drop1]
    by_cases at_len : e.val = ct.length
    · have hD := closed.mpr at_len
      rw [if_pos hD, if_pos at_len]
      simp
    · have hD := mt closed.mp at_len
      rw [if_neg hD, ← taken, if_neg at_len]
  have length_is := win_length ct start.val e.val (by omega)
  by_cases closed : e = Slice.len ct
  · rw [if_pos closed]
    refine (WP.spec_ok _).mpr ?_
    show BoundaryValue _ = none
    have : e.val = ct.length := by rw [← len_is, closed]
    rw [value_is, if_pos this]
  · rw [if_neg closed]
    have open_end : ¬ e.val = ct.length := fun h => closed (UScalar.eq_of_val_eq (by rw [len_is]; exact h))
    by_cases nonempty : e > start
    · rw [if_pos nonempty]
      step as ⟨ n, is_n ⟩
      have nonempty' : start.val < e.val := by scalar_tac
      by_cases small : n <= MAX_BOUNDARY
      · rw [if_pos small]
        have small' : n.val ≤ 200 := by scalar_tac
        refine (WP.spec_ok _).mpr ⟨by scalar_tac, by scalar_tac, ?_⟩
        rw [value_is, if_neg open_end, if_pos]
        refine ⟨?_, by omega⟩
        intro h
        rw [h] at length_is
        simp at length_is
        omega
      · rw [if_neg small]
        have big : 200 < n.val := by scalar_tac
        refine (WP.spec_ok _).mpr ?_
        show BoundaryValue _ = none
        rw [value_is, if_neg open_end, if_neg]
        omega
    · rw [if_neg nonempty]
      refine (WP.spec_ok _).mpr ?_
      show BoundaryValue _ = none
      have empty : Win ct start.val e.val = [] := by
        apply (win_nil_iff ct start.val e.val e_lo (by omega)).mpr
        scalar_tac
      rw [value_is, if_neg open_end, if_neg]
      simp [empty]

/-- `boundary_of` answers the places of the value of the boundary. -/
theorem boundary_of_value : BoundaryIsTheValue := by
  intro ct
  have len_is : (Slice.len ct).val = ct.length := by simp [Slice.len, Slice.length]
  have sl : ct.length = ct.val.length := rfl
  have hmax := ct.property
  have compare_true : Compare true = Lower := by funext b; simp [Compare]
  -- what `ValuePost` says is what the claim says, when `BoundaryOf` is `BoundaryValue` of `after`
  have finish : ∀ (after : Nat) (r : Option (Std.Usize × Std.Usize)),
      BoundaryOf ct.val = BoundaryValue (Win ct after ct.length) → ValuePost ct after r →
      (match r with
      | none => BoundaryOf ct.val = none
      | some (s, e) => s.val < e.val ∧ e.val ≤ ct.length ∧
          BoundaryOf ct.val = some (Win ct s.val e.val)) := by
    intro after r bo post
    cases r with
    | none => rw [bo]; exact post
    | some p => obtain ⟨s, e⟩ := p; exact ⟨post.1, post.2.1, by rw [bo]; exact post.2.2⟩
  unfold boundary_of
  step as ⟨ at_, at_lo, at_hi, at_win ⟩
  simp only [lift, Std.bind_ok]
  step with begins_word ct at_ (Slice.len ct) 20#usize
    [109#u8, 117#u8, 108#u8, 116#u8, 105#u8, 112#u8, 97#u8, 114#u8, 116#u8, 47#u8, 98#u8, 121#u8,
      116#u8, 101#u8, 114#u8, 97#u8, 110#u8, 103#u8, 101#u8, 115#u8] true (by simp) at_hi
    (by scalar_tac) as ⟨ b, is_b ⟩
  rw [len_is] at at_win at_hi is_b
  rw [win_all] at at_win
  by_cases word : b = true
  · rw [if_pos word]
    have media : ((ct.val.dropWhile IsSpace).take 20).map Lower =
        [109, 117, 108, 116, 105, 112, 97, 114, 116, 47, 98, 121, 116, 101, 114, 97, 110, 103, 101, 115] := by
      have := is_b.mp word
      rw [at_win, compare_true] at this
      simpa using this
    have twenty : 20 ≤ ct.length - at_.val := by
      have := congrArg List.length media
      rw [← at_win] at this
      simp [win_length ct at_.val ct.length (by omega)] at this
      omega
    step as ⟨ p, is_p ⟩
    step with boundary_loop_spec ct p (by scalar_tac) as ⟨ p1, found, with_key, without_key ⟩
    have l1 : (ct.val.dropWhile IsSpace).drop 20 = Win ct p.val ct.length := by
      rw [← at_win, ← win_drop ct at_.val 20 ct.length, is_p]
    by_cases f : found = true
    · rw [if_pos f]
      obtain ⟨p_le, p1_le, key, before⟩ := with_key f
      have nine : 9 ≤ ct.length - p1.val := by
        have := congrArg List.length key
        simp [win_length ct p1.val ct.length (by omega)] at this
        omega
      have ak : AfterKey ((ct.val.dropWhile IsSpace).drop 20) = some (Win ct (p1.val + 9) ct.length) := by
        rw [l1, after_key_some ct p.val p1.val p_le p1_le before key, win_drop]
      step as ⟨ after, is_after ⟩
      have bo : BoundaryOf ct.val = BoundaryValue (Win ct after.val ct.length) := by
        unfold BoundaryOf
        rw [if_neg (by simpa using media), ak]
        simp only [is_after]
      by_cases lt : after < Slice.len ct
      · rw [if_pos lt]
        have lt' : after.val < ct.length := by scalar_tac
        step as ⟨ c, is_c ⟩
        by_cases quote : c = 34#u8
        · rw [if_pos quote]
          have quoted : (Win ct after.val ct.length).head?.map (·.val) = some 34 := by
            rw [win_head ct after.val ct.length (by omega) c lt' is_c]
            simp [quote]
          exact WP.spec_mono (quoted_spec ct after lt' quoted) (fun r post => finish _ r bo post)
        · rw [if_neg quote]
          have unquoted : ¬ (Win ct after.val ct.length).head?.map (·.val) = some 34 := by
            rw [win_head ct after.val ct.length (by omega) c lt' is_c]
            simpa [UScalar.eq_equiv] using quote
          exact WP.spec_mono (unquoted_spec ct after (by omega) unquoted) (fun r post => finish _ r bo post)
      · rw [if_neg lt]
        have unquoted : ¬ (Win ct after.val ct.length).head?.map (·.val) = some 34 := by
          rw [win_end ct after.val ct.length (by scalar_tac)]
          simp
        exact WP.spec_mono (unquoted_spec ct after (by scalar_tac) unquoted) (fun r post => finish _ r bo post)
    · rw [if_neg f]
      have not_found : found = false := by simpa using f
      have none_at := without_key not_found
      refine (WP.spec_ok _).mpr ?_
      show BoundaryOf ct.val = none
      have ak : AfterKey ((ct.val.dropWhile IsSpace).drop 20) = none := by
        rw [l1]
        exact after_key_none ct p.val (by omega) (fun q hq hq' => none_at q hq hq')
      unfold BoundaryOf
      rw [if_neg (by simpa using media), ak]
  · rw [if_neg word]
    refine (WP.spec_ok _).mpr ?_
    show BoundaryOf ct.val = none
    unfold BoundaryOf
    rw [if_pos]
    intro h
    apply word
    rw [is_b, at_win, compare_true]
    simpa using h

end RangeCore
