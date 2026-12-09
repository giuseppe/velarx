-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `valid_subpath` says of a sub path, and the facts about the cut of a
-- path at its `/` that the proof uses: a text has one cut (and it has one), and a path cut after
-- the components that were read is cut the same way.
-- Why it is needed: the sub path of a mount is looked up in the volume or the image, so a `..`
-- component would lead out of it.
-- Read before this file: Spec.lean, Basics.lean.
import VolspecCore.Basics
open Aeneas Aeneas.Std Result velarx_volspec_core
namespace VolspecCore

/-- Without a `/` in front, the first `/` is the one. -/
theorem split_at_slash : ∀ (c c' r r' : List Nat), 47 ∉ c → 47 ∉ c' →
    c ++ 47 :: r = c' ++ 47 :: r' → c = c' ∧ r = r'
  | [], [], r, r', _, _, h => by simpa using h
  | [], d :: c', r, r', _, hc', h => by
    simp at h
    exact absurd (by simp [← h.1]) hc'
  | d :: c, [], r, r', hc, _, h => by
    simp at h
    exact absurd (by simp [h.1]) hc
  | d :: c, e :: c', r, r', hc, hc', h => by
    simp at h
    have := split_at_slash c c' r r' (fun m => hc (by simp [m])) (fun m => hc' (by simp [m])) h.2
    exact ⟨by rw [h.1, this.1], this.2⟩

/-- A text is cut at its `/` in one way at most. -/
theorem cuts_at_unique {l : List Nat} {cs cs' : List (List Nat)} (h : CutsAt l cs)
    (h' : CutsAt l cs') : cs = cs' := by
  induction h generalizing cs' with
  | last no =>
    cases h' with
    | last _ => rfl
    | @next c rest cs'' no' _ => exact absurd (by simp) no
  | @next c rest cs no _ ih =>
    generalize e : c ++ 47 :: rest = q at h'
    cases h' with
    | last no' => exact absurd (by rw [← e]; simp) no'
    | @next c' rest' cs'' no' h2 =>
      obtain ⟨rfl, rfl⟩ := split_at_slash c c' rest rest' no no' e
      rw [ih h2]

/-- Every text is cut. -/
theorem cuts_at_exists : ∀ (n : Nat) (l : List Nat), l.length ≤ n → ∃ cs, CutsAt l cs
  | 0, l, h => ⟨[l], CutsAt.last (by have : l = [] := List.length_eq_zero_iff.mp (by omega); simp [this])⟩
  | n + 1, l, h => by
    by_cases has : 47 ∈ l
    · obtain ⟨c, rest, hc, e⟩ : ∃ c rest, 47 ∉ c ∧ l = c ++ 47 :: rest := by
        induction l with
        | nil => simp at has
        | cons x xs ih =>
          by_cases hx : x = 47
          · exact ⟨[], xs, by simp, by simp [hx]⟩
          · have : 47 ∈ xs := by simpa [Ne.symm hx] using has
            obtain ⟨c, rest, hc, e⟩ := ih (by simp at h; omega) this
            exact ⟨x :: c, rest, by simp [hc, Ne.symm hx], by simp [e]⟩
      obtain ⟨cs, hcs⟩ := cuts_at_exists n rest (by rw [e] at h; simp at h; omega)
      exact ⟨c :: cs, e ▸ CutsAt.next hc hcs⟩
    · exact ⟨[l], CutsAt.last has⟩

/-- Components that were read and the cut of what follows are the cut of the whole. -/
theorem cuts_after_all {p r : List Nat} {gs : List (List Nat)} (hp : CutsAtAll p gs)
    {cs : List (List Nat)} (h : CutsAt (p ++ r) cs) : ∃ cs2, CutsAt r cs2 ∧ cs = gs ++ cs2 := by
  induction hp generalizing cs with
  | nil => exact ⟨cs, by simpa using h, by simp⟩
  | @cons c rest gs no _ ih =>
    simp only [List.append_assoc, List.cons_append] at h
    generalize e : c ++ 47 :: (rest ++ r) = q at h
    cases h with
    | last no' => exact absurd (by rw [← e]; simp) no'
    | @next c' rest' cs' no' h2 =>
      obtain ⟨rfl, rfl⟩ := split_at_slash c c' _ _ no no' e
      obtain ⟨cs2, h3, same⟩ := ih h2
      exact ⟨cs2, h3, by rw [same]; rfl⟩

/-- Components that were read, then the last one, are the cut of the whole. -/
theorem cuts_after_all_last {p r : List Nat} {gs : List (List Nat)} (hp : CutsAtAll p gs)
    (no : 47 ∉ r) : CutsAt (p ++ r) (gs ++ [r]) := by
  induction hp with
  | nil => simpa using CutsAt.last no
  | cons no' _ ih =>
    simp only [List.append_assoc, List.cons_append, List.cons_append]
    exact CutsAt.next no' ih

/-- One more component, then its `/`. -/
theorem cuts_all_snoc {p c : List Nat} {gs : List (List Nat)} (hp : CutsAtAll p gs) (no : 47 ∉ c) :
    CutsAtAll (p ++ c ++ [47]) (gs ++ [c]) := by
  induction hp with
  | nil => simpa using CutsAtAll.cons no CutsAtAll.nil
  | cons no' _ ih =>
    simp only [List.append_assoc, List.cons_append] at ih ⊢
    exact CutsAtAll.cons no' ih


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


/-- Components that were read, and the cut of what follows, are the cut of the whole. -/
theorem cuts_all_then_cut {p r : List Nat} {gs cs2 : List (List Nat)} (hp : CutsAtAll p gs)
    (h : CutsAt r cs2) : CutsAt (p ++ r) (gs ++ cs2) := by
  induction hp with
  | nil => simpa using h
  | cons no _ ih =>
    simp only [List.append_assoc, List.cons_append, List.cons_append]
    exact CutsAt.next no ih

/-- What the loop says when it stops: the flag is false, or the whole path was read. -/
theorem subpath_exit_post (text : List Nat) (a i e : Nat) (P0 : Prop) (ok : Bool)
    (gs : List (List Nat)) (a_le : a ≤ i) (i_le : i ≤ e + 1)
    (when_open : i ≤ e → CutsAtAll (Piece text a i) gs)
    (when_done : i = e + 1 → CutsAt (Piece text a e) gs)
    (iff : ok = true ↔ P0 ∧ [46, 46] ∉ gs) (stops : ok = false ∨ i = e + 1)
    (inside : e ≤ text.length) :
    (ok = true ↔ P0 ∧ ∀ cs, CutsAt (Piece text a e) cs → [46, 46] ∉ cs) := by
  by_cases past : i = e + 1
  · have cut := when_done past
    rw [iff]
    constructor
    · rintro ⟨p0, no⟩
      exact ⟨p0, fun cs h => by rw [cuts_at_unique h cut]; exact no⟩
    · rintro ⟨p0, all⟩
      exact ⟨p0, all gs cut⟩
  · have i_le_e : i ≤ e := by omega
    have ok_false : ok = false := by
      rcases stops with h | h
      · exact h
      · exact absurd h past
    have cut := when_open i_le_e
    obtain ⟨cs2, hcs2⟩ := cuts_at_exists _ (Piece text i e) le_rfl
    have whole := cuts_all_then_cut cut hcs2
    rw [← piece_append text a i e a_le i_le_e] at whole
    rw [ok_false]
    constructor
    · intro h; cases h
    · rintro ⟨p0, all⟩
      have := all _ whole
      have no : [46, 46] ∉ gs := fun m => this (List.mem_append_left _ m)
      have : ok = true := iff.mpr ⟨p0, no⟩
      rw [ok_false] at this; cases this

/-- **The loop over the components of a sub path.**  It starts at `a`, with a flag that says the
path is not empty and has no NUL (`P0`), and ends with the flag true exactly when also none of the
components, cut at the `/`, is `..`. -/
theorem subpath_loop (text : Slice Std.U8) (a e : Std.Usize) (le : a.val ≤ e.val)
    (inside : e.val ≤ text.length) (room : text.length < Std.Usize.max) (P0 : Prop)
    (ok1 : Bool) (start : ok1 = true ↔ P0) :
    valid_subpath_loop text e ok1 a ⦃ r =>
      (r = true ↔ P0 ∧ ∀ cs, CutsAt (Piece (Bytes text.val) a e) cs → [46, 46] ∉ cs) ⦄ := by
  unfold valid_subpath_loop
  apply loop.spec_decr_nat
    (fun (q : Bool × Std.Usize) => if q.1 = true then e.val + 2 - q.2.val else 0)
    (fun (q : Bool × Std.Usize) => a.val ≤ q.2.val ∧ q.2.val ≤ e.val + 1 ∧
      ∃ gs : List (List Nat), (q.2.val ≤ e.val → CutsAtAll (Piece (Bytes text.val) a q.2) gs) ∧
        (q.2.val = e.val + 1 → CutsAt (Piece (Bytes text.val) a e) gs) ∧
        (q.1 = true ↔ P0 ∧ [46, 46] ∉ gs))
  · rintro ⟨ok, i⟩ ⟨a_le, i_le, gs, when_open, when_done, iff⟩
    simp only at a_le i_le when_open when_done iff
    unfold valid_subpath_loop.body
    dsimp only
    split
    · rename_i going
      split
      · rename_i below
        have i_le_e : i.val ≤ e.val := by scalar_tac
        have cut_gs := when_open i_le_e
        have ok_true : ok = true := going
        obtain ⟨p0, no_dd⟩ := iff.mp ok_true
        step as ⟨ end_, end_after, end_before, end_none, end_found ⟩
        have dd := is_dotdot_says text { start := i, «end» := end_ } end_after (by show end_.val ≤ text.length; omega)
        apply Std.WP.spec_bind dd
        intro b b_post
        simp only at b_post
        have no47 : 47 ∉ Piece (Bytes text.val) i end_ := fun m => end_none _ m (by simp)
        have whole_end : Piece (Bytes text.val) a end_ = Piece (Bytes text.val) a i ++ Piece (Bytes text.val) i end_ :=
          piece_append _ _ _ _ a_le end_after
        have ok2_iff : ((!b) = true ↔ P0 ∧ [46, 46] ∉ gs ++ [Piece (Bytes text.val) i end_]) := by
          have bp : b = true ↔ Piece (Bytes text.val) i end_ = [46, 46] := b_post
          cases hb : b
          · rw [hb] at bp
            have ne : Piece (Bytes text.val) i end_ ≠ [46, 46] := fun h => by simpa using bp.mpr h
            refine ⟨fun _ => ⟨p0, ?_⟩, fun _ => rfl⟩
            intro m
            rcases List.mem_append.mp m with m | m
            · exact no_dd m
            · exact ne (List.mem_singleton.mp m).symm
          · rw [hb] at bp
            have eq := bp.mp rfl
            refine ⟨fun h => by simp at h, fun ⟨_, no⟩ => ?_⟩
            exact absurd (List.mem_append_right _ (by simp [eq])) no
        have hmax : end_.val + 1 ≤ Std.Usize.max := by omega
        have ite_eq : (if b = true then Result.ok false else Result.ok true : Result Bool) = Result.ok (!b) := by
          cases b <;> rfl
        rw [ite_eq]
        simp only [Std.bind_ok]
        step as ⟨ i2, i2_post ⟩
        have inv_new : a.val ≤ i2.val ∧ i2.val ≤ e.val + 1 ∧ ∃ gs' : List (List Nat),
            (i2.val ≤ e.val → CutsAtAll (Piece (Bytes text.val) a i2) gs') ∧
            (i2.val = e.val + 1 → CutsAt (Piece (Bytes text.val) a e) gs') ∧
            ((!b) = true ↔ P0 ∧ [46, 46] ∉ gs') := by
          refine ⟨by omega, by omega, gs ++ [Piece (Bytes text.val) i end_], fun h => ?_, fun h => ?_,
            ok2_iff⟩
          · have below : end_.val < e.val := by omega
            have at_end := end_found below
            have sn : Piece (Bytes text.val) i (end_.val + 1) = Piece (Bytes text.val) i end_ ++ [47] := by
              exact piece_snoc _ _ _ _ end_after (by simpa using at_end)
            rw [i2_post, piece_append _ a.val i.val (end_.val + 1) a_le (by omega), sn, ← List.append_assoc]
            exact cuts_all_snoc cut_gs no47
          · have : end_.val = e.val := by omega
            rw [← this, whole_end]
            exact cuts_after_all_last cut_gs no47
        obtain ⟨h1, h2, gs', h3, h4, h5⟩ := inv_new
        cases hb : b
        · simp only [hb, Bool.not_false] at h5 ⊢
          refine ⟨h1, h2, ⟨gs', h3, h4, h5⟩, ?_⟩
          simp only [if_true]
          omega
        · simp only [hb, Bool.not_true] at h5 ⊢
          refine ⟨h1, h2, ⟨gs', h3, h4, h5⟩, ?_⟩
          simp only [Bool.false_eq_true, if_false]
          omega
      · rename_i past
        simp only [WP.spec_ok]
        have i_eq : i.val = e.val + 1 := by scalar_tac
        exact subpath_exit_post (Bytes text.val) a.val i.val e.val P0 ok gs a_le i_le when_open
          when_done iff (Or.inr i_eq) (by simpa using inside)
    · rename_i stopped
      simp only [WP.spec_ok]
      have ok_false : ok = false := by simpa using stopped
      exact subpath_exit_post (Bytes text.val) a.val i.val e.val P0 ok gs a_le i_le when_open
        when_done iff (Or.inl ok_false) (by simpa using inside)
  · dsimp only
    refine ⟨le_refl _, by omega, [], fun _ => ?_, fun h => by omega, ?_⟩
    · simp [Piece]; exact CutsAtAll.nil
    · simpa using start


theorem valid_subpath_is_exact : ValidSubpathIsExact := by
  intro text sp ordered inside room
  unfold valid_subpath
  have empty_iff : (sp.start ≥ sp.end) ↔ Piece (Bytes text.val) sp.start sp.end = [] := by
    constructor
    · intro h
      simp [Piece]
      scalar_tac
    · intro h
      have := congrArg List.length h
      rw [piece_length _ _ _ ordered (by simpa using inside)] at this
      simp at this
      scalar_tac
  simp only [is_empty, Std.bind_ok]
  have hl := has_looks_in_the_piece text sp 0#u8 ordered inside
  have key : ∀ ok1 : Bool, (ok1 = true ↔ (Piece (Bytes text.val) sp.start sp.end ≠ [] ∧
      0 ∉ Piece (Bytes text.val) sp.start sp.end)) →
      valid_subpath_loop text sp.end ok1 sp.start ⦃ r =>
        (r = true ↔ IsSubpath (Piece (Bytes text.val) sp.start sp.end)) ⦄ := by
    intro ok1 h
    have := subpath_loop text sp.start sp.end ordered inside room _ ok1 h
    apply Std.WP.spec_mono this
    intro r hr
    unfold IsSubpath
    rw [hr, and_assoc]
  by_cases is_e : decide (sp.start ≥ sp.end) = true
  · rw [if_pos is_e]
    simp only [Std.bind_ok]
    apply key
    have e' : sp.start ≥ sp.end := by simpa using is_e
    have := empty_iff.mp e'
    simp [this]
  · rw [if_neg is_e]
    simp only [Std.bind_assoc]
    refine Std.WP.spec_bind hl ?_
    intro b1 b1_post
    split
    · rename_i yes
      simp only [Std.bind_ok]
      apply key
      have in_piece : (0 : Nat) ∈ Piece (Bytes text.val) sp.start sp.end := by
        simpa using b1_post.mp yes
      exact ⟨(fun h => by cases h), (fun ⟨_, no⟩ => absurd in_piece no)⟩
    · rename_i no
      simp only [Std.bind_ok]
      apply key
      have e' : ¬ sp.start ≥ sp.end := by simpa using is_e
      have ne : Piece (Bytes text.val) sp.start sp.end ≠ [] := fun h => e' (empty_iff.mpr h)
      have not_in : (0 : Nat) ∉ Piece (Bytes text.val) sp.start sp.end := by
        intro m
        exact no (b1_post.mpr (by simpa using m))
      exact ⟨fun _ => ⟨ne, not_in⟩, fun _ => rfl⟩

theorem a_subpath_has_one_cut : ASubpathHasOneCut :=
  fun _ _ _ h h' => cuts_at_unique h h'

end VolspecCore
