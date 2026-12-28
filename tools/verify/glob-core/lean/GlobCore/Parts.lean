-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `match_parts` and `ignored` return: the table filled from the bottom is
-- `Parts`, and the last pattern that hits the path decides.
-- Read before this file: Spec.lean, Basics.lean, Glob.lean.
import GlobCore.Glob
open Aeneas Aeneas.Std Result velarx_glob_core
set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false
namespace GlobCore

/-! ## `Parts` -/

theorem parts_nil {t : List (List Nat)} : Parts [] t ↔ t = [] := by
  constructor
  · intro h; cases h; rfl
  · rintro rfl; exact .nil

theorem parts_any_cons {p s : List (List Nat)} {c : List Nat} :
    Parts (Any :: p) (c :: s) ↔ Parts p (c :: s) ∨ Parts (Any :: p) s := by
  constructor
  · intro h
    cases h with
    | anyNone h => exact .inl h
    | anyMore h => exact .inr h
    | one ne _ _ => exact absurd rfl ne
  · rintro (h | h)
    · exact .anyNone h
    · exact .anyMore h

theorem parts_any_nil {p : List (List Nat)} : Parts (Any :: p) [] ↔ Parts p [] := by
  constructor
  · intro h
    cases h with
    | anyNone h => exact h
  · exact .anyNone

theorem parts_one_cons {q c : List Nat} {p s : List (List Nat)} (h : q ≠ Any) :
    Parts (q :: p) (c :: s) ↔ Match true q c ∧ Parts p s := by
  constructor
  · intro m
    cases m with
    | anyNone => exact absurd rfl h
    | anyMore => exact absurd rfl h
    | one _ m r => exact ⟨m, r⟩
  · rintro ⟨m, r⟩
    exact .one h m r

theorem parts_one_nil {q : List Nat} {p : List (List Nat)} (h : q ≠ Any) : ¬ Parts (q :: p) [] := by
  intro m
  cases m with
  | anyNone => exact h rfl

theorem texts_length (s : Slice (alloc.vec.Vec Std.U32)) : (Texts s).length = s.length := by
  simp [Texts]

/-- The component that a read of a slice of components answers. -/
theorem texts_drop (s : Slice (alloc.vec.Vec Std.U32)) (i : Nat) (v : alloc.vec.Vec Std.U32)
    (h : i < s.length) (read : v = s.val[i]'(by simpa using h)) :
    (Texts s).drop i = v.val.map (·.val) :: (Texts s).drop (i + 1) := by
  apply drop_of_get
  have h' : i < s.val.length := by simpa using h
  simp [Texts, read, List.getElem?_eq_getElem h']

@[step] theorem is_any_spec (c : Slice Std.U32) :
    is_any c ⦃ r => (r = true ↔ Codes c = Any) ⦄ := by
  unfold is_any
  have len := Slice.len_val c
  have cl := codes_length c
  dsimp only
  split
  · rename_i two
    have two' : c.length = 2 := by
      have : (Slice.len c).val = 2 := by rw [two]; rfl
      omega
    step as ⟨ x, x_post ⟩
    have x_at := codes_read c 0 x (by omega) (by simpa using x_post)
    step as ⟨ st, st_post ⟩
    have shape : ∀ (y : Std.U32), (Codes c)[1]? = some y.val → Codes c = [x.val, y.val] := by
      intro y y_at
      apply List.ext_getElem?
      intro k
      match k with
      | 0 => simpa using x_at
      | 1 => simpa using y_at
      | k + 2 =>
        rw [List.getElem?_eq_none_iff.2 (by omega)]
        simp
    split
    · rename_i first
      have x42 : x.val = 42 := by rw [first, st_post]
      step as ⟨ y, y_post ⟩
      have y_at := codes_read c 1 y (by omega) (by simpa using y_post)
      rw [shape y y_at, x42]
      simp [Any, UScalar.eq_equiv, st_post]
    · rename_i first
      have : x.val ≠ 42 := by
        intro e; exact first (by rw [UScalar.eq_equiv, st_post]; exact e)
      simp only [WP.spec_ok]
      constructor
      · intro h; simp at h
      · intro h
        rw [h] at x_at
        simp [Any] at x_at
        omega
  · rename_i other
    simp only [WP.spec_ok]
    constructor
    · intro h; simp at h
    · intro h
      have := congrArg List.length h
      rw [cl] at this
      simp [Any] at this
      exact absurd (show Slice.len c = 2#usize by rw [UScalar.eq_equiv]; simp; omega) other

/-- `cur` holds for each place `k` from `j` on whether `p` matches the path from `k`. -/
def Filled (p S : List (List Nat)) (j : Nat) (cur : List Bool) : Prop :=
  ∀ k, j ≤ k → k ≤ S.length → ∃ b, cur[k]? = some b ∧ (b = true ↔ Parts p (S.drop k))

theorem filled_set {p S : List (List Nat)} {j : Nat} {cur : List Bool} {b : Bool}
    (h : Filled p S (j + 1) cur) (inside : j < cur.length)
    (is : b = true ↔ Parts p (S.drop j)) : Filled p S j (cur.set j b) := by
  intro k jk ks
  rcases Nat.lt_or_eq_of_le jk with lt | rfl
  · obtain ⟨d, e, iff⟩ := h k (by omega) ks
    exact ⟨d, by rw [List.getElem?_set_ne (by omega)]; exact e, iff⟩
  · exact ⟨b, by rw [List.getElem?_set_self inside], is⟩

theorem filled_get {p S : List (List Nat)} {j : Nat} {cur : List Bool} (h : Filled p S j cur)
    (k : Nat) (jk : j ≤ k) (ks : k ≤ S.length) (b : Bool) (e : cur[k]? = some b) :
    b = true ↔ Parts p (S.drop k) := by
  obtain ⟨d, e', iff⟩ := h k jk ks
  rw [e] at e'
  cases e'
  exact iff

theorem row_spec (comp : Slice Std.U32) (s : Slice (alloc.vec.Vec Std.U32)) (next : Slice Bool)
    (R : List (List Nat)) (short : s.length < Std.Usize.max) (len : next.length = s.length + 1)
    (rest : Filled R (Texts s) 0 next.val) :
    row comp s next ⦃ cur => cur.val.length = s.length + 1 ∧
      Filled (Codes comp :: R) (Texts s) 0 cur.val ⦄ := by
  unfold row
  have slen := Slice.len_val s
  have tl := texts_length s
  dsimp only
  step with (is_any_spec comp) as ⟨ any, any_post ⟩
  step as ⟨ i, i_post ⟩
  step as ⟨ cur, cur_post, cur_len ⟩
  have curl : cur.val.length = s.length + 1 := by
    rw [cur_post, List.length_replicate, i_post, slen]
  unfold row_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Bool × Std.Usize) => q.2.val)
    (fun (q : alloc.vec.Vec Bool × Std.Usize) => q.2.val ≤ s.length + 1 ∧
      q.1.val.length = s.length + 1 ∧ Filled (Codes comp :: R) (Texts s) q.2.val q.1.val)
  · rintro ⟨cur, j⟩ ⟨jle, clen, filled⟩
    simp only [row_loop.body] at jle clen filled ⊢
    split
    · rename_i pos
      have pos' : 0 < j.val := by scalar_tac
      step as ⟨ j1, j1_post ⟩
      have j1s : j1.val ≤ s.length := by omega
      have nlen : next.val.length = s.length + 1 := by simpa using len
      -- the value of the place `j1`
      have value : (do
          if any
          then
            let b1 ← Slice.index_usize next j1
            if b1
            then ok true
            else
              if j1 < Slice.len s
              then
                let i2 ← j1 + 1#usize
                cur.index_usize i2
              else ok false
          else
            if j1 < Slice.len s
            then
              let i2 ← j1 + 1#usize
              let b1 ← Slice.index_usize next i2
              if b1
              then
                let v ← Slice.index_usize s j1
                let s1 := alloc.vec.Vec.deref v
                glob comp s1 true
              else ok false
            else ok false) ⦃ b =>
          (b = true ↔ Parts (Codes comp :: R) ((Texts s).drop j1.val)) ⦄ := by
        have at_end : ¬ j1 < Slice.len s → (Texts s).drop j1.val = [] := by
          intro h
          apply List.drop_eq_nil_of_le
          have : s.length ≤ j1.val := by scalar_tac
          omega
        split
        · rename_i isany
          have isAny : Codes comp = Any := any_post.1 isany
          step as ⟨ b1, b1_post ⟩
          have b1_is : b1 = true ↔ Parts R ((Texts s).drop j1.val) :=
            filled_get rest j1.val (by omega) (by omega) b1
              (by rw [b1_post]; exact List.getElem?_eq_getElem (by omega))
          rw [isAny]
          split
          · rename_i yes
            simp only [WP.spec_ok, true_iff]
            have r := b1_is.1 yes
            exact .anyNone r
          · rename_i no
            have nor : ¬ Parts R ((Texts s).drop j1.val) := fun h => no (b1_is.2 h)
            split
            · rename_i below
              have below' : j1.val < s.length := by scalar_tac
              step as ⟨ i2, i2_post ⟩
              step as ⟨ b2, b2_post ⟩
              have b2_is : b2 = true ↔ Parts (Codes comp :: R) ((Texts s).drop i2.val) :=
                filled_get filled i2.val (by omega) (by omega) b2
                  (by rw [b2_post]; exact List.getElem?_eq_getElem (by omega))
              rw [isAny] at b2_is
              obtain ⟨c, hc⟩ : ∃ c, (Texts s).drop j1.val = c :: (Texts s).drop (j1.val + 1) :=
                ⟨_, List.drop_eq_getElem_cons (by omega)⟩
              rw [hc, parts_any_cons, b2_is, i2_post, ← hc]
              exact (or_iff_right nor).symm
            · rename_i notbelow
              simp only [WP.spec_ok]
              rw [at_end notbelow] at nor ⊢
              rw [parts_any_nil]
              simpa using nor
        · rename_i notany
          have ne : Codes comp ≠ Any := fun h => notany (any_post.2 h)
          split
          · rename_i below
            have below' : j1.val < s.length := by scalar_tac
            step as ⟨ i2, i2_post ⟩
            step as ⟨ b1, b1_post ⟩
            have b1_is : b1 = true ↔ Parts R ((Texts s).drop i2.val) :=
              filled_get rest i2.val (by omega) (by omega) b1
                (by rw [b1_post]; exact List.getElem?_eq_getElem (by omega))
            split
            · rename_i yes
              step as ⟨ v, v_post ⟩
              have dr := texts_drop s j1.val v below' v_post
              refine WP.spec_mono (glob_spec comp (alloc.vec.Vec.deref v) true) (fun r h => ?_)
              have cv : Codes (alloc.vec.Vec.deref v) = v.val.map (·.val) := by
                simp [Codes, alloc.vec.Vec.deref, alloc.vec.Vec.val]
              rw [h, dr, parts_one_cons ne, cv, ← i2_post]
              exact (and_iff_left (b1_is.1 yes)).symm
            · rename_i no
              have nor : ¬ Parts R ((Texts s).drop i2.val) := fun h => no (b1_is.2 h)
              simp only [WP.spec_ok]
              obtain ⟨c, hc⟩ : ∃ c, (Texts s).drop j1.val = c :: (Texts s).drop (j1.val + 1) :=
                ⟨_, List.drop_eq_getElem_cons (by omega)⟩
              rw [hc, parts_one_cons ne, ← i2_post]
              simp [nor]
          · rename_i notbelow
            simp only [WP.spec_ok]
            rw [at_end notbelow]
            simpa using parts_one_nil ne
      step with value as ⟨ b, b_is ⟩
      step as ⟨ x, back, x_post, back_post ⟩
      have inside : j1.val < cur.val.length := by omega
      simp only [back_post]
      refine ⟨by omega, by simpa using clen, ?_, by omega⟩
      have f : Filled (Codes comp :: R) (Texts s) (j1.val + 1) cur.val := by
        rw [show j1.val + 1 = j.val by omega]; exact filled
      simpa using filled_set f inside b_is
    · rename_i zero
      have z : j.val = 0 := by scalar_tac
      simp only [WP.spec_ok]
      exact ⟨clen, by rw [← z]; exact filled⟩
  · have il : i.val = s.length + 1 := by simp [i_post, slen]
    refine ⟨le_of_eq il, curl, fun k hk ks => ?_⟩
    have := texts_length s
    change i.val ≤ k at hk
    omega

theorem match_parts_spec (p s : Slice (alloc.vec.Vec Std.U32)) (short : s.length < Std.Usize.max) :
    match_parts p s ⦃ r => r = true ↔ Parts (Texts p) (Texts s) ⦄ := by
  unfold match_parts
  have slen := Slice.len_val s
  have plen := Slice.len_val p
  have tl := texts_length s
  have pl := texts_length p
  dsimp only
  step as ⟨ i, i_post ⟩
  step as ⟨ next0, next0_post, next0_len ⟩
  have l0 : next0.val.length = s.length + 1 := by
    rw [next0_post, List.length_replicate, i_post, slen]
  step as ⟨ x, back, x_post, back_post ⟩
  have start : Filled [] (Texts s) 0 (next0.val.set (Slice.len s).val true) := by
    intro k _ ks
    by_cases h : k = s.length
    · subst h
      refine ⟨true, ?_, ?_⟩
      · rw [slen, List.getElem?_set_self (by omega)]
      · rw [List.drop_eq_nil_of_le (by omega)]; simp [parts_nil]
    · refine ⟨false, ?_, ?_⟩
      · rw [slen, List.getElem?_set_ne (by omega), next0_post]
        rw [List.getElem?_replicate]
        simp; omega
      · rw [parts_nil, List.drop_eq_nil_iff]
        simp; omega
  have loop : ∀ (next : alloc.vec.Vec Bool), next.val.length = s.length + 1 →
      Filled [] (Texts s) 0 next.val →
      match_parts_loop p s next (Slice.len p) ⦃ r => r.val.length = s.length + 1 ∧
        Filled (Texts p) (Texts s) 0 r.val ⦄ := by
    intro next nl f
    unfold match_parts_loop
    apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Bool × Std.Usize) => q.2.val)
      (fun (q : alloc.vec.Vec Bool × Std.Usize) => q.2.val ≤ p.length ∧
        q.1.val.length = s.length + 1 ∧ Filled ((Texts p).drop q.2.val) (Texts s) 0 q.1.val)
    · rintro ⟨cur, j⟩ ⟨jle, clen, filled⟩
      simp only [match_parts_loop.body] at jle clen filled ⊢
      split
      · rename_i pos
        have pos' : 0 < j.val := by scalar_tac
        step as ⟨ j1, j1_post ⟩
        step as ⟨ v, v_post ⟩
        have dr := texts_drop p j1.val v (by omega) v_post
        step with (row_spec (alloc.vec.Vec.deref v) s (alloc.vec.Vec.deref cur)
          ((Texts p).drop j.val) short (by simpa [alloc.vec.Vec.deref, alloc.vec.Vec.val] using clen)
          (by simpa [alloc.vec.Vec.deref, alloc.vec.Vec.val] using filled))
          as ⟨ r, rl, rf ⟩
        refine ⟨by omega, rl, ?_, by omega⟩
        rw [dr, show j1.val + 1 = j.val by omega]
        simpa [Codes, alloc.vec.Vec.deref, alloc.vec.Vec.val] using rf
      · rename_i zero
        have z : j.val = 0 := by scalar_tac
        simp only [WP.spec_ok]
        rw [z] at filled
        exact ⟨clen, by simpa using filled⟩
    · refine ⟨by show (Slice.len p).val ≤ p.length; omega, nl, ?_⟩
      rw [show (Texts p).drop (Slice.len p).val = [] from
        List.drop_eq_nil_of_le (by omega)]
      exact f
  simp only [back_post]
  step with (loop (next0.set (Slice.len s) true) (by simpa using l0) (by simpa using start))
    as ⟨ r, rl, rf ⟩
  step as ⟨ b, b_post ⟩
  have := filled_get rf 0 (by omega) (by omega) b
    (by rw [b_post]; exact List.getElem?_eq_getElem (by omega))
  simpa using this

/-! ## `ignored` -/

theorem matches_prefix_spec (p path : Slice (alloc.vec.Vec Std.U32))
    (short : path.length < Std.Usize.max) :
    matches_prefix p path ⦃ r => r = true ↔ Hits (Texts p) (Texts path) ⦄ := by
  unfold matches_prefix matches_prefix_loop
  have plen := Slice.len_val path
  have tl := texts_length path
  apply loop.spec_decr_nat (fun (q : Std.Usize × Bool) => path.length - q.1.val)
    (fun (q : Std.Usize × Bool) => q.1.val ≤ path.length ∧
      (q.2 = true → Hits (Texts p) (Texts path)) ∧
      (q.2 = false → ∀ k, 0 < k → k ≤ q.1.val → ¬ Parts (Texts p) ((Texts path).take k)))
  · rintro ⟨k, found⟩ ⟨kle, yes, no⟩
    simp only [matches_prefix_loop.body] at kle yes no ⊢
    split
    · rename_i isfound
      simp only [WP.spec_ok]
      exact ⟨fun _ => yes isfound, fun _ => isfound⟩
    · rename_i notfound
      have nf : found = false := by simpa using notfound
      split
      · rename_i below
        have below' : k.val < path.length := by scalar_tac
        step as ⟨ k1, k1_post ⟩
        step as ⟨ t, t_post, t_len ⟩
        have tt : Texts t = (Texts path).take k1.val := by
          simp [Texts, t_post, List.map_take]
        have tlen : t.length = k1.val := by
          have := congrArg List.length tt
          rw [texts_length, List.length_take] at this
          omega
        step with (match_parts_spec p t (by omega)) as ⟨ m, m_is ⟩
        rw [tt] at m_is
        refine ⟨by omega, ?_, ?_, by omega⟩
        · intro h
          exact ⟨k1.val, by omega, by omega, m_is.1 h⟩
        · intro h j pos jle
          rcases Nat.lt_or_eq_of_le jle with lt | eq
          · exact no nf j pos (by omega)
          · subst eq
            intro c
            have := m_is.2 c
            rw [h] at this
            exact Bool.false_ne_true this
      · rename_i notbelow
        have : path.length ≤ k.val := by scalar_tac
        simp only [WP.spec_ok]
        constructor
        · intro h; rw [nf] at h; simp at h
        · rintro ⟨j, pos, jle, m⟩
          exact absurd m (no nf j pos (by omega))
  · refine ⟨by simp, by simp, fun _ k pos le => ?_⟩
    change k ≤ 0 at le
    omega

theorem ignored_nil (S : List (List Nat)) : ¬ Ignored [] S := by
  rintro ⟨before, pat, after, e, _⟩
  have := congrArg List.length e
  simp at this

/-- One pattern more: it decides if it hits, else those before it do. -/
theorem ignored_snoc (l : List (List (List Nat) × Bool)) (x : List (List Nat) × Bool)
    (S : List (List Nat)) :
    Ignored (l ++ [x]) S ↔ (Hits x.1 S ∧ x.2 = false) ∨ (¬ Hits x.1 S ∧ Ignored l S) := by
  constructor
  · rintro ⟨before, pat, after, e, hit, none⟩
    rcases List.eq_nil_or_concat after with rfl | ⟨a, y, rfl⟩
    · have := List.append_inj' e rfl
      have ex : x = (pat, false) := by simpa using this.2
      subst ex
      exact .inl ⟨hit, rfl⟩
    · rw [List.concat_eq_append] at e none
      have e' : l ++ [x] = (before ++ (pat, false) :: a) ++ [y] := by simpa using e
      have := List.append_inj' e' rfl
      have ex : x = y := by simpa using this.2
      subst ex
      refine .inr ⟨none x (by simp), before, pat, a, this.1, hit, fun q hq => none q (by simp [hq])⟩
  · rintro (⟨hit, neg⟩ | ⟨nohit, before, pat, after, e, hit, none⟩)
    · exact ⟨l, x.1, [], by rw [← neg], hit, by simp⟩
    · refine ⟨before, pat, after ++ [x], by simp [e], hit, fun q hq => ?_⟩
      rcases List.mem_append.1 hq with h | h
      · exact none q h
      · rw [List.mem_singleton.1 h]; exact nohit

theorem decide_spec (pattern : alloc.vec.Vec (alloc.vec.Vec Std.U32) × Bool)
    (path : Slice (alloc.vec.Vec Std.U32)) (out : Bool) (short : path.length < Std.Usize.max)
    (before : List (List (List Nat) × Bool)) (is : out = true ↔ Ignored before (Texts path)) :
    velarx_glob_core.decide pattern path out ⦃ r => r = true ↔
      Ignored (before ++ [(pattern.1.val.map (fun v => v.val.map (·.val)), pattern.2)])
        (Texts path) ⦄ := by
  unfold velarx_glob_core.decide
  obtain ⟨v, neg⟩ := pattern
  dsimp only
  step with (matches_prefix_spec (alloc.vec.Vec.deref v) path short) as ⟨ m, m_is ⟩
  have tv : Texts (alloc.vec.Vec.deref v) = v.val.map (fun w => w.val.map (·.val)) := by
    simp [Texts, alloc.vec.Vec.deref, alloc.vec.Vec.val]
  rw [tv] at m_is
  rw [ignored_snoc]
  split
  · rename_i hit
    simp only [WP.spec_ok]
    have h := m_is.1 hit
    cases neg <;> simp [h]
  · rename_i nohit
    have h : ¬ Hits (v.val.map (fun w => w.val.map (·.val))) (Texts path) :=
      fun h => nohit (m_is.2 h)
    simp only [WP.spec_ok]
    simp [h, is]

theorem ignored_spec (patterns : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U32) × Bool))
    (path : Slice (alloc.vec.Vec Std.U32)) (short : path.length < Std.Usize.max) :
    ignored patterns path ⦃ r => r = true ↔ Ignored (Patterns patterns) (Texts path) ⦄ := by
  unfold ignored ignored_loop
  have plen := Slice.len_val patterns
  have pl : (Patterns patterns).length = patterns.length := by simp [Patterns]
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => patterns.length - q.2.val)
    (fun (q : Bool × Std.Usize) => q.2.val ≤ patterns.length ∧
      (q.1 = true ↔ Ignored ((Patterns patterns).take q.2.val) (Texts path)))
  · rintro ⟨out, i⟩ ⟨ile, is⟩
    simp only [ignored_loop.body] at ile is ⊢
    split
    · rename_i below
      have below' : i.val < patterns.length := by scalar_tac
      step as ⟨ x, x_post ⟩
      step with (decide_spec x path out short _ is) as ⟨ o, o_is ⟩
      step as ⟨ i2, i2_post ⟩
      refine ⟨by omega, ?_, by omega⟩
      have h : i.val < patterns.val.length := by simpa using below'
      have snoc : (Patterns patterns).take i2.val = (Patterns patterns).take i.val ++
          [(x.1.val.map (fun v => v.val.map (·.val)), x.2)] := by
        rw [i2_post, List.take_add_one]
        simp [Patterns, x_post, List.getElem?_eq_getElem h]
      rw [snoc]
      exact o_is
    · rename_i notbelow
      have : patterns.length ≤ i.val := by scalar_tac
      simp only [WP.spec_ok]
      rw [List.take_of_length_le (by omega)] at is
      exact is
  · refine ⟨by simp, ?_⟩
    simp [ignored_nil]

end GlobCore
