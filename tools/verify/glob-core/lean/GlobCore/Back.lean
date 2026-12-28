-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `may_take_back` looks at, and that it misses nothing: a `!` pattern
-- that hits a path below a directory, and not the directory, is one it says yes for.
-- Read before this file: Spec.lean, Basics.lean, Parts.lean.
-- Notation: `l <+: m` says the list `l` is the start of `m`.
import GlobCore.Parts
open Aeneas Aeneas.Std Result velarx_glob_core
set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false
namespace GlobCore

/-- A number that is not itself everywhere in a pattern. -/
def Meta (x : Nat) : Prop := x = 42 ∨ x = 63 ∨ x = 91 ∨ x = 93 ∨ x = 94 ∨ x = 92

/-- No component has one. -/
def Literal (p : List (List Nat)) : Prop := ∀ q ∈ p, ∀ x ∈ q, ¬ Meta x

/-! ## Literal components -/

theorem match_literal_self (q : List Nat) (h : ∀ x ∈ q, ¬ Meta x) : Match true q q := by
  induction q with
  | nil => exact .nil
  | cons x q ih =>
    have nx := h x (by simp)
    simp only [Meta, not_or] at nx
    obtain ⟨n42, n63, n91, _, _, n92⟩ := nx
    refine .one (r := q) (by simpa using n42) ?_ (ih (fun y hy => h y (by simp [hy])))
    simp [One, n63, n91, n92]

theorem match_literal_only (q c : List Nat) (h : ∀ x ∈ q, ¬ Meta x) (m : Match true q c) :
    c = q := by
  induction q generalizing c with
  | nil => exact match_nil_pattern.1 m
  | cons x q ih =>
    have nx := h x (by simp)
    simp only [Meta, not_or] at nx
    obtain ⟨n42, n63, n91, _, _, n92⟩ := nx
    cases c with
    | nil => exact absurd (match_nil_name.1 m x (by simp)) n42
    | cons d c =>
      obtain ⟨r, one, m'⟩ := (match_one (by simpa using n42)).1 m
      simp [One, n63, n91, n92] at one
      obtain ⟨rfl, rfl⟩ := one
      rw [ih c (fun y hy => h y (by simp [hy])) m']

theorem literal_not_any (q : List Nat) (h : ∀ x ∈ q, ¬ Meta x) : q ≠ Any := by
  rintro rfl
  exact h 42 (by simp [Any]) (.inl rfl)

theorem parts_literal (lits tail t : List (List Nat)) (h : Literal lits) :
    Parts (lits ++ tail) t ↔ ∃ u, t = lits ++ u ∧ Parts tail u := by
  induction lits generalizing t with
  | nil => simp
  | cons q lits ih =>
    have hq := h q (by simp)
    have rest : Literal lits := fun y hy => h y (by simp [hy])
    have ne := literal_not_any q hq
    cases t with
    | nil =>
      constructor
      · intro m; exact absurd m (parts_one_nil ne)
      · rintro ⟨u, e, _⟩; simp at e
    | cons c t =>
      rw [List.cons_append, parts_one_cons ne, ih t rest]
      constructor
      · rintro ⟨m, u, e, pu⟩
        have := match_literal_only q c hq m
        exact ⟨u, by simp [e, this], pu⟩
      · rintro ⟨u, e, pu⟩
        simp only [List.cons_append, List.cons.injEq] at e
        obtain ⟨ec, et⟩ := e
        subst ec
        exact ⟨match_literal_self _ hq, u, et, pu⟩

/-! ## What is stripped -/

/-- What `may_take_back` leaves off the end of a pattern. -/
def Tail (tail : List (List Nat)) : Prop :=
  tail = [] ∨ tail = [Any] ∨ tail = [[42]] ∨ tail = [[42], Any]

theorem star_ne_any : ([42] : List Nat) ≠ Any := by simp [Any]

theorem parts_any_all (v : List (List Nat)) : Parts [Any] v := by
  induction v with
  | nil => exact .anyNone .nil
  | cons c v ih => exact .anyMore ih

theorem match_star_all (c : List Nat) : Match true [42] c := by
  have : Match true [42] (c ++ []) := match_star_more c (.starNone .nil)
  simpa using this

/-- A tail takes exactly one component, or any number of them when it ends with `**`. -/
theorem tail_more {tail u v w : List (List Nat)} (t : Tail tail) (e : u = v ++ w) (hv : v ≠ [])
    (hw : w ≠ []) (m : Parts tail u) : Parts tail v := by
  have vl := List.length_pos_iff.2 hv
  have wl := List.length_pos_iff.2 hw
  have ul : u.length = v.length + w.length := by rw [e]; simp
  rcases t with rfl | rfl | rfl | rfl
  · rw [parts_nil] at m
    rw [m] at e
    exact absurd (List.append_eq_nil_iff.1 e.symm).1 hv
  · exact parts_any_all v
  · cases u with
    | nil => exact absurd (List.append_eq_nil_iff.1 e.symm).1 hv
    | cons c u =>
      rw [parts_one_cons star_ne_any, parts_nil] at m
      obtain ⟨_, rfl⟩ := m
      simp at ul
      omega
  · cases v with
    | nil => exact absurd rfl hv
    | cons c v =>
      rw [parts_one_cons star_ne_any]
      exact ⟨match_star_all c, parts_any_all v⟩

/-- A pattern that hits below `dir`, and not `dir` itself, has a wildcard before the tail left off,
or `dir` is the start of what is before it. -/
theorem hit_below {lits tail D E : List (List Nat)} (t : Tail tail) (k : Nat) (hD : D ≠ [])
    (below : D.length < k) (inside : k ≤ E.length) (start : D <+: E)
    (hit : Parts (lits ++ tail) (E.take k)) (not : ¬ Hits (lits ++ tail) D)
    (lit : Literal lits) : D <+: lits := by
  obtain ⟨u, eq, pu⟩ := (parts_literal lits tail _ lit).1 hit
  have dk : D <+: E.take k := by
    obtain ⟨x, rfl⟩ := start
    rw [List.take_append, List.take_of_length_le (Nat.le_of_lt below)]
    exact List.prefix_append _ _
  have lk : lits <+: E.take k := by rw [eq]; exact List.prefix_append _ _
  rcases List.prefix_or_prefix_of_prefix dk lk with h | ⟨v, hv⟩
  · exact h
  -- the literal components are a start of `dir`
  by_cases ve : v = []
  · subst ve
    rw [List.append_nil] at hv
    rw [hv]
  obtain ⟨w, hw⟩ := dk
  have wne : w ≠ [] := by
    intro e
    rw [e, List.append_nil] at hw
    have := congrArg List.length hw
    simp at this
    omega
  have uvw : u = v ++ w := by
    have : lits ++ u = lits ++ (v ++ w) := by
      rw [← eq, ← hw, ← hv, List.append_assoc]
    exact List.append_cancel_left this
  have pv := tail_more t uvw ve wne pu
  refine absurd ?_ not
  refine ⟨D.length, List.length_pos_iff.2 hD, le_refl _, ?_⟩
  rw [List.take_length]
  exact (parts_literal lits tail D lit).2 ⟨v, hv.symm, pv⟩

/-! ## The loops -/

theorem same_spec (a b : Slice Std.U32) : same a b ⦃ r => (r = true ↔ Codes a = Codes b) ⦄ := by
  unfold same
  have la := Slice.len_val a
  have lb := Slice.len_val b
  have ca := codes_length a
  have cb := codes_length b
  dsimp only
  split
  · rename_i differ
    simp only [WP.spec_ok]
    constructor
    · intro h; simp at h
    · intro h
      have := congrArg List.length h
      rw [ca, cb] at this
      have : Slice.len a = Slice.len b := by rw [UScalar.eq_equiv]; omega
      simp [this] at differ
  · rename_i equal
    have len : a.length = b.length := by
      have : ¬ Slice.len a ≠ Slice.len b := by simpa using equal
      have := congrArg UScalar.val (Classical.not_not.1 this)
      omega
    unfold same_loop
    apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => a.length - q.2.val)
      (fun (q : Bool × Std.Usize) => q.2.val ≤ a.length ∧
        (q.1 = true → (Codes a).take q.2.val = (Codes b).take q.2.val) ∧
        (q.1 = false → Codes a ≠ Codes b))
    · rintro ⟨eq, i⟩ ⟨ile, yes, no⟩
      simp only [same_loop.body] at ile yes no ⊢
      split
      · rename_i iseq
        split
        · rename_i below
          have below' : i.val < a.length := by scalar_tac
          step as ⟨ x, x_post ⟩
          have x_at := codes_read a i.val x below' x_post
          step as ⟨ y, y_post ⟩
          have y_at := codes_read b i.val y (by omega) y_post
          step as ⟨ i2, i2_post ⟩
          refine ⟨by omega, ?_, ?_, by omega⟩
          · intro h
            have xy : x = y := by simpa using h
            rw [i2_post, List.take_add_one, List.take_add_one, yes iseq, x_at, y_at, xy]
          · intro h e
            have xy : x ≠ y := by simpa using h
            apply xy
            rw [UScalar.eq_equiv]
            rw [e, y_at] at x_at
            exact (Option.some.inj x_at).symm
        · rename_i notbelow
          have : a.length ≤ i.val := by scalar_tac
          simp only [WP.spec_ok]
          have h := yes iseq
          rw [List.take_of_length_le (by omega), List.take_of_length_le (by omega)] at h
          exact ⟨fun _ => h, fun _ => iseq⟩
      · rename_i noteq
        have : eq = false := by simpa using noteq
        simp only [WP.spec_ok]
        constructor
        · intro h; rw [this] at h; simp at h
        · intro h; exact absurd h (no this)
    · exact ⟨by simp, by simp, by simp⟩

theorem begins_spec (pat : Slice (alloc.vec.Vec Std.U32)) (len : Std.Usize)
    (dir : Slice (alloc.vec.Vec Std.U32)) (fits : len.val ≤ pat.length) :
    begins pat len dir ⦃ r => Texts dir ≠ [] → Texts dir <+: (Texts pat).take len.val →
      r = true ⦄ := by
  unfold begins
  have dl := Slice.len_val dir
  have td := texts_length dir
  have tp := texts_length pat
  step as ⟨ e, e_post ⟩
  split
  · rename_i empty
    simp only [WP.spec_ok]
    intro ne
    have : dir.val = [] := by simpa [e_post] using empty
    exact absurd (by simp [Texts, this]) ne
  · rename_i nonempty
    split
    · rename_i long
      simp only [WP.spec_ok]
      intro _ pre
      have := pre.length_le
      rw [List.length_take] at this
      have : len.val < dir.length := by scalar_tac
      omega
    · rename_i short
      have short' : dir.length ≤ len.val := by scalar_tac
      unfold begins_loop
      apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => dir.length - q.2.val)
        (fun (q : Bool × Std.Usize) => q.2.val ≤ dir.length ∧
          (Texts dir <+: (Texts pat).take len.val → q.1 = true))
      · rintro ⟨within, k⟩ ⟨kle, keeps⟩
        simp only [begins_loop.body] at kle keeps ⊢
        split
        · rename_i isin
          split
          · rename_i below
            have below' : k.val < dir.length := by scalar_tac
            step as ⟨ v, v_post ⟩
            step as ⟨ w, w_post ⟩
            step with (same_spec (alloc.vec.Vec.deref v) (alloc.vec.Vec.deref w))
              as ⟨ s, s_is ⟩
            step as ⟨ k1, k1_post ⟩
            refine ⟨by omega, ?_, by omega⟩
            intro pre
            apply s_is.2
            have dv := texts_drop dir k.val v below' v_post
            have pw := texts_drop pat k.val w (by omega) w_post
            have at_k : (Texts dir)[k.val]? = some (v.val.map (·.val)) := by
              have := congrArg List.head? dv
              simpa [List.head?_drop] using this
            have at_p : (Texts pat)[k.val]? = some (w.val.map (·.val)) := by
              have := congrArg List.head? pw
              simpa [List.head?_drop] using this
            obtain ⟨x, hx⟩ := pre
            have : ((Texts pat).take len.val)[k.val]? = some (v.val.map (·.val)) := by
              rw [← hx, List.getElem?_append_left (by omega)]; exact at_k
            rw [List.getElem?_take_of_lt (by omega), at_p] at this
            have := Option.some.inj this
            simpa [Codes, alloc.vec.Vec.deref, alloc.vec.Vec.val] using this.symm
          · rename_i notbelow
            simp only [WP.spec_ok]
            exact fun _ _ => isin
        · rename_i notin
          simp only [WP.spec_ok]
          exact fun _ pre => keeps pre
      · exact ⟨by simp, fun _ => rfl⟩

theorem has_meta_spec (c : Slice Std.U32) :
    has_meta c ⦃ r => r = false → ∀ x ∈ Codes c, ¬ Meta x ⦄ := by
  have is_meta_spec : ∀ x : Std.U32, is_meta x ⦃ r => r = false → ¬ Meta x.val ⦄ := by
    intro x
    unfold is_meta
    have ne : ∀ y : Std.U32, ¬ x = y → x.val ≠ y.val := by
      intro y h e; exact h (by rw [UScalar.eq_equiv]; exact e)
    step as ⟨ a, a_post ⟩
    split
    · simp
    · rename_i n1
      step as ⟨ b, b_post ⟩
      split
      · simp
      · rename_i n2
        step as ⟨ c, c_post ⟩
        split
        · simp
        · rename_i n3
          step as ⟨ d, d_post ⟩
          split
          · simp
          · rename_i n4
            step as ⟨ e, e_post ⟩
            split
            · simp
            · rename_i n5
              step as ⟨ f, f_post ⟩
              intro h
              have n6 : ¬ x = f := by simpa using h
              have h1 := ne _ n1
              have h2 := ne _ n2
              have h3 := ne _ n3
              have h4 := ne _ n4
              have h5 := ne _ n5
              have h6 := ne _ n6
              simp only [Meta]
              omega
  unfold has_meta has_meta_loop
  have cl := codes_length c
  have len := Slice.len_val c
  apply loop.spec_decr_nat (fun (q : Std.Usize × Bool) => c.length - q.1.val)
    (fun (q : Std.Usize × Bool) => q.1.val ≤ c.length ∧
      (q.2 = false → ∀ x ∈ (Codes c).take q.1.val, ¬ Meta x))
  · rintro ⟨i, found⟩ ⟨ile, none⟩
    simp only [has_meta_loop.body] at ile none ⊢
    split
    · rename_i isfound
      simp only [WP.spec_ok]
      intro h; rw [isfound] at h; simp at h
    · rename_i notfound
      have nf : found = false := by simpa using notfound
      split
      · rename_i below
        have below' : i.val < c.length := by scalar_tac
        step as ⟨ x, x_post ⟩
        have x_at := codes_read c i.val x below' x_post
        step with (is_meta_spec x) as ⟨ m, m_is ⟩
        step as ⟨ i2, i2_post ⟩
        refine ⟨by omega, ?_, by omega⟩
        intro h y hy
        rw [i2_post, List.take_add_one, x_at] at hy
        rcases List.mem_append.1 hy with old | new
        · exact none nf y old
        · have : y = x.val := by simpa using new
          subst this
          exact m_is h
      · rename_i notbelow
        have : c.length ≤ i.val := by scalar_tac
        simp only [WP.spec_ok]
        intro _ y hy
        exact none nf y (by rw [List.take_of_length_le (by omega)]; exact hy)
  · exact ⟨by simp, by simp⟩

/-- Whether a component is left off: the last one, if it is `what` and not the only one. -/
theorem strip_step (pat : Slice (alloc.vec.Vec Std.U32)) (len : Std.Usize)
    (fits : len.val ≤ pat.length) (test : Slice Std.U32 → Result Bool) (what : List Nat)
    (answers : ∀ c, test c ⦃ r => (r = true ↔ Codes c = what) ⦄) :
    (if len > 1#usize
      then
        do
        let i ← len - 1#usize
        let v ← Slice.index_usize pat i
        let s := alloc.vec.Vec.deref v
        let b ← test s
        if b
        then ok i
        else ok len
      else ok len) ⦃ r => r.val ≤ pat.length ∧
      (((Texts pat).take len.val = (Texts pat).take r.val) ∨
        ((Texts pat).take len.val = (Texts pat).take r.val ++ [what])) ⦄ := by
  have tp := texts_length pat
  split
  · rename_i long
    have long' : 1 < len.val := by scalar_tac
    step as ⟨ i, i_post ⟩
    step as ⟨ v, v_post ⟩
    have dr := texts_drop pat i.val v (by omega) v_post
    step with (answers (alloc.vec.Vec.deref v)) as ⟨ b, b_is ⟩
    split
    · rename_i yes
      simp only [WP.spec_ok]
      refine ⟨by omega, .inr ?_⟩
      have c : v.val.map (·.val) = what := by
        have := b_is.1 yes
        simpa [Codes, alloc.vec.Vec.deref, alloc.vec.Vec.val] using this
      have at_i : (Texts pat)[i.val]? = some what := by
        have := congrArg List.head? dr
        simpa [List.head?_drop, c] using this
      rw [show len.val = i.val + 1 by omega, List.take_add_one, at_i]
      rfl
    · simp only [WP.spec_ok]
      exact ⟨fits, .inl (by trivial)⟩
  · simp only [WP.spec_ok]
    exact ⟨fits, .inl (by trivial)⟩

@[step] theorem is_star_spec (c : Slice Std.U32) :
    is_star c ⦃ r => (r = true ↔ Codes c = [42]) ⦄ := by
  unfold is_star
  have len := Slice.len_val c
  have cl := codes_length c
  dsimp only
  split
  · rename_i one
    have one' : c.length = 1 := by
      have : (Slice.len c).val = 1 := by rw [one]; rfl
      omega
    step as ⟨ x, x_post ⟩
    have x_at := codes_read c 0 x (by omega) (by simpa using x_post)
    step as ⟨ st, st_post ⟩
    have shape : Codes c = [x.val] := by
      apply List.ext_getElem?
      intro k
      match k with
      | 0 => simpa using x_at
      | k + 1 =>
        rw [List.getElem?_eq_none_iff.2 (by omega)]
        simp
    rw [shape]
    simp [UScalar.eq_equiv, st_post]
  · rename_i other
    simp only [WP.spec_ok]
    constructor
    · intro h; simp at h
    · intro h
      have := congrArg List.length h
      rw [cl] at this
      simp at this
      exact absurd (show Slice.len c = 1#usize by rw [UScalar.eq_equiv]; simp; omega) other

theorem takes_back_spec (pat dir : Slice (alloc.vec.Vec Std.U32)) :
    takes_back pat dir ⦃ r => r = false →
      ∃ lits tail, Texts pat = lits ++ tail ∧ Tail tail ∧ Literal lits ∧
        (Texts dir ≠ [] → ¬ Texts dir <+: lits) ⦄ := by
  unfold takes_back
  have pl := Slice.len_val pat
  have tp := texts_length pat
  dsimp only
  step with (strip_step pat (Slice.len pat) (by omega) is_any Any is_any_spec)
    as ⟨ len1, le1, strip1 ⟩
  step with (strip_step pat len1 le1 is_star [42] is_star_spec) as ⟨ len2, le2, strip2 ⟩
  -- what is left off is one of the tails
  have shape : ∃ tail, Texts pat = (Texts pat).take len2.val ++ tail ∧ Tail tail := by
    have whole : (Texts pat).take (Slice.len pat).val = Texts pat :=
      List.take_of_length_le (by omega)
    rw [whole] at strip1
    rcases strip1 with a | a <;> rcases strip2 with b | b
    · exact ⟨[], by rw [List.append_nil, ← b, ← a], .inl rfl⟩
    · exact ⟨[[42]], by rw [← b, ← a], .inr (.inr (.inl rfl))⟩
    · refine ⟨[Any], ?_, .inr (.inl rfl)⟩
      rw [← b]; exact a
    · refine ⟨[[42], Any], ?_, .inr (.inr (.inr rfl))⟩
      rw [b] at a
      simpa using a
  unfold takes_back_loop
  have wild : loop (fun (q : Bool × Std.Usize) => takes_back_loop.body pat len2 q.1 q.2)
      (false, 0#usize) ⦃ r => r = false → Literal ((Texts pat).take len2.val) ⦄ := by
    apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => len2.val - q.2.val)
      (fun (q : Bool × Std.Usize) => q.2.val ≤ len2.val ∧
        (q.1 = false → Literal ((Texts pat).take q.2.val)))
    · rintro ⟨w, i⟩ ⟨ile, lit⟩
      simp only [takes_back_loop.body] at ile lit ⊢
      split
      · rename_i isw
        simp only [WP.spec_ok]
        intro h; rw [isw] at h; simp at h
      · rename_i notw
        have nw : w = false := by simpa using notw
        split
        · rename_i below
          have below' : i.val < len2.val := by scalar_tac
          step as ⟨ v, v_post ⟩
          have dr := texts_drop pat i.val v (by omega) v_post
          step with (has_meta_spec (alloc.vec.Vec.deref v)) as ⟨ m, m_is ⟩
          step as ⟨ i2, i2_post ⟩
          refine ⟨by omega, ?_, by omega⟩
          intro h q hq
          have at_i : (Texts pat)[i.val]? = some (v.val.map (·.val)) := by
            have := congrArg List.head? dr
            simpa [List.head?_drop] using this
          rw [i2_post, List.take_add_one, at_i] at hq
          rcases List.mem_append.1 hq with old | new
          · exact lit nw q old
          · have : q = v.val.map (·.val) := by simpa using new
            subst this
            simpa [Codes, alloc.vec.Vec.deref, alloc.vec.Vec.val] using m_is h
        · rename_i notbelow
          have : len2.val ≤ i.val := by scalar_tac
          simp only [WP.spec_ok]
          intro _
          have : i.val = len2.val := by omega
          rw [← this]; exact lit nw
    · exact ⟨by simp, fun _ => by simp [Literal]⟩
  step with wild as ⟨ w, w_is ⟩
  split
  · simp
  · rename_i notw
    refine WP.spec_mono (begins_spec pat len2 dir le2) (fun b b_is => ?_)
    intro bf
    obtain ⟨tail, e, t⟩ := shape
    refine ⟨_, tail, e, t, w_is (by simpa using notw), fun ne pre => ?_⟩
    have := b_is ne pre
    rw [bf] at this
    exact Bool.false_ne_true this

theorem may_take_back_spec (patterns : Slice (alloc.vec.Vec (alloc.vec.Vec Std.U32) × Bool))
    (dir : Slice (alloc.vec.Vec Std.U32)) :
    may_take_back patterns dir ⦃ r => r = false →
      ∀ x ∈ patterns.val, x.2 = true →
        ∃ lits tail, x.1.val.map (fun v => v.val.map (·.val)) = lits ++ tail ∧ Tail tail ∧
          Literal lits ∧ (Texts dir ≠ [] → ¬ Texts dir <+: lits) ⦄ := by
  unfold may_take_back may_take_back_loop
  have plen := Slice.len_val patterns
  apply loop.spec_decr_nat (fun (q : Bool × Std.Usize) => patterns.length - q.2.val)
    (fun (q : Bool × Std.Usize) => q.2.val ≤ patterns.length ∧
      (q.1 = false → ∀ x ∈ patterns.val.take q.2.val, x.2 = true →
        ∃ lits tail, x.1.val.map (fun v => v.val.map (·.val)) = lits ++ tail ∧ Tail tail ∧
          Literal lits ∧ (Texts dir ≠ [] → ¬ Texts dir <+: lits)))
  · rintro ⟨may, i⟩ ⟨ile, none⟩
    simp only [may_take_back_loop.body] at ile none ⊢
    split
    · rename_i ismay
      simp only [WP.spec_ok]
      intro h; rw [ismay] at h; simp at h
    · rename_i notmay
      have nm : may = false := by simpa using notmay
      split
      · rename_i below
        have below' : i.val < patterns.length := by scalar_tac
        have h : i.val < patterns.val.length := by simpa using below'
        step as ⟨ v, neg, x_post ⟩
        have next : ∀ (answer : Result Bool), answer ⦃ m => m = false → neg = true →
              ∃ lits tail, v.val.map (fun w => w.val.map (·.val)) = lits ++ tail ∧ Tail tail ∧
                Literal lits ∧ (Texts dir ≠ [] → ¬ Texts dir <+: lits) ⦄ →
            (do
              let m ← answer
              let i2 ← i + 1#usize
              ok (ControlFlow.cont (β := Bool) (m, i2))) ⦃ r =>
              match r with
              | .done y => y = false → ∀ x ∈ patterns.val, x.2 = true →
                  ∃ lits tail, x.1.val.map (fun v => v.val.map (·.val)) = lits ++ tail ∧
                    Tail tail ∧ Literal lits ∧ (Texts dir ≠ [] → ¬ Texts dir <+: lits)
              | .cont q => (q.2.val ≤ patterns.length ∧
                  (q.1 = false → ∀ x ∈ patterns.val.take q.2.val, x.2 = true →
                    ∃ lits tail, x.1.val.map (fun v => v.val.map (·.val)) = lits ++ tail ∧
                      Tail tail ∧ Literal lits ∧ (Texts dir ≠ [] → ¬ Texts dir <+: lits))) ∧
                  patterns.length - q.2.val < patterns.length - i.val ⦄ := by
          intro answer told
          step with told as ⟨ m, this_one ⟩
          step as ⟨ i2, i2_post ⟩
          refine ⟨by omega, ?_, by omega⟩
          intro mf x hx negated
          rw [i2_post, List.take_add_one, List.getElem?_eq_getElem h] at hx
          rcases List.mem_append.1 hx with old | new
          · exact none nm x old negated
          · have e : x = (v, neg) := by
              have : x = patterns.val[i.val] := by simpa using new
              rw [this, x_post]
            subst e
            exact this_one mf negated
        refine WP.spec_mono (next _ ?_) (fun r h => ?_)
        · cases neg
          · simp
          · simp only [ite_true]
            refine WP.spec_mono (takes_back_spec (alloc.vec.Vec.deref v) dir) (fun m m_is mf _ => ?_)
            simpa [Texts, alloc.vec.Vec.deref, alloc.vec.Vec.val] using m_is mf
        · cases r with
          | done y => exact h
          | cont q => simpa only [and_assoc] using h
      · rename_i notbelow
        have : patterns.length ≤ i.val := by scalar_tac
        simp only [WP.spec_ok]
        intro _ x hx negated
        exact none nm x (by rw [List.take_of_length_le (by simpa using this)]; exact hx) negated
  · exact ⟨by simp, by simp⟩

/-- A list that has an element of which `P` is said has a last one. -/
theorem last_such {α : Type} (P : α → Prop) (l : List α) (h : ∃ x ∈ l, P x) :
    ∃ before x after, l = before ++ x :: after ∧ P x ∧ ∀ y ∈ after, ¬ P y := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    by_cases later : ∃ x ∈ l, P x
    · obtain ⟨b, x, c, e, px, none⟩ := ih later
      exact ⟨a :: b, x, c, by simp [e], px, none⟩
    · obtain ⟨x, hx, px⟩ := h
      rcases List.mem_cons.1 hx with rfl | inside
      · exact ⟨[], x, l, rfl, px, fun y hy py => later ⟨y, hy, py⟩⟩
      · exact absurd ⟨x, inside, px⟩ later

/-- If `D` is left out and `D ++ below` is not, a `!` pattern hits below `D` and not `D`. -/
theorem taken_back (patterns : List (List (List Nat) × Bool)) (D below : List (List Nat))
    (out : Ignored patterns D) (back : ¬ Ignored patterns (D ++ below)) :
    ∃ pat, (pat, true) ∈ patterns ∧ Hits pat (D ++ below) ∧ ¬ Hits pat D := by
  obtain ⟨before, p0, after, e, hit, none⟩ := out
  have longer : ∀ p, Hits p D → Hits p (D ++ below) := by
    rintro p ⟨k, pos, le, m⟩
    refine ⟨k, pos, by simp; omega, ?_⟩
    rw [List.take_append_of_le_length le]
    exact m
  by_cases later : ∃ x ∈ after, Hits x.1 (D ++ below)
  · obtain ⟨b, x, c, ea, hx, rest⟩ := last_such (fun x => Hits x.1 (D ++ below)) after later
    obtain ⟨pat, neg⟩ := x
    have mem : (pat, neg) ∈ after := by rw [ea]; simp
    cases neg
    · refine absurd ⟨before ++ (p0, false) :: b, pat, c, ?_, hx, rest⟩ back
      rw [e, ea]; simp
    · exact ⟨pat, by rw [e]; simp [mem], hx, none _ mem⟩
  · exact absurd ⟨before, p0, after, e, longer _ hit, fun q hq h => later ⟨q, hq, h⟩⟩ back

end GlobCore
