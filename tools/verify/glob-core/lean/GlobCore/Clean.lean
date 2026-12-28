-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `pattern_components` returns for every pattern, and `..` is only at the
-- start of what it answers, nowhere for a pattern from the root.
-- Read before this file: Spec.lean, Basics.lean, Parts.lean.
import GlobCore.Parts
open Aeneas Aeneas.Std Result velarx_glob_core
set_option linter.unusedSimpArgs false
set_option linter.unusedVariables false
namespace GlobCore

/-- The components of a vector. -/
def Comps (v : alloc.vec.Vec (alloc.vec.Vec Std.U32)) : List (List Nat) :=
  v.val.map (fun w => w.val.map (·.val))

theorem push_component_spec (out : alloc.vec.Vec (alloc.vec.Vec Std.U32))
    (c : alloc.vec.Vec Std.U32) (room : c.val ≠ [] → out.val.length < Std.Usize.max) :
    push_component out c ⦃ r => r.val.length ≤ out.val.length + c.val.length ⦄ := by
  unfold push_component
  step as ⟨ e, e_post ⟩
  split
  · simp only [WP.spec_ok]; omega
  · rename_i nonempty
    have ne : c.val ≠ [] := by
      intro h; apply nonempty; simp [e_post, h, alloc.vec.Vec.deref]
    have pos := List.length_pos_iff.2 ne
    have push : (alloc.vec.Vec.push out c) ⦃ r =>
        r.val.length ≤ out.val.length + c.val.length ⦄ := by
      step with (alloc.vec.Vec.push_spec out c (room ne)) as ⟨ r, r_post ⟩
      simp [r_post]; omega
    split
    · step as ⟨ x, x_post ⟩
      step as ⟨ d, d_post ⟩
      split
      · simp only [WP.spec_ok]; omega
      · exact push
    · exact push

theorem components_spec (s : Slice Std.U32) : components s ⦃ _ => True ⦄ := by
  unfold components
  have len := Slice.len_val s
  have loop : components_loop s (alloc.vec.Vec.new (alloc.vec.Vec Std.U32))
      (alloc.vec.Vec.new Std.U32) 0#usize ⦃ out cur =>
      out.val.length + cur.val.length ≤ s.length ⦄ := by
    unfold components_loop
    apply loop.spec_decr_nat
      (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U32) × alloc.vec.Vec Std.U32 × Std.Usize) =>
        s.length - q.2.2.val)
      (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U32) × alloc.vec.Vec Std.U32 × Std.Usize) =>
        q.2.2.val ≤ s.length ∧ q.1.val.length + q.2.1.val.length ≤ q.2.2.val)
    · rintro ⟨out, cur, i⟩ ⟨ile, room⟩
      simp only [components_loop.body] at ile room ⊢
      have smax : s.length ≤ Std.Usize.max := by scalar_tac
      split
      · rename_i below
        have below' : i.val < s.length := by scalar_tac
        step as ⟨ x, x_post ⟩
        step as ⟨ sl, sl_post ⟩
        split
        · step with (push_component_spec out cur (fun h => by
            have := List.length_pos_iff.2 h; omega)) as ⟨ o, o_post ⟩
          step as ⟨ i4, i4_post ⟩
          refine ⟨by omega, ?_, by omega⟩
          simp; omega
        · step as ⟨ cur2, cur2_post ⟩
          step as ⟨ i4, i4_post ⟩
          refine ⟨by omega, ?_, by omega⟩
          simp [cur2_post]; omega
      · rename_i notbelow
        have : s.length ≤ i.val := by scalar_tac
        simp only [WP.spec_ok]
        show out.val.length + cur.val.length ≤ s.length
        omega
    · simp
  step with loop as ⟨ out, cur, room ⟩
  have smax : s.length ≤ Std.Usize.max := by scalar_tac
  refine WP.spec_mono (push_component_spec out cur (fun h => ?_)) (fun _ _ => trivial)
  have := List.length_pos_iff.2 h
  omega

theorem is_dotdot_spec (c : Slice Std.U32) :
    is_dotdot c ⦃ r => (r = true ↔ Codes c = [46, 46]) ⦄ := by
  unfold is_dotdot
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
    step as ⟨ d, d_post ⟩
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
      have x46 : x.val = 46 := by rw [first, d_post]
      step as ⟨ y, y_post ⟩
      have y_at := codes_read c 1 y (by omega) (by simpa using y_post)
      rw [shape y y_at, x46]
      simp [UScalar.eq_equiv, d_post]
    · rename_i first
      have : x.val ≠ 46 := by
        intro e; exact first (by rw [UScalar.eq_equiv, d_post]; exact e)
      simp only [WP.spec_ok]
      constructor
      · intro h; simp at h
      · intro h
        rw [h] at x_at
        simp at x_at
        omega
  · rename_i other
    simp only [WP.spec_ok]
    constructor
    · intro h; simp at h
    · intro h
      have := congrArg List.length h
      rw [cl] at this
      simp at this
      exact absurd (show Slice.len c = 2#usize by rw [UScalar.eq_equiv]; simp; omega) other

theorem copy_spec (c : Slice Std.U32) : copy c ⦃ r => r.val = c.val ⦄ := by
  unfold copy copy_loop
  have len := Slice.len_val c
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U32 × Std.Usize) => c.length - q.2.val)
    (fun (q : alloc.vec.Vec Std.U32 × Std.Usize) => q.2.val ≤ c.length ∧
      q.1.val = c.val.take q.2.val)
  · rintro ⟨own, i⟩ ⟨ile, is⟩
    simp only [copy_loop.body] at ile is ⊢
    have cmax : c.length ≤ Std.Usize.max := by scalar_tac
    split
    · rename_i below
      have below' : i.val < c.length := by scalar_tac
      have h : i.val < c.val.length := by simpa using below'
      step as ⟨ x, x_post ⟩
      have room : own.val.length < Std.Usize.max := by rw [is, List.length_take]; omega
      step with (alloc.vec.Vec.push_spec own x room) as ⟨ own2, own2_post ⟩
      step as ⟨ i2, i2_post ⟩
      refine ⟨by omega, ?_, by omega⟩
      rw [own2_post, is, i2_post, List.take_add_one, List.getElem?_eq_getElem h, x_post]
      rfl
    · rename_i notbelow
      have : c.length ≤ i.val := by scalar_tac
      simp only [WP.spec_ok]
      rw [is, List.take_of_length_le (by simpa using this)]
  · exact ⟨by simp, by simp⟩

/-- `put` writes `c` at the place `depth`: the first `depth + 1` components are those before and
`c`. -/
theorem put_spec (out : alloc.vec.Vec (alloc.vec.Vec Std.U32)) (depth : Std.Usize)
    (c : Slice Std.U32) (le : depth.val ≤ out.val.length) (room : depth.val < Std.Usize.max) :
    put out depth c ⦃ r => depth.val + 1 ≤ r.val.length ∧ r.val.length ≤ max out.val.length
        (depth.val + 1) ∧
      (Comps r).take (depth.val + 1) = (Comps out).take depth.val ++ [Codes c] ⦄ := by
  unfold put
  have ol : (alloc.vec.Vec.len out).val = out.val.length := by simp
  dsimp only
  split
  · rename_i below
    have below' : depth.val < out.val.length := by scalar_tac
    step with (copy_spec c) as ⟨ v, v_post ⟩
    step as ⟨ x, back, x_post, back_post ⟩
    simp only [back_post]
    have vc : v.val.map (·.val) = Codes c := by simp [Codes, v_post]
    refine ⟨by simp; omega, by simp, ?_⟩
    have : Comps (out.set depth v) = (Comps out).set depth.val (Codes c) := by
      simp [Comps, List.map_set, vc]
    rw [this, List.take_add_one, List.take_set_of_le (le_refl _),
      List.getElem?_set_self (by simpa [Comps] using below')]
    rfl
  · rename_i notbelow
    have at_end : depth.val = out.val.length := by
      have : ¬ depth.val < out.val.length := by scalar_tac
      omega
    step with (copy_spec c) as ⟨ v, v_post ⟩
    step as ⟨ r, r_post ⟩
    have vc : v.val.map (·.val) = Codes c := by simp [Codes, v_post]
    have cr : Comps r = Comps out ++ [Codes c] := by simp [Comps, r_post, vc]
    have cl : (Comps out).length = depth.val := by simp [Comps, at_end]
    refine ⟨by simp [r_post]; omega, by simp [r_post]; omega, ?_⟩
    rw [cr, List.take_of_length_le (by simp [cl]), List.take_of_length_le (by omega)]

/-- `..` only at the start, and nowhere when `rooted`. -/
def Leads (rooted : Bool) (l : List (List Nat)) : Prop :=
  ∃ (k : Nat) (rest : List (List Nat)), l = List.replicate k [46, 46] ++ rest ∧
    [46, 46] ∉ rest ∧ (rooted = true → k = 0)

/-- A `..` takes away a last component that is not one. -/
theorem leads_drop {rooted : Bool} {l : List (List Nat)} {c : List Nat} (h : Leads rooted (l ++ [c]))
    (ne : c ≠ [46, 46]) : Leads rooted l := by
  obtain ⟨k, rest, e, no, r⟩ := h
  rcases List.eq_nil_or_concat rest with rfl | ⟨a, y, rfl⟩
  · rw [List.append_nil] at e
    have : c ∈ List.replicate k [46, 46] := by rw [← e]; simp
    exact absurd (List.eq_of_mem_replicate this) ne
  · rw [List.concat_eq_append] at e no
    rw [← List.append_assoc] at e
    have := List.append_inj' e rfl
    exact ⟨k, a, this.1, fun m => no (by simp [m]), r⟩

theorem leads_push {rooted : Bool} {l : List (List Nat)} {c : List Nat} (h : Leads rooted l)
    (ne : c ≠ [46, 46]) : Leads rooted (l ++ [c]) := by
  obtain ⟨k, rest, e, no, r⟩ := h
  refine ⟨k, rest ++ [c], by rw [e, List.append_assoc], ?_, r⟩
  simp [no, Ne.symm ne]

/-- A `..` after nothing but `..`, or at the start of a relative pattern. -/
theorem leads_up {rooted : Bool} {l : List (List Nat)} (h : Leads rooted l)
    (last : l = [] ∧ rooted = false ∨ l.getLast? = some [46, 46]) :
    Leads rooted (l ++ [[46, 46]]) := by
  obtain ⟨k, rest, e, no, r⟩ := h
  rcases last with ⟨rfl, nr⟩ | last
  · exact ⟨1, [], rfl, by simp, by simp [nr]⟩
  · have rn : rest = [] := by
      rcases List.eq_nil_or_concat rest with rfl | ⟨a, y, rfl⟩
      · rfl
      · rw [List.concat_eq_append] at e no
        rw [e, ← List.append_assoc, List.getLast?_concat] at last
        have := Option.some.inj last
        subst this
        exact absurd (by simp) no
    subst rn
    rw [List.append_nil] at e
    refine ⟨k + 1, [], ?_, by simp, ?_⟩
    · rw [e, List.append_nil, List.replicate_succ']
    · intro ro
      have k0 := r ro
      subst k0
      rw [e] at last
      simp at last

theorem pattern_components_spec (pat : Slice Std.U32) :
    pattern_components pat ⦃ r =>
      ∃ (k : Nat) (rest : List (List Nat)),
        r.val.map (fun v => v.val.map (·.val)) = List.replicate k [46, 46] ++ rest ∧
        [46, 46] ∉ rest ∧ ((Codes pat).head? = some 47 → k = 0) ⦄ := by
  unfold pattern_components
  have len := Slice.len_val pat
  have cl := codes_length pat
  step with (components_spec pat) as ⟨ comps ⟩
  have rooted_spec : is_rooted pat ⦃ r => (Codes pat).head? = some 47 → r = true ⦄ := by
    unfold is_rooted
    step as ⟨ e, e_post ⟩
    split
    · rename_i empty
      have : pat.val = [] := by simpa [e_post] using empty
      simp only [WP.spec_ok]
      simp [Codes, this]
    · rename_i nonempty
      have pos : 0 < pat.length := by
        have : pat.val ≠ [] := by simpa [e_post] using nonempty
        simpa using List.length_pos_iff.2 this
      step as ⟨ x, x_post ⟩
      have x_at := codes_read pat 0 x pos (by simpa using x_post)
      step as ⟨ sl, sl_post ⟩
      intro h
      rw [List.head?_eq_getElem?, x_at] at h
      have h' := Option.some.inj h
      simp [UScalar.eq_equiv, sl_post, h']
  step with rooted_spec as ⟨ rooted, is_root ⟩
  have cmax : comps.val.length ≤ Std.Usize.max := by scalar_tac
  have first : pattern_components_loop0 comps rooted (alloc.vec.Vec.new (alloc.vec.Vec Std.U32))
      0#usize 0#usize ⦃ out depth => depth.val ≤ out.val.length ∧
        Leads rooted ((Comps out).take depth.val) ⦄ := by
    unfold pattern_components_loop0
    apply loop.spec_decr_nat
      (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U32) × Std.Usize × Std.Usize) =>
        comps.val.length - q.2.2.val)
      (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U32) × Std.Usize × Std.Usize) =>
        q.2.2.val ≤ comps.val.length ∧ q.2.1.val ≤ q.1.val.length ∧
        q.1.val.length ≤ q.2.2.val ∧ Leads rooted ((Comps q.1).take q.2.1.val))
    · rintro ⟨out, depth, i⟩ ⟨ile, dle, ole, leads⟩
      simp only [pattern_components_loop0.body] at ile dle ole leads ⊢
      have cl' : (alloc.vec.Vec.len comps).val = comps.val.length := by simp
      split
      · rename_i below
        have below' : i.val < comps.val.length := by scalar_tac
        step as ⟨ v, v_post ⟩
        step with (is_dotdot_spec (alloc.vec.Vec.deref v)) as ⟨ up, up_is ⟩
        have cv : Codes (alloc.vec.Vec.deref v) = v.val.map (·.val) := by
          simp [Codes, alloc.vec.Vec.deref, alloc.vec.Vec.val]
        rw [cv] at up_is
        have dmax : depth.val < Std.Usize.max := by omega
        -- the component is written
        have write : (up = true →
              (Comps out).take depth.val = [] ∧ rooted = false ∨
              ((Comps out).take depth.val).getLast? = some [46, 46]) →
            ∀ (c : Slice Std.U32), Codes c = v.val.map (·.val) →
            (do
              let out2 ← put out depth c
              let depth2 ← depth + 1#usize
              ok (out2, depth2)) ⦃ o d =>
              d.val ≤ o.val.length ∧ o.val.length ≤ i.val + 1 ∧
              Leads rooted ((Comps o).take d.val) ⦄ := by
          intro allowed c cc
          step with (put_spec out depth c dle dmax) as ⟨ o, o1, o2, o3 ⟩
          step as ⟨ d, d_post ⟩
          refine ⟨by omega, by omega, ?_⟩
          rw [d_post, o3, cc]
          by_cases u : up = true
          · have e := up_is.1 u
            rw [e]
            exact leads_up leads (allowed u)
          · exact leads_push leads (fun e => u (up_is.2 e))
        have keep : Leads rooted ((Comps out).take depth.val) := leads
        have step_ : (do
            if up
            then
              let s1 := alloc.vec.Vec.deref out
              let b ← takes_away s1 depth
              if b
              then
                let depth2 ← depth - 1#usize
                ok (out, depth2)
              else
                if up
                then
                  let b1 ← at_root depth rooted
                  if b1
                  then ok (out, depth)
                  else
                    let s2 := alloc.vec.Vec.deref v
                    let out2 ← put out depth s2
                    let depth2 ← depth + 1#usize
                    ok (out2, depth2)
                else
                  let s2 := alloc.vec.Vec.deref v
                  let out2 ← put out depth s2
                  let depth2 ← depth + 1#usize
                  ok (out2, depth2)
            else
              if up
              then
                let b ← at_root depth rooted
                if b
                then ok (out, depth)
                else
                  let s1 := alloc.vec.Vec.deref v
                  let out2 ← put out depth s1
                  let depth2 ← depth + 1#usize
                  ok (out2, depth2)
              else
                let s1 := alloc.vec.Vec.deref v
                let out2 ← put out depth s1
                let depth2 ← depth + 1#usize
                ok (out2, depth2)) ⦃ o d =>
              d.val ≤ o.val.length ∧ o.val.length ≤ i.val + 1 ∧
              Leads rooted ((Comps o).take d.val) ⦄ := by
          by_cases u : up = true
          · simp only [u, ite_true]
            have ta : takes_away (alloc.vec.Vec.deref out) depth ⦃ b =>
                (b = true → 0 < depth.val ∧ ∃ last, (Comps out).take depth.val =
                  (Comps out).take (depth.val - 1) ++ [last] ∧ last ≠ [46, 46]) ∧
                (b = false → depth.val = 0 ∨
                  ((Comps out).take depth.val).getLast? = some [46, 46]) ⦄ := by
              unfold takes_away
              split
              · rename_i pos
                have pos' : 0 < depth.val := by scalar_tac
                step as ⟨ j, j_post ⟩
                have jl : j.val < (alloc.vec.Vec.deref out).length := by
                  have : (alloc.vec.Vec.deref out).length = out.val.length := by
                    simp [alloc.vec.Vec.deref, alloc.vec.Vec.val]
                  omega
                step as ⟨ w, w_post ⟩
                have jo : j.val < out.val.length := by omega
                have at_j : (Comps out)[j.val]? = some (w.val.map (·.val)) := by
                  have : w = out.val[j.val] := by
                    rw [w_post]; simp [alloc.vec.Vec.deref, alloc.vec.Vec.val]
                  simp [Comps, this, List.getElem?_eq_getElem jo]
                have split_ : (Comps out).take depth.val =
                    (Comps out).take (depth.val - 1) ++ [w.val.map (·.val)] := by
                  rw [show depth.val - 1 = j.val by omega, show depth.val = j.val + 1 by omega,
                    List.take_add_one, at_j]
                  rfl
                step with (is_dotdot_spec (alloc.vec.Vec.deref w)) as ⟨ dd, dd_is ⟩
                have cw : Codes (alloc.vec.Vec.deref w) = w.val.map (·.val) := by
                  simp [Codes, alloc.vec.Vec.deref, alloc.vec.Vec.val]
                rw [cw] at dd_is
                constructor
                · intro h
                  refine ⟨pos', _, split_, fun e => ?_⟩
                  have := dd_is.2 e
                  simp [this] at h
                · intro h
                  have : dd = true := by simpa using h
                  rw [split_, List.getLast?_concat, dd_is.1 this]
                  exact .inr rfl
              · rename_i zero
                have : depth.val = 0 := by scalar_tac
                simp only [WP.spec_ok]
                exact ⟨fun h => by simp at h, fun _ => .inl this⟩
            step with ta as ⟨ b, taken, not_taken ⟩
            split
            · rename_i isb
              obtain ⟨pos, last, e, ne⟩ := taken isb
              step as ⟨ d, d_post ⟩
              refine ⟨by omega, by omega, ?_⟩
              rw [show d.val = depth.val - 1 by omega]
              rw [e] at keep
              exact leads_drop keep ne
            · rename_i notb
              have nb : b = false := by simpa using notb
              have ar : at_root depth rooted ⦃ r =>
                  (r = false → depth.val = 0 → rooted = false) ⦄ := by
                unfold at_root
                split
                · simp only [WP.spec_ok]
                  intro h _; simpa using h
                · rename_i nz
                  simp only [WP.spec_ok]
                  intro _ z
                  exact absurd (show depth = 0#usize by rw [UScalar.eq_equiv]; simpa using z) nz
              step with ar as ⟨ b1, b1_is ⟩
              split
              · simp only [WP.spec_ok]
                exact ⟨dle, by omega, keep⟩
              · rename_i notroot
                have nr : b1 = false := by simpa using notroot
                have w := write (fun _ => by
                  rcases not_taken nb with z | last
                  · exact .inl ⟨by rw [z]; rfl, b1_is nr z⟩
                  · exact .inr last) (alloc.vec.Vec.deref v) cv
                simpa only [u] using w
          · simp only [u, Bool.false_eq_true, ite_false]
            exact write (fun h => absurd h u) (alloc.vec.Vec.deref v) cv
        step with step_ as ⟨ o, d, d_le, o_le, l ⟩
        step as ⟨ i2, i2_post ⟩
        refine ⟨by omega, d_le, by omega, l, by omega⟩
      · rename_i notbelow
        simp only [WP.spec_ok]
        exact ⟨dle, leads⟩
    · refine ⟨by simp, by simp, by simp, 0, [], by simp [Comps], by simp, by simp⟩
  step with first as ⟨ out, depth, dle, leads ⟩
  have second : pattern_components_loop1 out depth (alloc.vec.Vec.new (alloc.vec.Vec Std.U32))
      0#usize ⦃ r => Comps r = (Comps out).take depth.val ⦄ := by
    unfold pattern_components_loop1
    apply loop.spec_decr_nat
      (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U32) × Std.Usize) => depth.val - q.2.val)
      (fun (q : alloc.vec.Vec (alloc.vec.Vec Std.U32) × Std.Usize) => q.2.val ≤ depth.val ∧
        q.1.val.length = q.2.val ∧ Comps q.1 = (Comps out).take q.2.val)
    · rintro ⟨kept, k⟩ ⟨kle, klen, is⟩
      simp only [pattern_components_loop1.body] at kle klen is ⊢
      have omax : out.val.length ≤ Std.Usize.max := by scalar_tac
      split
      · rename_i below
        have below' : k.val < depth.val := by scalar_tac
        have ko : k.val < out.val.length := by omega
        step as ⟨ v, v_post ⟩
        step with (copy_spec (alloc.vec.Vec.deref v)) as ⟨ w, w_post ⟩
        step as ⟨ kept2, kept2_post ⟩
        step as ⟨ k1, k1_post ⟩
        refine ⟨by omega, ?_, ?_, by omega⟩
        · simp [kept2_post]; omega
        · have wv : w.val.map (·.val) = v.val.map (·.val) := by
            rw [w_post]; simp [alloc.vec.Vec.deref, alloc.vec.Vec.val]
          have at_k : (Comps out)[k.val]? = some (v.val.map (·.val)) := by
            have : v = out.val[k.val] := v_post
            simp [Comps, this, List.getElem?_eq_getElem ko]
          rw [k1_post, List.take_add_one, at_k, ← is]
          simp [Comps, kept2_post, wv]
      · rename_i notbelow
        have : depth.val ≤ k.val := by scalar_tac
        simp only [WP.spec_ok]
        rw [is, show k.val = depth.val by omega]
    · exact ⟨by simp, by simp, by simp [Comps]⟩
  refine WP.spec_mono second (fun r h => ?_)
  obtain ⟨k, rest, e, no, ro⟩ := leads
  exact ⟨k, rest, by rw [← e, ← h]; rfl, no, fun hd => ro (is_root hd)⟩

end GlobCore
