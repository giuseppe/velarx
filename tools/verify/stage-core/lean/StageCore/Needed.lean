-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about which stages the build makes (`needed`): the
-- stages the target needs are exactly those marked, loop by loop.
-- Why it is needed: Claims.lean ties each claim of Spec.lean to its proof.
-- Read before this file: Spec.lean.
-- Notation: as in Spec.lean; `Marked` is what is marked when the stages from `i` on have been
-- looked at, see below.
import Steps
import Lists
import StageCore.Spec
open Aeneas Aeneas.Std Result ControlFlow velarx_stage_core
namespace StageCore

/-- A stage a stage uses is below it. -/
theorem uses1_lt {deps : Slice (alloc.vec.Vec Std.Usize)} (wf : WfDeps deps) {i j : Nat}
    (h : Uses1 deps i j) : j < i := by
  obtain ⟨d, hd, u, hu, rfl⟩ := h
  exact wf i d hd u hu

/-- What the target needs is no later than the target. -/
theorem needs_le {deps : Slice (alloc.vec.Vec Std.Usize)} {target : Nat} (wf : WfDeps deps) {j : Nat}
    (h : Needs deps target j) : j ≤ target := by
  induction h with
  | target => exact le_refl _
  | uses _ hu ih => have := uses1_lt wf hu; omega

/-- A stage the target needs is the target, or is used by a stage it needs. -/
theorem needs_cases {deps : Slice (alloc.vec.Vec Std.Usize)} {target j : Nat}
    (h : Needs deps target j) : j = target ∨ ∃ s, Needs deps target s ∧ Uses1 deps s j := by
  cases h with
  | target => exact Or.inl rfl
  | uses hs hu => exact Or.inr ⟨_, hs, hu⟩

/-- What is marked once the stages from `i` on were looked at: the stages up to the target if
nothing is skipped, the target, and the stages that a stage from `i` on, that the target needs,
uses. -/
def Marked (skip : Bool) (target : Nat) (deps : Slice (alloc.vec.Vec Std.Usize)) (i j : Nat) : Prop :=
  (skip = false ∧ j ≤ target) ∨ j = target ∨
  ∃ s, i ≤ s ∧ s ≤ target ∧ Needs deps target s ∧ Uses1 deps s j

/-- The loop that marks the stages a stage uses, from its place `k` on: it marks every stage in
`d` from `k` on, and nothing else. -/
theorem mark_loop_says (deps : Slice (alloc.vec.Vec Std.Usize)) (wf : WfDeps deps)
    (s : Std.Usize) (d : alloc.vec.Vec Std.Usize) (hd : deps.val[s.val]? = some d)
    (need0 : alloc.vec.Vec Bool) (k0 : Std.Usize) (le : k0.val ≤ d.length)
    (small : need0.length = deps.length) :
    needed_loop1_loop0 deps need0 s k0 ⦃ r =>
      r.length = need0.length ∧ ∀ j, r.val[j]? = some true ↔
        (need0.val[j]? = some true ∨ ∃ k', k0.val ≤ k' ∧ ∃ u, d.val[k']? = some u ∧ u.val = j) ⦄ := by
  have s_inside : s.val < deps.length := (List.getElem?_eq_some_iff.mp hd).1
  have s_val : deps.val[s.val] = d := by
    have := List.getElem?_eq_getElem s_inside
    rw [hd] at this
    exact (Option.some.inj this).symm
  unfold needed_loop1_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Bool × Std.Usize) => d.length - q.2.val)
    (fun (q : alloc.vec.Vec Bool × Std.Usize) => k0.val ≤ q.2.val ∧ q.2.val ≤ d.length ∧
      q.1.length = need0.length ∧ ∀ j, q.1.val[j]? = some true ↔
        (need0.val[j]? = some true ∨
          ∃ k', k0.val ≤ k' ∧ k' < q.2.val ∧ ∃ u, d.val[k']? = some u ∧ u.val = j))
    (fun (r : alloc.vec.Vec Bool) => r.length = need0.length ∧ ∀ j, r.val[j]? = some true ↔
        (need0.val[j]? = some true ∨ ∃ k', k0.val ≤ k' ∧ ∃ u, d.val[k']? = some u ∧ u.val = j))
  · rintro ⟨need, k⟩ ⟨from_k0, k_le, same_length, marked⟩
    simp only at from_k0 k_le same_length marked ⊢
    unfold needed_loop1_loop0.body
    simp only [alloc.vec.Vec.index_slice_index, alloc.vec.Vec.index_mut_slice_index]
    step as ⟨ v, hv ⟩
    have v_is : v = d := by rw [hv, s_val]
    subst v_is
    split
    · rename_i below
      have below : k.val < v.length := by scalar_tac
      step as ⟨ u, hu ⟩
      have u_is : v.val[k.val]? = some u := by rw [List.getElem?_eq_getElem below, hu]
      have u_below : u.val < s.val := wf s.val v hd u (by rw [hu]; exact List.getElem_mem below)
      have u_inside : u.val < need.length := by omega
      step as ⟨ marked_u, back, hmu, hback ⟩
      step as ⟨ k1, hk1 ⟩
      refine ⟨by omega, by omega, ?_, ?_, by omega⟩
      · rw [hback, alloc.vec.Vec.set_length]
        exact same_length
      · intro j
        simp only [hback, alloc.vec.Vec.set_val_eq, hk1]
        rw [List.getElem?_set]
        by_cases same : u.val = j
        · have inside : j < need.val.length := by rw [← same]; exact u_inside
          simp only [same, inside, if_true, true_iff]
          exact Or.inr ⟨k.val, from_k0, by omega, u, u_is, same⟩
        · simp only [same, if_false]
          rw [marked j]
          constructor
          · rintro (h | ⟨k', h1, h2, h3⟩)
            · exact Or.inl h
            · exact Or.inr ⟨k', h1, by omega, h3⟩
          · rintro (h | ⟨k', h1, h2, h3⟩)
            · exact Or.inl h
            · rcases Nat.lt_or_ge k' k.val with before | here
              · exact Or.inr ⟨k', h1, before, h3⟩
              · exfalso
                obtain ⟨u', hu', hj⟩ := h3
                have : k' = k.val := by omega
                subst this
                rw [u_is, Option.some.injEq] at hu'
                subst hu'
                exact same hj
    · rename_i past
      simp only [WP.spec_ok]
      have : k.val = v.length := by scalar_tac
      have hl : v.val.length = v.length := rfl
      refine ⟨same_length, fun j => ?_⟩
      rw [marked j]
      constructor
      · rintro (h | ⟨k', h1, h2, h3⟩)
        · exact Or.inl h
        · exact Or.inr ⟨k', h1, h3⟩
      · rintro (h | ⟨k', h1, u, h3, h4⟩)
        · exact Or.inl h
        · have : k' < k.val := by
            have := (List.getElem?_eq_some_iff.mp h3).1
            have hl : v.val.length = v.length := rfl
            omega
          exact Or.inr ⟨k', h1, this, u, h3, h4⟩
  · refine ⟨le_refl _, le, rfl, fun j => ?_⟩
    simp
    omega

/-- A stage the target needs is marked once the stages after it were looked at. -/
theorem marked_of_needs {deps : Slice (alloc.vec.Vec Std.Usize)} {target : Nat} (wf : WfDeps deps)
    (skip : Bool) {s : Nat} (h : Needs deps target s) : Marked skip target deps (s + 1) s := by
  rcases needs_cases h with rfl | ⟨s', hs', hu⟩
  · exact Or.inr (Or.inl rfl)
  · have lt := uses1_lt wf hu
    exact Or.inr (Or.inr ⟨s', lt, needs_le wf hs', hs', hu⟩)

/-- Looking at the stage `s` too: when `s` is marked, what is marked is what was, and what `s` uses. -/
theorem marked_step {deps : Slice (alloc.vec.Vec Std.Usize)} {target : Nat} (wf : WfDeps deps)
    (skip : Bool) {s : Nat} (hs : s ≤ target) (marked : Marked skip target deps (s + 1) s) (j : Nat) :
    Marked skip target deps s j ↔ (Marked skip target deps (s + 1) j ∨ Uses1 deps s j) := by
  constructor
  · rintro (base | is_target | ⟨s', from_s, s'_le, needs, uses⟩)
    · exact Or.inl (Or.inl base)
    · exact Or.inl (Or.inr (Or.inl is_target))
    · rcases Nat.eq_or_lt_of_le from_s with rfl | later
      · exact Or.inr uses
      · exact Or.inl (Or.inr (Or.inr ⟨s', later, s'_le, needs, uses⟩))
  · rintro (before | uses)
    · rcases before with base | is_target | ⟨s', from_s, s'_le, needs, uses⟩
      · exact Or.inl base
      · exact Or.inr (Or.inl is_target)
      · exact Or.inr (Or.inr ⟨s', by omega, s'_le, needs, uses⟩)
    · have lt := uses1_lt wf uses
      rcases marked with base | is_target | ⟨s', from_s, s'_le, needs, uses'⟩
      · exact Or.inl ⟨base.1, by omega⟩
      · subst is_target
        exact Or.inr (Or.inr ⟨s, le_refl _, hs, Needs.target, uses⟩)
      · exact Or.inr (Or.inr ⟨s, le_refl _, hs, Needs.uses needs uses', uses⟩)

/-- Looking at no stage again changes nothing when the stage is not marked: nothing marked was
marked by it. -/
theorem marked_same {deps : Slice (alloc.vec.Vec Std.Usize)} {target : Nat} (wf : WfDeps deps)
    (skip : Bool) {s : Nat} (unmarked : ¬ Marked skip target deps (s + 1) s) (j : Nat) :
    Marked skip target deps s j ↔ Marked skip target deps (s + 1) j := by
  constructor
  · rintro (base | is_target | ⟨s', from_s, s'_le, needs, uses⟩)
    · exact Or.inl base
    · exact Or.inr (Or.inl is_target)
    · rcases Nat.eq_or_lt_of_le from_s with rfl | later
      · exact absurd (marked_of_needs wf skip needs) unmarked
      · exact Or.inr (Or.inr ⟨s', later, s'_le, needs, uses⟩)
  · rintro (base | is_target | ⟨s', from_s, s'_le, needs, uses⟩)
    · exact Or.inl base
    · exact Or.inr (Or.inl is_target)
    · exact Or.inr (Or.inr ⟨s', by omega, s'_le, needs, uses⟩)

/-- A stage `s` uses `j` exactly when `j` is a stage of its list. -/
theorem uses1_iff (deps : Slice (alloc.vec.Vec Std.Usize)) (s : Nat) (d : alloc.vec.Vec Std.Usize)
    (hd : deps.val[s]? = some d) (j : Nat) :
    Uses1 deps s j ↔ ∃ k', 0 ≤ k' ∧ ∃ u, d.val[k']? = some u ∧ u.val = j := by
  constructor
  · rintro ⟨d', hd', u, mem, rfl⟩
    rw [hd, Option.some.injEq] at hd'
    subst hd'
    obtain ⟨k', hk'⟩ := List.mem_iff_getElem?.mp mem
    exact ⟨k', Nat.zero_le _, u, hk', rfl⟩
  · rintro ⟨k', _, u, hu, rfl⟩
    exact ⟨d, hd, u, List.mem_of_getElem? hu, rfl⟩

/-- The loop that looks at the stages from the last to the first: it ends with every stage marked
that the target needs. -/
theorem outer_loop_says (deps : Slice (alloc.vec.Vec Std.Usize)) (wf : WfDeps deps)
    (target : Std.Usize) (skip : Bool) (htarget : target.val < deps.length)
    (need0 : alloc.vec.Vec Bool) (i0 : Std.Usize) (hi0 : i0.val ≤ target.val + 1)
    (len0 : need0.length = deps.length)
    (inv0 : ∀ j, j < deps.length → (need0.val[j]? = some true ↔ Marked skip target.val deps i0.val j)) :
    needed_loop1 deps need0 i0 ⦃ r =>
      r.length = deps.length ∧
      ∀ j, j < deps.length → (r.val[j]? = some true ↔ Marked skip target.val deps 0 j) ⦄ := by
  unfold needed_loop1
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Bool × Std.Usize) => q.2.val)
    (fun (q : alloc.vec.Vec Bool × Std.Usize) => q.2.val ≤ target.val + 1 ∧
      q.1.length = deps.length ∧
      ∀ j, j < deps.length → (q.1.val[j]? = some true ↔ Marked skip target.val deps q.2.val j))
    (fun (r : alloc.vec.Vec Bool) => r.length = deps.length ∧
      ∀ j, j < deps.length → (r.val[j]? = some true ↔ Marked skip target.val deps 0 j))
  · rintro ⟨need, i⟩ ⟨hi, len, inv⟩
    simp only at hi len inv ⊢
    unfold needed_loop1.body
    simp only [alloc.vec.Vec.index_slice_index]
    split
    · rename_i pos
      have pos : 0 < i.val := by scalar_tac
      step as ⟨ s, hs ⟩
      have s_le : s.val ≤ target.val := by omega
      have s_lt : s.val < deps.length := by omega
      have s_succ : s.val + 1 = i.val := by omega
      have in_need : s.val < need.length := by omega
      step as ⟨ b, hb ⟩
      have b_iff : b = true ↔ Marked skip target.val deps (s.val + 1) s.val := by
        rw [s_succ, ← inv s.val s_lt, hb, List.getElem?_eq_getElem in_need]
        simp
      split
      · rename_i marked
        have hmarked := b_iff.mp marked
        obtain ⟨d, hd⟩ : ∃ d, deps.val[s.val]? = some d := ⟨_, List.getElem?_eq_getElem s_lt⟩
        have d_inside : (0#usize).val ≤ d.length := by simp
        step with mark_loop_says deps wf s d hd need 0#usize d_inside (by omega) as
          ⟨ need1, len1, marks1 ⟩
        refine ⟨by omega, by omega, fun j hj => ?_, by omega⟩
        rw [marks1 j, ← uses1_iff deps s.val d hd j, marked_step wf skip s_le hmarked j]
        rw [← s_succ] at inv
        have := inv j hj
        rw [s_succ] at this
        rw [this]
        rw [s_succ]
      · rename_i unmarked
        have unmarked' : ¬ Marked skip target.val deps (s.val + 1) s.val := fun h => unmarked (b_iff.mpr h)
        simp only [WP.spec_ok]
        refine ⟨by omega, len, fun j hj => ?_, by omega⟩
        rw [marked_same wf skip unmarked' j, s_succ]
        exact inv j hj
    · rename_i not_pos
      simp only [WP.spec_ok]
      have : i.val = 0 := by scalar_tac
      rw [this] at inv
      exact ⟨len, inv⟩
  · exact ⟨hi0, len0, inv0⟩

/-- The first flags: the stages up to the target when nothing is skipped, none otherwise. -/
def First (skip : Bool) (target : Nat) (j : Nat) : Bool :=
  if skip = true then false else decide (j ≤ target)

/-- The loop that makes the first flags: one for each stage. -/
theorem first_loop_says (deps : Slice (alloc.vec.Vec Std.Usize)) (target : Std.Usize) (skip : Bool) :
    needed_loop0 deps target skip (alloc.vec.Vec.new Bool) 0#usize ⦃ r =>
      r.val = (List.range deps.length).map (First skip target.val) ⦄ := by
  unfold needed_loop0
  apply loop.spec_decr_nat
    (fun (q : alloc.vec.Vec Bool × Std.Usize) => deps.length - q.2.val)
    (fun (q : alloc.vec.Vec Bool × Std.Usize) =>
      q.2.val ≤ deps.length ∧ q.1.val = (List.range q.2.val).map (First skip target.val))
    (fun (r : alloc.vec.Vec Bool) => r.val = (List.range deps.length).map (First skip target.val))
  · rintro ⟨need, i⟩ ⟨le, made⟩
    simp only at le made ⊢
    unfold needed_loop0.body
    dsimp only
    split
    · rename_i below
      have below : i.val < deps.length := by scalar_tac
      have need_length : need.val.length = i.val := by simp [made]
      have room : need.val.length < Std.Usize.max := by scalar_tac
      split
      · rename_i skipped
        step as ⟨ need1, hneed1 ⟩
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hneed1, made, hj, List.range_succ, List.map_append]
        simp [First, skipped]
      · rename_i kept
        step as ⟨ need1, hneed1 ⟩
        step as ⟨ j, hj ⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hneed1, made, hj, List.range_succ, List.map_append]
        simp [First, kept, UScalar.le_equiv]
    · rename_i past
      simp only [WP.spec_ok]
      have : i.val = deps.length := by scalar_tac
      rw [made, this]
  · simp

/-- **`needed` marks the stages the target needs**, with the stages up to the target if nothing is
skipped. -/
theorem needed_says (deps : Slice (alloc.vec.Vec Std.Usize)) (target : Std.Usize) (skip : Bool)
    (wf : WfDeps deps) (htarget : target.val < deps.length) :
    needed deps target skip ⦃ r =>
      r.length = deps.length ∧
      ∀ j, j < deps.length → (r.val[j]? = some true ↔ Marked skip target.val deps 0 j) ⦄ := by
  unfold needed
  apply WP.spec_bind (first_loop_says deps target skip)
  intro need hneed
  have len : need.length = deps.length := by
    have := congrArg List.length hneed
    simpa using this
  simp only [alloc.vec.Vec.index_mut_slice_index]
  step as ⟨ old, back, hold, hback ⟩
  step as ⟨ i, hi ⟩
  apply outer_loop_says deps wf target skip htarget _ _ (by omega)
  · simp only [hback, alloc.vec.Vec.set_length]; exact len
  · intro j hj
    simp only [hback, alloc.vec.Vec.set_val_eq]
    rw [List.getElem?_set, hi]
    unfold Marked
    by_cases same : target.val = j
    · have inside : j < need.val.length := by
        have h : need.val.length = deps.length := len
        omega
      rw [if_pos same, if_pos (by rw [same]; exact inside)]
      simp only [true_iff]
      exact Or.inr (Or.inl same.symm)
    · rw [if_neg same, hneed, List.getElem?_map, List.getElem?_range hj]
      simp only [Option.map_some, Option.some.injEq]
      cases skip
      · simp only [First, Bool.false_eq_true, if_false, decide_eq_true_eq, true_and]
        constructor
        · intro h; exact Or.inl h
        · rintro (le | is_target | ⟨s, from_s, s_le, _⟩)
          · exact le
          · exact absurd is_target.symm same
          · omega
      · constructor
        · intro h
          simp [First] at h
        · rintro (⟨h, _⟩ | is_target | ⟨s, from_s, s_le, _⟩)
          · simp at h
          · exact absurd is_target.symm same
          · omega

end StageCore
