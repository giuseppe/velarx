-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: `prepared` of crates/lazy-core keeps `PastFetchingMeansDone` (Spec.lean).
-- The groups it adds name only layers the table did not hold, and those layers are added
-- `Fetching`, so no layer past `Fetching` has a group that is not done because of it.
--
-- Why it is needed: `prepared` is the one function that adds groups.  If it added a group (not
-- `Done`) for a layer that is already committed, the layer would be committed without a file.
-- It does not: a group is kept only for the layers that are `fresh` (`needed_by.retain(|l|
-- fresh.contains(l))`), and `fresh` is what `layer_at` does not find, so they are new.
--
-- The argument follows the Rust: the loop over the groups keeps in each group the layers that are
-- new (`prepared_loop2_new_groups`), the loop over the layers adds each new layer `Fetching`
-- (`prepared_loop3_fetching`), and `prepared` (`prepared_keeps_past_fetching_done`) shows that a
-- group added names no layer of the old table, so it names no old layer past `Fetching`, and a
-- layer added is `Fetching`.
--
-- Read before this file: NothingLeft.lean, Held.lean (`keep_fresh`, the loop of `prepared`),
-- Pulls.lean (`fresh_layers`), and `PastFetchingMeansDone` in Spec.lean.
--
-- Notation: besides the notations of NothingLeft.lean, `l.filter keep` is the elements of `l`
-- that `keep` says yes to, and `l ++ m` is `l` followed by `m`.
import LazyCore.NothingLeft

open Aeneas Aeneas.Std Result velarx_lazy_core

namespace LazyCore

attribute [local irreducible] begin_try let_go_loop0 let_go_loop1 let_go leave_loop leave
  cancel_loop cancel advance_loop2 advance_loop3 advance_loop4_loop0 advance_loop4 advance
  Core.pull_at Core.layer_at Core.lacking slots_held goes wanting in_flight Core.starting
  Pull.has_all Pull.working Pull.wants Pull.lacks

/-- The loop of `prepared` over the groups of an answer in time adds to the table groups that are
`Todo` and name only layers for which `F` holds (the layers that are new). -/
theorem prepared_loop2_new_groups (F : Std.U32 → Prop) (iter : alloc.vec.into_iter.IntoIter GroupFact)
    (v : alloc.vec.Vec Group) (out : alloc.vec.Vec Action) (fresh : alloc.vec.Vec Std.U32)
    (is_fresh : ∀ l, l ∈ fresh.val ↔ F l) :
    Ok (prepared_loop2 iter v out fresh) (fun r => ∃ new : List Group, r.1.val = v.val ++ new ∧
      ∀ x ∈ new, x.state = GroupState.Todo ∧ ∀ l ∈ x.needed_by.val, F l) := by
  unfold prepared_loop2
  refine Ok.loop (I := fun x => ∃ new : List Group, x.2.1.val = v.val ++ new ∧
    ∀ y ∈ new, y.state = GroupState.Todo ∧ ∀ l ∈ y.needed_by.val, F l) ?_
    ⟨[], by simp, by simp⟩
  rintro ⟨it, v1, out1⟩ ⟨new, pushed, good⟩
  dsimp only at pushed
  unfold prepared_loop2.body
  refine Ok.bind (into_iter_next _) ?_
  rintro ⟨o, it1⟩ (⟨rfl, ended⟩ | ⟨gf, rest, rfl, cons, is_rest⟩)
  · exact Ok.ok.mpr ⟨new, pushed, good⟩
  -- the layers of the group that are new
  refine Ok.bind (keep_fresh fresh gf.needed_by) ?_; intro needed_by is_needed_by
  have only_new : ∀ l, l ∈ needed_by.val → F l := by
    intro l in_l
    rw [is_needed_by, List.mem_filter] at in_l
    exact (is_fresh l).mp (by simpa using in_l.2)
  have is_empty : alloc.vec.Vec.is_empty needed_by = ok (decide (needed_by.val = [])) := by
    simp [alloc.vec.Vec.is_empty, alloc.vec.Vec.length]
  rw [is_empty]; simp only [bind_ok]
  by_cases empty : needed_by.val = []
  · -- none is new: the group is told back
    simp only [empty, decide_true, ↓reduceIte]
    refine Ok.bind (push_appends _ _) ?_; intro out2 _
    exact Ok.ok.mpr ⟨new, pushed, good⟩
  · -- some is new: the group is pushed with those
    simp only [empty, decide_false, Bool.false_eq_true, ↓reduceIte]
    refine Ok.bind (push_appends _ _) ?_; intro v2 pushed2
    refine Ok.ok.mpr ⟨new ++ [⟨gf.id, GroupState.Todo, needed_by⟩], by rw [pushed2, pushed]; simp,
      fun y in_y => ?_⟩
    rcases List.mem_append.mp in_y with old | here
    · exact good y old
    · have : y = ⟨gf.id, GroupState.Todo, needed_by⟩ := List.mem_singleton.mp here
      subst this
      exact ⟨rfl, only_new⟩

/-- The loop of `prepared` over the new layers adds to the table layers that are `Fetching`, each of
the name of one of the new layers. -/
theorem prepared_loop3_fetching (iter : alloc.vec.into_iter.IntoIter Std.U32)
    (v : alloc.vec.Vec Layer) :
    Ok (prepared_loop3 iter v) (fun r => ∃ new : List Layer, r.val = v.val ++ new ∧
      ∀ y ∈ new, y.state = LayerState.Fetching) := by
  unfold prepared_loop3
  refine Ok.loop (I := fun x => ∃ new : List Layer, x.2.val = v.val ++ new ∧
    ∀ y ∈ new, y.state = LayerState.Fetching) ?_ ⟨[], by simp, by simp⟩
  rintro ⟨it, v1⟩ ⟨new, pushed, good⟩
  dsimp only at pushed
  unfold prepared_loop3.body
  refine Ok.bind (into_iter_next _) ?_
  rintro ⟨o, it1⟩ (⟨rfl, ended⟩ | ⟨id, rest, rfl, cons, is_rest⟩)
  · exact Ok.ok.mpr ⟨new, pushed, good⟩
  · refine Ok.bind (push_appends _ _) ?_; intro v2 pushed2
    refine Ok.ok.mpr ⟨new ++ [⟨id, LayerState.Fetching⟩], by rw [pushed2, pushed]; simp,
      fun y in_y => ?_⟩
    rcases List.mem_append.mp in_y with old | here
    · exact good y old
    · have : y = ⟨id, LayerState.Fetching⟩ := List.mem_singleton.mp here
      subst this
      rfl

/-- **`prepared` follows.**  A late answer changes nothing.  An answer in time adds groups that name
only layers that were not in the table, and adds those layers `Fetching`: a layer past `Fetching` of
the new table was in the old one, and no group that is added names it.  What is added is `Todo` and
`Fetching`, so nothing is `Done` or `Stored` that was not. -/
theorem prepared_grounded (c : Core) (pull : Std.U32)
    (layers : alloc.vec.Vec Std.U32) (groups : alloc.vec.Vec GroupFact)
    (out : alloc.vec.Vec Action) (inv : PastFetchingMeansDone c) :
    Ok (prepared c pull layers groups out) (fun r => Grounded Nothing Nothing c r.1) := by
  unfold prepared
  refine Ok.bind (Ok.any _) ?_; intro o _
  refine Ok.bind (filter_preparing c o) ?_; intro at1 preparing
  refine Ok.bind (clone_layers layers) ?_; intro fresh is_fresh
  refine Ok.bind (fresh_layers c fresh) ?_; intro fresh1 is_fresh1
  cases at1 with
  | none =>
    -- a late answer: the layers and the groups it named are told back
    refine Ok.bind (Ok.any _) ?_; intro iter _
    refine Ok.bind (Ok.any _) ?_; intro out1 _
    refine Ok.bind (Ok.any _) ?_; intro iter1 _
    refine Ok.bind (Ok.any _) ?_; intro out2 _
    exact Ok.ok.mpr (Grounded.refl inv)
  | some at2 =>
    simp only [alloc.vec.IntoIteratorVec.into_iter]
    -- the groups kept for the new layers
    refine Ok.bind (Ok.ok.mpr rfl : Ok (ok groups) fun it => it = groups) ?_
    rintro iter rfl
    refine Ok.bind (prepared_loop2_new_groups (· ∈ fresh1.val) iter _ _ _ fun _ => Iff.rfl) ?_
    rintro ⟨v, out1⟩ ⟨new_groups, v_is, new_good⟩
    simp only [uncurry_eq]
    -- the new layers, `Fetching`
    refine Ok.bind (Ok.ok.mpr rfl : Ok (ok fresh1) fun it => it = fresh1) ?_
    rintro iter1 rfl
    refine Ok.bind (prepared_loop3_fetching iter1 c.layers) ?_
    intro v1 ⟨new_layers, v1_is, fetching⟩
    -- the pull gets its layers and works
    refine Ok.bind (index_mut_result _ _) ?_
    rintro _ ⟨in_range1, rfl⟩
    simp only [uncurry_eq]
    refine Ok.bind (index_mut_result _ _) ?_
    rintro _ ⟨in_range2, rfl⟩
    simp only [uncurry_eq]
    apply Ok.ok.mpr
    refine ⟨?_, ?_, ?_⟩
    · intro x in_x not_fetching g in_g named
      -- a layer past `Fetching` of the new table was in the old one
      have in_old : x ∈ c.layers.val := by
        rcases List.mem_append.mp (v1_is ▸ in_x) with old | new
        · exact old
        · exact absurd (fetching x new) not_fetching
      rcases List.mem_append.mp (v_is ▸ in_g) with old | new
      · exact inv x in_old not_fetching g old named
      · -- a group that was added names only new layers, which the table did not hold
        have is_new := (new_good g new).2 x.id named
        rw [is_fresh1, is_fresh] at is_new
        simp only [List.mem_filter, decide_eq_true_eq] at is_new
        exact absurd (List.mem_map_of_mem (f := (·.id)) in_old) is_new.2
    · intro g' in_g' done
      rcases List.mem_append.mp (v_is ▸ in_g') with old | new
      · exact ⟨g', old, rfl, Or.inl done⟩
      · rw [(new_good g' new).1] at done
        cases done
    · intro x' in_x' stored
      rcases List.mem_append.mp (v1_is ▸ in_x') with old | new
      · exact ⟨x', old, rfl, Or.inl stored⟩
      · rw [fetching x' new] at stored
        cases stored

end LazyCore
